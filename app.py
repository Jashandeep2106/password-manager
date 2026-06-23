import os
import bcrypt
import datetime
from datetime import timedelta
from flask import Flask, render_template, request, redirect, url_for, session, abort, flash, jsonify

from database import init_db, create_user, get_user_by_username, add_credential, get_credentials_for_user, get_credential_by_id, delete_credential, update_credential, get_login_attempts, increment_login_attempts, reset_login_attempts
from crypto import derive_keys, encrypt_data, decrypt_data, encrypt_password, decrypt_password, compute_hmac, generate_secure_password, encrypt_session_key, decrypt_session_key

app = Flask(__name__)
# secret key for sessions
app.secret_key = os.environ.get('FLASK_SECRET_KEY', 'fortress_secure_default_secret_key_2026_dev')

# session settings
app.config['SESSION_COOKIE_HTTPONLY'] = True
app.config['SESSION_COOKIE_SAMESITE'] = 'Strict'
app.config['PERMANENT_SESSION_LIFETIME'] = timedelta(minutes=15)

# init database
init_db()

@app.before_request
def csrf_protect():
    """CSRF protection for POST requests"""
    if request.method == "POST":
        token = session.get('csrf_token')
        if not token:
            abort(400, "CSRF token missing or invalid.")
        
        form_token = request.form.get('csrf_token')
        header_token = request.headers.get('X-CSRF-Token')
        
        if not (form_token == token or header_token == token):
            abort(400, "CSRF verification failed.")

@app.context_processor
def inject_csrf_token():
    """Inject CSRF token into template context"""
    if 'csrf_token' not in session:
        session['csrf_token'] = os.urandom(32).hex()
    return dict(csrf_token=session['csrf_token'])

@app.after_request
def add_security_headers(response):
    """Add security headers to response"""
    response.headers['X-Content-Type-Options'] = 'nosniff'
    response.headers['X-Frame-Options'] = 'DENY'
    response.headers['X-XSS-Protection'] = '1; mode=block'
    response.headers['Content-Security-Policy'] = (
        "default-src 'self'; "
        "style-src 'self' https://fonts.googleapis.com 'unsafe-inline'; "
        "font-src 'self' https://fonts.gstatic.com; "
        "script-src 'self' 'unsafe-inline';"
    )
    return response

# check lockout status
def is_locked_out(username):
    attempt = get_login_attempts(username)
    if attempt and attempt['attempts'] >= 5:
        last_time_str = attempt['last_attempt_time']
        try:
            last_time = datetime.datetime.strptime(last_time_str, "%Y-%m-%d %H:%M:%S")
        except ValueError:
            return False
            
        utc_now = datetime.datetime.utcnow()
        if (utc_now - last_time) < timedelta(minutes=15):
            remaining = 15 - int((utc_now - last_time).total_seconds() / 60)
            return True, remaining
        else:
            reset_login_attempts(username)
    return False, 0

@app.route('/')
def index():
    if 'username' in session:
        return redirect(url_for('dashboard'))
    return redirect(url_for('login'))

@app.route('/login', methods=['GET', 'POST'])
def login():
    if 'username' in session:
        return redirect(url_for('dashboard'))
        
    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        master_password = request.form.get('master_password', '')
        
        if not username or not master_password:
            flash("All fields are required.", "error")
            return render_template('login.html')
            
        # lockout check
        locked, mins_left = is_locked_out(username)
        if locked:
            flash(f"Account locked due to too many failed login attempts. Try again in {mins_left} minutes.", "error")
            return render_template('login.html')
            
        user = get_user_by_username(username)
        if not user:
            increment_login_attempts(username)
            flash("Invalid username or password.", "error")
            return render_template('login.html')
            
        try:
            # derive keys
            enc_key, auth_key = derive_keys(master_password, user['kdf_salt'])
            
            # verify password hash
            if bcrypt.checkpw(auth_key.encode('utf-8'), user['master_password_hash'].encode('utf-8')):
                reset_login_attempts(username)
                
                session.permanent = True
                session['username'] = username
                session['user_id'] = user['id']
                
                # encrypt session key
                enc_key_ciphertext, enc_key_iv = encrypt_session_key(enc_key, app.secret_key)
                session['enc_key_ciphertext'] = enc_key_ciphertext
                session['enc_key_iv'] = enc_key_iv
                
                return redirect(url_for('dashboard'))
            else:
                increment_login_attempts(username)
                flash("Invalid username or password.", "error")
        except Exception:
            increment_login_attempts(username)
            flash("An error occurred during authentication.", "error")
            
    return render_template('login.html')

@app.route('/signup', methods=['GET', 'POST'])
def signup():
    if 'username' in session:
        return redirect(url_for('dashboard'))
        
    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        master_password = request.form.get('master_password', '')
        
        if not username or not master_password:
            flash("All fields are required.", "error")
            return render_template('login.html', active_tab="signup")
            
        if len(master_password) < 8:
            flash("Master password must be at least 8 characters long.", "error")
            return render_template('login.html', active_tab="signup")
            
        # check password strength
        score = 0
        if len(master_password) >= 8: score += 1
        if len(master_password) >= 12: score += 1
        if any(c.isupper() for c in master_password): score += 1
        if any(c.isdigit() for c in master_password): score += 1
        if any(not c.isalnum() for c in master_password): score += 1
        
        if score <= 1:
            flash("Master password is too weak. Please include uppercase letters, numbers, or special characters.", "error")
            return render_template('login.html', active_tab="signup")
            
        salt_hex = os.urandom(16).hex()
        
        try:
            # derive keys
            enc_key, auth_key = derive_keys(master_password, salt_hex)
            master_password_hash = bcrypt.hashpw(auth_key.encode('utf-8'), bcrypt.gensalt()).decode('utf-8')
            
            # create user
            success = create_user(username, master_password_hash, salt_hex)
            if success:
                user = get_user_by_username(username)
                session.permanent = True
                session['username'] = username
                session['user_id'] = user['id']
                
                # encrypt session key
                enc_key_ciphertext, enc_key_iv = encrypt_session_key(enc_key, app.secret_key)
                session['enc_key_ciphertext'] = enc_key_ciphertext
                session['enc_key_iv'] = enc_key_iv
                
                return redirect(url_for('dashboard'))
            else:
                flash("Username already exists.", "error")
        except Exception:
            flash("An error occurred during account creation.", "error")
            
    return render_template('login.html', active_tab="signup")

@app.route('/logout')
def logout():
    session.clear()
    return redirect(url_for('login'))

@app.route('/dashboard')
def dashboard():
    if 'username' not in session:
        return redirect(url_for('login'))
        
    user_id = session['user_id']
    username = session['username']
    
    try:
        # decrypt session key
        enc_key = decrypt_session_key(session['enc_key_ciphertext'], session['enc_key_iv'], app.secret_key)
    except Exception:
        session.clear()
        flash("Session expired or invalid key. Please log in again.", "error")
        return redirect(url_for('login'))
        
    db_credentials = get_credentials_for_user(user_id)
    decrypted_credentials = []
    
    for c in db_credentials:
        try:
            # decrypt fields
            service_name = decrypt_data(c['encrypted_service_name'], enc_key, c['service_name_iv'])
            service_username = decrypt_data(c['encrypted_username'], enc_key, c['username_iv'])
            service_password = decrypt_password(c['encrypted_password'], enc_key, c['password_iv'], c['service_name_hmac'])
            
            decrypted_credentials.append({
                'id': c['id'],
                'service_name': service_name,
                'username': service_username,
                'password': service_password,
                'category': c['category'] or 'General',
                'created_at': c['created_at']
            })
        except Exception:
            # tampering detected
            decrypted_credentials.append({
                'id': c['id'],
                'service_name': "[TAMPER DETECTED]",
                'username': "[TAMPER DETECTED]",
                'password': "[TAMPER DETECTED]",
                'category': c['category'] or 'General',
                'created_at': c['created_at'],
                'tampered': True
            })
            
    return render_template('dashboard.html', username=username, credentials=decrypted_credentials)

@app.route('/credentials/add', methods=['POST'])
def add_cred():
    if 'username' not in session:
        return redirect(url_for('login'))
        
    user_id = session['user_id']
    service_name = request.form.get('service_name', '').strip()
    username = request.form.get('username', '').strip()
    password = request.form.get('password', '')
    category = request.form.get('category', 'General').strip()
    
    if not service_name or not username or not password:
        flash("Service, Username, and Password are required.", "error")
        return redirect(url_for('dashboard'))
        
    try:
        enc_key = decrypt_session_key(session['enc_key_ciphertext'], session['enc_key_iv'], app.secret_key)
        
        # hmac of service
        service_name_hmac = compute_hmac(enc_key, service_name)
        # encrypt service
        enc_service, service_iv = encrypt_data(service_name, enc_key)
        # encrypt username
        enc_user, user_iv = encrypt_data(username, enc_key)
        # encrypt password with AAD
        enc_pass, pass_iv = encrypt_password(password, enc_key, service_name_hmac)
        
        # insert into db
        add_credential(user_id, service_name_hmac, enc_service, service_iv, enc_user, user_iv, enc_pass, pass_iv, category)
        flash("Credential saved successfully.", "success")
    except Exception:
        flash("Failed to encrypt and store credential.", "error")
        
    return redirect(url_for('dashboard'))

@app.route('/credentials/edit/<int:cred_id>', methods=['POST'])
def edit_cred(cred_id):
    if 'username' not in session:
        return redirect(url_for('login'))
        
    user_id = session['user_id']
    service_name = request.form.get('service_name', '').strip()
    username = request.form.get('username', '').strip()
    password = request.form.get('password', '')
    category = request.form.get('category', 'General').strip()
    
    if not service_name or not username or not password:
        flash("Service, Username, and Password are required.", "error")
        return redirect(url_for('dashboard'))
        
    # check if cred exists
    cred = get_credential_by_id(user_id, cred_id)
    if not cred:
        flash("Credential not found.", "error")
        return redirect(url_for('dashboard'))
        
    try:
        enc_key = decrypt_session_key(session['enc_key_ciphertext'], session['enc_key_iv'], app.secret_key)
        
        # hmac of service
        service_name_hmac = compute_hmac(enc_key, service_name)
        # encrypt service
        enc_service, service_iv = encrypt_data(service_name, enc_key)
        # encrypt username
        enc_user, user_iv = encrypt_data(username, enc_key)
        # encrypt password with AAD
        enc_pass, pass_iv = encrypt_password(password, enc_key, service_name_hmac)
        
        # update database
        update_credential(user_id, cred_id, service_name_hmac, enc_service, service_iv, enc_user, user_iv, enc_pass, pass_iv, category)
        flash("Credential updated successfully.", "success")
    except Exception:
        flash("Failed to update and encrypt credential.", "error")
        
    return redirect(url_for('dashboard'))

@app.route('/credentials/delete/<int:cred_id>', methods=['POST'])
def delete_cred(cred_id):
    if 'username' not in session:
        return redirect(url_for('login'))
        
    user_id = session['user_id']
    success = delete_credential(user_id, cred_id)
    if success:
        flash("Credential deleted successfully.", "success")
    else:
        flash("Failed to delete credential.", "error")
    return redirect(url_for('dashboard'))

@app.route('/api/generate-password')
def api_generate_password():
    if 'username' not in session:
        return jsonify({"error": "Unauthorized"}), 401
        
    length = request.args.get('length', 16, type=int)
    use_upper = request.args.get('upper', 'true') == 'true'
    use_lower = request.args.get('lower', 'true') == 'true'
    use_digits = request.args.get('digits', 'true') == 'true'
    use_symbols = request.args.get('symbols', 'true') == 'true'
    
    # keep length in bounds
    length = max(6, min(length, 64))
    
    password = generate_secure_password(length, use_upper, use_lower, use_digits, use_symbols)
    return jsonify({"password": password})

if __name__ == '__main__':
    # run locally
    app.run(debug=True, port=5000)
