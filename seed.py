import os
import bcrypt
import database
import crypto

def seed_database():
    print("[*] Initializing database and tables...")
    if os.path.exists(database.DATABASE_PATH):
        try:
            os.remove(database.DATABASE_PATH)
            print("[+] Removed old database file.")
        except PermissionError:
            print("[!] Could not remove old database (file open). Re-using existing.")
            
    database.init_db()
    
    # admin credentials
    username = "admin"
    master_password = "AdminMasterPassword123!"
    salt_hex = os.urandom(16).hex()
    
    print(f"[*] Creating default user: {username}")
    print(f"[*] Master Password: {master_password}")
    
    # derive keys & hash password
    enc_key, auth_key = crypto.derive_keys(master_password, salt_hex)
    master_password_hash = bcrypt.hashpw(auth_key.encode('utf-8'), bcrypt.gensalt()).decode('utf-8')
    
    success = database.create_user(username, master_password_hash, salt_hex)
    if not success:
        print("[!] Failed to create default user.")
        return
        
    user = database.get_user_by_username(username)
    user_id = user['id']
    print(f"[+] Default user '{username}' created successfully.")
    
    print("[*] Seeding sample credentials...")
    samples = [
        ("google.com", "admin@gmail.com", "GoogleSecurePass99!", "Social"),
        ("github.com", "admin-github", "GitMasterKey2026$", "Work"),
        ("chase.com", "admin_chase", "ChaseWealthPassword44#", "Finance")
    ]
    
    for service, user_name, password, category in samples:
        service_hmac = crypto.compute_hmac(enc_key, service)
        enc_service, service_iv = crypto.encrypt_data(service, enc_key)
        enc_user, user_iv = crypto.encrypt_data(user_name, enc_key)
        enc_pass, pass_iv = crypto.encrypt_password(password, enc_key, service_hmac)
        
        database.add_credential(
            user_id, service_hmac, enc_service, service_iv,
            enc_user, user_iv, enc_pass, pass_iv, category
        )
        print(f"[+] Seeded: {service} ({category})")
        
    # seed a tampered record for demo/test purposes
    print("[*] Seeding a tampered credential to demonstrate swap/tamper protection...")
    service_t = "Tampered Service (Demo)"
    service_hmac_t = crypto.compute_hmac(enc_key, service_t)
    enc_service_t, service_iv_t = crypto.encrypt_data(service_t, enc_key)
    enc_user_t, user_iv_t = crypto.encrypt_data("victim_user", enc_key)
    
    wrong_aad = crypto.compute_hmac(enc_key, "some_other_website.com")
    enc_pass_t, pass_iv_t = crypto.encrypt_password("FakePassword123!", enc_key, wrong_aad)
    
    database.add_credential(
        user_id, service_hmac_t, enc_service_t, service_iv_t,
        enc_user_t, user_iv_t, enc_pass_t, pass_iv_t, "Other"
    )
    print("[+] Seeding complete! Database is primed and ready.")

if __name__ == "__main__":
    seed_database()
