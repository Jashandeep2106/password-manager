import sqlite3
import os

DATABASE_PATH = os.path.join(os.path.dirname(__file__), 'passwords.db')

def get_db_connection():
    conn = sqlite3.connect(DATABASE_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    return conn

def init_db():
    conn = get_db_connection()
    cursor = conn.cursor()
    
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE NOT NULL,
        master_password_hash TEXT NOT NULL,
        kdf_salt TEXT NOT NULL
    );
    """)
    
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS credentials (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER NOT NULL,
        service_name_hmac TEXT NOT NULL,
        encrypted_service_name TEXT NOT NULL,
        service_name_iv TEXT NOT NULL,
        encrypted_username TEXT NOT NULL,
        username_iv TEXT NOT NULL,
        encrypted_password TEXT NOT NULL,
        password_iv TEXT NOT NULL,
        category TEXT,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
    );
    """)
    
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS login_attempts (
        username TEXT PRIMARY KEY,
        attempts INTEGER DEFAULT 0,
        last_attempt_time TIMESTAMP
    );
    """)
    
    conn.commit()
    conn.close()

def create_user(username, master_password_hash, kdf_salt):
    conn = get_db_connection()
    try:
        conn.execute(
            "INSERT INTO users (username, master_password_hash, kdf_salt) VALUES (?, ?, ?)",
            (username, master_password_hash, kdf_salt)
        )
        conn.commit()
        return True
    except sqlite3.IntegrityError:
        return False
    finally:
        conn.close()

def get_user_by_username(username):
    conn = get_db_connection()
    user = conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
    conn.close()
    return user

def add_credential(user_id, service_name_hmac, enc_service, service_iv, enc_user, user_iv, enc_pass, pass_iv, category):
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute(
        """
        INSERT INTO credentials (
            user_id, service_name_hmac, encrypted_service_name, service_name_iv,
            encrypted_username, username_iv, encrypted_password, password_iv, category
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (user_id, service_name_hmac, enc_service, service_iv, enc_user, user_iv, enc_pass, pass_iv, category)
    )
    conn.commit()
    cred_id = cursor.lastrowid
    conn.close()
    return cred_id

def get_credentials_for_user(user_id):
    conn = get_db_connection()
    credentials = conn.execute(
        "SELECT * FROM credentials WHERE user_id = ? ORDER BY created_at DESC",
        (user_id,)
    ).fetchall()
    conn.close()
    return credentials

def get_credential_by_id(user_id, credential_id):
    conn = get_db_connection()
    cred = conn.execute(
        "SELECT * FROM credentials WHERE user_id = ? AND id = ?",
        (user_id, credential_id)
    ).fetchone()
    conn.close()
    return cred

def delete_credential(user_id, credential_id):
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("DELETE FROM credentials WHERE user_id = ? AND id = ?", (user_id, credential_id))
    conn.commit()
    rowcount = cursor.rowcount
    conn.close()
    return rowcount > 0

def update_credential(user_id, credential_id, service_name_hmac, enc_service, service_iv, enc_user, user_iv, enc_pass, pass_iv, category):
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute(
        """
        UPDATE credentials SET 
            service_name_hmac = ?,
            encrypted_service_name = ?,
            service_name_iv = ?,
            encrypted_username = ?,
            username_iv = ?,
            encrypted_password = ?,
            password_iv = ?,
            category = ?
        WHERE user_id = ? AND id = ?
        """,
        (service_name_hmac, enc_service, service_iv, enc_user, user_iv, enc_pass, pass_iv, category, user_id, credential_id)
    )
    conn.commit()
    rowcount = cursor.rowcount
    conn.close()
    return rowcount > 0

def get_login_attempts(username):
    conn = get_db_connection()
    row = conn.execute("SELECT * FROM login_attempts WHERE username = ?", (username,)).fetchone()
    conn.close()
    return row

def increment_login_attempts(username):
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute(
        """
        INSERT INTO login_attempts (username, attempts, last_attempt_time) 
        VALUES (?, 1, CURRENT_TIMESTAMP)
        ON CONFLICT(username) DO UPDATE SET 
            attempts = attempts + 1,
            last_attempt_time = CURRENT_TIMESTAMP
        """,
        (username,)
    )
    conn.commit()
    conn.close()

def reset_login_attempts(username):
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("DELETE FROM login_attempts WHERE username = ?", (username,))
    conn.commit()
    conn.close()
