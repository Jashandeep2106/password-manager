import os
import secrets
import string
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes, hmac
from cryptography.hazmat.backends import default_backend

def pad_password(password: str) -> bytes:
    # pad to 64 bytes to prevent password length leakage
    return password.encode('utf-8').ljust(64, b'\0')

def unpad_password(padded_bytes: bytes) -> str:
    return padded_bytes.rstrip(b'\0').decode('utf-8')

def derive_keys(master_password: str, salt_hex: str) -> tuple[str, str]:
    # derive 32-byte encryption key & 32-byte auth key
    salt = bytes.fromhex(salt_hex)
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=64,
        salt=salt,
        iterations=100000,
        backend=default_backend()
    )
    key_material = kdf.derive(master_password.encode('utf-8'))
    enc_key = key_material[:32]
    auth_key = key_material[32:]
    return enc_key.hex(), auth_key.hex()

def encrypt_data(plaintext: str, key_hex: str, aad_str: str = None) -> tuple[str, str]:
    # encrypt data using AES-256-GCM
    key = bytes.fromhex(key_hex)
    aesgcm = AESGCM(key)
    iv = os.urandom(12)
    aad = aad_str.encode('utf-8') if aad_str else None
    
    ciphertext = aesgcm.encrypt(iv, plaintext.encode('utf-8'), aad)
    return ciphertext.hex(), iv.hex()

def decrypt_data(ciphertext_hex: str, key_hex: str, iv_hex: str, aad_str: str = None) -> str:
    key = bytes.fromhex(key_hex)
    aesgcm = AESGCM(key)
    iv = bytes.fromhex(iv_hex)
    ciphertext = bytes.fromhex(ciphertext_hex)
    aad = aad_str.encode('utf-8') if aad_str else None
    
    decrypted_bytes = aesgcm.decrypt(iv, ciphertext, aad)
    return decrypted_bytes.decode('utf-8')

def encrypt_password(password: str, key_hex: str, aad_str: str) -> tuple[str, str]:
    # pad and encrypt password using AES-GCM with AAD
    padded = pad_password(password)
    key = bytes.fromhex(key_hex)
    aesgcm = AESGCM(key)
    iv = os.urandom(12)
    aad = aad_str.encode('utf-8')
    
    ciphertext = aesgcm.encrypt(iv, padded, aad)
    return ciphertext.hex(), iv.hex()

def decrypt_password(ciphertext_hex: str, key_hex: str, iv_hex: str, aad_str: str) -> str:
    key = bytes.fromhex(key_hex)
    aesgcm = AESGCM(key)
    iv = bytes.fromhex(iv_hex)
    ciphertext = bytes.fromhex(ciphertext_hex)
    aad = aad_str.encode('utf-8')
    
    decrypted_bytes = aesgcm.decrypt(iv, ciphertext, aad)
    return unpad_password(decrypted_bytes)

def compute_hmac(key_hex: str, data: str) -> str:
    key = bytes.fromhex(key_hex)
    h = hmac.HMAC(key, hashes.SHA256(), backend=default_backend())
    h.update(data.encode('utf-8'))
    return h.finalize().hex()

def generate_secure_password(length: int = 16, use_upper: bool = True, use_lower: bool = True, use_digits: bool = True, use_symbols: bool = True) -> str:
    chars = ""
    if use_upper: chars += string.ascii_uppercase
    if use_lower: chars += string.ascii_lowercase
    if use_digits: chars += string.digits
    if use_symbols: chars += "!@#$%^&*()-_=+[]{}|;:,.<>?"
    
    if not chars:
        chars = string.ascii_lowercase + string.digits
        
    password_chars = []
    if use_upper: password_chars.append(secrets.choice(string.ascii_uppercase))
    if use_lower: password_chars.append(secrets.choice(string.ascii_lowercase))
    if use_digits: password_chars.append(secrets.choice(string.digits))
    if use_symbols: password_chars.append(secrets.choice("!@#$%^&*()-_=+[]{}|;:,.<>?"))
    
    while len(password_chars) < length:
        password_chars.append(secrets.choice(chars))
        
    secrets.SystemRandom().shuffle(password_chars)
    return "".join(password_chars)

def encrypt_session_key(enc_key_hex: str, flask_secret: str) -> tuple[str, str]:
    # encrypt session key using key derived from flask secret
    import hashlib
    key = hashlib.sha256(flask_secret.encode('utf-8')).digest()
    aesgcm = AESGCM(key)
    iv = os.urandom(12)
    ciphertext = aesgcm.encrypt(iv, bytes.fromhex(enc_key_hex), None)
    return ciphertext.hex(), iv.hex()

def decrypt_session_key(ciphertext_hex: str, iv_hex: str, flask_secret: str) -> str:
    import hashlib
    key = hashlib.sha256(flask_secret.encode('utf-8')).digest()
    aesgcm = AESGCM(key)
    iv = bytes.fromhex(iv_hex)
    ciphertext = bytes.fromhex(ciphertext_hex)
    decrypted = aesgcm.decrypt(iv, ciphertext, None)
    return decrypted.hex()
