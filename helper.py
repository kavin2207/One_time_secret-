from cryptography.fernet import Fernet, InvalidToken
from db import save_secret, pop_secret
import uuid
import urllib.parse

#baseURL = "http://localhost:8000"

def encript_message(msg: str, baseURL:str, ttl_seconds:int) -> tuple[str, str]:
    key = Fernet.generate_key()
    ciphertext = Fernet(key)
    secret_id = uuid.uuid4().hex
    encrypted_bytes = ciphertext.encrypt(msg.encode('utf-8')).decode("utf-8")
    #encripted_token
    save_secret(secret_id, encrypted_bytes, ttl_seconds)
    full_url = f"{baseURL}/s/{secret_id}#{key.decode('utf-8')}"

    return secret_id, full_url

def reveal_secret(secret_id: str, key: str)->str|None:
    ciphertext = pop_secret(secret_id)
    if ciphertext is None:
        return None

    try:
        cipher = Fernet(key.encode('utf-8'))
        return cipher.decrypt(ciphertext.encode('utf-8')).decode('utf-8')
    except (InvalidToken, ValueError):
        return None