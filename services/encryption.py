"""
Encryption utility for Zuma.
Secures credentials at rest in the database.
"""
import json
from cryptography.fernet import Fernet
from config import ENCRYPTION_KEY

_fernet = Fernet(ENCRYPTION_KEY)

def encrypt_dict(data: dict) -> str:
    """Encrypt a dictionary into a string payload."""
    if not data:
        return ""
    js = json.dumps(data)
    return _fernet.encrypt(js.encode()).decode()

def decrypt_dict(payload: str) -> dict:
    """Decrypt a payload string into a dictionary."""
    if not payload:
        return {}
    if not isinstance(payload, str):
        # Already decrypted or invalid schema
        return payload if isinstance(payload, dict) else {}
    try:
        # Check if it looks like a Fernet token (starts with gAAAAA)
        # Or if it's plain json fallback (migration path)
        if payload.startswith("{"):
            return json.loads(payload)
        dec = _fernet.decrypt(payload.encode()).decode()
        return json.loads(dec)
    except Exception:
        # Fallback to plain JSON parse if encryption key rotated or legacy data
        try:
            return json.loads(payload)
        except Exception:
            return {}
