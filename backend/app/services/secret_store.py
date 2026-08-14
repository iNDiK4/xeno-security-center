from cryptography.fernet import Fernet, InvalidToken
from app.config import settings
import re

def _fernet():
    if not settings.CREDENTIAL_ENCRYPTION_KEY:
        raise RuntimeError("CREDENTIAL_ENCRYPTION_KEY is not configured")
    return Fernet(settings.CREDENTIAL_ENCRYPTION_KEY.encode())
def encrypt_secret(value:str)->str:return _fernet().encrypt(value.encode()).decode()
def decrypt_secret(value:str)->str:
    try:return _fernet().decrypt(value.encode()).decode()
    except InvalidToken as exc:raise RuntimeError("Credential cannot be decrypted") from exc
def decrypt_mfa_secret(value:str)->str:
    try:return decrypt_secret(value)
    except RuntimeError:
        if re.fullmatch(r"[A-Z2-7]{16,64}",value or ""):return value
        raise
