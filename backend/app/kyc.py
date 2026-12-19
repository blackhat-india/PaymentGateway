import base64
import io
import re
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken
from PIL import Image

from app.config import settings
from app.storage import DATA_DIR

KYC_DIR = DATA_DIR / "kyc"
KYC_DIR.mkdir(exist_ok=True)
KEY_FILE = DATA_DIR / ".kyc.key"
MAX_BYTES = 8 * 1024 * 1024
ALLOWED = {"image/jpeg": "jpg", "image/jpg": "jpg", "image/png": "png", "image/webp": "webp"}
PAN_RE = re.compile(r"^[A-Z]{5}[0-9]{4}[A-Z]$")


def get_fernet() -> Fernet:
    key = settings.KYC_SECRET_KEY.strip()
    if not key:
        if not KEY_FILE.exists():
            KEY_FILE.write_bytes(Fernet.generate_key())
        key = KEY_FILE.read_text().strip()
    return Fernet(key.encode())


def encrypt_text(plain: str) -> str:
    return get_fernet().encrypt(plain.encode("utf-8")).decode("utf-8")


def decrypt_text(token: str) -> str:
    if not token:
        return ""
    try:
        return get_fernet().decrypt(token.encode("utf-8")).decode("utf-8")
    except InvalidToken:
        return ""


def parse_data_url(data_url: str) -> tuple:
    m = re.match(r"^data:([\w/+.-]+);base64,(.+)$", data_url or "", re.S)
    if not m:
        raise ValueError("Please upload a clear photo of your physical PAN card")
    mime = m.group(1).lower()
    if mime not in ALLOWED:
        raise ValueError("Only JPG, PNG or WEBP photos are supported")
    try:
        raw = base64.b64decode(m.group(2))
    except Exception as exc:
        raise ValueError("Invalid image encoding") from exc
    if len(raw) > MAX_BYTES:
        raise ValueError("PAN photo must be smaller than 8 MB")
    if len(raw) < 1200:
        raise ValueError("Photo file is too small. Upload a clear PAN card photo")
    try:
        with Image.open(io.BytesIO(raw)) as img:
            img.verify()
    except Exception as exc:
        raise ValueError("Uploaded file is not a valid image") from exc
    if mime == "image/jpg":
        mime = "image/jpeg"
    return mime, raw


def save_document(user_id: str, mime: str, raw: bytes) -> str:
    name = f"{user_id}.{ALLOWED[mime]}.enc"
    (KYC_DIR / name).write_bytes(get_fernet().encrypt(raw))
    return name


def load_document(name: str) -> tuple:
    if not name:
        return None, None
    path = KYC_DIR / Path(name).name
    if not path.exists():
        return None, None
    try:
        raw = get_fernet().decrypt(path.read_bytes())
    except InvalidToken:
        return None, None
    ext = name.split(".")[-2]
    mime = next((m for m, e in ALLOWED.items() if e == ext and m != "image/jpg"), "image/jpeg")
    return mime, raw


def delete_document(name: str) -> None:
    if not name:
        return
    path = KYC_DIR / Path(name).name
    if path.exists():
        try:
            path.unlink()
        except OSError:
            pass


def mask_pan(pan: str) -> str:
    if not pan or len(pan) != 10:
        return pan or ""
    return pan[:3] + "XXXX" + pan[7:]
