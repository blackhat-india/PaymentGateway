import email
import imaplib
from email.header import decode_header

from app.config import settings


def _decode(value) -> str:
    if not value:
        return ""
    out = []
    for text, enc in decode_header(value):
        if isinstance(text, bytes):
            out.append(text.decode(enc or "utf-8", errors="ignore"))
        else:
            out.append(text)
    return "".join(out)


def _extract_body(msg) -> str:
    if msg.is_multipart():
        html_part = plain_part = None
        for part in msg.walk():
            if part.get_content_maintype() == "multipart":
                continue
            ctype = part.get_content_type()
            try:
                payload = part.get_payload(decode=True)
                if not payload:
                    continue
                decoded = payload.decode("utf-8", errors="ignore")
            except Exception:
                continue
            if ctype == "text/html" and html_part is None:
                html_part = decoded
            elif ctype == "text/plain" and plain_part is None:
                plain_part = decoded
        return html_part or plain_part or ""
    try:
        return msg.get_payload(decode=True).decode("utf-8", errors="ignore")
    except Exception:
        return ""


def _connect() -> imaplib.IMAP4_SSL:
    client = imaplib.IMAP4_SSL(settings.EMAIL_HOST, settings.EMAIL_PORT)
    client.login(settings.EMAIL_USER, settings.EMAIL_PASSWORD)
    client.select("INBOX")
    return client


def fetch_slice_emails(limit: int = 50) -> list:
    out = []
    client = _connect()
    try:
        status, data = client.search(None, "UNSEEN", "FROM", f'"{settings.SLICE_SENDER}"')
        if status != "OK" or not data or not data[0]:
            return []
        uids = data[0].split()[-limit:]
        for uid in uids:
            try:
                status, msg_data = client.fetch(uid, "(RFC822)")
                if status != "OK" or not msg_data:
                    continue
                raw = None
                for part in msg_data:
                    if isinstance(part, tuple) and len(part) >= 2:
                        raw = part[1]
                        break
                if not raw:
                    continue
                msg = email.message_from_bytes(raw)
                uid_str = uid.decode() if isinstance(uid, bytes) else str(uid)
                out.append({
                    "uid": uid_str,
                    "message_id": (msg.get("Message-ID") or f"uid-{uid_str}").strip(),
                    "subject": _decode(msg.get("Subject")),
                    "body": _extract_body(msg),
                })
            except Exception:
                continue
    finally:
        try: client.close()
        except Exception: pass
        try: client.logout()
        except Exception: pass
    return out


def mark_as_read(uids: list) -> None:
    if not uids:
        return
    client = _connect()
    try:
        for uid in uids:
            try:
                uid_bytes = uid.encode() if isinstance(uid, str) else uid
                client.store(uid_bytes, "+FLAGS", "\\Seen")
            except Exception:
                continue
    finally:
        try: client.close()
        except Exception: pass
        try: client.logout()
        except Exception: pass