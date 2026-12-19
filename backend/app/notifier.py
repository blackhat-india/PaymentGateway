import threading
import uuid
from typing import Optional

from app import mailer, storage


def notify_user(
    user_id: str,
    title: str,
    message: str,
    category: str = "activity",
    meta_rows: Optional[list] = None,
    send_email: bool = True,
    sender_label: str = "System",
) -> Optional[dict]:
    if not user_id:
        return None
    user = storage.get("users", user_id)
    if not user:
        return None

    nid = "NTF-" + uuid.uuid4().hex[:10].upper()
    rec = {
        "notif_id": nid,
        "user_id": user_id,
        "title": title[:140],
        "message": message[:800],
        "category": category,
        "sender": sender_label,
        "meta": meta_rows or [],
        "read": False,
        "created_at": storage.now(),
    }
    storage.put("notifications", nid, rec)

    prefs = user.get("email_prefs") or {}
    allow_email = send_email
    if category == "login" and prefs.get("email_on_login") is False:
        allow_email = False
    if category == "payment" and prefs.get("email_on_payment") is False:
        allow_email = False
    if category == "security" and prefs.get("email_on_security") is False:
        allow_email = False

    if allow_email and user.get("email"):
        badge = {
            "payment": "PAYMENT RECEIVED",
            "login": "SIGN-IN ALERT",
            "security": "SECURITY ALERT",
            "kyc": "ACCOUNT UPDATE",
            "domain": "DOMAIN VERIFICATION",
            "admin": "ADMIN MESSAGE",
        }.get(category, "ACCOUNT ACTIVITY")
        threading.Thread(
            target=mailer.send_activity_email,
            args=(user["email"], user.get("full_name", ""), title, message, meta_rows or [], badge),
            daemon=True,
        ).start()
    return rec


def broadcast_admin_message(title: str, message: str, target_user_id: str = "", admin_name: str = "Admin") -> int:
    if target_user_id:
        u = storage.get("users", target_user_id)
        if not u:
            return 0
        notify_user(
            target_user_id,
            title,
            message,
            category="admin",
            meta_rows=[("From", f"{admin_name} · SecureSankalp Desk")],
            send_email=True,
            sender_label=admin_name,
        )
        return 1

    users = [u for u in storage.all_items("users").values() if u.get("status") != "SUSPENDED"]
    for u in users:
        notify_user(
            u["user_id"],
            title,
            message,
            category="admin",
            meta_rows=[("Broadcast By", f"{admin_name} · SecureSankalp Desk")],
            send_email=True,
            sender_label=admin_name,
        )
    return len(users)
