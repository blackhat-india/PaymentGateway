import base64
import hashlib
import hmac
import json
import secrets
import threading
import time
import urllib.request
from datetime import datetime, timedelta
from typing import Optional
from urllib.parse import urlparse

from fastapi import Header, HTTPException, Request

from app import kyc, storage
from app.config import settings

SESSION_DAYS = 30
NEW_SESSION_LOCK_DAYS = 7
_rate_lock = threading.Lock()
_attempts: dict = {}
_geo_cache: dict = {}
_public_net_cache: tuple = (0.0, "", "")


def hash_password(password: str, salt: Optional[str] = None) -> str:
    salt = salt or secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), 210_000).hex()
    return f"{salt}${digest}"


def verify_password(password: str, stored: str) -> bool:
    if not stored or "$" not in stored:
        return False
    salt, _ = stored.split("$", 1)
    return hmac.compare_digest(hash_password(password, salt), stored)


def sha256_hex(val: str) -> str:
    return hashlib.sha256((val or "").encode("utf-8")).hexdigest()


def throttle(key: str, limit: int = 10, window: int = 600) -> None:
    t = time.time()
    with _rate_lock:
        hits = [h for h in _attempts.get(key, []) if t - h < window]
        if len(hits) >= limit:
            retry = max(1, int(window - (t - hits[0])))
            raise HTTPException(
                status_code=429,
                detail=f"Rate limit exceeded. Please wait {retry}s before trying again.",
                headers={"Retry-After": str(retry)},
            )
        hits.append(t)
        _attempts[key] = hits


def clear_throttle(key: str) -> None:
    with _rate_lock:
        _attempts.pop(key, None)


def _is_private_ip(ip: str) -> bool:
    clean = (ip or "").strip().lower()
    if not clean or clean in ("127.0.0.1", "::1", "localhost", "testclient", "::ffff:127.0.0.1"):
        return True
    return clean.startswith(("192.168.", "10.", "172.16.", "172.17.", "172.18.", "172.19.", "172.2", "172.30.", "172.31.", "fe80:", "fc00:", "fd00:"))


def _resolve_device_public_net() -> tuple:
    global _public_net_cache
    ts, cached_ip, cached_loc = _public_net_cache
    if cached_ip and time.time() - ts < 900:
        return cached_ip, cached_loc
    pub_ip = ""
    pub_loc = "India"
    try:
        req = urllib.request.Request(
            "http://ip-api.com/json/?fields=status,query,country,regionName,city,isp",
            headers={"User-Agent": "SecureSankalp-Security/1.0"},
        )
        with urllib.request.urlopen(req, timeout=2.5) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        if data.get("status") == "success" and data.get("query"):
            pub_ip = str(data["query"]).strip()[:64]
            parts = [p for p in (data.get("city"), data.get("regionName"), data.get("country")) if p]
            pub_loc = ", ".join(parts) or pub_loc
    except Exception:
        pass
    if not pub_ip:
        try:
            req2 = urllib.request.Request("https://api.ipify.org?format=json", headers={"User-Agent": "SecureSankalp/1.0"})
            with urllib.request.urlopen(req2, timeout=2.0) as resp2:
                d2 = json.loads(resp2.read().decode("utf-8"))
            pub_ip = str(d2.get("ip", "")).strip()[:64]
        except Exception:
            pass
    if pub_ip:
        _public_net_cache = (time.time(), pub_ip, pub_loc)
        return pub_ip, pub_loc
    return "127.0.0.1", "Local Device (India)"


def client_ip(request: Request) -> str:
    for hdr in ("cf-connecting-ip", "true-client-ip", "x-forwarded-for", "x-real-ip"):
        raw = request.headers.get(hdr, "")
        if raw:
            for part in raw.split(","):
                cand = part.strip()[:64]
                if cand and not _is_private_ip(cand):
                    return cand
    raw_host = (request.client.host if request.client else "127.0.0.1")[:64]
    if _is_private_ip(raw_host):
        pub_ip, _ = _resolve_device_public_net()
        return pub_ip
    return raw_host


def parse_device(ua: str) -> str:
    u = (ua or "").lower()
    os_name = "Desktop"
    if "android" in u:
        os_name = "Android"
    elif "iphone" in u or "ipad" in u:
        os_name = "iOS"
    elif "windows" in u:
        os_name = "Windows"
    elif "mac os" in u or "macintosh" in u:
        os_name = "macOS"
    elif "linux" in u:
        os_name = "Linux"

    browser = "Browser"
    if "edg/" in u:
        browser = "Edge"
    elif "chrome/" in u and "chromium" not in u:
        browser = "Chrome"
    elif "firefox/" in u:
        browser = "Firefox"
    elif "safari/" in u and "chrome/" not in u:
        browser = "Safari"
    return f"{os_name} · {browser}"


def resolve_ip_location(ip: str) -> str:
    clean = (ip or "").strip()
    if _is_private_ip(clean):
        _, pub_loc = _resolve_device_public_net()
        return pub_loc
    cached = _geo_cache.get(clean)
    if cached and time.time() - cached[0] < 86400:
        return cached[1]
    loc = "India / Unknown Region"
    try:
        req = urllib.request.Request(
            f"http://ip-api.com/json/{clean}?fields=status,country,regionName,city,isp",
            headers={"User-Agent": "SecureSankalp-Security/1.0"},
        )
        with urllib.request.urlopen(req, timeout=2.2) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        if data.get("status") == "success":
            parts = [p for p in (data.get("city"), data.get("regionName"), data.get("country")) if p]
            loc = ", ".join(parts) or loc
    except Exception:
        pass
    _geo_cache[clean] = (time.time(), loc)
    return loc


def request_context(request: Request) -> dict:
    ip = client_ip(request)
    return {
        "ip": ip,
        "device": parse_device(request.headers.get("user-agent", "")),
        "location": resolve_ip_location(ip),
    }


def _record_session_history(subject: str, entry: dict) -> None:
    if not subject:
        return
    hist = storage.get("session_history", subject) or {"user_id": subject, "items": []}
    items = list(hist.get("items") or [])
    items.insert(0, entry)
    storage.put("session_history", subject, {"user_id": subject, "items": items[:20]})


def create_session(kind: str, subject: str, meta: Optional[dict] = None, auth_method: str = "email_otp") -> str:
    token = secrets.token_urlsafe(36)
    sid = "SES-" + secrets.token_hex(5).upper()
    now_iso = storage.now()
    rec = {
        "session_id": sid,
        "kind": kind,
        "subject": subject,
        "auth_method": auth_method,
        "meta": meta or {},
        "last_seen_at": now_iso,
        "expires_at": (datetime.utcnow() + timedelta(days=SESSION_DAYS)).isoformat(),
        "created_at": now_iso,
    }
    storage.put("sessions", token, rec)
    return token


def drop_session(token: str, reason: str = "Signed out") -> None:
    if not token:
        return
    s = storage.get("sessions", token)
    if s and s.get("kind") == "user":
        _record_session_history(s.get("subject", ""), {
            "session_id": s.get("session_id", ""),
            "auth_method": s.get("auth_method", "email_otp"),
            "meta": s.get("meta", {}),
            "created_at": s.get("created_at"),
            "ended_at": storage.now(),
            "reason": reason,
        })
    storage.remove("sessions", token)


def drop_all_user_sessions(user_id: str, keep_token: str = "") -> None:
    for tok, s in list(storage.all_items("sessions").items()):
        if s.get("kind") == "user" and s.get("subject") == user_id and tok != keep_token:
            drop_session(tok, "Terminated")


def extract_bearer(authorization: str) -> str:
    if not authorization or not authorization.lower().startswith("bearer "):
        raise HTTPException(401, "Authentication required. Please sign in.")
    return authorization.split(" ", 1)[1].strip()


def _session(token: str, kind: str) -> dict:
    s = storage.get("sessions", token)
    if not s or s.get("kind") != kind:
        raise HTTPException(401, "Session expired. Please sign in again.")
    if datetime.utcnow() > datetime.fromisoformat(s["expires_at"]):
        drop_session(token, "Expired")
        raise HTTPException(401, "Session expired. Please sign in again.")
    return s


def resolve_user_token(request: Request, authorization: str = "") -> tuple:
    tok = ""
    if authorization and authorization.lower().startswith("bearer "):
        tok = authorization.split(" ", 1)[1].strip()
    elif request.cookies.get("ss_user_session"):
        tok = request.cookies.get("ss_user_session", "").strip()
    if not tok:
        raise HTTPException(401, "Authentication required. Please sign in.")
    s = _session(tok, "user")
    user = storage.get("users", s["subject"])
    if not user:
        raise HTTPException(401, "Account not found")
    if user.get("status") == "SUSPENDED":
        raise HTTPException(403, "Your account is currently suspended. Contact support.")
    try:
        last_dt = datetime.fromisoformat(s.get("last_seen_at") or s["created_at"])
        if (datetime.utcnow() - last_dt).total_seconds() > 60:
            s = storage.patch("sessions", tok, last_seen_at=storage.now()) or s
    except Exception:
        pass
    return user, tok, s


def has_valid_user_cookie(request: Request) -> bool:
    tok = (request.cookies.get("ss_user_session") or "").strip()
    if not tok:
        return False
    s = storage.get("sessions", tok)
    if not s or s.get("kind") != "user":
        return False
    try:
        if datetime.utcnow() > datetime.fromisoformat(s["expires_at"]):
            return False
    except Exception:
        return False
    u = storage.get("users", s.get("subject", ""))
    return bool(u and u.get("status") != "SUSPENDED")


def require_user_session(request: Request, authorization: str = Header("", alias="Authorization")) -> dict:
    user, tok, s = resolve_user_token(request, authorization)
    return {"user": user, "token": tok, "session": s}


def require_user(request: Request, authorization: str = Header("", alias="Authorization")) -> dict:
    user, _, _ = resolve_user_token(request, authorization)
    return user


def list_user_sessions(user_id: str, current_token: str, current_session: dict) -> dict:
    cur_created = datetime.fromisoformat(current_session["created_at"])
    cur_age_sec = (datetime.utcnow() - cur_created).total_seconds()
    active = []
    for tok, s in storage.all_items("sessions").items():
        if s.get("kind") != "user" or s.get("subject") != user_id:
            continue
        try:
            if datetime.utcnow() > datetime.fromisoformat(s["expires_at"]):
                continue
        except Exception:
            continue
        t_created = datetime.fromisoformat(s["created_at"])
        is_cur = tok == current_token
        is_older_than_cur = t_created < cur_created
        locked_for_7d = (not is_cur) and is_older_than_cur and (cur_age_sec < NEW_SESSION_LOCK_DAYS * 86400)
        rem_hours = max(1, int((NEW_SESSION_LOCK_DAYS * 86400 - cur_age_sec) // 3600)) if locked_for_7d else 0
        rem_days, rem_h = divmod(rem_hours, 24)
        active.append({
            "session_id": s.get("session_id") or tok[:10],
            "is_current": is_cur,
            "is_older": is_older_than_cur,
            "can_revoke": (not is_cur) and (not locked_for_7d),
            "lock_reason": f"Protected for {rem_days}d {rem_h}h (new login cannot end older session within 7 days)" if locked_for_7d else "",
            "auth_method": s.get("auth_method", "email_otp"),
            "meta": s.get("meta", {}),
            "created_at": s.get("created_at"),
            "last_seen_at": s.get("last_seen_at") or s.get("created_at"),
        })
    active.sort(key=lambda x: (0 if x["is_current"] else 1, x["created_at"]), reverse=False)
    hist = (storage.get("session_history", user_id) or {}).get("items", [])
    return {"active": active, "history": hist[:12]}


def revoke_user_session(user_id: str, current_token: str, current_session: dict, target_session_id: str) -> None:
    target_tok = None
    target_rec = None
    for tok, s in storage.all_items("sessions").items():
        if s.get("kind") == "user" and s.get("subject") == user_id and (s.get("session_id") == target_session_id or tok[:10] == target_session_id):
            target_tok = tok
            target_rec = s
            break
    if not target_tok or not target_rec:
        raise HTTPException(404, "Session not found or already closed")
    if target_tok == current_token:
        raise HTTPException(400, "Use Sign Out to close your current session")

    cur_created = datetime.fromisoformat(current_session["created_at"])
    tgt_created = datetime.fromisoformat(target_rec["created_at"])
    if tgt_created < cur_created:
        cur_age = (datetime.utcnow() - cur_created).total_seconds()
        if cur_age < NEW_SESSION_LOCK_DAYS * 86400:
            rem_h = max(1, int((NEW_SESSION_LOCK_DAYS * 86400 - cur_age) // 3600))
            d, h = divmod(rem_h, 24)
            raise HTTPException(
                403,
                f"Security Protection: A newer sign-in cannot terminate an older trusted session for 7 days ({d}d {h}h remaining).",
            )

    drop_session(target_tok, f"Deactivated by {current_session.get('session_id', 'older session')}")


def authenticate_admin_credentials(email: str, password: str) -> Optional[dict]:
    em = (email or "").strip().lower()
    master_em = settings.ADMIN_EMAIL.strip().lower()
    if (not em or em == master_em or em == "master") and hmac.compare_digest(password, settings.ADMIN_PASSWORD):
        return {
            "admin_id": "ADM-MASTER",
            "name": "Super Administrator",
            "email": settings.ADMIN_EMAIL,
            "role": "SUPER_ADMIN",
        }
    if em:
        adm = storage.first("admins", lambda a: a.get("email", "").lower() == em and a.get("active", True))
        if adm and verify_password(password, adm.get("password_hash", "")):
            return {
                "admin_id": adm["admin_id"],
                "name": adm.get("name", "Admin"),
                "email": adm["email"],
                "role": adm.get("role", "ADMIN"),
            }
    return None


def require_admin(
    authorization: str = Header("", alias="Authorization"),
    x_admin_token: str = Header("", alias="X-Admin-Token"),
) -> dict:
    if x_admin_token and hmac.compare_digest(x_admin_token, settings.ADMIN_PASSWORD):
        return {"admin_id": "ADM-MASTER", "name": "Super Administrator", "email": settings.ADMIN_EMAIL, "role": "SUPER_ADMIN"}
    s = _session(extract_bearer(authorization), "admin")
    subj = s["subject"]
    if subj == "ADM-MASTER" or subj == "superadmin":
        return {"admin_id": "ADM-MASTER", "name": "Super Administrator", "email": settings.ADMIN_EMAIL, "role": "SUPER_ADMIN"}
    adm = storage.get("admins", subj)
    if not adm or not adm.get("active", True):
        raise HTTPException(401, "Admin access revoked")
    return {"admin_id": adm["admin_id"], "name": adm.get("name", "Admin"), "email": adm["email"], "role": adm.get("role", "ADMIN")}


def generate_otp() -> str:
    return f"{secrets.randbelow(900000) + 100000:06d}"


def archive_user_30_days(user: dict) -> dict:
    uid = user["user_id"]
    keys = storage.find("merchants", lambda k: k.get("user_id") == uid)
    domains = storage.find("domains", lambda d: d.get("user_id") == uid)
    pages = storage.find("payment_pages", lambda p: p.get("user_id") == uid)
    notifs = storage.find("notifications", lambda n: n.get("user_id") == uid)

    bundle = {
        "user": user,
        "keys": keys,
        "domains": domains,
        "payment_pages": pages,
        "notifications": notifs,
    }
    encrypted_blob = kyc.encrypt_text(json.dumps(bundle, ensure_ascii=False))
    deleted_at = datetime.utcnow()
    purge_after = deleted_at + timedelta(days=30)

    vault_entry = {
        "user_id": uid,
        "email_hash": sha256_hex(user.get("email", "").lower()),
        "pan_doc": user.get("pan_doc", ""),
        "deleted_at": deleted_at.isoformat(),
        "purge_after": purge_after.isoformat(),
        "encrypted_bundle": encrypted_blob,
    }
    storage.put("deleted_vault", uid, vault_entry)

    drop_all_user_sessions(uid)
    for k in keys:
        storage.remove("merchants", k["key_id"])
    for d in domains:
        storage.remove("domains", d["domain_id"])
    for p in pages:
        storage.remove("payment_pages", p["slug"])
    for n in notifs:
        storage.remove("notifications", n["notif_id"])
    storage.remove("users", uid)
    return vault_entry


def find_vault_by_email(email: str) -> Optional[dict]:
    eh = sha256_hex((email or "").strip().lower())
    v = storage.first("deleted_vault", lambda x: x.get("email_hash") == eh)
    if not v:
        return None
    if datetime.utcnow() > datetime.fromisoformat(v["purge_after"]):
        kyc.delete_document(v.get("pan_doc", ""))
        storage.remove("deleted_vault", v["user_id"])
        return None
    raw = kyc.decrypt_text(v.get("encrypted_bundle", ""))
    if not raw:
        return None
    try:
        bundle = json.loads(raw)
        bundle["_vault_id"] = v["user_id"]
        bundle["_purge_after"] = v["purge_after"]
        return bundle
    except Exception:
        return None


def restore_vault_bundle(bundle: dict) -> dict:
    user = bundle["user"]
    uid = user["user_id"]
    user["restored_at"] = storage.now()
    storage.put("users", uid, user)
    for k in bundle.get("keys", []):
        storage.put("merchants", k["key_id"], k)
    for d in bundle.get("domains", []):
        storage.put("domains", d["domain_id"], d)
    for p in bundle.get("payment_pages", []):
        storage.put("payment_pages", p["slug"], p)
    for n in bundle.get("notifications", []):
        storage.put("notifications", n["notif_id"], n)
    storage.remove("deleted_vault", uid)
    return user


def purge_expired_deleted_accounts() -> int:
    purged = 0
    now_dt = datetime.utcnow()
    for uid, v in list(storage.all_items("deleted_vault").items()):
        try:
            if now_dt > datetime.fromisoformat(v["purge_after"]):
                kyc.delete_document(v.get("pan_doc", ""))
                storage.remove("deleted_vault", uid)
                purged += 1
        except Exception:
            continue
    return purged


def generate_key_pair(mode: str = "test") -> tuple:
    prefix = "live" if mode == "live" else "test"
    return f"ss_{prefix}_{secrets.token_hex(8)}", secrets.token_urlsafe(28)


def hash_secret(secret: str) -> str:
    return hashlib.sha256(secret.encode()).hexdigest()


def sign(secret: str, message: str) -> str:
    return hmac.new(secret.encode(), message.encode(), hashlib.sha256).hexdigest()


def get_signing_secret(key_record: Optional[dict]) -> str:
    if not key_record:
        return ""
    if key_record.get("key_secret_enc"):
        dec = kyc.decrypt_text(key_record["key_secret_enc"])
        if dec:
            return dec
    if key_record.get("key_secret"):
        return key_record["key_secret"]
    return key_record.get("key_secret_hash", "")


def verify_api_key(key_id: str, key_secret: str) -> Optional[dict]:
    key = storage.get_merchant(key_id)
    if not key or not key_secret:
        return None
    expected_hash = key.get("key_secret_hash", "")
    if expected_hash and hmac.compare_digest(expected_hash, hash_secret(key_secret)):
        return key
    raw = get_signing_secret(key)
    if raw and hmac.compare_digest(raw, key_secret):
        return key
    return None


def host_of(value: str) -> str:
    if not value:
        return ""
    v = value.strip().lower()
    if v == "*":
        return "*"
    if v.startswith("*."):
        v = v[2:]
    if "://" not in v:
        v = "http://" + v
    try:
        return (urlparse(v).hostname or "").strip(".")
    except ValueError:
        return ""


def normalize_domains(domains: list) -> list:
    out = []
    for item in domains or []:
        raw = str(item).strip().lower()
        if not raw:
            continue
        if raw == "*":
            if "*" not in out:
                out.append("*")
            continue
        wild = raw.startswith("*.")
        h = host_of(raw)
        if not h:
            continue
        val = f"*.{h}" if wild else h
        if val not in out:
            out.append(val)
    return out


def own_host() -> str:
    return host_of(settings.PUBLIC_BASE_URL)


def is_same_gateway_host(origin: str, request_host: str = "") -> bool:
    oh = host_of(origin)
    if not oh:
        return False
    if oh == own_host():
        return True
    if request_host and oh == host_of(request_host):
        return True
    return False


def _host_matches_rule(host: str, rule: str) -> bool:
    raw = (rule or "").strip().lower()
    if raw == "*":
        return True
    d = host_of(raw)
    if not d:
        return False
    if raw.startswith("*."):
        return host == d or host.endswith("." + d)
    return host == d or host == f"www.{d}" or f"www.{host}" == d


def domain_allowed(key: dict, origin: str) -> bool:
    host = host_of(origin)
    if not host:
        return False
    for entry in key.get("allowed_domains") or []:
        if _host_matches_rule(host, str(entry)):
            return True
    return False


def is_domain_approved_for_user(user_id: str, origin: str) -> bool:
    host = host_of(origin)
    if not host:
        return False
    if not user_id:
        return True
    approved = storage.find(
        "domains",
        lambda d: d.get("user_id") == user_id and d.get("status") == "APPROVED",
    )
    for d in approved:
        if _host_matches_rule(host, d.get("domain", "")):
            return True
    return False


def record_key_detection(
    key: dict,
    origin_or_url: str,
    ip: str,
    authorized: bool,
    reason: str = "",
) -> None:
    host = host_of(origin_or_url) or "direct-server"
    det_key = f"{key['key_id']}::{host}"
    existing = storage.get("key_detections", det_key) or {
        "id": det_key,
        "key_id": key["key_id"],
        "user_id": key.get("user_id", ""),
        "mode": key.get("mode", "live"),
        "website_name": key.get("website_name", ""),
        "detected_domain": host,
        "detected_url": (origin_or_url or "")[:240],
        "hits": 0,
        "blocked_hits": 0,
        "first_seen_at": storage.now(),
    }
    existing["hits"] = int(existing.get("hits", 0)) + 1
    if not authorized:
        existing["blocked_hits"] = int(existing.get("blocked_hits", 0)) + 1
    existing["authorized"] = authorized
    existing["reason"] = reason
    existing["last_ip"] = ip
    existing["detected_url"] = (origin_or_url or existing.get("detected_url", ""))[:240]
    existing["last_seen_at"] = storage.now()
    storage.put("key_detections", det_key, existing)


def check_domain_authorization(
    key: dict,
    origin: str,
    request_host: str = "",
    ip: str = "",
) -> tuple:
    host = host_of(origin)
    if not host:
        return False, "Missing website Origin header"

    same_gw = is_same_gateway_host(origin, request_host)
    mode = key.get("mode", "live")
    uid = key.get("user_id", "")

    if mode == "test" and (same_gw or host in ("localhost", "127.0.0.1")) and (same_gw or domain_allowed(key, origin)):
        record_key_detection(key, origin, ip, True, "Sandbox / Localhost Test")
        return True, "OK"

    if not domain_allowed(key, origin):
        record_key_detection(key, origin, ip, False, "Not in key allowed_domains")
        return False, f"Domain '{host}' is not linked to API key {key['key_id']}"

    if uid and not is_domain_approved_for_user(uid, origin):
        record_key_detection(key, origin, ip, False, "Domain pending Admin approval")
        return False, f"Domain '{host}' is pending Admin approval in SecureSankalp"

    record_key_detection(key, origin, ip, True, "Verified Authorized Domain")
    return True, "OK"


def _credentials(request: Request) -> tuple:
    key_id = request.headers.get("X-Key-Id", "")
    secret = request.headers.get("X-Key-Secret", "")
    auth_hdr = request.headers.get("Authorization", "")
    if not key_id and auth_hdr.lower().startswith("basic "):
        try:
            key_id, secret = base64.b64decode(auth_hdr[6:]).decode().split(":", 1)
        except Exception as exc:
            raise HTTPException(401, "Malformed Basic Authorization header") from exc
    return key_id.strip(), secret.strip()


def is_user_live_unlocked(user: Optional[dict]) -> bool:
    if not user:
        return True
    if user.get("live_approved") or user.get("kyc_status") == "VERIFIED":
        return True
    has_approved_dom = storage.first(
        "domains",
        lambda d: d.get("user_id") == user["user_id"] and d.get("status") == "APPROVED",
    )
    return has_approved_dom is not None


def validate_key_usable(key: dict) -> Optional[dict]:
    if not key.get("active", True):
        raise HTTPException(403, "This API key has been disabled")
    user = storage.get("users", key.get("user_id", "")) if key.get("user_id") else None
    if user and user.get("status") == "SUSPENDED":
        raise HTTPException(403, "Merchant account is suspended")
    if key.get("mode", "live") == "live" and user and not is_user_live_unlocked(user):
        raise HTTPException(403, "Live API key requires Admin approval of your domain or merchant account")
    return user


def require_api_key(request: Request) -> dict:
    from app import notifier

    ip = client_ip(request)
    throttle(f"apikey:{ip}", limit=90, window=60)
    key_id, secret = _credentials(request)
    if not key_id:
        raise HTTPException(401, "Missing API credentials (X-Key-Id and X-Key-Secret)")
    key = verify_api_key(key_id, secret)
    if not key:
        raise HTTPException(401, "Invalid API Key ID or Key Secret")
    user = validate_key_usable(key)
    origin = request.headers.get("origin") or request.headers.get("referer", "")
    if origin and not is_same_gateway_host(origin, request.headers.get("host", "")):
        ok, msg = check_domain_authorization(key, origin, request.headers.get("host", ""), ip)
        if not ok:
            if key.get("user_id"):
                notifier.notify_user(
                    key["user_id"],
                    f"Blocked Unauthorized Website on Key {key['key_id']}",
                    f"An API request using {key['key_id']} from '{host_of(origin)}' was blocked ({msg}).",
                    category="security",
                    meta_rows=[("Key ID", key["key_id"]), ("Blocked Origin", origin[:120]), ("Visitor IP", ip)],
                    send_email=True,
                )
            raise HTTPException(403, msg)
    elif origin:
        record_key_detection(key, origin, ip, True, "Gateway Host")
    enriched = dict(key)
    enriched["_user"] = user
    return enriched
