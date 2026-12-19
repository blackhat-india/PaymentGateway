import base64
import hmac
import html
import json
import random
import re
import secrets
import threading
import time
import urllib.parse
import urllib.request
import uuid
from contextlib import asynccontextmanager
from datetime import datetime, timedelta
from decimal import Decimal
from pathlib import Path
from typing import Optional

from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, RedirectResponse, Response
from pydantic import BaseModel, Field

from app import auth, kyc, mailer, matcher, notifier, storage, worker
from app.config import settings
from app.qr import build_upi_uri, generate_qr_base64

EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9-]{2,48}$")
USER_SESSION_COOKIE = "ss_user_session"


def _set_user_cookie(resp: Response, token: str) -> None:
    resp.set_cookie(
        key=USER_SESSION_COOKIE,
        value=token,
        max_age=auth.SESSION_DAYS * 86400,
        httponly=True,
        samesite="lax",
        path="/",
    )


def _clear_user_cookie(resp: Response) -> None:
    resp.delete_cookie(key=USER_SESSION_COOKIE, path="/")


@asynccontextmanager
async def lifespan(app: FastAPI):
    auth.purge_expired_deleted_accounts()
    _migrate_existing_records()
    threading.Thread(target=worker.start_worker, daemon=True).start()
    yield


def _migrate_existing_records() -> None:
    users = storage.all_items("users")
    for uid, u in users.items():
        changed = {}
        if "email_verified" not in u:
            changed["email_verified"] = True
        if "profile_completed" not in u:
            changed["profile_completed"] = bool(u.get("business_name") and u.get("phone"))
        if "live_approved" not in u and u.get("kyc_status") == "VERIFIED":
            changed["live_approved"] = True
        if changed:
            storage.patch("users", uid, **changed)

    existing_domains = storage.all_items("domains")
    users = storage.all_items("users")
    for k in storage.get_all_merchants().values():
        uid = k.get("user_id", "")
        if not uid or uid not in users:
            continue
        u = users[uid]
        is_ver = bool(u.get("live_approved") or u.get("kyc_status") == "VERIFIED") and k.get("mode") == "live"
        for dom in k.get("allowed_domains") or []:
            h = auth.host_of(dom)
            if not h:
                continue
            already = any(d.get("user_id") == uid and d.get("domain") == h for d in existing_domains.values())
            if not already:
                did = "DOM-" + uuid.uuid4().hex[:8].upper()
                rec = {
                    "domain_id": did,
                    "user_id": uid,
                    "domain": h,
                    "url": f"http://{h}" if h in ("localhost", "127.0.0.1") else f"https://{h}",
                    "status": "APPROVED" if is_ver else "PENDING",
                    "admin_note": "Approved domain" if is_ver else "Awaiting Admin domain verification",
                    "created_at": storage.now(),
                    "verified_at": storage.now() if is_ver else None,
                }
                storage.put("domains", did, rec)
                existing_domains[did] = rec


app = FastAPI(title="SecureSankalp Payment Gateway", docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.middleware("http")
async def security_and_rate_limit_middleware(request: Request, call_next):
    ip = auth.client_ip(request)
    path = request.url.path
    if not path.startswith("/assets/"):
        try:
            auth.throttle(f"global:{ip}", limit=240, window=60)
        except HTTPException as exc:
            return JSONResponse(status_code=exc.status_code, content={"detail": exc.detail}, headers=exc.headers or {})

    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    if path.startswith("/api/") or path.startswith("/admin") or not path.startswith("/assets/"):
        response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
    elif path.endswith((".js", ".css")):
        response.headers["Cache-Control"] = "no-cache, must-revalidate"
    return response


def _make_unique_amount(base: Decimal) -> Decimal:
    for _ in range(45):
        paise = Decimal(random.randint(1, 99)) / Decimal(100)
        candidate = (base + paise).quantize(Decimal("0.01"))
        if not storage.is_amount_in_use(float(candidate)):
            return candidate
    raise HTTPException(503, "High traffic on this exact amount. Please retry in a moment.")


def _clean_phone(raw: str) -> str:
    digits = "".join(c for c in (raw or "") if c.isdigit())
    if len(digits) == 12 and digits.startswith("91"):
        digits = digits[2:]
    return digits


def _mask_email(email: str) -> str:
    if "@" not in email:
        return email
    local, dom = email.split("@", 1)
    vis = local[:2] if len(local) > 2 else local[:1]
    return f"{vis}***@{dom}"


def _public_user(u: dict) -> dict:
    live_ok = auth.is_user_live_unlocked(u)
    prefs = u.get("email_prefs") or {}
    return {
        "user_id": u["user_id"],
        "full_name": u.get("full_name", ""),
        "business_name": u.get("business_name", ""),
        "website_url": u.get("website_url", ""),
        "use_telegram_bot": bool(u.get("use_telegram_bot", False)),
        "email": u.get("email", ""),
        "phone": u.get("phone", ""),
        "email_verified": bool(u.get("email_verified", True)),
        "profile_completed": bool(u.get("profile_completed", False)),
        "live_approved": bool(u.get("live_approved", False) or u.get("kyc_status") == "VERIFIED"),
        "live_unlocked": live_ok,
        "admin_note": u.get("admin_note", ""),
        "auth_provider": u.get("auth_provider", "email"),
        "email_prefs": {
            "email_on_login": bool(prefs.get("email_on_login", True)),
            "email_on_payment": bool(prefs.get("email_on_payment", True)),
            "email_on_security": bool(prefs.get("email_on_security", True)),
        },
        "status": u.get("status", "ACTIVE"),
        "created_at": u.get("created_at"),
    }


def _public_key(k: dict) -> dict:
    return {
        "key_id": k["key_id"],
        "user_id": k.get("user_id", ""),
        "mode": k.get("mode", "live"),
        "website_name": k.get("website_name", ""),
        "allowed_domains": k.get("allowed_domains", []),
        "allow_telegram_bot": bool(k.get("allow_telegram_bot", True)),
        "webhook_url": k.get("webhook_url", ""),
        "amount_limit": k.get("amount_limit", settings.DEFAULT_AMOUNT_LIMIT),
        "active": k.get("active", True),
        "created_at": k.get("created_at"),
    }


def _check_amount_bounds(amount: Decimal, limit: float) -> None:
    val = float(amount)
    if val < float(settings.MIN_AMOUNT):
        raise HTTPException(400, f"Minimum amount is ₹{settings.MIN_AMOUNT}")
    if val > float(limit):
        raise HTTPException(400, f"Amount exceeds allowed limit of ₹{limit:,.0f}")


def _build_and_save_order(
    *,
    amount: Decimal,
    mode: str,
    merchant_id: str,
    user_id: str,
    website: str,
    source_domain: str,
    allowed_domains: list,
    note: str = "",
    callback_url: str = "",
    webhook_url: str = "",
    customer_email: str = "",
    customer_phone: str = "",
    customer_name: str = "",
    receipt: str = "",
    via_payment_link: bool = False,
    link_token: str = "",
    payment_page_slug: str = "",
    exact_amount_only: bool = False,
) -> dict:
    ref = "ORD-" + uuid.uuid4().hex[:10].upper()
    if exact_amount_only:
        final_amount = amount.quantize(Decimal("0.01"))
    elif mode == "live":
        final_amount = _make_unique_amount(amount)
    else:
        paise = Decimal(random.randint(1, 99)) / Decimal(100)
        final_amount = (amount + paise).quantize(Decimal("0.01"))

    email_clean = (customer_email or "").strip()[:120]
    phone_clean = _clean_phone(customer_phone)
    if len(phone_clean) != 10:
        phone_clean = ""

    order = {
        "order_ref": ref,
        "link_token": link_token,
        "payment_page_slug": payment_page_slug,
        "mode": mode,
        "user_id": user_id,
        "merchant_id": merchant_id,
        "website": website or settings.BRAND_NAME,
        "source_domain": source_domain or "",
        "allowed_domains": allowed_domains or [],
        "domain_verified": True,
        "via_payment_link": via_payment_link,
        "exact_amount_only": bool(exact_amount_only),
        "base_amount": str(amount.quantize(Decimal("0.01"))),
        "unique_amount": str(final_amount),
        "currency": "INR",
        "note": (note or "").strip()[:120],
        "callback_url": (callback_url or "").strip()[:400],
        "webhook_url": (webhook_url or "").strip()[:400],
        "customer_email": email_clean if EMAIL_RE.match(email_clean) else "",
        "customer_phone": phone_clean,
        "customer_name": (customer_name or "").strip()[:80],
        "receipt": (receipt or "").strip()[:80],
        "status": "PENDING",
        "utr": None,
        "submitted_utr": "",
        "payer": None,
        "signature": "",
        "receipt_email_status": "",
        "receipt_emailed_to": "",
        "receipt_email_count": 0,
        "webhook_status": "",
        "expires_at": (datetime.utcnow() + timedelta(minutes=settings.ORDER_EXPIRY_MINUTES)).isoformat(),
        "paid_at": None,
        "created_at": datetime.utcnow().isoformat(),
    }
    storage.save_order(order)
    return order


def _create_key_record(
    *,
    user_id: str,
    mode: str,
    website_name: str,
    allowed_domains: list,
    allow_telegram_bot: bool = True,
    webhook_url: str = "",
    amount_limit: Optional[float] = None,
) -> tuple:
    key_id, key_secret = auth.generate_key_pair(mode)
    clean_domains = auth.normalize_domains(allowed_domains)
    default_limit = storage.get_settings().get("amount_limit", settings.DEFAULT_AMOUNT_LIMIT)
    rec = {
        "key_id": key_id,
        "user_id": user_id,
        "mode": mode,
        "key_secret_hash": auth.hash_secret(key_secret),
        "key_secret_enc": kyc.encrypt_text(key_secret),
        "website_name": (website_name or "My Business").strip()[:80],
        "allowed_domains": clean_domains,
        "allow_telegram_bot": allow_telegram_bot,
        "webhook_url": (webhook_url or "").strip()[:400],
        "amount_limit": float(amount_limit or default_limit),
        "active": True,
        "created_at": storage.now(),
    }
    storage.save_merchant(rec)
    return rec, key_secret


def _create_domain_submission(user_id: str, raw_url: str) -> Optional[dict]:
    host = auth.host_of(raw_url)
    if not host:
        return None
    existing = storage.first("domains", lambda d: d.get("user_id") == user_id and d.get("domain") == host)
    if existing:
        return existing
    did = "DOM-" + uuid.uuid4().hex[:8].upper()
    full_url = raw_url.strip()
    if "://" not in full_url:
        full_url = ("http://" if host in ("localhost", "127.0.0.1") else "https://") + full_url
    rec = {
        "domain_id": did,
        "user_id": user_id,
        "domain": host,
        "url": full_url[:220],
        "status": "PENDING",
        "admin_note": "Awaiting Admin domain verification",
        "created_at": storage.now(),
        "verified_at": None,
    }
    storage.put("domains", did, rec)
    return rec


def _issue_email_verify_link(user: dict) -> str:
    vtok = "EV-" + secrets.token_urlsafe(28)
    storage.put("email_verifications", vtok, {
        "token": vtok,
        "user_id": user["user_id"],
        "email": user["email"],
        "expires_at": (datetime.utcnow() + timedelta(hours=24)).isoformat(),
    })
    url = f"{settings.PUBLIC_BASE_URL.rstrip('/')}/api/auth/verify-email?token={urllib.parse.quote(vtok)}"
    threading.Thread(
        target=mailer.send_verification_link_email,
        args=(user["email"], user.get("full_name", ""), url),
        daemon=True,
    ).start()
    return url


def _expire_if_due(o: dict) -> dict:
    if o.get("status") == "PENDING":
        try:
            if datetime.utcnow() > datetime.fromisoformat(o["expires_at"]):
                o = storage.update_order(o["order_ref"], status="EXPIRED") or o
        except (ValueError, KeyError):
            pass
    return o


class SimpleRegisterReq(BaseModel):
    email: str
    password: str


@app.post("/api/auth/register/start")
def api_register_start(req: SimpleRegisterReq, request: Request):
    ctx = auth.request_context(request)
    auth.throttle(f"reg_start:{ctx['ip']}", limit=8, window=600)

    email = req.email.strip().lower()[:120]
    if not EMAIL_RE.match(email):
        raise HTTPException(400, "Enter a valid email address")
    if len(req.password) < 6:
        raise HTTPException(400, "Password must be at least 6 characters")

    existing = storage.first("users", lambda u: u.get("email") == email)
    if existing:
        if existing.get("auth_provider") == "google":
            raise HTTPException(409, "This email is linked to Google Sign-In. Please continue with Google instead.")
        raise HTTPException(409, "An account with this email already exists. Please sign in.")
    vault_existing = auth.find_vault_by_email(email)
    if vault_existing:
        if (vault_existing.get("user") or {}).get("auth_provider") == "google":
            raise HTTPException(409, "This email belongs to a recently deleted Google account. Use Continue with Google to restore it.")
        raise HTTPException(409, "This email belongs to a recently deleted account (within 30 days). Sign in to restore it.")

    payload = {
        "email": email,
        "password_hash": auth.hash_password(req.password),
    }

    otp = auth.generate_otp()
    cid = "CHL-" + uuid.uuid4().hex[:12].upper()
    storage.put("otp_challenges", cid, {
        "challenge_id": cid,
        "purpose": "register",
        "email": email,
        "name": email.split("@")[0],
        "otp_hash": auth.sha256_hex(otp),
        "attempts": 0,
        "encrypted_payload": kyc.encrypt_text(json.dumps(payload, ensure_ascii=False)),
        "expires_at": (datetime.utcnow() + timedelta(minutes=10)).isoformat(),
        "last_sent_at": datetime.utcnow().isoformat(),
    })

    mail_res = mailer.send_otp_email(email, email.split("@")[0], otp, "register", ctx)
    return {
        "otp_required": True,
        "challenge_id": cid,
        "email_masked": _mask_email(email),
        "smtp_configured": mailer.is_smtp_configured(),
        "mail_sent": mail_res.get("ok", False),
        "sender_email": settings.smtp_user,
    }


class OtpVerifyReq(BaseModel):
    challenge_id: str
    otp: str


@app.post("/api/auth/register/verify")
def api_register_verify(req: OtpVerifyReq, request: Request):
    ctx = auth.request_context(request)
    auth.throttle(f"reg_ver:{ctx['ip']}", limit=12, window=600)

    chl = storage.get("otp_challenges", req.challenge_id.strip())
    if not chl or chl.get("purpose") != "register":
        raise HTTPException(400, "Verification session expired. Please submit again.")
    if datetime.utcnow() > datetime.fromisoformat(chl["expires_at"]):
        storage.remove("otp_challenges", chl["challenge_id"])
        raise HTTPException(400, "OTP has expired. Please request a new code.")

    code_clean = "".join(c for c in req.otp if c.isdigit())
    if not hmac.compare_digest(chl["otp_hash"], auth.sha256_hex(code_clean)):
        attempts = int(chl.get("attempts", 0)) + 1
        if attempts >= 5:
            storage.remove("otp_challenges", chl["challenge_id"])
            raise HTTPException(401, "Too many wrong OTP attempts. Please start again.")
        storage.patch("otp_challenges", chl["challenge_id"], attempts=attempts)
        raise HTTPException(401, f"Incorrect OTP code ({5 - attempts} attempts left)")

    raw_payload = kyc.decrypt_text(chl.get("encrypted_payload", ""))
    storage.remove("otp_challenges", chl["challenge_id"])
    if not raw_payload:
        raise HTTPException(400, "Verification state invalid. Please try again.")
    payload = json.loads(raw_payload)
    email = payload["email"]
    if storage.first("users", lambda u: u.get("email") == email):
        raise HTTPException(409, "Account already created. Please sign in.")

    user_id = "USR-" + uuid.uuid4().hex[:8].upper()
    user = {
        "user_id": user_id,
        "full_name": "",
        "business_name": "",
        "website_url": "",
        "use_telegram_bot": False,
        "email": email,
        "phone": "",
        "password_hash": payload["password_hash"],
        "email_verified": True,
        "profile_completed": False,
        "live_approved": False,
        "auth_provider": "email",
        "status": "ACTIVE",
        "created_at": storage.now(),
    }
    storage.put("users", user_id, user)
    notifier.notify_user(
        user_id,
        "Account Created on SecureSankalp",
        "Your email was verified via OTP. Complete your merchant profile inside the console to generate your API keys.",
        category="security",
        meta_rows=[("Account ID", user_id), ("IP Address", ctx["ip"]), ("Location", ctx["location"]), ("Device", ctx["device"])],
        send_email=False,
    )
    token = auth.create_session("user", user_id, meta=ctx, auth_method="email_otp")
    resp = JSONResponse({"success": True, "token": token, "user": _public_user(user)})
    _set_user_cookie(resp, token)
    return resp


class OnboardingReq(BaseModel):
    full_name: str
    phone: str
    business_name: str
    website_url: Optional[str] = ""
    use_telegram_bot: Optional[bool] = False


@app.post("/api/merchant/onboarding")
def merchant_complete_onboarding(req: OnboardingReq, request: Request, user: dict = Depends(auth.require_user)):
    ctx = auth.request_context(request)
    full_name = req.full_name.strip()[:80]
    business_name = req.business_name.strip()[:80]
    phone = _clean_phone(req.phone)
    site_url = (req.website_url or "").strip()[:200]

    if len(full_name) < 2:
        raise HTTPException(400, "Enter your full name")
    if len(phone) != 10:
        raise HTTPException(400, "Enter a valid 10-digit mobile number")
    if len(business_name) < 2:
        raise HTTPException(400, "Enter your business, website, or bot name")

    clash = storage.first("users", lambda u: u.get("phone") == phone and u["user_id"] != user["user_id"])
    if clash:
        raise HTTPException(409, "This mobile number is already linked to another account")

    updated = storage.patch(
        "users",
        user["user_id"],
        full_name=full_name,
        phone=phone,
        business_name=business_name,
        website_url=site_url,
        use_telegram_bot=bool(req.use_telegram_bot),
        profile_completed=True,
    )

    site_host = auth.host_of(site_url)
    dom_rec = _create_domain_submission(user["user_id"], site_url) if site_host else None

    existing_keys = storage.find("merchants", lambda k: k.get("user_id") == user["user_id"])
    initial_key = None
    if not existing_keys:
        test_domains = ["localhost", "127.0.0.1"]
        if site_host and site_host not in test_domains:
            test_domains.insert(0, site_host)
        key_rec, key_secret = _create_key_record(
            user_id=user["user_id"],
            mode="test",
            website_name=business_name,
            allowed_domains=test_domains,
            allow_telegram_bot=True,
        )
        initial_key = {
            "key_id": key_rec["key_id"],
            "key_secret": key_secret,
            "mode": "test",
            "allowed_domains": key_rec["allowed_domains"],
        }

    notifier.notify_user(
        user["user_id"],
        "Merchant Profile Completed",
        f"Your profile for {business_name} is ready." + (f" Domain {dom_rec['domain']} has been queued for Admin approval." if dom_rec else ""),
        category="activity",
        meta_rows=[
            ("Business Name", business_name),
            ("Mobile", f"+91 {phone}"),
            ("Domain", dom_rec["domain"] if dom_rec else "Telegram Bot / None"),
            ("IP Address", ctx["ip"]),
        ],
        send_email=False,
    )
    return {"success": True, "user": _public_user(updated), "initial_key": initial_key}


@app.get("/api/auth/verify-email")
def verify_email_link(token: str = ""):
    rec = storage.get("email_verifications", token.strip())
    if not rec:
        return HTMLResponse(
            "<html><body style='font-family:sans-serif;text-align:center;padding:60px;background:#f6f7f6'>"
            "<div style='max-width:420px;margin:auto;background:#fff;padding:32px;border-radius:18px;border:1px solid #e2e6e3'>"
            "<h2 style='color:#cf2e2e'>Verification Link Invalid or Expired</h2>"
            "<p style='color:#68706c'>Sign in to your dashboard to request a fresh verification link.</p>"
            "<a href='/dashboard' style='display:inline-block;margin-top:14px;padding:10px 20px;background:#121514;color:#fff;text-decoration:none;border-radius:10px;font-weight:600'>Go to Dashboard</a>"
            "</div></body></html>",
            status_code=400,
        )
    storage.remove("email_verifications", token.strip())
    u = storage.get("users", rec["user_id"])
    if u:
        storage.patch("users", u["user_id"], email_verified=True)
        notifier.notify_user(
            u["user_id"],
            "Email Address Verified",
            f"Your email {u['email']} has been confirmed.",
            category="security",
            send_email=False,
        )
    return RedirectResponse("/dashboard?email_verified=1")


@app.post("/api/merchant/resend-verify-email")
def resend_verify_email(request: Request, user: dict = Depends(auth.require_user)):
    auth.throttle(f"resend_ev:{user['user_id']}", limit=4, window=600)
    if user.get("email_verified"):
        return {"success": True, "already_verified": True}
    _issue_email_verify_link(user)
    return {"success": True, "sent_to": user["email"], "sender": settings.smtp_user}


class LoginReq(BaseModel):
    email: str
    password: str


@app.post("/api/auth/login/start")
def api_login_start(req: LoginReq, request: Request):
    ctx = auth.request_context(request)
    email = req.email.strip().lower()
    tkey = f"login:{ctx['ip']}:{email}"
    auth.throttle(tkey, limit=8, window=600)

    user = storage.first("users", lambda u: u.get("email") == email)
    restoring = False
    if user:
        if user.get("auth_provider", "email") == "google":
            raise HTTPException(403, "This account uses Google Sign-In. Please click Continue with Google instead.")
        if not auth.verify_password(req.password, user.get("password_hash", "")):
            raise HTTPException(401, "Incorrect email or password")
        if user.get("status") == "SUSPENDED":
            raise HTTPException(403, "Your account is suspended. Contact support.")
        name = user.get("full_name") or email.split("@")[0]
        uid = user["user_id"]
    else:
        vault_bundle = auth.find_vault_by_email(email)
        if not vault_bundle:
            raise HTTPException(401, "Incorrect email or password")
        v_user = vault_bundle.get("user") or {}
        if v_user.get("auth_provider", "email") == "google":
            raise HTTPException(403, "This deleted Google account can only be restored via Continue with Google.")
        if not auth.verify_password(req.password, v_user.get("password_hash", "")):
            raise HTTPException(401, "Incorrect email or password")
        restoring = True
        name = v_user.get("full_name") or email.split("@")[0]
        uid = v_user["user_id"]

    auth.clear_throttle(tkey)
    otp = auth.generate_otp()
    cid = "CHL-" + uuid.uuid4().hex[:12].upper()
    storage.put("otp_challenges", cid, {
        "challenge_id": cid,
        "purpose": "login",
        "user_id": uid,
        "email": email,
        "name": name,
        "restoring": restoring,
        "otp_hash": auth.sha256_hex(otp),
        "attempts": 0,
        "expires_at": (datetime.utcnow() + timedelta(minutes=10)).isoformat(),
        "last_sent_at": datetime.utcnow().isoformat(),
    })

    mail_res = mailer.send_otp_email(email, name, otp, "login", ctx)
    return {
        "otp_required": True,
        "challenge_id": cid,
        "email_masked": _mask_email(email),
        "restoring_account": restoring,
        "smtp_configured": mailer.is_smtp_configured(),
        "mail_sent": mail_res.get("ok", False),
        "sender_email": settings.smtp_user,
    }


@app.post("/api/auth/login/verify")
def api_login_verify(req: OtpVerifyReq, request: Request):
    ctx = auth.request_context(request)
    auth.throttle(f"login_ver:{ctx['ip']}", limit=12, window=600)

    chl = storage.get("otp_challenges", req.challenge_id.strip())
    if not chl or chl.get("purpose") != "login":
        raise HTTPException(400, "Sign-in OTP session expired. Please sign in again.")
    if datetime.utcnow() > datetime.fromisoformat(chl["expires_at"]):
        storage.remove("otp_challenges", chl["challenge_id"])
        raise HTTPException(400, "OTP expired. Please sign in again.")

    code_clean = "".join(c for c in req.otp if c.isdigit())
    if not hmac.compare_digest(chl["otp_hash"], auth.sha256_hex(code_clean)):
        attempts = int(chl.get("attempts", 0)) + 1
        if attempts >= 5:
            storage.remove("otp_challenges", chl["challenge_id"])
            raise HTTPException(401, "Maximum OTP attempts reached. Sign in again.")
        storage.patch("otp_challenges", chl["challenge_id"], attempts=attempts)
        raise HTTPException(401, f"Incorrect OTP code ({5 - attempts} attempts left)")

    storage.remove("otp_challenges", chl["challenge_id"])
    restored = False
    if chl.get("restoring"):
        bundle = auth.find_vault_by_email(chl["email"])
        if not bundle:
            raise HTTPException(404, "Deleted account grace period has expired")
        user = auth.restore_vault_bundle(bundle)
        restored = True
    else:
        user = storage.get("users", chl["user_id"])
        if not user:
            raise HTTPException(404, "Account not found")

    token = auth.create_session("user", user["user_id"], meta=ctx, auth_method="email_otp")
    title = "Account Restored & Signed In" if restored else "New Sign-In Verified on Your Account"
    msg = (
        "Welcome back! Your 30-day encrypted account backup was decrypted and restored."
        if restored
        else "A sign-in to your SecureSankalp Merchant Console was verified with email OTP."
    )
    notifier.notify_user(
        user["user_id"],
        title,
        msg,
        category="login",
        meta_rows=[
            ("IP Address", ctx["ip"]),
            ("Approximate Location", ctx["location"]),
            ("Device & Browser", ctx["device"]),
            ("Verification", "Email OTP"),
        ],
        send_email=True,
    )
    resp = JSONResponse({"success": True, "token": token, "user": _public_user(user), "restored": restored})
    _set_user_cookie(resp, token)
    return resp


class ResendOtpReq(BaseModel):
    challenge_id: str


@app.post("/api/auth/otp/resend")
def api_otp_resend(req: ResendOtpReq, request: Request):
    ctx = auth.request_context(request)
    auth.throttle(f"otp_resend:{ctx['ip']}", limit=6, window=600)

    chl = storage.get("otp_challenges", req.challenge_id.strip())
    if not chl:
        raise HTTPException(404, "Verification session expired. Please start again.")
    last_sent = datetime.fromisoformat(chl.get("last_sent_at", "2000-01-01T00:00:00"))
    if (datetime.utcnow() - last_sent).total_seconds() < 25:
        raise HTTPException(429, "Please wait 25 seconds before requesting another OTP")

    otp = auth.generate_otp()
    storage.patch(
        "otp_challenges",
        chl["challenge_id"],
        otp_hash=auth.sha256_hex(otp),
        attempts=0,
        expires_at=(datetime.utcnow() + timedelta(minutes=10)).isoformat(),
        last_sent_at=datetime.utcnow().isoformat(),
    )
    res = mailer.send_otp_email(chl["email"], chl.get("name", ""), otp, chl["purpose"], ctx)
    return {"success": True, "mail_sent": res.get("ok", False), "sender_email": settings.smtp_user}


@app.get("/api/auth/google/status")
def google_oauth_status():
    return {
        "enabled": bool(settings.GOOGLE_CLIENT_ID.strip() and settings.GOOGLE_CLIENT_SECRET.strip()),
        "sender_email": settings.smtp_user,
    }


@app.get("/api/auth/google/start")
def google_oauth_start(request: Request):
    if not settings.GOOGLE_CLIENT_ID.strip() or not settings.GOOGLE_CLIENT_SECRET.strip():
        return RedirectResponse("/login?google_error=not_configured")
    state = secrets.token_urlsafe(24)
    storage.put("oauth_states", state, {
        "ip": auth.client_ip(request),
        "expires_at": (datetime.utcnow() + timedelta(minutes=10)).isoformat(),
    })
    qs = urllib.parse.urlencode({
        "client_id": settings.GOOGLE_CLIENT_ID.strip(),
        "redirect_uri": settings.google_redirect_uri,
        "response_type": "code",
        "scope": "openid email profile",
        "state": state,
        "prompt": "select_account",
    })
    return RedirectResponse(f"https://accounts.google.com/o/oauth2/v2/auth?{qs}")


@app.get("/api/auth/google/callback")
def google_oauth_callback(request: Request, code: str = "", state: str = "", error: str = ""):
    if error or not code or not state:
        return RedirectResponse("/login?google_error=cancelled")
    st = storage.get("oauth_states", state)
    storage.remove("oauth_states", state)
    if not st or datetime.utcnow() > datetime.fromisoformat(st["expires_at"]):
        return RedirectResponse("/login?google_error=state_expired")

    try:
        token_body = urllib.parse.urlencode({
            "code": code,
            "client_id": settings.GOOGLE_CLIENT_ID.strip(),
            "client_secret": settings.GOOGLE_CLIENT_SECRET.strip(),
            "redirect_uri": settings.google_redirect_uri,
            "grant_type": "authorization_code",
        }).encode("utf-8")
        t_req = urllib.request.Request(
            "https://oauth2.googleapis.com/token",
            data=token_body,
            headers={"Content-Type": "application/x-www-form-urlencoded"},
            method="POST",
        )
        with urllib.request.urlopen(t_req, timeout=10) as resp:
            tok_data = json.loads(resp.read().decode("utf-8"))
        access_token = tok_data.get("access_token", "")
        u_req = urllib.request.Request(
            "https://www.googleapis.com/oauth2/v3/userinfo",
            headers={"Authorization": f"Bearer {access_token}"},
        )
        with urllib.request.urlopen(u_req, timeout=10) as resp:
            g_user = json.loads(resp.read().decode("utf-8"))
    except Exception:
        return RedirectResponse("/login?google_error=exchange_failed")

    g_email = (g_user.get("email") or "").strip().lower()
    g_name = (g_user.get("name") or "").strip()[:80]
    if not g_email:
        return RedirectResponse("/login?google_error=missing_email")

    ctx = auth.request_context(request)
    user = storage.first("users", lambda u: u.get("email") == g_email)
    restored = False
    is_new_google_user = False

    if not user:
        vault = auth.find_vault_by_email(g_email)
        if vault:
            v_user = vault.get("user") or {}
            if v_user.get("auth_provider", "email") != "google":
                return RedirectResponse("/login?google_error=password_account")
            user = auth.restore_vault_bundle(vault)
            restored = True

    if not user:
        is_new_google_user = True
        user_id = "USR-" + uuid.uuid4().hex[:8].upper()
        user = {
            "user_id": user_id,
            "full_name": g_name,
            "business_name": "",
            "website_url": "",
            "use_telegram_bot": False,
            "email": g_email,
            "phone": "",
            "password_hash": "",
            "email_verified": False,
            "profile_completed": False,
            "live_approved": False,
            "auth_provider": "google",
            "status": "ACTIVE",
            "created_at": storage.now(),
        }
        storage.put("users", user_id, user)
        _issue_email_verify_link(user)
        notifier.notify_user(
            user_id,
            "Account Created via Google — Verify Your Email",
            "We sent an email verification link to your inbox. Click the link in your email to verify your account.",
            category="security",
            meta_rows=[("IP Address", ctx["ip"]), ("Location", ctx["location"]), ("Device", ctx["device"])],
            send_email=False,
        )
    else:
        if user.get("auth_provider", "email") != "google":
            return RedirectResponse("/login?google_error=password_account")
        if user.get("status") == "SUSPENDED":
            return RedirectResponse("/login?google_error=suspended")
        notifier.notify_user(
            user["user_id"],
            "Account Restored via Google Sign-In" if restored else "Google Sign-In on Your Account",
            "Your SecureSankalp account was accessed using Google OAuth (no OTP required).",
            category="login",
            meta_rows=[
                ("IP Address", ctx["ip"]),
                ("Location", ctx["location"]),
                ("Device", ctx["device"]),
                ("Method", "Google OAuth 2.0"),
            ],
            send_email=True,
        )

    sess = auth.create_session("user", user["user_id"], meta=ctx, auth_method="google")
    hid = "GHO-" + secrets.token_urlsafe(18)
    storage.put("oauth_handoffs", hid, {
        "kind": "session",
        "token": sess,
        "user": _public_user(user),
        "is_new": is_new_google_user,
        "expires_at": (datetime.utcnow() + timedelta(minutes=5)).isoformat(),
    })
    return RedirectResponse(f"/login?google_handoff={hid}")


@app.get("/api/auth/google/handoff/{handoff_id}")
def google_handoff_consume(handoff_id: str):
    h = storage.get("oauth_handoffs", handoff_id)
    if not h or datetime.utcnow() > datetime.fromisoformat(h["expires_at"]):
        if h:
            storage.remove("oauth_handoffs", handoff_id)
        raise HTTPException(404, "Google sign-in handoff expired")
    storage.remove("oauth_handoffs", handoff_id)
    resp = JSONResponse({"kind": "session", "token": h["token"], "user": h["user"], "is_new": h.get("is_new", False)})
    _set_user_cookie(resp, h["token"])
    return resp


@app.post("/api/auth/logout")
def api_logout(request: Request, authorization: str = Header("", alias="Authorization")):
    tok = auth.resolve_user_token(request, authorization)
    if tok:
        auth.drop_session(tok, reason="Signed out by user")
    resp = JSONResponse({"success": True})
    _clear_user_cookie(resp)
    return resp


@app.get("/api/auth/me")
def api_me(request: Request, sess_info: dict = Depends(auth.require_user_session)):
    resp = JSONResponse({"user": _public_user(sess_info["user"])})
    if request.cookies.get(USER_SESSION_COOKIE) != sess_info["token"]:
        _set_user_cookie(resp, sess_info["token"])
    return resp


@app.get("/api/merchant/overview")
def merchant_overview(request: Request, sess_info: dict = Depends(auth.require_user_session)):
    user = sess_info["user"]
    uid = user["user_id"]
    orders = [_expire_if_due(o) for o in storage.find("orders", lambda x: x.get("user_id") == uid)]
    keys = storage.find("merchants", lambda k: k.get("user_id") == uid)
    domains = storage.find("domains", lambda d: d.get("user_id") == uid)
    pages = storage.find("payment_pages", lambda p: p.get("user_id") == uid)
    notifs = storage.find("notifications", lambda n: n.get("user_id") == uid)
    detections = storage.find("key_detections", lambda x: x.get("user_id") == uid)

    live_orders = [o for o in orders if o.get("mode", "live") == "live"]
    test_orders = [o for o in orders if o.get("mode") == "test"]
    live_paid = [o for o in live_orders if o["status"] == "PAID"]
    test_paid = [o for o in test_orders if o["status"] == "PAID"]
    pending = [o for o in orders if o["status"] == "PENDING"]

    live_revenue = round(sum(float(o["unique_amount"]) for o in live_paid), 2)
    test_volume = round(sum(float(o["unique_amount"]) for o in test_paid), 2)

    websites = {}
    for o in orders:
        w = o.get("website") or "Direct"
        dom = o.get("source_domain") or "—"
        wkey = f"{w}||{dom}"
        if wkey not in websites:
            websites[wkey] = {
                "website": w,
                "domain": dom,
                "total_orders": 0,
                "paid_orders": 0,
                "live_revenue": 0.0,
                "test_volume": 0.0,
            }
        websites[wkey]["total_orders"] += 1
        if o["status"] == "PAID":
            websites[wkey]["paid_orders"] += 1
            if o.get("mode") == "test":
                websites[wkey]["test_volume"] = round(websites[wkey]["test_volume"] + float(o["unique_amount"]), 2)
            else:
                websites[wkey]["live_revenue"] = round(websites[wkey]["live_revenue"] + float(o["unique_amount"]), 2)

    total_paid = len(live_paid) + len(test_paid)
    out = {
        "user": _public_user(user),
        "total_orders": len(orders),
        "live_orders": len(live_orders),
        "test_orders": len(test_orders),
        "paid_orders": total_paid,
        "live_paid_orders": len(live_paid),
        "pending_orders": len(pending),
        "live_revenue": live_revenue,
        "test_volume": test_volume,
        "success_rate": round(total_paid / len(orders) * 100, 1) if orders else 0.0,
        "keys_count": len(keys),
        "live_keys_count": sum(1 for k in keys if k.get("mode") == "live" and k.get("active", True)),
        "domains_count": len(domains),
        "approved_domains_count": sum(1 for d in domains if d.get("status") == "APPROVED"),
        "pages_count": len(pages),
        "detections_count": len(detections),
        "unread_notifications": sum(1 for n in notifs if not n.get("read")),
        "websites": sorted(websites.values(), key=lambda x: (x["live_revenue"], x["total_orders"]), reverse=True),
        "smtp_ready": mailer.is_smtp_configured(),
    }
    resp = JSONResponse(out)
    if request.cookies.get(USER_SESSION_COOKIE) != sess_info["token"]:
        _set_user_cookie(resp, sess_info["token"])
    return resp


@app.get("/api/merchant/orders")
def merchant_orders(
    mode: str = "",
    status: str = "",
    website: str = "",
    q: str = "",
    limit: int = 200,
    user: dict = Depends(auth.require_user),
):
    uid = user["user_id"]
    items = [_expire_if_due(o) for o in storage.find("orders", lambda x: x.get("user_id") == uid)]
    if mode:
        items = [o for o in items if o.get("mode", "live") == mode]
    if status:
        items = [o for o in items if o.get("status") == status]
    if website:
        wl = website.lower()
        items = [o for o in items if wl in (o.get("website") or "").lower() or wl in (o.get("source_domain") or "").lower()]
    if q:
        ql = q.strip().lower()
        items = [
            o for o in items
            if ql in o["order_ref"].lower()
            or ql in (o.get("utr") or "").lower()
            or ql in (o.get("submitted_utr") or "").lower()
            or ql in (o.get("payer") or "").lower()
            or ql in (o.get("customer_email") or "").lower()
            or ql in (o.get("customer_phone") or "").lower()
            or ql in (o.get("note") or "").lower()
        ]
    items.sort(key=lambda o: o.get("created_at", ""), reverse=True)
    return items[:limit]


class RefundOrderReq(BaseModel):
    reason: Optional[str] = "Refund processed by merchant"


@app.post("/api/merchant/orders/{order_ref}/refund")
def merchant_refund_order(order_ref: str, req: RefundOrderReq, user: dict = Depends(auth.require_user)):
    o = storage.get_order(order_ref)
    if not o or o.get("user_id") != user["user_id"]:
        raise HTTPException(404, "Order not found")
    if o.get("status") != "PAID":
        raise HTTPException(400, "Only PAID orders can be marked refunded")
    updated = storage.update_order(
        order_ref,
        status="REFUNDED",
        refund_reason=(req.reason or "Refunded").strip()[:160],
        refunded_at=storage.now(),
    )
    if o.get("customer_email"):
        threading.Thread(
            target=mailer.send_activity_email,
            args=(
                o["customer_email"],
                o.get("payer") or "Customer",
                f"Refund Update for Order {order_ref}",
                f"Your payment of ₹{o['unique_amount']} to {o.get('website') or 'Merchant'} has been marked REFUNDED ({req.reason}).",
                [("Order ID", order_ref), ("Amount", f"₹{o['unique_amount']}"), ("Original UTR", o.get("utr") or "-")],
                "REFUND UPDATE",
            ),
            daemon=True,
        ).start()
    return {"success": True, "order": updated}


@app.get("/api/merchant/keys")
def merchant_keys(user: dict = Depends(auth.require_user)):
    keys = storage.find("merchants", lambda k: k.get("user_id") == user["user_id"])
    keys.sort(key=lambda k: k.get("created_at", ""), reverse=True)
    return [_public_key(k) for k in keys]


class CreateMerchantKeyReq(BaseModel):
    mode: str = "test"
    website_name: str
    allowed_domains: list = []
    allow_telegram_bot: Optional[bool] = True
    webhook_url: Optional[str] = ""
    amount_limit: Optional[float] = None


@app.post("/api/merchant/keys")
def merchant_create_key(req: CreateMerchantKeyReq, request: Request, user: dict = Depends(auth.require_user)):
    ctx = auth.request_context(request)
    mode = "live" if req.mode == "live" else "test"
    if mode == "live" and not auth.is_user_live_unlocked(user):
        raise HTTPException(403, "Live API keys unlock once Admin approves your Website Domain or Merchant Account.")

    domains = auth.normalize_domains(req.allowed_domains)
    if mode == "live":
        for d in domains:
            if not auth.is_domain_approved_for_user(user["user_id"], d):
                raise HTTPException(403, f"Domain '{d}' is not yet approved by Admin. Submit it in Website Domains first.")
        if not domains and not req.allow_telegram_bot:
            raise HTTPException(400, "Add an approved domain or enable Telegram Bot / Server mode.")
    elif not domains:
        domains = ["localhost", "127.0.0.1"]

    existing = storage.find("merchants", lambda k: k.get("user_id") == user["user_id"])
    if len(existing) >= 12:
        raise HTTPException(400, "Maximum 12 API keys allowed per account.")

    max_allowed = storage.get_settings().get("amount_limit", settings.DEFAULT_AMOUNT_LIMIT)
    chosen_limit = min(float(req.amount_limit or max_allowed), float(max_allowed))

    rec, secret = _create_key_record(
        user_id=user["user_id"],
        mode=mode,
        website_name=req.website_name,
        allowed_domains=domains,
        allow_telegram_bot=bool(req.allow_telegram_bot),
        webhook_url=req.webhook_url or "",
        amount_limit=chosen_limit,
    )
    notifier.notify_user(
        user["user_id"],
        f"New {mode.upper()} API Key Generated",
        f"API key {rec['key_id']} was created for {rec['website_name']}.",
        category="security",
        meta_rows=[
            ("Key ID", rec["key_id"]),
            ("Domains", ", ".join(domains) if domains else "Telegram Bot / Server"),
            ("IP Address", ctx["ip"]),
            ("Location", ctx["location"]),
        ],
        send_email=False,
    )
    return {
        "success": True,
        "key": _public_key(rec),
        "key_id": rec["key_id"],
        "key_secret": secret,
    }


class UpdateKeyReq(BaseModel):
    website_name: Optional[str] = None
    allowed_domains: Optional[list] = None
    allow_telegram_bot: Optional[bool] = None
    webhook_url: Optional[str] = None
    amount_limit: Optional[float] = None
    active: Optional[bool] = None
    regenerate_secret: Optional[bool] = False


@app.patch("/api/merchant/keys/{key_id}")
def merchant_update_key(key_id: str, req: UpdateKeyReq, request: Request, user: dict = Depends(auth.require_user)):
    ctx = auth.request_context(request)
    key = storage.get_merchant(key_id)
    if not key or key.get("user_id") != user["user_id"]:
        raise HTTPException(404, "API key not found")

    fields = {}
    if req.website_name is not None:
        fields["website_name"] = req.website_name.strip()[:80] or key["website_name"]
    if req.allowed_domains is not None:
        norm = auth.normalize_domains(req.allowed_domains)
        if key.get("mode") == "live":
            for d in norm:
                if not auth.is_domain_approved_for_user(user["user_id"], d):
                    raise HTTPException(403, f"Domain '{d}' must be approved by Admin before attaching to a Live key")
        fields["allowed_domains"] = norm
    if req.allow_telegram_bot is not None:
        fields["allow_telegram_bot"] = bool(req.allow_telegram_bot)
    if req.webhook_url is not None:
        fields["webhook_url"] = req.webhook_url.strip()[:400]
    if req.amount_limit is not None and req.amount_limit > 0:
        max_allowed = storage.get_settings().get("amount_limit", settings.DEFAULT_AMOUNT_LIMIT)
        fields["amount_limit"] = min(float(req.amount_limit), float(max_allowed))
    if req.active is not None:
        fields["active"] = bool(req.active)

    new_secret = None
    if req.regenerate_secret:
        _, new_secret = auth.generate_key_pair(key.get("mode", "test"))
        fields["key_secret_hash"] = auth.hash_secret(new_secret)
        fields["key_secret_enc"] = kyc.encrypt_text(new_secret)

    updated = storage.update_merchant(key_id, **fields)
    if new_secret:
        notifier.notify_user(
            user["user_id"],
            f"API Key Secret Rotated ({key_id})",
            "Your API Key Secret was rotated. Update your server or Telegram bot configuration.",
            category="security",
            meta_rows=[("Key ID", key_id), ("IP Address", ctx["ip"]), ("Location", ctx["location"])],
            send_email=True,
        )
    out = {"success": True, "key": _public_key(updated)}
    if new_secret:
        out["key_secret"] = new_secret
    return out


@app.post("/api/merchant/keys/{key_id}/test-webhook")
def merchant_test_webhook(key_id: str, user: dict = Depends(auth.require_user)):
    key = storage.get_merchant(key_id)
    if not key or key.get("user_id") != user["user_id"]:
        raise HTTPException(404, "API key not found")
    url = key.get("webhook_url", "").strip()
    if not url:
        raise HTTPException(400, "Add a Webhook URL to this API key first")

    payload = json.dumps({
        "event": "webhook.test",
        "key_id": key_id,
        "website": key.get("website_name", ""),
        "timestamp": storage.now(),
    }, separators=(",", ":")).encode("utf-8")
    secret = auth.get_signing_secret(key)
    headers = {
        "Content-Type": "application/json",
        "User-Agent": "SecureSankalp-Webhook/1.0",
        "X-SecureSankalp-Event": "webhook.test",
    }
    if secret:
        headers["X-SecureSankalp-Signature"] = auth.sign(secret, payload.decode("utf-8"))

    t0 = time.time()
    try:
        req = urllib.request.Request(url, data=payload, headers=headers, method="POST")
        with urllib.request.urlopen(req, timeout=7) as resp:
            code = getattr(resp, "status", 200)
        ms = int((time.time() - t0) * 1000)
        return {"ok": True, "status_code": code, "latency_ms": ms}
    except Exception as exc:
        ms = int((time.time() - t0) * 1000)
        return {"ok": False, "error": str(exc)[:160], "latency_ms": ms}


@app.delete("/api/merchant/keys/{key_id}")
def merchant_delete_key(key_id: str, request: Request, user: dict = Depends(auth.require_user)):
    ctx = auth.request_context(request)
    key = storage.get_merchant(key_id)
    if not key or key.get("user_id") != user["user_id"]:
        raise HTTPException(404, "API key not found")
    storage.remove("merchants", key_id)
    notifier.notify_user(
        user["user_id"],
        f"API Key Revoked ({key_id})",
        f"API key {key_id} ({key.get('website_name', '')}) was permanently deleted.",
        category="security",
        meta_rows=[("Key ID", key_id), ("IP Address", ctx["ip"]), ("Location", ctx["location"])],
        send_email=False,
    )
    return {"success": True}


@app.get("/api/merchant/domains")
def merchant_list_domains(user: dict = Depends(auth.require_user)):
    items = storage.find("domains", lambda d: d.get("user_id") == user["user_id"])
    items.sort(key=lambda d: d.get("created_at", ""), reverse=True)
    return items


class SubmitDomainReq(BaseModel):
    url: str


@app.post("/api/merchant/domains")
def merchant_submit_domain(req: SubmitDomainReq, request: Request, user: dict = Depends(auth.require_user)):
    ctx = auth.request_context(request)
    host = auth.host_of(req.url)
    if not host or ("." not in host and host != "localhost"):
        raise HTTPException(400, "Enter a valid website domain URL (e.g. https://mywebsite.in)")
    existing = storage.first("domains", lambda d: d.get("user_id") == user["user_id"] and d.get("domain") == host)
    if existing:
        raise HTTPException(409, f"Domain '{host}' is already submitted ({existing['status']})")
    rec = _create_domain_submission(user["user_id"], req.url)
    notifier.notify_user(
        user["user_id"],
        f"Website Domain Submitted: {host}",
        f"Your domain {host} has been submitted for Admin approval.",
        category="domain",
        meta_rows=[("Domain", host), ("Status", "PENDING"), ("IP Address", ctx["ip"])],
        send_email=False,
    )
    return {"success": True, "domain": rec}


@app.delete("/api/merchant/domains/{domain_id}")
def merchant_delete_domain(domain_id: str, user: dict = Depends(auth.require_user)):
    d = storage.get("domains", domain_id)
    if not d or d.get("user_id") != user["user_id"]:
        raise HTTPException(404, "Domain not found")
    storage.remove("domains", domain_id)
    return {"success": True}


@app.get("/api/merchant/detections")
def merchant_detections(user: dict = Depends(auth.require_user)):
    items = storage.find("key_detections", lambda x: x.get("user_id") == user["user_id"])
    items.sort(key=lambda x: x.get("last_seen_at", ""), reverse=True)
    return items


@app.get("/api/merchant/payment-pages")
def merchant_list_pages(user: dict = Depends(auth.require_user)):
    items = storage.find("payment_pages", lambda p: p.get("user_id") == user["user_id"])
    items.sort(key=lambda p: p.get("created_at", ""), reverse=True)
    base = settings.PUBLIC_BASE_URL.rstrip("/")
    for p in items:
        p["public_path"] = f"/p/{p['slug']}"
        p["full_url"] = f"{base}/p/{p['slug']}"
    return items


class CreatePaymentPageReq(BaseModel):
    key_id: str
    title: str
    slug: Optional[str] = ""
    fixed_amount: Optional[float] = None
    description: Optional[str] = ""


@app.post("/api/merchant/payment-pages")
def merchant_create_page(req: CreatePaymentPageReq, user: dict = Depends(auth.require_user)):
    key = storage.get_merchant(req.key_id)
    if not key or key.get("user_id") != user["user_id"]:
        raise HTTPException(404, "Select a valid API key")
    auth.validate_key_usable(key)

    title = req.title.strip()[:80]
    if len(title) < 3:
        raise HTTPException(400, "Page title must be at least 3 characters")

    base_slug = re.sub(r"[^a-z0-9]+", "-", (req.slug or title).strip().lower()).strip("-")
    if len(base_slug) < 3:
        base_slug = "pay-" + uuid.uuid4().hex[:6]
    slug = base_slug[:42]
    if storage.get("payment_pages", slug):
        slug = f"{slug[:35]}-{uuid.uuid4().hex[:5]}"
    if not SLUG_RE.match(slug):
        raise HTTPException(400, "Use letters, numbers and hyphens for page URL slug")

    amt = float(req.fixed_amount) if req.fixed_amount and req.fixed_amount > 0 else None
    if amt is not None:
        _check_amount_bounds(Decimal(str(amt)), key.get("amount_limit", settings.DEFAULT_AMOUNT_LIMIT))

    page = {
        "slug": slug,
        "user_id": user["user_id"],
        "key_id": key["key_id"],
        "mode": key.get("mode", "test"),
        "business_name": key.get("website_name") or user.get("business_name", ""),
        "title": title,
        "description": (req.description or "").strip()[:300],
        "fixed_amount": amt,
        "active": True,
        "orders_created": 0,
        "created_at": storage.now(),
    }
    storage.put("payment_pages", slug, page)
    base = settings.PUBLIC_BASE_URL.rstrip("/")
    return {
        "success": True,
        "page": page,
        "public_path": f"/p/{slug}",
        "full_url": f"{base}/p/{slug}",
    }


@app.delete("/api/merchant/payment-pages/{slug}")
def merchant_delete_page(slug: str, user: dict = Depends(auth.require_user)):
    p = storage.get("payment_pages", slug)
    if not p or p.get("user_id") != user["user_id"]:
        raise HTTPException(404, "Payment page not found")
    storage.remove("payment_pages", slug)
    return {"success": True}


class CreatePaymentLinkReq(BaseModel):
    key_id: str
    amount: Decimal = Field(gt=0)
    note: Optional[str] = ""
    customer_email: Optional[str] = ""
    customer_phone: Optional[str] = ""
    customer_name: Optional[str] = ""


@app.post("/api/merchant/payment-links")
def merchant_create_payment_link(req: CreatePaymentLinkReq, user: dict = Depends(auth.require_user)):
    key = storage.get_merchant(req.key_id)
    if not key or key.get("user_id") != user["user_id"]:
        raise HTTPException(404, "Select a valid API key")
    auth.validate_key_usable(key)
    _check_amount_bounds(req.amount, key.get("amount_limit", settings.DEFAULT_AMOUNT_LIMIT))

    ltok = "pl_" + secrets.token_urlsafe(10).replace("-", "").replace("_", "")[:14]
    order = _build_and_save_order(
        amount=req.amount,
        mode=key.get("mode", "test"),
        merchant_id=key["key_id"],
        user_id=user["user_id"],
        website=key.get("website_name") or user.get("business_name", ""),
        source_domain="hosted-link",
        allowed_domains=key.get("allowed_domains", []),
        note=req.note or "",
        webhook_url=key.get("webhook_url", ""),
        customer_email=req.customer_email or "",
        customer_phone=req.customer_phone or "",
        customer_name=req.customer_name or "",
        via_payment_link=True,
        link_token=ltok,
    )
    return {
        "success": True,
        "order_ref": order["order_ref"],
        "link_token": ltok,
        "mode": order["mode"],
        "amount": order["unique_amount"],
        "payment_url": f"/pay/{ltok}",
        "full_url": f"{settings.PUBLIC_BASE_URL.rstrip('/')}/pay/{ltok}",
        "expires_at": order["expires_at"],
    }


@app.get("/api/merchant/notifications")
def merchant_notifications(user: dict = Depends(auth.require_user)):
    items = storage.find("notifications", lambda n: n.get("user_id") == user["user_id"])
    items.sort(key=lambda n: n.get("created_at", ""), reverse=True)
    unread = sum(1 for n in items if not n.get("read"))
    return {"unread_count": unread, "items": items[:100]}


class MarkNotifReq(BaseModel):
    notif_id: Optional[str] = ""
    all: Optional[bool] = False


@app.post("/api/merchant/notifications/read")
def merchant_notifications_read(req: MarkNotifReq, user: dict = Depends(auth.require_user)):
    if req.all:
        for n in storage.find("notifications", lambda x: x.get("user_id") == user["user_id"] and not x.get("read")):
            storage.patch("notifications", n["notif_id"], read=True)
    elif req.notif_id:
        n = storage.get("notifications", req.notif_id)
        if n and n.get("user_id") == user["user_id"]:
            storage.patch("notifications", req.notif_id, read=True)
    return {"success": True}


class DeleteAccountReq(BaseModel):
    password: Optional[str] = ""
    confirm_phrase: str


@app.post("/api/merchant/account/delete")
def merchant_delete_account(req: DeleteAccountReq, request: Request, user: dict = Depends(auth.require_user)):
    ctx = auth.request_context(request)
    if req.confirm_phrase.strip().upper() != "DELETE MY ACCOUNT":
        raise HTTPException(400, "Type DELETE MY ACCOUNT to confirm")
    if user.get("auth_provider") != "google" and user.get("password_hash"):
        if not auth.verify_password(req.password or "", user.get("password_hash", "")):
            raise HTTPException(401, "Incorrect account password")

    purge_date = (datetime.utcnow() + timedelta(days=30)).strftime("%d %b %Y")
    mailer.send_activity_email(
        user["email"],
        user.get("full_name", ""),
        "Account Encrypted & Scheduled for 30-Day Deletion",
        f"Your SecureSankalp account data has been encrypted in our vault and removed from active service. If you do not sign in before {purge_date}, all data will be permanently erased.",
        meta_rows=[
            ("Account ID", user["user_id"]),
            ("Auto-Purge Date", purge_date),
            ("IP Address", ctx["ip"]),
            ("Location", ctx["location"]),
        ],
        badge_text="ACCOUNT DELETION",
    )
    vault = auth.archive_user_30_days(user)
    resp = JSONResponse({"success": True, "purge_after": vault["purge_after"]})
    _clear_user_cookie(resp)
    return resp


class ProfileUpdateReq(BaseModel):
    full_name: str
    phone: str
    business_name: str
    website_url: str = ""
    use_telegram_bot: bool = False


class PreferencesUpdateReq(BaseModel):
    email_on_login: bool = True
    email_on_payment: bool = True
    email_on_security: bool = True


class ChangePasswordReq(BaseModel):
    current_password: str
    new_password: str


@app.patch("/api/merchant/profile")
def merchant_update_profile(req: ProfileUpdateReq, user: dict = Depends(auth.require_user)):
    full_name = req.full_name.strip()[:80]
    phone = re.sub(r"\D", "", req.phone.strip())[-10:]
    business_name = req.business_name.strip()[:100]
    website_url = req.website_url.strip()[:240]

    if len(full_name) < 2:
        raise HTTPException(400, "Enter your full name (at least 2 characters)")
    if not re.match(r"^[6-9]\d{9}$", phone):
        raise HTTPException(400, "Enter a valid 10-digit Indian mobile number")
    if len(business_name) < 2:
        raise HTTPException(400, "Enter your business or store name")

    host = auth.host_of(website_url) if website_url else ""
    if host and not storage.first("domains", lambda d: d.get("user_id") == user["user_id"] and d.get("domain") == host):
        _create_domain_submission(user["user_id"], website_url)

    updated = storage.patch(
        "users",
        user["user_id"],
        full_name=full_name,
        phone=phone,
        business_name=business_name,
        website_url=website_url,
        use_telegram_bot=bool(req.use_telegram_bot),
        profile_completed=True,
    )
    return {"success": True, "user": _public_user(updated)}


@app.patch("/api/merchant/preferences")
def merchant_update_preferences(req: PreferencesUpdateReq, user: dict = Depends(auth.require_user)):
    prefs = {
        "email_on_login": bool(req.email_on_login),
        "email_on_payment": bool(req.email_on_payment),
        "email_on_security": bool(req.email_on_security),
    }
    updated = storage.patch("users", user["user_id"], email_prefs=prefs)
    return {"success": True, "user": _public_user(updated)}


@app.post("/api/merchant/change-password")
def merchant_change_password(req: ChangePasswordReq, request: Request, user: dict = Depends(auth.require_user)):
    if user.get("auth_provider", "email") != "email":
        raise HTTPException(403, "Password changes are disabled for Google Sign-In accounts.")
    if not auth.verify_password(req.current_password, user.get("password_hash", "")):
        raise HTTPException(401, "Current password is incorrect")
    if len(req.new_password) < 6:
        raise HTTPException(400, "New password must be at least 6 characters")

    ctx = auth.request_context(request)
    storage.patch("users", user["user_id"], password_hash=auth.hash_password(req.new_password))
    notifier.notify_user(
        user["user_id"],
        "Account Password Updated",
        "Your SecureSankalp account password was changed successfully.",
        category="security",
        meta_rows=[("IP Address", ctx["ip"]), ("Location", ctx["location"]), ("Device", ctx["device"])],
        send_email=True,
    )
    return {"success": True}


@app.get("/api/merchant/sessions")
def merchant_list_sessions(sess_info: dict = Depends(auth.require_user_session)):
    user = sess_info["user"]
    return auth.list_user_sessions(user["user_id"], sess_info["token"], sess_info["session"])


@app.delete("/api/merchant/sessions/{session_id}")
def merchant_revoke_session(session_id: str, sess_info: dict = Depends(auth.require_user_session)):
    user = sess_info["user"]
    auth.revoke_user_session(user["user_id"], sess_info["token"], sess_info["session"], session_id)
    return {"success": True}


class EmailOverrideReq(BaseModel):
    email: Optional[str] = ""


@app.post("/api/merchant/orders/{order_ref}/send-receipt")
def merchant_send_receipt(order_ref: str, req: EmailOverrideReq, user: dict = Depends(auth.require_user)):
    o = storage.get_order(order_ref)
    if not o or o.get("user_id") != user["user_id"]:
        raise HTTPException(404, "Order not found")
    if o.get("status") != "PAID":
        raise HTTPException(400, "Receipt can only be emailed for PAID orders")
    res = mailer.send_receipt_email(o, req.email or None)
    if not res["ok"]:
        raise HTTPException(400, res.get("error", "Could not send email"))
    return {"success": True, "emailed_to": req.email or o.get("customer_email")}


class CreateOrderReq(BaseModel):
    amount: Decimal = Field(gt=0)
    note: Optional[str] = ""
    callback_url: Optional[str] = ""
    webhook_url: Optional[str] = ""
    customer_email: Optional[str] = ""
    customer_phone: Optional[str] = ""
    customer_name: Optional[str] = ""
    receipt: Optional[str] = ""
    domain: Optional[str] = ""
    channel: Optional[str] = ""
    exact_amount_only: Optional[bool] = False


@app.post("/api/v1/orders")
def api_create_order(
    req: CreateOrderReq,
    request: Request,
    merchant: dict = Depends(auth.require_api_key),
):
    ip = auth.client_ip(request)
    limit = merchant.get("amount_limit", settings.DEFAULT_AMOUNT_LIMIT)
    _check_amount_bounds(req.amount, limit)

    origin = request.headers.get("origin") or request.headers.get("referer", "") or req.domain or ""
    is_bot_channel = (req.channel or "").strip().lower() in ("telegram", "telegram_bot", "bot")

    if origin and not auth.is_same_gateway_host(origin, request.headers.get("host", "")):
        ok, msg = auth.check_domain_authorization(merchant, origin, request.headers.get("host", ""), ip)
        if not ok:
            if merchant.get("user_id"):
                notifier.notify_user(
                    merchant["user_id"],
                    f"Blocked Unauthorized Domain on Key {merchant['key_id']}",
                    f"Order creation from '{auth.host_of(origin)}' was blocked ({msg}).",
                    category="security",
                    meta_rows=[("Key ID", merchant["key_id"]), ("Blocked Domain", auth.host_of(origin)), ("IP", ip)],
                    send_email=True,
                )
            raise HTTPException(403, msg)
        src_domain = auth.host_of(origin)
    elif is_bot_channel or (not origin and merchant.get("allow_telegram_bot", True)):
        src_domain = "telegram-bot" if is_bot_channel else (
            auth.host_of(merchant["allowed_domains"][0]) if merchant.get("allowed_domains") else "telegram-bot"
        )
        auth.record_key_detection(merchant, src_domain, ip, True, "Telegram Bot / Server API")
    else:
        raise HTTPException(403, "Unauthorized origin or Telegram Bot mode disabled on this key")

    mode = merchant.get("mode", "live")
    order = _build_and_save_order(
        amount=req.amount,
        mode=mode,
        merchant_id=merchant["key_id"],
        user_id=merchant.get("user_id", ""),
        website=merchant.get("website_name", ""),
        source_domain=src_domain,
        allowed_domains=merchant.get("allowed_domains", []),
        note=req.note or "",
        callback_url=req.callback_url or "",
        webhook_url=req.webhook_url or merchant.get("webhook_url", ""),
        customer_email=req.customer_email or "",
        customer_phone=req.customer_phone or "",
        customer_name=req.customer_name or "",
        receipt=req.receipt or "",
        via_payment_link=is_bot_channel,
        exact_amount_only=bool(req.exact_amount_only),
    )

    upi_uri = build_upi_uri(float(order["unique_amount"]), order["order_ref"], order["note"], mode=mode)
    base = settings.PUBLIC_BASE_URL.rstrip("/")
    return {
        "success": True,
        "order_ref": order["order_ref"],
        "mode": mode,
        "channel": "telegram_bot" if is_bot_channel else "website",
        "base_amount": order["base_amount"],
        "amount": order["unique_amount"],
        "currency": "INR",
        "status": "PENDING",
        "upi_uri": upi_uri,
        "qr_image": generate_qr_base64(upi_uri),
        "checkout_url": f"/checkout/{order['order_ref']}",
        "full_checkout_url": f"{base}/checkout/{order['order_ref']}",
        "expires_at": order["expires_at"],
    }


@app.get("/api/v1/orders/{order_ref}")
def api_get_order(order_ref: str, merchant: dict = Depends(auth.require_api_key)):
    o = storage.get_order(order_ref)
    if not o or o.get("merchant_id") != merchant["key_id"]:
        raise HTTPException(404, "Order not found")
    o = _expire_if_due(o)
    if o["status"] == "PENDING" and o.get("mode") == "live":
        worker.trigger_if_due(6.0)
    return {
        "order_ref": o["order_ref"],
        "mode": o.get("mode", "live"),
        "base_amount": o.get("base_amount"),
        "amount": o["unique_amount"],
        "currency": "INR",
        "status": o["status"],
        "utr": o.get("utr"),
        "submitted_utr": o.get("submitted_utr", ""),
        "payer": o.get("payer"),
        "signature": o.get("signature", ""),
        "website": o.get("website", ""),
        "source_domain": o.get("source_domain", ""),
        "customer_email": o.get("customer_email", ""),
        "customer_phone": o.get("customer_phone", ""),
        "receipt": o.get("receipt", ""),
        "paid_at": o.get("paid_at"),
        "created_at": o.get("created_at"),
    }


class SubmitUtrReq(BaseModel):
    utr: str


@app.post("/api/v1/orders/{order_ref}/verify-utr")
def api_verify_order_utr(order_ref: str, req: SubmitUtrReq, merchant: dict = Depends(auth.require_api_key)):
    o = storage.get_order(order_ref)
    if not o or o.get("merchant_id") != merchant["key_id"]:
        raise HTTPException(404, "Order not found")
    o = _expire_if_due(o)
    if o.get("mode") == "live" and o.get("status") == "PENDING":
        worker.run_once()
        o = storage.get_order(order_ref) or o
        if o.get("status") == "PAID":
            return {
                "matched": True,
                "order_ref": o["order_ref"],
                "status": "PAID",
                "amount": o["unique_amount"],
                "utr": o.get("utr"),
                "payer": o.get("payer"),
                "signature": o.get("signature", ""),
            }

    res = matcher.verify_order_by_utr(o, req.utr)
    if res.get("matched"):
        upd = res["order"]
        return {
            "matched": True,
            "order_ref": upd["order_ref"],
            "status": "PAID",
            "amount": upd["unique_amount"],
            "utr": upd.get("utr"),
            "payer": upd.get("payer"),
            "signature": upd.get("signature", ""),
        }
    return {
        "matched": False,
        "pending_bank_email": bool(res.get("pending_bank_email")),
        "status": o["status"],
        "message": res.get("reason", "UTR not matched yet"),
    }


class VerifySignatureReq(BaseModel):
    order_ref: str
    utr: str
    signature: str


@app.post("/api/v1/verify")
def api_verify_signature(req: VerifySignatureReq, merchant: dict = Depends(auth.require_api_key)):
    secret = auth.get_signing_secret(merchant)
    expected = auth.sign(secret, f"{req.order_ref}|{req.utr}") if secret else ""
    valid = bool(expected and hmac.compare_digest(expected, req.signature))
    return {"verified": valid, "order_ref": req.order_ref}


class SdkCreateOrderReq(BaseModel):
    key: str
    amount: Decimal = Field(gt=0)
    note: Optional[str] = ""
    customer_email: Optional[str] = ""
    customer_phone: Optional[str] = ""
    customer_name: Optional[str] = ""
    callback_url: Optional[str] = ""
    receipt: Optional[str] = ""


@app.post("/public/sdk/orders")
def sdk_create_order(req: SdkCreateOrderReq, request: Request):
    ip = auth.client_ip(request)
    auth.throttle(f"sdk_ord:{ip}", limit=40, window=60)

    key_record = storage.get_merchant(req.key.strip())
    if not key_record:
        raise HTTPException(401, "Invalid SecureSankalp Key ID")
    auth.validate_key_usable(key_record)

    origin = request.headers.get("origin") or request.headers.get("referer", "")
    ok, reason = auth.check_domain_authorization(key_record, origin, request.headers.get("host", ""), ip)
    if not ok:
        if key_record.get("user_id") and origin:
            notifier.notify_user(
                key_record["user_id"],
                f"Blocked Unauthorized Website on Key {key_record['key_id']}",
                f"A payment popup attempt from '{auth.host_of(origin)}' was blocked ({reason}).",
                category="security",
                meta_rows=[("Key ID", key_record["key_id"]), ("Detected Website", origin[:120]), ("Visitor IP", ip)],
                send_email=True,
            )
        raise HTTPException(403, reason)

    origin_host = auth.host_of(origin)
    _check_amount_bounds(req.amount, key_record.get("amount_limit", settings.DEFAULT_AMOUNT_LIMIT))
    order = _build_and_save_order(
        amount=req.amount,
        mode=key_record.get("mode", "test"),
        merchant_id=key_record["key_id"],
        user_id=key_record.get("user_id", ""),
        website=key_record.get("website_name", ""),
        source_domain=origin_host,
        allowed_domains=key_record.get("allowed_domains", []),
        note=req.note or "",
        callback_url=req.callback_url or "",
        webhook_url=key_record.get("webhook_url", ""),
        customer_email=req.customer_email or "",
        customer_phone=req.customer_phone or "",
        customer_name=req.customer_name or "",
        receipt=req.receipt or "",
    )
    return {
        "success": True,
        "order_ref": order["order_ref"],
        "mode": order["mode"],
        "amount": order["unique_amount"],
        "checkout_url": f"/checkout/{order['order_ref']}",
        "expires_at": order["expires_at"],
    }


@app.get("/public/p/{slug}")
def public_get_payment_page(slug: str):
    p = storage.get("payment_pages", slug.strip().lower())
    if not p or not p.get("active", True):
        raise HTTPException(404, "Payment page not found")
    key = storage.get_merchant(p["key_id"])
    if not key or not key.get("active", True):
        raise HTTPException(403, "This payment page is currently inactive")
    return {
        "slug": p["slug"],
        "title": p["title"],
        "description": p.get("description", ""),
        "business_name": p.get("business_name", ""),
        "fixed_amount": p.get("fixed_amount"),
        "mode": p.get("mode", "test"),
        "min_amount": settings.MIN_AMOUNT,
        "amount_limit": key.get("amount_limit", settings.DEFAULT_AMOUNT_LIMIT),
    }


class PageCreateOrderReq(BaseModel):
    amount: Optional[Decimal] = None
    customer_name: Optional[str] = ""
    customer_email: Optional[str] = ""
    customer_phone: Optional[str] = ""
    note: Optional[str] = ""


@app.post("/public/p/{slug}/orders")
def public_page_create_order(slug: str, req: PageCreateOrderReq, request: Request):
    ip = auth.client_ip(request)
    auth.throttle(f"ppage:{ip}", limit=25, window=60)

    p = storage.get("payment_pages", slug.strip().lower())
    if not p or not p.get("active", True):
        raise HTTPException(404, "Payment page not found")
    key = storage.get_merchant(p["key_id"])
    if not key:
        raise HTTPException(404, "Merchant key unavailable")
    auth.validate_key_usable(key)

    amt = Decimal(str(p["fixed_amount"])) if p.get("fixed_amount") else req.amount
    if not amt or amt <= 0:
        raise HTTPException(400, "Enter a valid amount")
    _check_amount_bounds(amt, key.get("amount_limit", settings.DEFAULT_AMOUNT_LIMIT))

    order = _build_and_save_order(
        amount=amt,
        mode=key.get("mode", "test"),
        merchant_id=key["key_id"],
        user_id=p.get("user_id", ""),
        website=p.get("business_name") or key.get("website_name", ""),
        source_domain=f"/p/{p['slug']}",
        allowed_domains=key.get("allowed_domains", []),
        note=req.note or p["title"],
        webhook_url=key.get("webhook_url", ""),
        customer_email=req.customer_email or "",
        customer_phone=req.customer_phone or "",
        customer_name=req.customer_name or "",
        via_payment_link=True,
        payment_page_slug=p["slug"],
    )
    storage.patch("payment_pages", p["slug"], orders_created=int(p.get("orders_created", 0)) + 1)
    return {"success": True, "order_ref": order["order_ref"], "amount": order["unique_amount"], "mode": order["mode"]}


class TestOrderReq(BaseModel):
    amount: Decimal = Field(gt=0)
    note: Optional[str] = ""
    customer_email: Optional[str] = ""
    customer_phone: Optional[str] = ""


@app.post("/api/v1/orders/test")
@app.post("/api/v1/orders/demo")
def demo_create_order(req: TestOrderReq, request: Request):
    ip = auth.client_ip(request)
    auth.throttle(f"demo:{ip}", limit=30, window=60)
    limit = storage.get_settings().get("amount_limit", settings.DEFAULT_AMOUNT_LIMIT)
    _check_amount_bounds(req.amount, limit)
    origin = request.headers.get("origin") or request.headers.get("referer", "")
    order = _build_and_save_order(
        amount=req.amount,
        mode="test",
        merchant_id="sandbox_demo",
        user_id="",
        website="SecureSankalp Sandbox",
        source_domain=auth.host_of(origin) or auth.own_host() or "localhost",
        allowed_domains=["*"],
        note=req.note or "Sandbox Demo Payment",
        customer_email=req.customer_email or "",
        customer_phone=req.customer_phone or "",
        via_payment_link=True,
    )
    uri = build_upi_uri(float(order["unique_amount"]), order["order_ref"], order["note"], mode="test")
    return {
        "success": True,
        "order_ref": order["order_ref"],
        "mode": "test",
        "amount": order["unique_amount"],
        "status": "PENDING",
        "qr_image": generate_qr_base64(uri),
        "upi_uri": uri,
        "checkout_url": f"/checkout/{order['order_ref']}",
        "expires_at": order["expires_at"],
    }


@app.get("/public/order/{order_ref}")
def public_order(order_ref: str, request: Request, parent_origin: str = ""):
    ip = auth.client_ip(request)
    o = storage.get_order(order_ref)
    if not o:
        o = storage.first("orders", lambda x: x.get("link_token") == order_ref)
    if not o:
        raise HTTPException(404, "Order not found")

    if parent_origin and not o.get("via_payment_link") and o.get("merchant_id") != "sandbox_demo":
        key = storage.get_merchant(o.get("merchant_id", ""))
        same_gw = auth.is_same_gateway_host(parent_origin, request.headers.get("host", ""))
        if key and not same_gw:
            ok, msg = auth.check_domain_authorization(key, parent_origin, request.headers.get("host", ""), ip)
            if not ok:
                storage.update_order(o["order_ref"], domain_verified=False)
                if key.get("user_id"):
                    notifier.notify_user(
                        key["user_id"],
                        f"Blocked Unauthorized Checkout Embed ({key['key_id']})",
                        f"Checkout popup on '{auth.host_of(parent_origin)}' was blocked ({msg}).",
                        category="security",
                        meta_rows=[("Order Ref", o["order_ref"]), ("Blocked Domain", auth.host_of(parent_origin)), ("Visitor IP", ip)],
                        send_email=True,
                    )
                raise HTTPException(403, msg)
            if not o.get("source_domain"):
                o = storage.update_order(o["order_ref"], source_domain=auth.host_of(parent_origin)) or o

    o = _expire_if_due(o)
    if o["status"] == "PENDING" and o.get("mode", "live") == "live" and o.get("domain_verified", True):
        worker.trigger_if_due(7.0)

    mode = o.get("mode", "live")
    return {
        "order_ref": o["order_ref"],
        "mode": mode,
        "amount": o["unique_amount"],
        "base_amount": o.get("base_amount"),
        "currency": "INR",
        "status": o["status"],
        "utr": o.get("utr"),
        "submitted_utr": o.get("submitted_utr", ""),
        "payer": o.get("payer"),
        "signature": o.get("signature", "") if o["status"] == "PAID" else "",
        "note": o.get("note", ""),
        "website": o.get("website", ""),
        "source_domain": o.get("source_domain", ""),
        "paid_at": o.get("paid_at"),
        "created_at": o.get("created_at"),
        "expires_at": o.get("expires_at"),
        "customer_email": o.get("customer_email", ""),
        "customer_phone": o.get("customer_phone", ""),
        "customer_name": o.get("customer_name", ""),
        "receipt": o.get("receipt", ""),
        "receipt_email_status": o.get("receipt_email_status", ""),
        "receipt_emailed_to": o.get("receipt_emailed_to", ""),
        "smtp_enabled": mailer.is_smtp_configured(),
        "callback_url": o.get("callback_url", "") if o["status"] == "PAID" else "",
        "payee_name": settings.UPI_PAYEE_NAME,
    }


@app.post("/public/order/{order_ref}/submit-utr")
def public_order_submit_utr(order_ref: str, req: SubmitUtrReq, request: Request):
    auth.throttle(f"pub_utr:{auth.client_ip(request)}", limit=10, window=300)
    o = storage.get_order(order_ref) or storage.first("orders", lambda x: x.get("link_token") == order_ref)
    if not o:
        raise HTTPException(404, "Order not found")
    if not o.get("domain_verified", True):
        raise HTTPException(403, "Domain not authorized")
    o = _expire_if_due(o)
    if o.get("status") not in ("PENDING", "PAID"):
        raise HTTPException(400, f"Order is {o['status']}")

    if o.get("mode") == "live" and o.get("status") == "PENDING":
        worker.trigger_if_due(4.0)

    res = matcher.verify_order_by_utr(o, req.utr)
    if res.get("matched"):
        return {"matched": True, "status": "PAID", "utr": res["order"].get("utr")}
    return {
        "matched": False,
        "pending_bank_email": bool(res.get("pending_bank_email")),
        "message": res.get("reason", "UTR could not be matched yet"),
    }


class CustomerReq(BaseModel):
    email: Optional[str] = ""
    phone: Optional[str] = ""


@app.post("/public/order/{order_ref}/customer")
def public_order_customer(order_ref: str, req: CustomerReq):
    o = storage.get_order(order_ref) or storage.first("orders", lambda x: x.get("link_token") == order_ref)
    if not o:
        raise HTTPException(404, "Order not found")
    if o["status"] != "PENDING":
        return {"success": True}
    email = (req.email or "").strip()[:120]
    phone = _clean_phone(req.phone or "")
    if email and not EMAIL_RE.match(email):
        raise HTTPException(400, "Enter a valid email address")
    if phone and len(phone) != 10:
        raise HTTPException(400, "Enter a valid 10-digit mobile number")
    fields = {}
    if email:
        fields["customer_email"] = email
    if phone:
        fields["customer_phone"] = phone
    if fields:
        storage.update_order(o["order_ref"], **fields)
    return {"success": True}


@app.get("/public/order/{order_ref}/qr")
def public_order_qr(order_ref: str):
    o = storage.get_order(order_ref) or storage.first("orders", lambda x: x.get("link_token") == order_ref)
    if not o:
        raise HTTPException(404, "Order not found")
    if not o.get("domain_verified", True):
        raise HTTPException(403, "Domain not authorized")
    uri = build_upi_uri(
        float(o["unique_amount"]),
        o["order_ref"],
        o.get("note", ""),
        mode=o.get("mode", "live"),
    )
    return {"qr_image": generate_qr_base64(uri), "upi_uri": uri}


class SimulateReq(BaseModel):
    payer_name: Optional[str] = "NITISH SHARMA"


@app.post("/public/order/{order_ref}/simulate")
def public_order_simulate(order_ref: str, req: SimulateReq):
    o = storage.get_order(order_ref) or storage.first("orders", lambda x: x.get("link_token") == order_ref)
    if not o:
        raise HTTPException(404, "Order not found")
    if o.get("mode") != "test":
        raise HTTPException(403, "Simulation is only available for Test Mode orders")
    if o["status"] != "PENDING":
        raise HTTPException(400, f"Order is already {o['status']}")
    utr = "4" + "".join(str(random.randint(0, 9)) for _ in range(11))
    payer = (req.payer_name or "TEST UPI PAYER").strip()[:60].upper()
    updated = matcher.finalize_paid_order(o["order_ref"], utr, payer, "test_simulation")
    return {"success": True, "order_ref": o["order_ref"], "utr": utr, "status": updated["status"]}


@app.post("/public/order/{order_ref}/email-receipt")
def public_order_email_receipt(order_ref: str, req: EmailOverrideReq, request: Request):
    auth.throttle(f"em_rcpt:{auth.client_ip(request)}", limit=8, window=300)
    o = storage.get_order(order_ref) or storage.first("orders", lambda x: x.get("link_token") == order_ref)
    if not o:
        raise HTTPException(404, "Order not found")
    if o.get("status") != "PAID":
        raise HTTPException(400, "Order is not paid yet")
    if int(o.get("receipt_email_count") or 0) >= 3:
        raise HTTPException(429, "Receipt email limit reached for this order")
    email = (req.email or o.get("customer_email") or "").strip()
    if not EMAIL_RE.match(email):
        raise HTTPException(400, "Enter a valid email address")
    res = mailer.send_receipt_email(o, email)
    if not res["ok"]:
        raise HTTPException(400, res.get("error", "Unable to send receipt email right now"))
    return {"success": True, "emailed_to": email}


@app.post("/public/order/{order_ref}/cancel")
def public_order_cancel(order_ref: str):
    o = storage.get_order(order_ref) or storage.first("orders", lambda x: x.get("link_token") == order_ref)
    if not o:
        raise HTTPException(404, "Order not found")
    if o["status"] == "PENDING":
        storage.update_order(o["order_ref"], status="CANCELLED")
    return {"success": True}


class AdminLoginReq(BaseModel):
    email: Optional[str] = ""
    password: str


@app.post("/api/admin/login")
def admin_login(req: AdminLoginReq, request: Request):
    ctx = auth.request_context(request)
    tkey = f"admin_login:{ctx['ip']}"
    auth.throttle(tkey, limit=6, window=600)
    adm = auth.authenticate_admin_credentials(req.email or "", req.password)
    if not adm:
        raise HTTPException(401, "Invalid administrator credentials")
    auth.clear_throttle(tkey)
    token = auth.create_session("admin", adm["admin_id"], meta=ctx)
    return {"success": True, "token": token, "admin": adm}


@app.get("/api/admin/me")
def admin_me(adm: dict = Depends(auth.require_admin)):
    return {"admin": adm}


@app.get("/api/admin/overview")
def admin_stats(_: dict = Depends(auth.require_admin)):
    orders = [_expire_if_due(o) for o in storage.get_all_orders().values()]
    users = list(storage.all_items("users").values())
    keys = list(storage.get_all_merchants().values())
    domains = list(storage.all_items("domains").values())
    detections = list(storage.all_items("key_detections").values())
    vault = list(storage.all_items("deleted_vault").values())

    paid = [o for o in orders if o["status"] == "PAID"]
    live_paid = [o for o in paid if o.get("mode", "live") == "live"]
    test_paid = [o for o in paid if o.get("mode") == "test"]
    expired = [o for o in orders if o["status"] == "EXPIRED"]
    pending = [o for o in orders if o["status"] == "PENDING"]

    live_revenue = round(sum(float(o["unique_amount"]) for o in live_paid), 2)
    test_volume = round(sum(float(o["unique_amount"]) for o in test_paid), 2)

    per_website = {}
    for o in orders:
        site = o.get("website") or "Direct"
        dom = o.get("source_domain") or "—"
        k = f"{site}||{dom}"
        if k not in per_website:
            per_website[k] = {
                "website": site,
                "domain": dom,
                "total": 0,
                "paid": 0,
                "live_revenue": 0.0,
                "test_volume": 0.0,
            }
        per_website[k]["total"] += 1
        if o["status"] == "PAID":
            per_website[k]["paid"] += 1
            if o.get("mode") == "test":
                per_website[k]["test_volume"] = round(per_website[k]["test_volume"] + float(o["unique_amount"]), 2)
            else:
                per_website[k]["live_revenue"] = round(per_website[k]["live_revenue"] + float(o["unique_amount"]), 2)

    return {
        "total_orders": len(orders),
        "paid_orders": len(paid),
        "live_paid_orders": len(live_paid),
        "expired_orders": len(expired),
        "pending_orders": len(pending),
        "success_rate": round(len(paid) / len(orders) * 100, 1) if orders else 0.0,
        "live_revenue": live_revenue,
        "test_volume": test_volume,
        "total_users": len(users),
        "unapproved_users": sum(1 for u in users if not auth.is_user_live_unlocked(u)),
        "domains_pending": sum(1 for d in domains if d.get("status") == "PENDING"),
        "domains_approved": sum(1 for d in domains if d.get("status") == "APPROVED"),
        "detections_count": len(detections),
        "blocked_detections": sum(1 for x in detections if int(x.get("blocked_hits", 0)) > 0),
        "vault_count": len(vault),
        "total_keys": len(keys),
        "smtp_ready": mailer.is_smtp_configured(),
        "smtp_sender": settings.smtp_user,
        "imap_ready": bool(settings.EMAIL_USER and settings.EMAIL_PASSWORD),
        "upi_ready": bool(settings.UPI_ID),
        "websites": sorted(per_website.values(), key=lambda x: (x["live_revenue"], x["total"]), reverse=True),
    }


@app.get("/api/admin/users")
def admin_users(_: dict = Depends(auth.require_admin)):
    users = list(storage.all_items("users").values())
    orders = list(storage.get_all_orders().values())
    keys = list(storage.get_all_merchants().values())
    domains = list(storage.all_items("domains").values())

    out = []
    for u in users:
        uid = u["user_id"]
        u_orders = [o for o in orders if o.get("user_id") == uid]
        u_paid = [o for o in u_orders if o["status"] == "PAID" and o.get("mode", "live") == "live"]
        u_keys = [k for k in keys if k.get("user_id") == uid]
        u_doms = [d["domain"] + " (" + d["status"] + ")" for d in domains if d.get("user_id") == uid]
        item = _public_user(u)
        item["orders_count"] = len(u_orders)
        item["live_revenue"] = round(sum(float(o["unique_amount"]) for o in u_paid), 2)
        item["keys_count"] = len(u_keys)
        item["domains_summary"] = u_doms
        out.append(item)

    out.sort(key=lambda x: (0 if not x["live_unlocked"] else 1, x.get("created_at") or ""))
    return out


class AdminApproveMerchantReq(BaseModel):
    live_approved: bool
    note: Optional[str] = ""


@app.post("/api/admin/users/{user_id}/live-access")
def admin_merchant_live_access(user_id: str, req: AdminApproveMerchantReq, adm: dict = Depends(auth.require_admin)):
    u = storage.get("users", user_id)
    if not u:
        raise HTTPException(404, "User not found")
    note = (req.note or ("Live Mode unlocked by Admin." if req.live_approved else "Live Mode paused by Admin.")).strip()[:200]
    updated = storage.patch("users", user_id, live_approved=bool(req.live_approved), admin_note=note)
    if not req.live_approved:
        for k in storage.find("merchants", lambda m: m.get("user_id") == user_id and m.get("mode") == "live"):
            storage.update_merchant(k["key_id"], active=False)
    notifier.notify_user(
        user_id,
        "Live Gateway Access Approved!" if req.live_approved else "Live Gateway Access Paused",
        note,
        category="admin",
        meta_rows=[("Live Mode", "UNLOCKED" if req.live_approved else "LOCKED"), ("Updated By", adm["name"])],
        send_email=True,
    )
    return {"success": True, "user": _public_user(updated)}


class AdminUserStatusReq(BaseModel):
    status: str


@app.post("/api/admin/users/{user_id}/status")
def admin_user_status(user_id: str, req: AdminUserStatusReq, _: dict = Depends(auth.require_admin)):
    u = storage.get("users", user_id)
    if not u:
        raise HTTPException(404, "User not found")
    st = "SUSPENDED" if req.status.upper() == "SUSPENDED" else "ACTIVE"
    updated = storage.patch("users", user_id, status=st)
    if st == "SUSPENDED":
        auth.drop_all_user_sessions(user_id)
    return {"success": True, "user": _public_user(updated)}


@app.get("/api/admin/domains")
def admin_list_domains(_: dict = Depends(auth.require_admin)):
    users = storage.all_items("users")
    out = []
    for d in storage.all_items("domains").values():
        item = dict(d)
        owner = users.get(d.get("user_id", ""))
        item["owner_name"] = owner.get("full_name", "Unknown") if owner else "Unknown"
        item["business_name"] = owner.get("business_name", "") if owner else ""
        item["owner_email"] = owner.get("email", "") if owner else ""
        out.append(item)
    prio = {"PENDING": 0, "REJECTED": 1, "APPROVED": 2}
    out.sort(key=lambda x: (prio.get(x.get("status", ""), 9), x.get("created_at") or ""))
    return out


class AdminDomainDecisionReq(BaseModel):
    action: str
    note: Optional[str] = ""


@app.post("/api/admin/domains/{domain_id}/verify")
def admin_verify_domain(domain_id: str, req: AdminDomainDecisionReq, adm: dict = Depends(auth.require_admin)):
    d = storage.get("domains", domain_id)
    if not d:
        raise HTTPException(404, "Domain submission not found")
    act = req.action.strip().upper()
    host = d["domain"]
    uid = d["user_id"]

    if act == "APPROVE":
        note = (req.note or f"Domain {host} verified and authorized for Live payments.").strip()[:200]
        updated = storage.patch("domains", domain_id, status="APPROVED", admin_note=note, verified_at=storage.now())
        storage.patch("users", uid, live_approved=True)
        for k in storage.find("merchants", lambda m: m.get("user_id") == uid):
            doms = list(k.get("allowed_domains") or [])
            if host not in doms:
                doms.append(host)
                storage.update_merchant(k["key_id"], allowed_domains=doms)
        notifier.notify_user(
            uid,
            f"Website Domain Approved: {host}",
            note,
            category="domain",
            meta_rows=[("Authorized Domain", host), ("Live Mode", "UNLOCKED"), ("Verified By", adm["name"])],
            send_email=True,
        )
    elif act == "REJECT":
        note = (req.note or f"Domain {host} could not be verified.").strip()[:200]
        updated = storage.patch("domains", domain_id, status="REJECTED", admin_note=note)
        notifier.notify_user(
            uid,
            f"Website Domain Rejected: {host}",
            note,
            category="domain",
            meta_rows=[("Domain", host), ("Status", "REJECTED"), ("Reviewed By", adm["name"])],
            send_email=True,
        )
    else:
        raise HTTPException(400, "Invalid action")
    return {"success": True, "domain": updated}


@app.get("/api/admin/detections")
def admin_key_detections(_: dict = Depends(auth.require_admin)):
    users = storage.all_items("users")
    items = []
    for x in storage.all_items("key_detections").values():
        item = dict(x)
        owner = users.get(x.get("user_id", ""))
        item["owner_name"] = owner.get("full_name", "Admin / Standalone") if owner else "Admin / Standalone"
        item["owner_email"] = owner.get("email", "") if owner else ""
        items.append(item)
    items.sort(key=lambda x: x.get("last_seen_at", ""), reverse=True)
    return items


class AdminBroadcastReq(BaseModel):
    target_user_id: Optional[str] = ""
    title: str
    message: str


@app.post("/api/admin/notify")
def admin_send_notification(req: AdminBroadcastReq, adm: dict = Depends(auth.require_admin)):
    title = req.title.strip()[:140]
    message = req.message.strip()[:800]
    if len(title) < 2 or len(message) < 2:
        raise HTTPException(400, "Enter a message title and content")
    sent = notifier.broadcast_admin_message(title, message, (req.target_user_id or "").strip(), adm["name"])
    return {"success": True, "recipients": sent}


@app.get("/api/admin/admins")
def admin_list_team(_: dict = Depends(auth.require_admin)):
    out = [{
        "admin_id": "ADM-MASTER",
        "name": "Super Administrator (.env)",
        "email": settings.ADMIN_EMAIL,
        "role": "SUPER_ADMIN",
        "active": True,
        "created_at": "System Master",
    }]
    for a in storage.all_items("admins").values():
        out.append({
            "admin_id": a["admin_id"],
            "name": a.get("name", "Admin"),
            "email": a["email"],
            "role": a.get("role", "ADMIN"),
            "active": a.get("active", True),
            "created_at": a.get("created_at", ""),
        })
    return out


class CreateAdminReq(BaseModel):
    name: str
    email: str
    password: str
    role: Optional[str] = "ADMIN"


@app.post("/api/admin/admins")
def admin_create_team_member(req: CreateAdminReq, adm: dict = Depends(auth.require_admin)):
    name = req.name.strip()[:80]
    email = req.email.strip().lower()[:120]
    if not EMAIL_RE.match(email):
        raise HTTPException(400, "Enter a valid email for the new admin")
    if len(req.password) < 8:
        raise HTTPException(400, "Admin password must be at least 8 characters")
    if email == settings.ADMIN_EMAIL.strip().lower() or storage.first("admins", lambda x: x.get("email", "").lower() == email):
        raise HTTPException(409, "An admin with this email already exists")

    aid = "ADM-" + uuid.uuid4().hex[:8].upper()
    role = "SUPER_ADMIN" if req.role == "SUPER_ADMIN" and adm.get("role") == "SUPER_ADMIN" else "ADMIN"
    rec = {
        "admin_id": aid,
        "name": name or "Team Admin",
        "email": email,
        "password_hash": auth.hash_password(req.password),
        "role": role,
        "active": True,
        "added_by": adm["name"],
        "created_at": storage.now(),
    }
    storage.put("admins", aid, rec)
    mailer.send_activity_email(
        email,
        name,
        "You have been added as a SecureSankalp Administrator",
        f"{adm['name']} granted you administrator access to the SecureSankalp Governance Desk.",
        meta_rows=[("Role", role), ("Added By", adm["name"])],
        badge_text="ADMIN ACCESS",
    )
    return {"success": True, "admin_id": aid}


@app.delete("/api/admin/admins/{admin_id}")
def admin_remove_team_member(admin_id: str, adm: dict = Depends(auth.require_admin)):
    if admin_id == "ADM-MASTER":
        raise HTTPException(403, "Master administrator cannot be deleted")
    if admin_id == adm.get("admin_id"):
        raise HTTPException(400, "You cannot delete your own active admin account")
    storage.remove("admins", admin_id)
    for tok, s in list(storage.all_items("sessions").items()):
        if s.get("kind") == "admin" and s.get("subject") == admin_id:
            storage.remove("sessions", tok)
    return {"success": True}


@app.get("/api/admin/vault")
def admin_deleted_vault(_: dict = Depends(auth.require_admin)):
    items = []
    for v in storage.all_items("deleted_vault").values():
        items.append({
            "user_id": v["user_id"],
            "deleted_at": v["deleted_at"],
            "purge_after": v["purge_after"],
            "encrypted_bytes": len(v.get("encrypted_bundle", "")),
        })
    return items


@app.get("/api/admin/orders")
def admin_orders(
    status: str = "",
    mode: str = "",
    website: str = "",
    q: str = "",
    limit: int = 250,
    _: dict = Depends(auth.require_admin),
):
    users = storage.all_items("users")
    items = [_expire_if_due(o) for o in storage.get_all_orders().values()]
    if status:
        items = [o for o in items if o.get("status") == status]
    if mode:
        items = [o for o in items if o.get("mode", "live") == mode]
    if website:
        wl = website.lower()
        items = [o for o in items if wl in (o.get("website") or "").lower() or wl in (o.get("source_domain") or "").lower()]
    if q:
        ql = q.strip().lower()
        items = [
            o for o in items
            if ql in o["order_ref"].lower()
            or ql in (o.get("utr") or "").lower()
            or ql in (o.get("payer") or "").lower()
            or ql in (o.get("customer_email") or "").lower()
            or ql in (o.get("website") or "").lower()
        ]
    items.sort(key=lambda o: o.get("created_at", ""), reverse=True)
    enriched = []
    for o in items[:limit]:
        item = dict(o)
        owner = users.get(o.get("user_id", ""))
        item["owner_name"] = (owner.get("full_name") or owner.get("email", "")) if owner else "Admin / Sandbox"
        item["owner_email"] = owner.get("email", "") if owner else ""
        enriched.append(item)
    return enriched


class ManualMarkPaidReq(BaseModel):
    utr: str
    payer: Optional[str] = "VERIFIED PAYER"


@app.post("/api/admin/orders/{order_ref}/mark-paid")
def admin_mark_paid(order_ref: str, req: ManualMarkPaidReq, _: dict = Depends(auth.require_admin)):
    o = storage.get_order(order_ref)
    if not o:
        raise HTTPException(404, "Order not found")
    utr = req.utr.strip()
    if len(utr) < 6:
        raise HTTPException(400, "Enter a valid UTR / RRN number")
    if storage.is_rrn_used(utr) and o.get("utr") != utr:
        raise HTTPException(409, "This UTR is already linked to another order")
    updated = matcher.finalize_paid_order(order_ref, utr, (req.payer or "VERIFIED PAYER").strip()[:60], "admin_manual")
    return {"success": True, "order": updated}


@app.get("/api/admin/keys")
def admin_merchants(_: dict = Depends(auth.require_admin)):
    users = storage.all_items("users")
    out = []
    for m in storage.get_all_merchants().values():
        item = _public_key(m)
        owner = users.get(m.get("user_id", ""))
        item["owner_name"] = (owner.get("full_name") or owner.get("email", "Admin Key")) if owner else "Admin Key"
        item["owner_email"] = owner.get("email", "") if owner else ""
        out.append(item)
    out.sort(key=lambda x: x.get("created_at") or "", reverse=True)
    return out


class AdminCreateKeyReq(BaseModel):
    website_name: str
    mode: str = "live"
    allowed_domains: list = []
    webhook_url: Optional[str] = ""
    amount_limit: Optional[float] = None


@app.post("/api/admin/keys")
def admin_create_merchant(req: AdminCreateKeyReq, _: dict = Depends(auth.require_admin)):
    mode = "test" if req.mode == "test" else "live"
    rec, secret = _create_key_record(
        user_id="",
        mode=mode,
        website_name=req.website_name,
        allowed_domains=req.allowed_domains,
        webhook_url=req.webhook_url or "",
        amount_limit=req.amount_limit,
    )
    return {"success": True, "key_id": rec["key_id"], "key_secret": secret, "key": _public_key(rec)}


@app.delete("/api/admin/keys/{key_id}")
def admin_delete_merchant(key_id: str, _: dict = Depends(auth.require_admin)):
    storage.remove("merchants", key_id)
    return {"success": True}


@app.get("/api/admin/settings")
def admin_get_settings(_: dict = Depends(auth.require_admin)):
    s = storage.get_settings()
    return {
        "brand_name": settings.BRAND_NAME,
        "public_base_url": settings.PUBLIC_BASE_URL,
        "upi_payee_name": settings.UPI_PAYEE_NAME,
        "upi_ready": bool(settings.UPI_ID),
        "imap_user": settings.EMAIL_USER,
        "imap_ready": bool(settings.EMAIL_USER and settings.EMAIL_PASSWORD),
        "smtp_user": settings.smtp_user,
        "smtp_ready": mailer.is_smtp_configured(),
        "google_oauth_ready": bool(settings.GOOGLE_CLIENT_ID and settings.GOOGLE_CLIENT_SECRET),
        "slice_sender": settings.SLICE_SENDER,
        "poll_interval": settings.POLL_INTERVAL_SECONDS,
        "amount_limit": s.get("amount_limit", settings.DEFAULT_AMOUNT_LIMIT),
        "min_amount": settings.MIN_AMOUNT,
    }


class UpdateSettingsReq(BaseModel):
    amount_limit: Optional[float] = None


@app.post("/api/admin/settings")
def admin_update_settings(req: UpdateSettingsReq, _: dict = Depends(auth.require_admin)):
    fields = {}
    if req.amount_limit is not None and req.amount_limit > 0:
        fields["amount_limit"] = float(req.amount_limit)
    storage.save_settings(**fields)
    return {"success": True, **storage.get_settings()}


@app.post("/api/admin/test-email")
def admin_test_email(req: EmailOverrideReq, _: dict = Depends(auth.require_admin)):
    to_addr = (req.email or settings.smtp_user).strip()
    res = mailer._send_email(
        to_addr,
        f"{settings.BRAND_NAME} Outgoing Mailer Verified ({settings.smtp_user})",
        f"Your {settings.BRAND_NAME} mailer ({settings.smtp_user}) is active.\n\nPowered By #TEAMENTHEM · Developed by Nitish Sharma",
        f"<div style='font-family:sans-serif;padding:24px;border:1px solid #e2e6e3;border-radius:12px;max-width:460px'><h3 style='color:#0c8c52;margin:0 0 8px'>{settings.BRAND_NAME} Mailer Ready</h3><p style='color:#3d4440'>All OTPs, verification links, activity alerts, and customer receipts are sending from <b>{settings.smtp_user}</b>.</p><p style='font-size:12px;color:#68706c'>Powered By #TEAMENTHEM · Developed by Nitish Sharma</p></div>",
    )
    if not res["ok"]:
        raise HTTPException(400, res.get("error", "SMTP test failed"))
    return {"success": True, "sent_to": to_addr}


@app.post("/api/admin/sync-emails")
def worker_once(_: dict = Depends(auth.require_admin)):
    return {"processed": worker.run_once()}


@app.get("/health")
def health():
    return {"ok": True, "gateway": settings.BRAND_NAME}


FRONTEND_DIR = Path(__file__).resolve().parent.parent / "frontend"


@app.get("/sdk/checkout.js")
@app.get("/v1/checkout.js")
def sdk_script():
    sdk_path = FRONTEND_DIR / "assets" / "sdk.js"
    return Response(
        content=sdk_path.read_text(encoding="utf-8"),
        media_type="application/javascript; charset=utf-8",
        headers={"Access-Control-Allow-Origin": "*", "Cache-Control": "no-cache"},
    )


@app.get("/")
def root(request: Request):
    if auth.has_valid_user_cookie(request):
        return RedirectResponse("/dashboard", status_code=302)
    return FileResponse(FRONTEND_DIR / "index.html")


@app.get("/login")
@app.get("/register")
@app.get("/auth")
def auth_page(request: Request):
    if not request.query_params.get("google_handoff") and auth.has_valid_user_cookie(request):
        return RedirectResponse("/dashboard", status_code=302)
    return FileResponse(FRONTEND_DIR / "auth.html")


@app.get("/checkout/{order_ref}")
def checkout_page(order_ref: str):
    return FileResponse(FRONTEND_DIR / "checkout.html")


@app.get("/pay/{link_token}")
def hosted_link_page(link_token: str):
    return FileResponse(FRONTEND_DIR / "checkout.html")


@app.get("/p/{slug}")
def hosted_payment_page(slug: str):
    return FileResponse(FRONTEND_DIR / "payment_page.html")


@app.get("/dashboard")
def dashboard_page():
    return FileResponse(FRONTEND_DIR / "dashboard.html")


@app.get("/admin/access")
@app.get("/admin/access/")
def secret_admin_access_page():
    return FileResponse(FRONTEND_DIR / "admin.html")


@app.get("/docs")
def docs_page(request: Request):
    if auth.has_valid_user_cookie(request):
        return RedirectResponse("/dashboard#docs", status_code=302)
    return FileResponse(FRONTEND_DIR / "docs.html")


@app.get("/assets/{filename}")
def assets(filename: str):
    safe_name = Path(filename).name
    target = FRONTEND_DIR / "assets" / safe_name
    if not target.exists():
        raise HTTPException(404, "Asset not found")
    return FileResponse(target)


if __name__ == "__main__":
    import uvicorn
    uvicorn.run("main:app", host="0.0.0.0", port=8000, reload=False)
