import html
import logging
import re
import smtplib
from datetime import datetime, timedelta
from email.message import EmailMessage
from email.utils import formataddr
from typing import Optional

from app import storage
from app.config import settings

log = logging.getLogger("mailer")
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


def is_smtp_configured() -> bool:
    return bool(settings.smtp_user and settings.smtp_password)


def ist_string(iso_str: Optional[str] = None) -> str:
    try:
        dt = datetime.fromisoformat((iso_str or "").replace("Z", "")) if iso_str else datetime.utcnow()
    except ValueError:
        dt = datetime.utcnow()
    ist = dt + timedelta(hours=5, minutes=30)
    return ist.strftime("%d %b %Y, %I:%M %p IST")


def _send_email(to_email: str, subject: str, plain_body: str, html_body: str) -> dict:
    to_addr = (to_email or "").strip()
    if not EMAIL_RE.match(to_addr):
        return {"ok": False, "error": "Invalid recipient email"}
    if not is_smtp_configured():
        log.warning("SMTP_PASSWORD not configured for %s — email '%s' to %s logged locally", settings.smtp_user, subject, to_addr)
        return {"ok": False, "error": f"SMTP_PASSWORD not configured for {settings.smtp_user} in backend/.env"}

    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = formataddr((settings.MAIL_FROM_NAME, settings.smtp_user))
    msg["To"] = to_addr
    msg["Reply-To"] = settings.SUPPORT_EMAIL or settings.smtp_user
    msg.set_content(plain_body)
    msg.add_alternative(html_body, subtype="html")

    try:
        if int(settings.SMTP_PORT) == 465:
            with smtplib.SMTP_SSL(settings.SMTP_HOST, int(settings.SMTP_PORT), timeout=15) as server:
                server.login(settings.smtp_user, settings.smtp_password)
                server.send_message(msg)
        else:
            with smtplib.SMTP(settings.SMTP_HOST, int(settings.SMTP_PORT), timeout=15) as server:
                server.ehlo()
                server.starttls()
                server.login(settings.smtp_user, settings.smtp_password)
                server.send_message(msg)
        return {"ok": True}
    except Exception as exc:
        log.warning("Email send failed from %s to %s: %s", settings.smtp_user, to_addr, exc)
        return {"ok": False, "error": str(exc)}


def send_otp_email(to_email: str, name: str, otp_code: str, purpose: str, ctx: dict) -> dict:
    when = ist_string()
    ip = ctx.get("ip", "Unknown")
    loc = ctx.get("location", "India")
    dev = ctx.get("device", "Browser")
    label = "Create Your Merchant Account" if purpose == "register" else "Sign-In Security Verification"
    subject = f"{otp_code} — Your {settings.BRAND_NAME} Verification Code"

    if not is_smtp_configured():
        log.warning("DEV OTP PREVIEW [%s] for %s: %s", purpose.upper(), to_email, otp_code)

    digit_cells = "".join(
        f'<td style="padding:0 4px;"><div style="width:42px;height:50px;line-height:50px;text-align:center;background:#ffffff;border:2px solid #0c8c52;border-radius:10px;font-family:Consolas,monospace;font-size:25px;font-weight:800;color:#121514;">{html.escape(ch)}</div></td>'
        for ch in otp_code
    )

    plain = (
        f"Hello {name or 'Merchant'},\n\n"
        f"Your {settings.BRAND_NAME} verification code for {label} is: {otp_code}\n"
        f"Valid for 10 minutes. Do not share this code with anyone.\n\n"
        f"Device Details:\n"
        f"- IP Address: {ip}\n"
        f"- Location: {loc}\n"
        f"- Device: {dev}\n"
        f"- Time: {when}\n\n"
        f"Sent from {settings.smtp_user}\n"
        f"Powered By #TEAMENTHEM · Developed by Nitish Sharma\n"
    )

    html_body = f"""<!DOCTYPE html>
<html>
<body style="margin:0;padding:28px 12px;background:#f3f5f3;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Arial,sans-serif;color:#121514;">
  <table role="presentation" width="100%" cellspacing="0" cellpadding="0" style="max-width:540px;margin:0 auto;background:#ffffff;border:1px solid #dfe4e0;border-radius:18px;overflow:hidden;">
    <tr>
      <td style="padding:22px 28px;background:#121514;color:#ffffff;">
        <table role="presentation" width="100%" cellspacing="0" cellpadding="0">
          <tr>
            <td>
              <div style="font-size:20px;font-weight:800;letter-spacing:-0.3px;">{html.escape(settings.BRAND_NAME)} <span style="color:#19c37d;">Security</span></div>
              <div style="font-size:12px;color:#99a8a0;margin-top:3px;">{html.escape(label)}</div>
            </td>
            <td style="text-align:right;vertical-align:middle;">
              <span style="display:inline-block;padding:5px 11px;border-radius:99px;background:#0c8c52;color:#ffffff;font-size:10.5px;font-weight:700;letter-spacing:0.6px;text-transform:uppercase;">OTP 2FA</span>
            </td>
          </tr>
        </table>
      </td>
    </tr>
    <tr>
      <td style="padding:28px;">
        <p style="margin:0 0 10px;font-size:15px;color:#121514;">Hello <strong>{html.escape(name or 'Merchant')}</strong>,</p>
        <p style="margin:0 0 22px;font-size:14px;color:#4a534f;line-height:1.6;">Enter this one-time security code to continue. It expires in <strong>10 minutes</strong> and can only be used once.</p>

        <div style="padding:22px 16px;border-radius:16px;background:#eef8f2;border:1.5px solid #bfe3cd;text-align:center;margin-bottom:22px;">
          <div style="font-size:11px;font-weight:800;letter-spacing:1.2px;color:#087040;text-transform:uppercase;margin-bottom:14px;">Verification Code</div>
          <table role="presentation" cellspacing="0" cellpadding="0" style="margin:0 auto 14px;">
            <tr>{digit_cells}</tr>
          </table>
          <div style="display:inline-block;padding:8px 18px;border-radius:10px;background:#121514;color:#ffffff;font-family:Consolas,monospace;font-size:16px;font-weight:800;letter-spacing:3px;user-select:all;-webkit-user-select:all;">{html.escape(otp_code)}</div>
          <div style="font-size:11.5px;color:#087040;margin-top:8px;font-weight:600;">Double-tap or click the dark code pill above to select &amp; copy</div>
        </div>

        <table role="presentation" width="100%" cellspacing="0" cellpadding="0" style="font-size:12.5px;background:#f7f8f7;border:1px solid #e4e8e5;border-radius:12px;padding:12px 16px;">
          <tr><td colspan="2" style="padding:0 0 8px;font-size:11px;font-weight:800;letter-spacing:0.8px;text-transform:uppercase;color:#68706c;">Request Metadata</td></tr>
          <tr><td style="padding:5px 0;color:#68706c;border-top:1px solid #ebeeec;">Device IP</td><td style="padding:5px 0;text-align:right;font-family:Consolas,monospace;font-weight:700;color:#121514;border-top:1px solid #ebeeec;">{html.escape(ip)}</td></tr>
          <tr><td style="padding:5px 0;color:#68706c;border-top:1px solid #ebeeec;">Location</td><td style="padding:5px 0;text-align:right;font-weight:600;color:#121514;border-top:1px solid #ebeeec;">{html.escape(loc)}</td></tr>
          <tr><td style="padding:5px 0;color:#68706c;border-top:1px solid #ebeeec;">Device</td><td style="padding:5px 0;text-align:right;font-weight:600;color:#121514;border-top:1px solid #ebeeec;">{html.escape(dev)}</td></tr>
          <tr><td style="padding:5px 0;color:#68706c;border-top:1px solid #ebeeec;">Timestamp</td><td style="padding:5px 0;text-align:right;font-weight:600;color:#121514;border-top:1px solid #ebeeec;">{html.escape(when)}</td></tr>
        </table>

        <p style="margin:18px 0 0;font-size:12px;color:#68706c;line-height:1.5;">Did not request this code? Ignore this email — your account stays protected and no changes were made.</p>
      </td>
    </tr>
    <tr>
      <td style="padding:15px 28px;background:#f8f9f8;border-top:1px solid #e2e6e3;font-size:11.5px;color:#68706c;text-align:center;">
        Official Security Mailer ({html.escape(settings.smtp_user)}) · Powered By <strong>#TEAMENTHEM</strong> · Developed by <strong>Nitish Sharma</strong>
      </td>
    </tr>
  </table>
</body>
</html>"""
    return _send_email(to_email, subject, plain, html_body)


def send_verification_link_email(to_email: str, name: str, verify_url: str) -> dict:
    subject = f"Verify your email address — {settings.BRAND_NAME}"
    if not is_smtp_configured():
        log.warning("DEV EMAIL VERIFY LINK for %s: %s", to_email, verify_url)

    plain = (
        f"Hello {name or 'Merchant'},\n\n"
        f"Welcome to {settings.BRAND_NAME}! Please click the link below to verify your email address:\n\n"
        f"{verify_url}\n\n"
        f"This link is valid for 24 hours.\n"
        f"Sent from {settings.smtp_user}\n"
        f"Powered By #TEAMENTHEM · Developed by Nitish Sharma\n"
    )

    html_body = f"""<!DOCTYPE html>
<html>
<body style="margin:0;padding:28px 14px;background:#f5f6f5;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Arial,sans-serif;color:#121514;">
  <table role="presentation" width="100%" cellspacing="0" cellpadding="0" style="max-width:520px;margin:0 auto;background:#ffffff;border:1px solid #e2e6e3;border-radius:16px;overflow:hidden;">
    <tr>
      <td style="padding:20px 26px;background:#121514;color:#ffffff;">
        <div style="font-size:18px;font-weight:800;">{html.escape(settings.BRAND_NAME)} <span style="color:#0c8c52;">Verification</span></div>
      </td>
    </tr>
    <tr>
      <td style="padding:28px 26px;">
        <h2 style="margin:0 0 10px;font-size:20px;color:#121514;">Confirm your email address</h2>
        <p style="margin:0 0 22px;font-size:14.5px;color:#363d3a;line-height:1.6;">Hello <strong>{html.escape(name or 'Merchant')}</strong>, your {html.escape(settings.BRAND_NAME)} account was created with Google Sign-In. Click the button below to confirm your email address and activate full notifications:</p>
        <div style="text-align:center;margin:24px 0;">
          <a href="{html.escape(verify_url)}" style="display:inline-block;padding:13px 28px;background:#0c8c52;color:#ffffff;text-decoration:none;border-radius:11px;font-size:14.5px;font-weight:700;">Verify My Email Address</a>
        </div>
        <p style="margin:0;font-size:12px;color:#68706c;word-break:break-all;">Or open this link: {html.escape(verify_url)}</p>
      </td>
    </tr>
    <tr>
      <td style="padding:14px 26px;background:#f8f9f8;border-top:1px solid #e2e6e3;font-size:11.5px;color:#68706c;text-align:center;">
        Sent from {html.escape(settings.smtp_user)} · Powered By <strong>#TEAMENTHEM</strong> · Nitish Sharma
      </td>
    </tr>
  </table>
</body>
</html>"""
    return _send_email(to_email, subject, plain, html_body)


def send_activity_email(
    to_email: str,
    name: str,
    title: str,
    message: str,
    meta_rows: Optional[list] = None,
    badge_text: str = "SECURITY ALERT",
) -> dict:
    rows = list(meta_rows or [])
    rows.append(("Timestamp", ist_string()))
    subject = f"{settings.BRAND_NAME} Alert: {title}"

    plain_meta = "\n".join(f"- {k}: {v}" for k, v in rows)
    plain = (
        f"Hello {name or 'Merchant'},\n\n"
        f"{title}\n{message}\n\n"
        f"{plain_meta}\n\n"
        f"Dashboard: {settings.PUBLIC_BASE_URL.rstrip('/')}/dashboard\n"
        f"Powered By #TEAMENTHEM · Developed by Nitish Sharma\n"
    )

    rows_html = "".join(
        f'<tr><td style="padding:8px 0;color:#68706c;border-bottom:1px solid #eff2ef;">{html.escape(str(k))}</td>'
        f'<td style="padding:8px 0;text-align:right;font-weight:600;border-bottom:1px solid #eff2ef;">{html.escape(str(v))}</td></tr>'
        for k, v in rows
    )

    html_body = f"""<!DOCTYPE html>
<html>
<body style="margin:0;padding:26px 14px;background:#f5f6f5;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Arial,sans-serif;color:#121514;">
  <table role="presentation" width="100%" cellspacing="0" cellpadding="0" style="max-width:540px;margin:0 auto;background:#ffffff;border:1px solid #e2e6e3;border-radius:16px;overflow:hidden;">
    <tr>
      <td style="padding:20px 26px;background:#121514;color:#ffffff;display:flex;justify-content:space-between;align-items:center;">
        <span style="font-size:17px;font-weight:800;">{html.escape(settings.BRAND_NAME)}</span>
        <span style="display:inline-block;margin-left:12px;padding:3px 10px;border-radius:99px;background:#0c8c52;color:#ffffff;font-size:10.5px;font-weight:700;">{html.escape(badge_text)}</span>
      </td>
    </tr>
    <tr>
      <td style="padding:24px 26px;">
        <h2 style="margin:0 0 8px;font-size:19px;color:#121514;">{html.escape(title)}</h2>
        <p style="margin:0 0 18px;font-size:14px;color:#363d3a;line-height:1.6;">{html.escape(message)}</p>
        <table role="presentation" width="100%" cellspacing="0" cellpadding="0" style="font-size:13px;border-collapse:collapse;">
          {rows_html}
        </table>
      </td>
    </tr>
    <tr>
      <td style="padding:14px 26px;background:#f8f9f8;border-top:1px solid #e2e6e3;font-size:11.5px;color:#68706c;text-align:center;">
        Sent by {html.escape(settings.smtp_user)} · Powered By <strong>#TEAMENTHEM</strong> · Developed by <strong>Nitish Sharma</strong>
      </td>
    </tr>
  </table>
</body>
</html>"""
    return _send_email(to_email, subject, plain, html_body)


def send_receipt_email(order: dict, override_email: Optional[str] = None) -> dict:
    recipient = (override_email or order.get("customer_email") or "").strip()
    if not recipient:
        return {"ok": False, "error": "No customer email on order"}

    order_ref = order["order_ref"]
    amount = f"{float(order.get('unique_amount') or order.get('base_amount') or 0):,.2f}"
    merchant = html.escape(order.get("website") or settings.UPI_PAYEE_NAME or settings.BRAND_NAME)
    payer = html.escape(order.get("payer") or order.get("customer_name") or "Customer")
    utr = html.escape(order.get("utr") or "—")
    note = html.escape(order.get("note") or "Online Payment")
    mode_tag = " (TEST MODE)" if order.get("mode") == "test" else ""
    paid_time = ist_string(order.get("paid_at"))
    page_slug = order.get("payment_page_slug")
    receipt_url = (
        f"{settings.PUBLIC_BASE_URL.rstrip('/')}/p/{page_slug}?order={order_ref}"
        if page_slug
        else f"{settings.PUBLIC_BASE_URL.rstrip('/')}/checkout/{order_ref}"
    )

    subject = f"Payment Receipt ₹{amount} — {order.get('website') or settings.BRAND_NAME} ({order_ref}){mode_tag}"

    plain = (
        f"{settings.BRAND_NAME} Official Payment Receipt{mode_tag}\n\n"
        f"Amount Paid: Rs. {amount}\n"
        f"Status: PAID\n"
        f"Paid To: {order.get('website') or settings.BRAND_NAME}\n"
        f"Payer Name: {order.get('payer') or 'Customer'}\n"
        f"UTR / RRN: {order.get('utr') or '-'}\n"
        f"Order ID: {order_ref}\n"
        f"Description: {order.get('note') or 'Online Payment'}\n"
        f"Date & Time: {paid_time}\n"
        f"View Receipt: {receipt_url}\n\n"
        f"Sent from {settings.smtp_user}\n"
        f"Powered By #TEAMENTHEM · Developed by Nitish Sharma\n"
    )

    html_body = f"""<!DOCTYPE html>
<html>
<body style="margin:0;padding:28px 14px;background:#f5f6f5;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Arial,sans-serif;color:#121514;">
  <table role="presentation" width="100%" cellspacing="0" cellpadding="0" style="max-width:540px;margin:0 auto;background:#ffffff;border:1px solid #e2e6e3;border-radius:16px;overflow:hidden;">
    <tr>
      <td style="padding:26px 28px;background:#0c8c52;color:#ffffff;text-align:center;">
        <div style="font-size:13px;font-weight:700;letter-spacing:1.2px;text-transform:uppercase;opacity:0.92;">{html.escape(settings.BRAND_NAME)} · Official Fee Receipt{html.escape(mode_tag)}</div>
        <div style="font-size:38px;font-weight:800;margin:10px 0 4px;">₹{amount}</div>
        <div style="font-size:13px;opacity:0.92;">Payment Confirmed · {paid_time}</div>
      </td>
    </tr>
    <tr>
      <td style="padding:24px 28px;">
        <table role="presentation" width="100%" cellspacing="0" cellpadding="0" style="font-size:14px;border-collapse:collapse;">
          <tr><td style="padding:10px 0;color:#68706c;border-bottom:1px solid #eff1ef;">Paid To</td><td style="padding:10px 0;text-align:right;font-weight:600;border-bottom:1px solid #eff1ef;">{merchant}</td></tr>
          <tr><td style="padding:10px 0;color:#68706c;border-bottom:1px solid #eff1ef;">Payer Name</td><td style="padding:10px 0;text-align:right;font-weight:600;border-bottom:1px solid #eff1ef;">{payer}</td></tr>
          <tr><td style="padding:10px 0;color:#68706c;border-bottom:1px solid #eff1ef;">UTR / RRN Number</td><td style="padding:10px 0;text-align:right;font-weight:700;font-family:Consolas,monospace;border-bottom:1px solid #eff1ef;">{utr}</td></tr>
          <tr><td style="padding:10px 0;color:#68706c;border-bottom:1px solid #eff1ef;">Order ID</td><td style="padding:10px 0;text-align:right;font-family:Consolas,monospace;font-weight:600;border-bottom:1px solid #eff1ef;">{html.escape(order_ref)}</td></tr>
          <tr><td style="padding:10px 0;color:#68706c;border-bottom:1px solid #eff1ef;">Payment Method</td><td style="padding:10px 0;text-align:right;font-weight:600;border-bottom:1px solid #eff1ef;">UPI</td></tr>
          <tr><td style="padding:10px 0;color:#68706c;border-bottom:1px solid #eff1ef;">Description</td><td style="padding:10px 0;text-align:right;font-weight:600;border-bottom:1px solid #eff1ef;">{note}</td></tr>
          <tr><td style="padding:12px 0;color:#68706c;">Status</td><td style="padding:12px 0;text-align:right;"><span style="display:inline-block;padding:4px 11px;border-radius:99px;background:#e8f6ee;color:#097343;font-size:12px;font-weight:700;">PAID</span></td></tr>
        </table>
        <div style="text-align:center;margin-top:24px;">
          <a href="{html.escape(receipt_url)}" style="display:inline-block;padding:12px 24px;background:#121514;color:#ffffff;text-decoration:none;border-radius:10px;font-size:14px;font-weight:600;">View &amp; Download Receipt</a>
        </div>
      </td>
    </tr>
    <tr>
      <td style="padding:16px 28px;background:#f8f9f8;border-top:1px solid #e2e6e3;text-align:center;font-size:12px;color:#68706c;">
        Secured by <strong>{html.escape(settings.BRAND_NAME)}</strong> · Powered By <strong>#TEAMENTHEM</strong> · Developed by <strong>Nitish Sharma</strong>
      </td>
    </tr>
  </table>
</body>
</html>"""

    res = _send_email(recipient, subject, plain, html_body)
    count = int(order.get("receipt_email_count") or 0) + (1 if res["ok"] else 0)
    storage.update_order(
        order_ref,
        customer_email=recipient,
        receipt_emailed_to=recipient if res["ok"] else order.get("receipt_emailed_to"),
        receipt_emailed_at=storage.now() if res["ok"] else order.get("receipt_emailed_at"),
        receipt_email_status="SENT" if res["ok"] else f"FAILED: {res.get('error', '')[:120]}",
        receipt_email_count=count,
    )
    return res
