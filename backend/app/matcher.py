import json
import logging
import threading
import time
import urllib.request
from datetime import datetime
from typing import Optional

from app import auth, mailer, notifier, storage
from app.parser import ParsedTransaction

log = logging.getLogger("matcher")


def compute_order_signature(order: dict, utr: str) -> str:
    key = storage.get_merchant(order.get("merchant_id", ""))
    secret = auth.get_signing_secret(key)
    if not secret:
        return ""
    return auth.sign(secret, f"{order['order_ref']}|{utr}")


def _deliver_webhook_receipt_and_alert(order: dict) -> None:
    if order.get("customer_email") and order.get("receipt_email_status") != "SENT":
        try:
            mailer.send_receipt_email(order)
        except Exception as exc:
            log.warning("Receipt email error for %s: %s", order["order_ref"], exc)

    if order.get("user_id"):
        try:
            notifier.notify_user(
                order["user_id"],
                f"Payment Received: ₹{order['unique_amount']} ({order['order_ref']})",
                f"A {order.get('mode', 'live').upper()} payment of ₹{order['unique_amount']} from {order.get('payer') or 'UPI Payer'} was verified on {order.get('website') or 'your channel'}.",
                category="payment",
                meta_rows=[
                    ("Order ID", order["order_ref"]),
                    ("Amount", f"₹{order['unique_amount']}"),
                    ("UTR / RRN", order.get("utr") or "-"),
                    ("Payer Name", order.get("payer") or "-"),
                    ("Channel / Domain", f"{order.get('website') or '-'} ({order.get('source_domain') or 'direct'})"),
                    ("Mode", (order.get("mode") or "live").upper()),
                ],
                send_email=(order.get("mode", "live") == "live"),
            )
        except Exception as exc:
            log.warning("Merchant payment alert error: %s", exc)

    key = storage.get_merchant(order.get("merchant_id", ""))
    url = order.get("webhook_url") or (key.get("webhook_url", "") if key else "")
    if not url:
        return

    payload_dict = {
        "event": "payment.captured",
        "order_ref": order["order_ref"],
        "mode": order.get("mode", "live"),
        "amount": order["unique_amount"],
        "base_amount": order.get("base_amount", order["unique_amount"]),
        "currency": "INR",
        "status": "PAID",
        "utr": order.get("utr"),
        "payer": order.get("payer"),
        "website": order.get("website", ""),
        "source_domain": order.get("source_domain", ""),
        "customer_email": order.get("customer_email", ""),
        "customer_phone": order.get("customer_phone", ""),
        "receipt": order.get("receipt", ""),
        "signature": order.get("signature", ""),
        "paid_at": order.get("paid_at"),
    }
    body = json.dumps(payload_dict, separators=(",", ":")).encode("utf-8")
    secret = auth.get_signing_secret(key)
    headers = {
        "Content-Type": "application/json",
        "User-Agent": "SecureSankalp-Webhook/1.0",
        "X-SecureSankalp-Event": "payment.captured",
    }
    if secret:
        headers["X-SecureSankalp-Signature"] = auth.sign(secret, body.decode("utf-8"))

    last_err = ""
    for attempt in range(3):
        try:
            req = urllib.request.Request(url, data=body, headers=headers, method="POST")
            with urllib.request.urlopen(req, timeout=8) as resp:
                code = getattr(resp, "status", 200)
            storage.update_order(order["order_ref"], webhook_status=f"DELIVERED ({code})")
            return
        except Exception as exc:
            last_err = str(exc)
            log.warning("Webhook %s attempt %d failed: %s", url, attempt + 1, exc)
            time.sleep(1.2 * (attempt + 1))
    storage.update_order(order["order_ref"], webhook_status=f"FAILED: {last_err[:100]}")


def finalize_paid_order(
    order_ref: str,
    utr: str,
    payer: str,
    verification_source: str = "email_auto",
    settled_amount: Optional[str] = None,
) -> Optional[dict]:
    current = storage.get_order(order_ref)
    if not current:
        return None
    if current.get("status") == "PAID":
        return current
    sig = compute_order_signature(current, utr)
    fields = {
        "status": "PAID",
        "utr": utr,
        "payer": payer,
        "signature": sig,
        "verification_source": verification_source,
        "paid_at": datetime.utcnow().isoformat(),
    }
    if settled_amount:
        fields["unique_amount"] = settled_amount
    updated = storage.update_order(order_ref, **fields)
    if updated:
        storage.put("bank_txns", utr, {
            **(storage.get("bank_txns", utr) or {}),
            "rrn": utr,
            "matched_order": order_ref,
            "matched_at": storage.now(),
        })
        threading.Thread(target=_deliver_webhook_receipt_and_alert, args=(dict(updated),), daemon=True).start()
    return updated


def _amount_matches_order(order: dict, txn_amount: float) -> bool:
    u_amt = float(order.get("unique_amount") or 0)
    b_amt = float(order.get("base_amount") or u_amt)
    return abs(u_amt - txn_amount) < 0.01 or abs(b_amt - txn_amount) < 0.01


def verify_order_by_utr(order: dict, utr: str) -> dict:
    clean_utr = "".join(c for c in (utr or "") if c.isalnum()).strip()
    if len(clean_utr) < 8:
        return {"matched": False, "reason": "Enter a valid 12-digit UTR / RRN number"}

    if order.get("status") == "PAID":
        if order.get("utr") == clean_utr:
            return {"matched": True, "order": order}
        return {"matched": False, "reason": "Order is already paid with a different UTR"}

    if storage.is_rrn_used(clean_utr):
        return {"matched": False, "reason": "This UTR number has already been used for another order"}

    if order.get("mode") == "test":
        updated = finalize_paid_order(
            order["order_ref"],
            clean_utr,
            order.get("customer_name") or "TEST UTR USER",
            "utr_test_match",
        )
        return {"matched": True, "order": updated}

    storage.update_order(order["order_ref"], submitted_utr=clean_utr)

    bank_txn = storage.get("bank_txns", clean_utr)
    if bank_txn and not bank_txn.get("matched_order"):
        t_amt = float(bank_txn.get("amount") or 0)
        if _amount_matches_order(order, t_amt):
            updated = finalize_paid_order(
                order["order_ref"],
                clean_utr,
                bank_txn.get("sender_name") or "VERIFIED UPI PAYER",
                "utr_amount_match",
                settled_amount=f"{t_amt:.2f}",
            )
            return {"matched": True, "order": updated}
        return {
            "matched": False,
            "reason": f"UTR found in bank records, but received amount (₹{t_amt:.2f}) does not match order amount (₹{order['unique_amount']}).",
        }

    return {
        "matched": False,
        "pending_bank_email": True,
        "reason": "UTR saved! Waiting for bank credit confirmation email — will auto-verify as soon as the bank alert arrives.",
    }


def apply_transaction(txn: ParsedTransaction, message_id: str) -> dict:
    if storage.is_email_processed(message_id):
        return {"result": "skipped", "reason": "email already processed"}

    if storage.is_rrn_used(txn.rrn):
        storage.mark_email_processed(message_id, f"dup-rrn:{txn.rrn}")
        return {"result": "skipped", "reason": f"RRN {txn.rrn} already used"}

    storage.put("bank_txns", txn.rrn, {
        "rrn": txn.rrn,
        "amount": txn.amount,
        "sender_name": txn.sender_name,
        "txn_date": txn.txn_date,
        "message_id": message_id,
        "matched_order": None,
        "received_at": storage.now(),
    })

    utr_waiting_order = storage.first("orders", lambda o: (
        o.get("status") == "PENDING"
        and o.get("mode", "live") == "live"
        and o.get("domain_verified", True)
        and o.get("submitted_utr") == txn.rrn
        and _amount_matches_order(o, txn.amount)
    ))
    order = utr_waiting_order or storage.find_pending_by_amount(txn.amount)
    if not order:
        storage.mark_email_processed(message_id, f"stored-unmatched:{txn.rrn}:{txn.amount}")
        return {"result": "stored_for_utr", "reason": f"stored RRN {txn.rrn} Rs.{txn.amount}"}

    finalize_paid_order(
        order["order_ref"],
        txn.rrn,
        txn.sender_name,
        "utr_amount_match" if utr_waiting_order else "email_auto",
        settled_amount=f"{txn.amount:.2f}",
    )
    storage.mark_email_processed(message_id, f"paid:{order['order_ref']}")
    return {
        "result": "paid",
        "order_ref": order["order_ref"],
        "amount": f"{txn.amount:.2f}",
        "utr": txn.rrn,
        "payer": txn.sender_name,
    }
