import logging
import threading
import time

from app import auth
from app.config import settings
from app.email_reader import fetch_slice_emails, mark_as_read
from app.matcher import apply_transaction
from app.parser import parse_slice_email

log = logging.getLogger("worker")
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)

_run_lock = threading.Lock()
_last_poll_ts = 0.0
_last_purge_ts = 0.0


def run_once() -> int:
    global _last_poll_ts, _last_purge_ts
    if time.time() - _last_purge_ts > 3600:
        _last_purge_ts = time.time()
        try:
            purged = auth.purge_expired_deleted_accounts()
            if purged:
                log.info("Auto-purged %d expired 30-day deleted account(s)", purged)
        except Exception as exc:
            log.warning("Vault purge check failed: %s", exc)

    if not settings.EMAIL_USER or not settings.EMAIL_PASSWORD:
        return 0
    if not _run_lock.acquire(blocking=False):
        return 0
    try:
        _last_poll_ts = time.time()
        emails = fetch_slice_emails(limit=50)
        if not emails:
            return 0
        processed_uids = []
        for em in emails:
            mid = em.get("message_id") or f"uid-{em['uid']}"
            txn = parse_slice_email(em["body"], em.get("subject", ""))
            if not txn:
                continue
            result = apply_transaction(txn, mid)
            log.info("uid=%s RRN=%s amount=Rs.%s -> %s", em["uid"], txn.rrn, txn.amount, result)
            processed_uids.append(em["uid"])
        mark_as_read(processed_uids)
        return len(processed_uids)
    finally:
        _run_lock.release()


def trigger_if_due(min_gap: float = 7.0) -> None:
    if time.time() - _last_poll_ts < min_gap:
        return
    threading.Thread(target=_safe_run, daemon=True).start()


def _safe_run() -> None:
    try:
        run_once()
    except Exception as exc:
        log.warning("On-demand worker poll error: %s", exc)


def start_worker() -> None:
    log.info("Worker started, interval=%ss", settings.POLL_INTERVAL_SECONDS)
    while True:
        try:
            run_once()
        except Exception as exc:
            log.exception("Worker iteration failed: %s", exc)
        time.sleep(settings.POLL_INTERVAL_SECONDS)
