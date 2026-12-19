import json
import os
import threading
from datetime import datetime
from pathlib import Path
from typing import Callable, Optional

DATA_DIR = Path(__file__).resolve().parent.parent / "data"
DATA_DIR.mkdir(exist_ok=True)

ORDERS_FILE = DATA_DIR / "orders.json"
PROCESSED_FILE = DATA_DIR / "processed.json"
MERCHANTS_FILE = DATA_DIR / "merchants.json"
SETTINGS_FILE = DATA_DIR / "settings.json"

_lock = threading.RLock()


def _path(name: str) -> Path:
    return DATA_DIR / f"{name}.json"


def _read(path: Path) -> dict:
    if not path.exists():
        return {}
    try:
        content = path.read_text(encoding="utf-8").strip()
        return json.loads(content) if content else {}
    except (json.JSONDecodeError, OSError):
        return {}


def _write(path: Path, data: dict) -> None:
    tmp = path.with_suffix(".tmp")
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, ensure_ascii=False, default=str)
    os.replace(tmp, path)


def now() -> str:
    return datetime.utcnow().isoformat()


def all_items(name: str) -> dict:
    with _lock:
        return _read(_path(name))


def get(name: str, key: str) -> Optional[dict]:
    with _lock:
        return _read(_path(name)).get(key)


def put(name: str, key: str, obj: dict) -> dict:
    with _lock:
        data = _read(_path(name))
        data[key] = obj
        _write(_path(name), data)
        return obj


def patch(name: str, key: str, **fields) -> Optional[dict]:
    with _lock:
        data = _read(_path(name))
        if key not in data:
            return None
        data[key].update(fields)
        data[key]["updated_at"] = now()
        _write(_path(name), data)
        return data[key]


def remove(name: str, key: str) -> bool:
    with _lock:
        data = _read(_path(name))
        if key not in data:
            return False
        del data[key]
        _write(_path(name), data)
        return True


def find(name: str, pred: Callable[[dict], bool]) -> list:
    with _lock:
        return [v for v in _read(_path(name)).values() if pred(v)]


def first(name: str, pred: Callable[[dict], bool]) -> Optional[dict]:
    with _lock:
        for v in _read(_path(name)).values():
            if pred(v):
                return v
        return None


def get_all_orders() -> dict:
    return all_items("orders")


def get_order(order_ref: str) -> Optional[dict]:
    return get("orders", order_ref)


def save_order(order: dict) -> None:
    put("orders", order["order_ref"], order)


def update_order(order_ref: str, **fields) -> Optional[dict]:
    return patch("orders", order_ref, **fields)


def _is_detectable(o: dict) -> bool:
    return o.get("mode", "live") == "live" and o.get("domain_verified", True) and not o.get("exact_amount_only")


def find_pending_by_amount(unique_amount: float) -> Optional[dict]:
    return first("orders", lambda o: (
        o.get("status") == "PENDING"
        and not o.get("utr")
        and _is_detectable(o)
        and abs(float(o["unique_amount"]) - float(unique_amount)) < 0.005
    ))


def is_amount_in_use(unique_amount: float) -> bool:
    return first("orders", lambda o: (
        o.get("status") == "PENDING"
        and o.get("mode", "live") == "live"
        and abs(float(o["unique_amount"]) - float(unique_amount)) < 0.005
    )) is not None


def is_email_processed(message_id: str) -> bool:
    return get("processed", message_id) is not None


def mark_email_processed(message_id: str, note: str = "") -> None:
    put("processed", message_id, {"note": note, "at": now()})


def is_rrn_used(rrn: str) -> bool:
    return first("orders", lambda o: o.get("utr") == rrn) is not None


def get_all_merchants() -> dict:
    return all_items("merchants")


def get_merchant(key_id: str) -> Optional[dict]:
    return get("merchants", key_id)


def save_merchant(merchant: dict) -> None:
    put("merchants", merchant["key_id"], merchant)


def update_merchant(key_id: str, **fields) -> Optional[dict]:
    return patch("merchants", key_id, **fields)


def get_settings() -> dict:
    return all_items("settings")


def save_settings(**fields) -> dict:
    with _lock:
        data = _read(SETTINGS_FILE)
        data.update(fields)
        _write(SETTINGS_FILE, data)
        return data
