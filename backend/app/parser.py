import re
from dataclasses import dataclass
from typing import Optional

from bs4 import BeautifulSoup


@dataclass
class ParsedTransaction:
    amount: float
    rrn: str
    sender_name: str
    account_last4: str
    txn_date: Optional[str]
    available_balance: Optional[float]
    raw_text: str


RE_AMOUNT   = re.compile(r"Received\s+₹\s?([\d,]+\.?\d*)", re.IGNORECASE)
RE_ACCOUNT  = re.compile(r"account\s+(xx\d+)", re.IGNORECASE)
RE_RRN      = re.compile(r"\bRRN\s*[:\s]\s*(\d{6,20})", re.IGNORECASE)
RE_TXN_DATE = re.compile(r"Transaction\s+date\s*[:\s]\s*([0-9]{2}-[A-Za-z]{3}-[0-9]{2,4})", re.IGNORECASE)
RE_AVL_BAL  = re.compile(r"Avl\.\s*Bal\.\s*₹\s?([\d,]+\.?\d*)", re.IGNORECASE)
RE_FROM     = re.compile(r"\n\s*From\s+([A-Za-z][A-Za-z .]{1,60})", re.IGNORECASE)


def _clean(html: str) -> str:
    soup = BeautifulSoup(html, "html.parser")
    text = soup.get_text(separator="\n")
    text = re.sub(r"[ \t]+", " ", text)
    text = re.sub(r"\n\s*\n+", "\n", text)
    return text.strip()


def parse_slice_email(body: str, subject: str = "") -> Optional[ParsedTransaction]:
    text = _clean(body)
    combined = f"{subject}\n{text}"

    if not re.search(r"\bReceived\b", combined, re.IGNORECASE):
        return None

    amount_m = RE_AMOUNT.search(combined)
    rrn_m    = RE_RRN.search(combined)
    if not amount_m or not rrn_m:
        return None

    rrn = rrn_m.group(1).strip()
    if len(rrn) < 6:
        return None

    amount = float(amount_m.group(1).replace(",", ""))
    acc_m  = RE_ACCOUNT.search(combined)
    date_m = RE_TXN_DATE.search(combined)
    bal_m  = RE_AVL_BAL.search(combined)
    from_m = RE_FROM.search(text)

    sender = from_m.group(1).strip() if from_m else "UNKNOWN"
    sender = sender.split("\n")[0].strip()
    if len(sender) > 60:
        sender = sender[:60]

    return ParsedTransaction(
        amount=amount,
        rrn=rrn,
        sender_name=sender,
        account_last4=acc_m.group(1) if acc_m else "",
        txn_date=date_m.group(1) if date_m else None,
        available_balance=float(bal_m.group(1).replace(",", "")) if bal_m else None,
        raw_text=text,
    )