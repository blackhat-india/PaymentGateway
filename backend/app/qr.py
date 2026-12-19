import base64
from io import BytesIO
from urllib.parse import quote

import qrcode

from app.config import settings


def build_upi_uri(amount: float, order_ref: str, note: str = "", mode: str = "live") -> str:
    tn = note or f"Order {order_ref}"
    safe_tn = "".join(c for c in tn if c.isalnum() or c in " -_")[:48]
    pa = settings.UPI_ID if mode == "live" and settings.UPI_ID else "testmerchant@upi"
    return (
        f"upi://pay"
        f"?pa={quote(pa)}"
        f"&am={amount:.2f}"
        f"&cu=INR"
        f"&tn={quote(safe_tn)}"
    )


def generate_qr_base64(upi_uri: str) -> str:
    qr = qrcode.QRCode(
        version=None,
        error_correction=qrcode.constants.ERROR_CORRECT_M,
        box_size=10,
        border=2,
    )
    qr.add_data(upi_uri)
    qr.make(fit=True)
    img = qr.make_image(fill_color="#121514", back_color="#ffffff")

    buf = BytesIO()
    img.save(buf, format="PNG")
    b64 = base64.b64encode(buf.getvalue()).decode()
    return f"data:image/png;base64,{b64}"
