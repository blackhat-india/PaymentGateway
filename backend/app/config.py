from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict

BASE_DIR = Path(__file__).resolve().parent.parent


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=str(BASE_DIR / ".env"), extra="ignore")

    BRAND_NAME: str = "SecureSankalp"
    PUBLIC_BASE_URL: str = "https://securesankalp.onrender.com"

    EMAIL_HOST: str = "imap.gmail.com"
    EMAIL_PORT: int = 993
    EMAIL_USER: str = "cybernetinstitutehelpline@gmail.com"
    EMAIL_PASSWORD: str = "velr rceh hpsg gexm"
    SLICE_SENDER: str = "noreply@slice.bank.in"
    POLL_INTERVAL_SECONDS: int = 20

    SMTP_HOST: str = "smtp.gmail.com"
    SMTP_PORT: int = 465
    SMTP_USER: str = "securesankalpbharat@gmail.com"
    SMTP_PASSWORD: str = "eizw bruz clwm qemw"
    MAIL_FROM_NAME: str = "SecureSankalp Payments"
    SUPPORT_EMAIL: str = "securesankalpbharat@gmail.com"

    GOOGLE_CLIENT_ID: str = "767548847816-hv0ie42ti471ih73sm35nbofq9oervgq.apps.googleusercontent.com"
    GOOGLE_CLIENT_SECRET: str = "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"
    GOOGLE_REDIRECT_URI: str = "https://securesankalp.onrender.com/api/auth/google/callback"

    UPI_ID: str = "enthempowered@slc"
    UPI_PAYEE_NAME: str = "Payment"
    DEFAULT_AMOUNT_LIMIT: float = 10000
    MIN_AMOUNT: float = 1
    ORDER_EXPIRY_MINUTES: int = 10

    ADMIN_EMAIL: str = "securesankalpbharat@gmail.com"
    ADMIN_PASSWORD: str = "Administrator#Gateway"
    KYC_SECRET_KEY: str = ""

    @property
    def smtp_user(self) -> str:
        return (self.SMTP_USER or "securesankalpbharat@gmail.com").strip()

    @property
    def smtp_password(self) -> str:
        return (self.SMTP_PASSWORD or "").strip()

    @property
    def google_redirect_uri(self) -> str:
        if self.GOOGLE_REDIRECT_URI.strip():
            return self.GOOGLE_REDIRECT_URI.strip()
        return f"{self.PUBLIC_BASE_URL.rstrip('/')}/api/auth/google/callback"


settings = Settings()
