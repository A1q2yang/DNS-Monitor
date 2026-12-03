"""Environment-only operational configuration; target rules live in SQLite."""

from dataclasses import dataclass
from pathlib import Path
import os

from .incidents import DEFAULT_CONFIRMATIONS


@dataclass(frozen=True)
class Settings:
    db_path: Path = Path("data/dnswatch.db")
    token: str = ""
    allowed_hosts: tuple[str, ...] = ("localhost", "127.0.0.1", "[::1]")
    timeout: float = 5.0
    concurrency: int = 8
    learning_days: int = 30
    confirmation_count: int = DEFAULT_CONFIRMATIONS
    baseline_days: int = 90
    max_response_bytes: int = 262144
    admin_username: str = "admin"
    admin_password: str = ""
    session_hours: int = 12
    cookie_secure: bool = False
    public_url: str = "http://127.0.0.1:8765"
    smtp_password: str = ""
    range_max_age_hours: int = 24
    trusted_proxies: tuple[str, ...] = ()
    retention_days: int = 90

    @classmethod
    def from_env(cls) -> "Settings":
        hosts = os.getenv("DNSWATCH_ALLOWED_HOSTS", "localhost,127.0.0.1,[::1]")
        proxies = os.getenv("DNSWATCH_TRUSTED_PROXIES", "")
        return cls(
            db_path=Path(os.getenv("DNSWATCH_DB", "data/dnswatch.db")).expanduser().resolve(),
            token=os.getenv("DNSWATCH_TOKEN", ""),
            allowed_hosts=tuple(h.strip() for h in hosts.split(",") if h.strip()),
            timeout=max(1.0, min(float(os.getenv("DNSWATCH_TIMEOUT", "5")), 30.0)),
            concurrency=max(1, min(int(os.getenv("DNSWATCH_CONCURRENCY", "8")), 32)),
            admin_username=(os.getenv("DNSWATCH_ADMIN_USER", "admin").strip() or "admin"),
            admin_password=os.getenv("DNSWATCH_ADMIN_PASSWORD", ""),
            session_hours=max(1, min(int(os.getenv("DNSWATCH_SESSION_HOURS", "12")), 168)),
            cookie_secure=os.getenv("DNSWATCH_COOKIE_SECURE", "0").strip().lower() in {"1", "true", "yes"},
            public_url=os.getenv("DNSWATCH_PUBLIC_URL", "http://127.0.0.1:8765").strip() or "http://127.0.0.1:8765",
            smtp_password=os.getenv("DNSWATCH_SMTP_PASSWORD", ""),
            range_max_age_hours=max(1, min(int(os.getenv("DNSWATCH_RANGE_MAX_AGE_HOURS", "24")), 168)),
            trusted_proxies=tuple(p.strip() for p in proxies.split(",") if p.strip()),
            retention_days=max(0, min(int(os.getenv("DNSWATCH_RETENTION_DAYS", "90")), 3650)),
        )
