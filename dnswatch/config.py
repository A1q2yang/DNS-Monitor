"""Environment-only operational configuration; target rules live in SQLite."""

from dataclasses import dataclass
from pathlib import Path
import os


@dataclass(frozen=True)
class Settings:
    db_path: Path = Path("data/dnswatch.db")
    token: str = ""
    allowed_hosts: tuple[str, ...] = ("localhost", "127.0.0.1", "[::1]")
    timeout: float = 5.0
    concurrency: int = 8
    learning_days: int = 30
    confirmation_count: int = 2
    baseline_days: int = 90
    max_response_bytes: int = 262144

    @classmethod
    def from_env(cls) -> "Settings":
        hosts = os.getenv("DNSWATCH_ALLOWED_HOSTS", "localhost,127.0.0.1,[::1]")
        return cls(
            db_path=Path(os.getenv("DNSWATCH_DB", "data/dnswatch.db")).expanduser().resolve(),
            token=os.getenv("DNSWATCH_TOKEN", ""),
            allowed_hosts=tuple(h.strip() for h in hosts.split(",") if h.strip()),
            timeout=max(1.0, min(float(os.getenv("DNSWATCH_TIMEOUT", "5")), 30.0)),
            concurrency=max(1, min(int(os.getenv("DNSWATCH_CONCURRENCY", "8")), 32)),
        )
