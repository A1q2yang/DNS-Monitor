import sys

sys.path.insert(0, r"C:\DNSMonitor")

import uvicorn

from dnswatch.config import Settings
from dnswatch.web import create_app


if __name__ == "__main__":
    uvicorn.run(
        create_app(Settings.from_env()),
        host="0.0.0.0",
        port=8765,
        ssl_certfile=r"C:\DNSMonitor\certs\server.crt",
        ssl_keyfile=r"C:\DNSMonitor\certs\server.key",
        proxy_headers=False,
        log_level="info",
    )
