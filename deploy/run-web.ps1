$ErrorActionPreference = 'Stop'
New-Item -ItemType Directory -Force 'C:\DNSMonitor\logs' | Out-Null
$env:DNSWATCH_DB = 'C:\DNSMonitor\data\dnswatch.db'
$env:DNSWATCH_COOKIE_SECURE = '1'
if (-not $env:DNSWATCH_PUBLIC_URL) { $env:DNSWATCH_PUBLIC_URL = 'https://localhost:8765' }
$env:DNSWATCH_RANGE_MAX_AGE_HOURS = '24'
$p = Start-Process -FilePath 'C:\DNSMonitor\.venv\Scripts\python.exe' `
    -ArgumentList 'C:\DNSMonitor\deploy\serve_tls.py' `
    -WorkingDirectory 'C:\DNSMonitor' `
    -RedirectStandardOutput 'C:\DNSMonitor\logs\web.out.log' `
    -RedirectStandardError 'C:\DNSMonitor\logs\web.err.log' `
    -NoNewWindow -Wait -PassThru
exit $p.ExitCode
