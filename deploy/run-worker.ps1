$ErrorActionPreference = 'Stop'
New-Item -ItemType Directory -Force 'C:\DNSMonitor\logs' | Out-Null
$env:DNSWATCH_DB = 'C:\DNSMonitor\data\dnswatch.db'
$env:DNSWATCH_COOKIE_SECURE = '1'
if (-not $env:DNSWATCH_PUBLIC_URL) { $env:DNSWATCH_PUBLIC_URL = 'https://localhost:8765' }
$env:DNSWATCH_RANGE_MAX_AGE_HOURS = '24'
$p = Start-Process -FilePath 'C:\DNSMonitor\.venv\Scripts\python.exe' `
    -ArgumentList '-m','dnswatch','worker' `
    -WorkingDirectory 'C:\DNSMonitor' `
    -RedirectStandardOutput 'C:\DNSMonitor\logs\worker.out.log' `
    -RedirectStandardError 'C:\DNSMonitor\logs\worker.err.log' `
    -NoNewWindow -Wait -PassThru
exit $p.ExitCode
