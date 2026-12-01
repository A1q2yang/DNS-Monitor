$ErrorActionPreference = 'Stop'
$bundle = 'C:\Windows\Temp\dnswatch-deploy'
$dest = 'C:\DNSMonitor'
$pythonExe = 'C:\Program Files\Python312\python.exe'
$venvPython = 'C:\DNSMonitor\.venv\Scripts\python.exe'

# Stop old application processes and tasks (only this deployment's venv).
foreach ($name in @('DNSMonitor-Web', 'DNSMonitor-Worker')) {
    if (Get-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue) {
        Stop-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue
        Unregister-ScheduledTask -TaskName $name -Confirm:$false -ErrorAction SilentlyContinue
    }
}
Get-CimInstance Win32_Process -Filter "Name='python.exe'" -ErrorAction SilentlyContinue |
    Where-Object { $_.ExecutablePath -eq $venvPython } |
    ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }

New-Item -ItemType Directory -Force $dest, "$dest\data", "$dest\certs", "$dest\deploy", "$dest\logs" | Out-Null

# Python 3.12 (offline installer shipped in the bundle).
if (-not (Test-Path $pythonExe)) {
    $installer = "$bundle\python-3.12.8-amd64.exe"
    if (-not (Test-Path $installer)) { throw "Python installer missing: $installer" }
    $proc = Start-Process -FilePath $installer -ArgumentList '/quiet InstallAllUsers=1 PrependPath=1 Include_pip=1 Include_launcher=1' -Wait -PassThru
    if ($proc.ExitCode -notin @(0, 3010)) { throw "Python installer failed: $($proc.ExitCode)" }
    Start-Sleep -Seconds 3
}
if (-not (Test-Path $pythonExe)) { throw "Python not installed at $pythonExe" }

# Application code, database, certificates and scripts.
Expand-Archive -Path "$bundle\app.zip" -DestinationPath $dest -Force
if (-not (Test-Path "$dest\data\dnswatch.db")) {
    Expand-Archive -Path "$bundle\dnswatch.db.zip" -DestinationPath "$dest\data" -Force
}
Copy-Item "$bundle\certs\server.crt", "$bundle\certs\server.key" -Destination "$dest\certs" -Force
Copy-Item "$bundle\scripts\*" -Destination "$dest\deploy" -Force

# Isolated Python environment and offline dependencies.
if (-not (Test-Path $venvPython)) {
    & $pythonExe -m venv "$dest\.venv"
}
Expand-Archive -Path "$bundle\wheels.zip" -DestinationPath "$bundle\wheels" -Force
& $venvPython -m pip install --disable-pip-version-check --no-index --find-links "$bundle\wheels" -r "$dest\requirements.txt"

# Protect the TLS private key.
& icacls "$dest\certs\server.key" /inheritance:r /grant:r '*S-1-5-18:(R)' '*S-1-5-32-544:(R)' | Out-Null

# Inbound HTTPS.
if (-not (Get-NetFirewallRule -DisplayName 'DNS Monitor HTTPS 8765' -ErrorAction SilentlyContinue)) {
    New-NetFirewallRule -DisplayName 'DNS Monitor HTTPS 8765' -Direction Inbound -Protocol TCP -LocalPort 8765 -Action Allow -Profile Domain,Private | Out-Null
}

# Persistent tasks, restarted at boot and on failure, running as SYSTEM.
$powerShell = "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe"
$settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
    -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) -ExecutionTimeLimit (New-TimeSpan -Days 3650) `
    -MultipleInstances IgnoreNew
$principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
$webAction = New-ScheduledTaskAction -Execute $powerShell -WorkingDirectory $dest `
    -Argument '-NoProfile -ExecutionPolicy Bypass -File "C:\DNSMonitor\deploy\run-web.ps1"'
$workerAction = New-ScheduledTaskAction -Execute $powerShell -WorkingDirectory $dest `
    -Argument '-NoProfile -ExecutionPolicy Bypass -File "C:\DNSMonitor\deploy\run-worker.ps1"'
$trigger = New-ScheduledTaskTrigger -AtStartup
Register-ScheduledTask -TaskName 'DNSMonitor-Web' -Action $webAction -Trigger $trigger `
    -Settings $settings -Principal $principal -Force | Out-Null
Register-ScheduledTask -TaskName 'DNSMonitor-Worker' -Action $workerAction -Trigger $trigger `
    -Settings $settings -Principal $principal -Force | Out-Null
Start-ScheduledTask -TaskName 'DNSMonitor-Web'
Start-ScheduledTask -TaskName 'DNSMonitor-Worker'

Start-Sleep -Seconds 8
[Net.ServicePointManager]::ServerCertificateValidationCallback = { $true }
$health = $null
try {
    $health = (Invoke-WebRequest 'https://127.0.0.1:8765/api/health' -UseBasicParsing -TimeoutSec 10).Content
} catch {
    $health = 'FAIL: ' + $_.Exception.Message
}
[pscustomobject]@{
    Python = (& $pythonExe --version 2>&1 | Out-String).Trim()
    VenvPython = (& $venvPython --version 2>&1 | Out-String).Trim()
    Database = Test-Path "$dest\data\dnswatch.db"
    WebTask = (Get-ScheduledTask -TaskName 'DNSMonitor-Web').State
    WorkerTask = (Get-ScheduledTask -TaskName 'DNSMonitor-Worker').State
    Port8765 = @(Get-NetTCPConnection -LocalPort 8765 -State Listen -ErrorAction SilentlyContinue).Count
    Health = $health
} | Format-List
