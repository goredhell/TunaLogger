<#
  TunaLogger kurulumu. Yönetici PowerShell'de, config.toml hazırlandıktan sonra çalıştırın:
    .\install.ps1 -ServerNames tunalogger.firma.local,10.0.0.50 -PanelFrom 10.0.0.0/24
  Yeniden çalıştırmak güvenlidir: kodu günceller, verilere ve anahtarlara dokunmaz.
#>
#Requires -RunAsAdministrator
param(
    [Parameter(Mandatory)][string[]]$ServerNames,      # Panelin DNS adı ve IP'si (sertifikaya yazılır)
    [string[]]$PanelFrom = @('LocalSubnet'),           # Panele erişebilecek adresler
    [string[]]$AgentFrom = @(),                        # DHCP ajanı çalışan DC'ler
    [string[]]$GuestFrom = @(),                        # Misafir ağları (hotspot açıksa)
    [string]$InstallDir = "$env:ProgramFiles\TunaLogger",
    [string]$AdminUser = 'admin'
)
$ErrorActionPreference = 'Stop'
# 'powershell -File' virgüllü listeyi tek metin olarak geçirir
$ServerNames = @($ServerNames -split ',' | ForEach-Object Trim | Where-Object { $_ })
$AgentFrom = @($AgentFrom -split ',' | ForEach-Object Trim | Where-Object { $_ })
$GuestFrom = @($GuestFrom -split ',' | ForEach-Object Trim | Where-Object { $_ })
$PanelFrom = @($PanelFrom -split ',' | ForEach-Object Trim | Where-Object { $_ })
$src = $PSScriptRoot
$task = 'TunaLogger'

function Invoke-Checked([string]$Exe, [string[]]$Arguments) {
    & $Exe @Arguments
    if ($LASTEXITCODE -ne 0) { throw "$Exe başarısız oldu (kod $LASTEXITCODE)" }
}

# Servis hesabı, kullanıcı profiline kurulmuş Python'u okuyamaz
$python = Get-ChildItem "$env:ProgramFiles\Python3*\python.exe" -ErrorAction SilentlyContinue |
    Sort-Object { $_.VersionInfo.FileVersionRaw } | Select-Object -Last 1
if (-not $python) { throw 'Python bulunamadı. python.org 64-bit kurucusunda "Install for all users" seçerek Python 3.13 kurun.' }
if (-not (Test-Path "$src\config.toml")) { throw 'config.toml yok. config.example.toml dosyasını config.toml adıyla kopyalayıp düzenleyin.' }

if (Get-ScheduledTask -TaskName $task -ErrorAction SilentlyContinue) {
    Stop-ScheduledTask -TaskName $task
    Start-Sleep -Seconds 6
}

New-Item -ItemType Directory -Force $InstallDir | Out-Null
Copy-Item "$src\tunalogger", "$src\requirements.txt", "$src\config.toml" $InstallDir -Recurse -Force
$py = "$InstallDir\venv\Scripts\python.exe"
if (-not (Test-Path $py)) { Invoke-Checked $python.FullName @('-m', 'venv', "$InstallDir\venv") }
Invoke-Checked $py @('-m', 'pip', 'install', '--disable-pip-version-check', '-q', '-r', "$InstallDir\requirements.txt")

Push-Location $InstallDir
try {
    Invoke-Checked $py (@('-m', 'tunalogger', '-c', 'config.toml', 'init') + $ServerNames)
    $cfg = & $py -c "import json; from tunalogger.common import Config; c=Config('config.toml'); print(json.dumps({'data':str(c.data.resolve()),'udp':c.collector['udp_port'],'tcp':[p for p in (c.collector['tcp_port'],c.collector['tls_port']) if p],'web':c.web['port'],'portal':c.hotspot['port'] if c.hotspot['enabled'] else 0,'radius':c.hotspot['radius_port'],'ips':list(c.sources)}))"
    if ($LASTEXITCODE -ne 0) { throw 'config.toml okunamadı' }
    $cfg = $cfg | ConvertFrom-Json
    if (-not (Test-Path "$($cfg.data)\state\accounts.json")) {
        Invoke-Checked $py @('-m', 'tunalogger', '-c', 'config.toml', 'user', $AdminUser)
    }
} finally { Pop-Location }

# Loglar, anahtarlar ve config (parola içerebilir): yalnızca Yöneticiler, SYSTEM ve servis hesabı (*S-1-5-20 = NETWORK SERVICE)
Invoke-Checked icacls @($cfg.data, '/inheritance:r', '/grant:r', '*S-1-5-32-544:(OI)(CI)F', '*S-1-5-18:(OI)(CI)F', '*S-1-5-20:(OI)(CI)M', '/Q')
Invoke-Checked icacls @("$InstallDir\config.toml", '/inheritance:r', '/grant:r', '*S-1-5-32-544:F', '*S-1-5-18:F', '*S-1-5-20:R', '/Q')
Invoke-Checked icacls @($InstallDir, '/grant', '*S-1-5-20:(OI)(CI)RX', '/Q')

Get-NetFirewallRule -Group $task -ErrorAction SilentlyContinue | Remove-NetFirewallRule
if ($cfg.udp) {
    New-NetFirewallRule -DisplayName 'TunaLogger syslog UDP' -Group $task -Direction Inbound -Protocol UDP -LocalPort $cfg.udp -RemoteAddress $cfg.ips -Action Allow | Out-Null
}
if ($cfg.tcp) {
    New-NetFirewallRule -DisplayName 'TunaLogger syslog TCP/TLS' -Group $task -Direction Inbound -Protocol TCP -LocalPort $cfg.tcp -RemoteAddress $cfg.ips -Action Allow | Out-Null
}
New-NetFirewallRule -DisplayName 'TunaLogger panel' -Group $task -Direction Inbound -Protocol TCP -LocalPort $cfg.web -RemoteAddress ($PanelFrom + $AgentFrom) -Action Allow | Out-Null
if ($cfg.portal) {
    New-NetFirewallRule -DisplayName 'TunaLogger RADIUS' -Group $task -Direction Inbound -Protocol UDP -LocalPort $cfg.radius -RemoteAddress $cfg.ips -Action Allow | Out-Null
    if ($GuestFrom) { New-NetFirewallRule -DisplayName 'TunaLogger hotspot' -Group $task -Direction Inbound -Protocol TCP -LocalPort $cfg.portal -RemoteAddress $GuestFrom -Action Allow | Out-Null }
    else { Write-Warning 'Hotspot açık ama -GuestFrom verilmedi; misafirler portala ulaşamaz' }
}

$action = New-ScheduledTaskAction -Execute $py -Argument '-m tunalogger -c config.toml run' -WorkingDirectory $InstallDir
$settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) `
    -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable -MultipleInstances IgnoreNew -Priority 4
$principal = New-ScheduledTaskPrincipal -UserId 'NT AUTHORITY\NETWORK SERVICE' -LogonType ServiceAccount
Register-ScheduledTask -TaskName $task -Action $action -Trigger (New-ScheduledTaskTrigger -AtStartup) -Settings $settings -Principal $principal -Force | Out-Null
Start-ScheduledTask -TaskName $task

Write-Host "Kurulum bitti. Panel: https://$($ServerNames[0]):$($cfg.web)"
Write-Host "FortiGate ve yönetici bilgisayarlarına yüklenecek sertifika: $($cfg.data)\keys\server.crt"
Write-Host "Çalışma günlükleri: $($cfg.data)\logs"
