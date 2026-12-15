<#
  TunaLogger DHCP ajanı. DHCP sunucusunda (DC), yönetici PowerShell'de bir kez kurun:
    powershell -ExecutionPolicy Bypass -File .\tunalogger-dhcp-agent.ps1 -Install -Server https://tunalogger.firma.local:8443 -Name DC1 -Certificate .\server.crt
  Anahtarı ekranda sorar (panel: Ayarlar > DHCP ajanı). Kaldırmak için: -Uninstall
  Windows'un DHCP denetim günlüğünü yalnızca okur, yeni satırları dakikada bir HTTPS ile gönderir. Dışarıdan bağlantı kabul etmez.
  TunaLogger kapalıyken kayıt kaybolmaz: günlük dosyaları 7 gün durur, bağlantı gelince kaldığı yerden devam eder.
#>
param(
    [switch]$Install, [switch]$Uninstall,
    [string]$Server, [string]$Name, [string]$Certificate,
    [string]$Dir = "$env:ProgramFiles\TunaLoggerDhcpAgent"
)
$ErrorActionPreference = 'Stop'
$task = 'TunaLogger DHCP Ajani'

if (-not ('TunaLoggerPin' -as [type])) {
    # Yalnızca kurulumda verilen sertifikaya güvenir; etki alanına kök sertifika eklemek gerekmez
    Add-Type -TypeDefinition @'
using System; using System.IO; using System.Net; using System.Security.Cryptography;
public static class TunaLoggerPin {
    public static string Post(string url, string token, string pin, byte[] body, int count) {
        ServicePointManager.SecurityProtocol = SecurityProtocolType.Tls12;
        ServicePointManager.Expect100Continue = false;
        var r = (HttpWebRequest)WebRequest.Create(url);
        r.Method = "POST"; r.Timeout = 30000; r.ReadWriteTimeout = 30000; r.AllowAutoRedirect = false; r.Proxy = null;
        r.ContentType = "application/octet-stream"; r.Headers["Authorization"] = "Bearer " + token;
        r.ServerCertificateValidationCallback = (s, c, ch, e) => {
            if (c == null) return false;
            using (var h = SHA256.Create())
                return BitConverter.ToString(h.ComputeHash(c.GetRawCertData())).Replace("-", "") == pin;
        };
        r.ContentLength = count;
        using (var q = r.GetRequestStream()) if (count > 0) q.Write(body, 0, count);
        using (var a = (HttpWebResponse)r.GetResponse()) using (var t = new StreamReader(a.GetResponseStream())) return t.ReadToEnd();
    }
}
'@
}

function Get-DhcpLogPath {
    $p = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\DHCPServer\Parameters' -ErrorAction SilentlyContinue).DhcpLogFilePath
    if ($p) { [Environment]::ExpandEnvironmentVariables($p) } else { "$env:SystemRoot\System32\dhcp" }
}

function Send-Part($Cfg, [string]$Query, $Body, [int]$Count) {
    $url = "$($Cfg.server)/ingest/dhcp?name=$([Uri]::EscapeDataString($Cfg.name))&$Query"
    [TunaLoggerPin]::Post($url, $Cfg.token, $Cfg.pin, $Body, $Count) | ConvertFrom-Json
}

function Send-Logs($Cfg) {
    $latin = [Text.Encoding]::GetEncoding(28591)   # bayt = karakter; konumlar bozulmaz
    $logDir = if ($Cfg.logdir) { $Cfg.logdir } else { Get-DhcpLogPath }   # logdir: config.json'a elle eklenebilir
    $files = @(Get-ChildItem -LiteralPath $logDir -Filter 'DhcpSrvLog-*.log' -ErrorAction SilentlyContinue | Sort-Object LastWriteTime)
    if (-not $files) {
        $null = Send-Part $Cfg ("error=" + [Uri]::EscapeDataString("$logDir içinde DHCP denetim günlüğü yok; denetim günlüğü kapalı olabilir")) $null 0
        return
    }
    $buf = New-Object byte[] 900000
    foreach ($f in $files) {
        $share = [IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete
        $s = New-Object IO.FileStream($f.FullName, [IO.FileMode]::Open, [IO.FileAccess]::Read, $share)
        try {
            # Kimlik = ilk kayıt satırının özeti: dosya haftaya üzerine yazılınca değişir
            $n = $s.Read($buf, 0, 65536)
            $text = $latin.GetString($buf, 0, $n)
            $lines = $text.Substring(0, $text.LastIndexOf("`n") + 1) -split "`r?`n"
            $first = $lines | Where-Object { $_ -match '^\d' -and ($_.Split(',').Count -ge 7) } | Select-Object -First 1
            if (-not $first) { continue }
            $sha = [Security.Cryptography.SHA256]::Create()
            $id = ([BitConverter]::ToString($sha.ComputeHash($latin.GetBytes($first))) -replace '-').ToLower()
            $q = "file=$([Uri]::EscapeDataString($f.Name))&id=$id&offset="
            $pos = [long](Send-Part $Cfg ($q + '0') $null 0).offset   # nerede kaldığını sunucu bilir
            while ($pos -lt $s.Length) {
                $null = $s.Seek($pos, 'Begin')
                $n = $s.Read($buf, 0, $buf.Length)
                $end = [Array]::LastIndexOf($buf, [byte]10, $n - 1) + 1
                if ($end -le 0) { break }
                $new = [long](Send-Part $Cfg ($q + $pos) $buf $end).offset
                if ($new -le $pos) { break }
                $pos = $new
            }
        } finally { $s.Dispose() }
    }
}

if ($Uninstall) {
    Unregister-ScheduledTask -TaskName $task -Confirm:$false -ErrorAction SilentlyContinue
    foreach ($x in 'config.json', 'agent.ps1', 'agent.log', 'agent.log.old') { Remove-Item "$Dir\$x" -ErrorAction SilentlyContinue }
    Remove-Item $Dir -ErrorAction SilentlyContinue
    Write-Host 'Kaldırıldı.'
    return
}

if ($Install) {
    if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Yönetici PowerShell gerekli' }
    if ($Server -notmatch '^https://[A-Za-z0-9.-]+(:\d+)?/?$' -or -not $Name -or -not $Certificate) { throw '-Server https://..., -Name ve -Certificate gerekli' }
    $sec = Read-Host 'Ajan anahtarı (panelden)' -AsSecureString
    $token = [Runtime.InteropServices.Marshal]::PtrToStringAuto([Runtime.InteropServices.Marshal]::SecureStringToBSTR($sec)).Trim()
    $crt = New-Object Security.Cryptography.X509Certificates.X509Certificate2((Resolve-Path $Certificate).Path)
    $sha = [Security.Cryptography.SHA256]::Create()
    $pin = [BitConverter]::ToString($sha.ComputeHash($crt.RawData)) -replace '-'

    New-Item -ItemType Directory -Force $Dir | Out-Null
    # Betik SYSTEM ile çalışır: klasörü yalnızca yöneticiler değiştirebilsin, anahtarı başkası okumasın
    icacls $Dir /inheritance:r /grant:r '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-18:(OI)(CI)F' /Q | Out-Null
    if ($LASTEXITCODE) { throw 'Klasör izinleri ayarlanamadı' }
    Copy-Item -LiteralPath $PSCommandPath "$Dir\agent.ps1" -Force
    $cfg = @{ server = $Server.TrimEnd('/'); name = $Name; token = $token; pin = $pin }
    $cfg | ConvertTo-Json | Set-Content "$Dir\config.json" -Encoding UTF8

    if (Get-Command Get-DhcpServerAuditLog -ErrorAction SilentlyContinue) {
        $a = Get-DhcpServerAuditLog
        if (-not $a.Enable) { Write-Warning 'DHCP denetim günlüğü KAPALI. Açmak için: Set-DhcpServerAuditLog -Enable $true (ardından DHCP hizmetini yeniden başlatın)' }
        if ($a.MaxMBFileSize -lt 200) { Write-Warning "Günlük boyut sınırı $($a.MaxMBFileSize) MB; dolarsa kayıt durur. Öneri: Set-DhcpServerAuditLog -MaxMBFileSize 700" }
    }
    Send-Logs ([pscustomobject]$cfg)
    Write-Host 'Bağlantı başarılı, ilk kayıtlar gönderildi.'

    $act = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$Dir\agent.ps1`" -Dir `"$Dir`""
    $trg = New-ScheduledTaskTrigger -Once -At (Get-Date) -RepetitionInterval (New-TimeSpan -Minutes 1)
    $set = New-ScheduledTaskSettingsSet -StartWhenAvailable -MultipleInstances IgnoreNew -ExecutionTimeLimit (New-TimeSpan -Minutes 15) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
    Register-ScheduledTask -TaskName $task -Action $act -Trigger $trg -Settings $set -User 'SYSTEM' -RunLevel Highest -Force | Out-Null
    Write-Host "Görev kuruldu: '$task' dakikada bir çalışır. Hata günlüğü: $Dir\agent.log"
    return
}

$cfg = Get-Content "$Dir\config.json" -Raw -Encoding UTF8 | ConvertFrom-Json
try { Send-Logs $cfg }
catch {
    $log = "$Dir\agent.log"
    if ((Test-Path $log) -and (Get-Item $log).Length -gt 1MB) { Move-Item $log "$log.old" -Force }
    "$(Get-Date -Format s) $($_.Exception.Message)" | Add-Content $log -Encoding UTF8
    exit 1
}
