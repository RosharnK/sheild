<#
================================================================================
🛡 WINDOWS THREAT MONITOR
================================================================================
DESCRIPTION:
This PowerShell script provides real-time threat monitoring for Windows:
1. Monitors the Downloads folder for suspicious file extensions.
2. Scans risky files with Windows Defender and deletes them.
3. Monitors for failed login attempts and blocks the attacker’s IP.
4. Logs all active TCP connections when a threat is detected.
5. (Optional) Audits installed browser extensions for Chrome, Edge, and Firefox.

LOG FILES:
- NetworkLog.txt       → Active network connections during a threat.
- ExtensionAudit.txt   → Installed browser extensions (manual run).
- ExecutionDates.txt   → Timestamps of detected threats and actions.

================================================================================
#>

# === CONFIGURATION ===
$WallDir = "$env:USERPROFILE\Desktop\WALL"            # Log storage folder
$DownloadPath = "$env:USERPROFILE\Downloads"          # Folder to monitor
$SuspiciousExtensions = @("lnk", "exe", "js", "vbs", "scr", "bat", "cmd")  # Risky file types
$NetworkLogPath = Join-Path $WallDir "NetworkLog.txt"
$AuditLogPath = Join-Path $WallDir "ExtensionAudit.txt"
$ExecutionLog = Join-Path $WallDir "ExecutionDates.txt"
$BlacklistRuleName = "SuspiciousIPBlock"

# === CREATE WALL FOLDER IF NOT EXISTS ===
if (-not (Test-Path $WallDir)) {
    New-Item -Path $WallDir -ItemType Directory | Out-Null
    Write-Host "📁 Created WALL folder on Desktop: $WallDir"
}

# === FILE MONITORING + DEFENDER SCAN ===
$watcher = New-Object System.IO.FileSystemWatcher
$watcher.Path = $DownloadPath
$watcher.Filter = "*.*"
$watcher.IncludeSubdirectories = $false
$watcher.EnableRaisingEvents = $true

$onFileCreated = {
    param($source, $eventArgs)
    $filePath = $eventArgs.FullPath
    $fileName = $eventArgs.Name
    $ext = [System.IO.Path]::GetExtension($fileName).TrimStart('.').ToLower()

    Write-Host "`n📥 File detected: $fileName"

    if ($SuspiciousExtensions -contains $ext) {
        Write-Host "⚠️ Suspicious extension: .$ext"
        try {
            Start-MpScan -ScanPath $filePath                     # Defender scan
            Remove-Item -Path $filePath -Force                   # Delete file
            $threatTime = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
            Add-Content -Path $ExecutionLog -Value "[$threatTime] ⚠️ Suspicious file removed: $fileName"
            Write-Host "🚫 File removed and logged."
        } catch {
            Write-Host "❗ Error during scan/removal: $_"
        }
    } else {
        Write-Host "✅ File allowed: $fileName"
    }
}
Register-ObjectEvent $watcher Created -Action $onFileCreated

# === NETWORK MONITORING + CONDITIONAL LOGGING ===
function Monitor-And-BlockNetworkThreats {
    $DT = (Get-Date).AddMinutes(-10)
    $events = Get-WinEvent -LogName Security | Where-Object {
        $_.Id -eq 4625 -and $_.TimeCreated -gt $DT
    }

    foreach ($event in $events) {
        $xml = [xml]$event.ToXml()
        $ip = $xml.Event.EventData.Data | Where-Object { $_.Name -eq "IpAddress" } | Select-Object -ExpandProperty '#text'

        if ($ip -and $ip -ne "::1" -and $ip -ne "127.0.0.1") {
            Write-Host "🚨 Blocking suspicious IP: $ip"
            New-NetFirewallRule -DisplayName "$BlacklistRuleName-$ip" -Direction Inbound -RemoteAddress $ip -Action Block -Protocol TCP

            $threatTime = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
            Add-Content -Path $ExecutionLog -Value "[$threatTime] 🔐 Blocked IP: $ip"

            Log-NetworkActivity
        }
    }
}

function Log-NetworkActivity {
    $connections = Get-NetTCPConnection | Where-Object { $_.State -eq "Established" }
    $timestamp = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
    Add-Content -Path $NetworkLogPath -Value "`n[$timestamp] Suspicious Triggered - Active Connections:"
    foreach ($conn in $connections) {
        Add-Content -Path $NetworkLogPath -Value "$($conn.LocalAddress):$($conn.LocalPort) -> $($conn.RemoteAddress):$($conn.RemotePort) (PID: $($conn.OwningProcess))"
    }
    Write-Host "🌐 Threat-related network activity logged."
}

# Schedule network check every 5 minutes
$networkTimer = New-Object Timers.Timer
$networkTimer.Interval = 300000  # 5 minutes
$networkTimer.AutoReset = $true
Register-ObjectEvent -InputObject $networkTimer -EventName Elapsed -Action { Monitor-And-BlockNetworkThreats }
$networkTimer.Start()

# === BROWSER EXTENSION AUDIT (Manual Run) ===
function Log-Extensions($browser, $profilePath) {
    if (-not (Test-Path $profilePath)) { return }

    $profileFolders = Get-ChildItem -Path $profilePath -Directory
    foreach ($folder in $profileFolders) {
        $extFolder = Join-Path $folder.FullName "Extensions"
        if (Test-Path $extFolder) {
            $extensions = Get-ChildItem -Path $extFolder -Directory
            foreach ($ext in $extensions) {
                $extId = $ext.Name
                $installedPath = $ext.FullName
                Add-Content -Path $AuditLogPath -Value "$browser - Profile: $($folder.Name) - Extension ID: $extId - Path: $installedPath"
            }
        }
    }
}

# Enable to run audits manually
$ChromePath = "$env:LOCALAPPDATA\Google\Chrome\User Data"
$EdgePath = "$env:LOCALAPPDATA\Microsoft\Edge\User Data"
$FirefoxPath = "$env:APPDATA\Mozilla\Firefox\Profiles"

if ($false) {  # Set to $true to run audit
    Add-Content -Path $AuditLogPath -Value "`n[Audit Run: $(Get-Date)]"
    Log-Extensions "Chrome" "$ChromePath"
    Log-Extensions "Edge" "$EdgePath"

    if (Test-Path $FirefoxPath) {
        $profiles = Get-ChildItem -Path $FirefoxPath -Directory
        foreach ($profile in $profiles) {
            $extensionsJSON = Join-Path $profile.FullName "extensions.json"
            if (Test-Path $extensionsJSON) {
                $data = Get-Content $extensionsJSON | ConvertFrom-Json
                foreach ($item in $data.addons) {
                    $name = $item.defaultLocale.name
                    $id = $item.id
                    $desc = $item.defaultLocale.description
                    Add-Content -Path $AuditLogPath -Value "Firefox - Profile: $($profile.Name) - Extension: $name - ID: $id - Description: $desc"
                }
            }
        }
    }
}

# === FINAL STATUS ===
Write-Host "`n🧠 Threat monitoring is active. Logs will be recorded when suspicious activity is detected."
Write-Host "Press [Enter] to stop."
Read-Host
