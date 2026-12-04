# labrun.ps1 — ghi metadata mỗi lần chạy vào collection_log (FLARE-VM / máy Windows)
#
# Bản gốc nằm trong repo (scripts/labrun/labrun.ps1). Sửa trong repo, chép vào VM, rồi chụp snapshot.
#
# Cách dùng (PowerShell chạy as Administrator):
#   . .\labrun.ps1                      # dot-source 1 lần mỗi phiên
#
#   # Atomic test:
#   Invoke-LabRun -RunId T1046-r02 -TechniqueId T1046 -ScenarioType attack -Split dev `
#       -AtomicTestNumber 3 -InputArgs @{ host_to_scan = "-p 1433,3306,5432 192.168.75.11" } `
#       -DstHost elk-siem -DstIp 192.168.75.11 -Ports "1433,3306,5432"
#
#   # Lệnh tay (attack manual hoặc benign chạy bằng lệnh), kèm lệnh kiểm tra kết quả:
#   Invoke-LabRun -RunId T1053.005-b01 -TechniqueId T1053.005 -ScenarioType benign -Split dev `
#       -Command 'schtasks /create /tn NightlyBackup /tr "powershell.exe -File C:\Scripts\backup.ps1" /sc DAILY /st 02:00 /f' `
#       -VerifyCommand 'schtasks /query /tn NightlyBackup'
#
#   # Hoạt động không bọc được bằng 1 lệnh (GUI, cài phần mềm...): đánh dấu bắt đầu / kết thúc
#   Start-LabRun -RunId T1547.001-b01 -TechniqueId T1547.001 -ScenarioType benign -Split dev -Description "Cài Microsoft Teams (new)"
#   ...làm việc...
#   Stop-LabRun -RunId T1547.001-b01
#
# Trước mỗi run, script kiểm tra Elastic Agent (status Healthy, log không có 401 gần đây).
# Chỉ khi biết rõ lý do mới bỏ qua bằng -SkipAgentCheck (được ghi vào notes).
#
# Các cột alert_fired / alert_count / exported_files để trống — điền sau khi export.

# ===== Sửa 1 lần cho mỗi máy =====
$LabConfig = @{
    # QUAN TRỌNG: để log NGOÀI VM (VMware Shared Folder), nếu không restore snapshot sẽ xóa mất log.
    LogPath          = "\\vmware-host\Shared Folders\labruns\collection_log_$($env:COMPUTERNAME).csv"
    StateDir         = "\\vmware-host\Shared Folders\labruns\.open"
    AtomicsPath      = "C:\AtomicRedTeam\atomics"
    # Chỉ dùng khi không đọc được commit từ git (atomics cài bằng zip):
    AtomicsVersionFallback = "a0e3f9bc69fed2fd711bd1f1aa87a40c33482fe6"
    Subnet           = "192.168.75.*"       # để tự lấy src_ip của card lab
    # Mặc định đích = chính máy này (technique cục bộ). T1046 truyền -DstHost / -DstIp của ELK.
    DefaultDstHost   = $env:COMPUTERNAME
    DefaultDstIp     = ""                   # rỗng = IP lab của máy này (Get-LabIp)
    Reviewer         = "Huy"
    AgentExe         = "C:\Program Files\Elastic\Agent\elastic-agent.exe"
    AgentDataDir     = "C:\Program Files\Elastic\Agent\data"
    AgentLogMinutes  = 15                   # 401 trong N phút gần nhất = agent không gửi được log
    AlertWaitMinutes = 6                    # rule chạy 5 phút/lần, alert ~2 phút sau event
}
# =================================

$LabColumns = @(
    "run_id", "technique_id", "scenario_type", "split", "source", "atomic_test", "atomics_version",
    "tool_cmd", "src_host", "src_ip", "dst_host", "dst_ip", "ports", "started_utc", "ended_utc",
    "alert_fired", "alert_count", "exported_files", "reviewer", "notes"
)

function Get-UtcNow { (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ") }

function ConvertFrom-LabUtc([string]$Text) {
    [datetime]::ParseExact($Text, "yyyy-MM-ddTHH:mm:ssZ", [Globalization.CultureInfo]::InvariantCulture,
        [Globalization.DateTimeStyles]"AssumeUniversal,AdjustToUniversal")
}

function Get-LabIp {
    (Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue |
        Where-Object { $_.IPAddress -like $LabConfig.Subnet } |
        Select-Object -First 1).IPAddress
}

function Get-AtomicsVersion {
    # Đọc commit atomics thật thay vì gán cứng; atomics cài bằng zip thì không có git -> dùng fallback.
    try {
        $v = & git -C $LabConfig.AtomicsPath log -1 --format=%H 2>$null
        if ($LASTEXITCODE -eq 0 -and $v) { return ($v | Select-Object -First 1).Trim() }
    } catch { }
    Write-Host "[labrun] Không đọc được commit atomics bằng git, dùng AtomicsVersionFallback" -ForegroundColor Yellow
    return $LabConfig.AtomicsVersionFallback
}
$LabConfig.AtomicsVersion = Get-AtomicsVersion

function Test-LabAgent {
    # Pilot T1053.005: agent "Healthy" nhưng log bị 401 -> run "thành công" mà Elasticsearch không có gì.
    $exe = $LabConfig.AgentExe
    if (-not (Test-Path $exe)) { throw "Không thấy Elastic Agent tại $exe" }
    $status = (& $exe status 2>&1 | Out-String)
    if ($status -notmatch "(?i)healthy" -or $status -match "(?i)failed|degraded|unhealthy") {
        throw "Elastic Agent không Healthy:`n$status"
    }
    $since = (Get-Date).ToUniversalTime().AddMinutes(-$LabConfig.AgentLogMinutes)
    $logs = Get-ChildItem -Path $LabConfig.AgentDataDir -Recurse -Filter "elastic-agent-*.ndjson" -ErrorAction SilentlyContinue |
        Sort-Object LastWriteTime -Descending | Select-Object -First 3
    foreach ($log in $logs) {
        foreach ($line in (Get-Content $log.FullName -Tail 3000 -ErrorAction SilentlyContinue)) {
            if ($line -notmatch "(?i)unable to find api ?key|\b401\b.{0,60}unauthori|unauthori.{0,60}\b401\b") { continue }
            try { $ts = ([datetime]($line | ConvertFrom-Json).'@timestamp').ToUniversalTime() } catch { continue }
            if ($ts -ge $since) {
                throw "Log agent có lỗi 401 lúc $($ts.ToString('u')) ($($log.Name)). " +
                      "Enroll lại: elastic-agent enroll --force (xem docs/lab-notes.md)."
            }
        }
    }
    Write-Host "[labrun] Elastic Agent: Healthy, không có 401 trong $($LabConfig.AgentLogMinutes) phút qua" -ForegroundColor DarkGreen
}

function Assert-NewRunId([string]$RunId) {
    $open = Join-Path $LabConfig.StateDir "$RunId.json"
    $logged = (Test-Path $LabConfig.LogPath) -and
        @(Import-Csv $LabConfig.LogPath | Where-Object { $_.run_id -eq $RunId }).Count -gt 0
    if ($logged -or (Test-Path $open)) {
        throw "RunId '$RunId' đã có trong log (hoặc đang mở). Chạy lại thì dùng hậu tố, ví dụ '${RunId}b'."
    }
}

function Update-LabLogSchema {
    # Log cũ chưa có cột split: Export-Csv -Append sẽ lỗi (hoặc bỏ cột) -> thêm cột rỗng, giữ bản .bak.
    $path = $LabConfig.LogPath
    if (-not (Test-Path $path)) { return }
    $header = (Get-Content $path -TotalCount 1) -replace '"', '' -split ','
    $missing = $LabColumns | Where-Object { $header -notcontains $_ }
    if (-not $missing) { return }
    Copy-Item $path "$path.bak" -Force
    Import-Csv $path | Select-Object $LabColumns |
        Export-Csv -Path $path -NoTypeInformation -Encoding UTF8
    Write-Host "[labrun] Đã thêm cột $($missing -join ', ') vào log (bản cũ: $path.bak)" -ForegroundColor Yellow
}

function Add-LabRow {
    param($RunId, $TechniqueId, $ScenarioType, $Split, $Source, $AtomicTest = "", $AtomicsVersion = "",
          $ToolCmd, $DstHost, $DstIp, $Ports, $Started, $Ended, $Notes = "")
    $dir = Split-Path $LabConfig.LogPath
    if (-not (Test-Path $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
    Update-LabLogSchema
    if (-not $DstIp) { $DstIp = Get-LabIp }
    [pscustomobject][ordered]@{
        run_id          = $RunId
        technique_id    = $TechniqueId
        scenario_type   = $ScenarioType
        split           = $Split
        source          = $Source
        atomic_test     = $AtomicTest
        atomics_version = $AtomicsVersion
        tool_cmd        = $ToolCmd
        src_host        = $env:COMPUTERNAME
        src_ip          = Get-LabIp
        dst_host        = $DstHost
        dst_ip          = $DstIp
        ports           = $Ports
        started_utc     = $Started
        ended_utc       = $Ended
        alert_fired     = ""
        alert_count     = ""
        exported_files  = ""
        reviewer        = $LabConfig.Reviewer
        notes           = $Notes
    } | Export-Csv -Path $LabConfig.LogPath -Append -NoTypeInformation -Encoding UTF8
    Write-Host "[labrun] $RunId  $Started -> $Ended  đã ghi vào $($LabConfig.LogPath)" -ForegroundColor Green
    Write-LabReminder -RunId $RunId -ScenarioType $ScenarioType -Started $Started -Ended $Ended
}

function Write-LabReminder {
    param($RunId, $ScenarioType, $Started, $Ended)
    $end = ConvertFrom-LabUtc $Ended
    $countAt = $end.AddMinutes($LabConfig.AlertWaitMinutes)
    $from = (ConvertFrom-LabUtc $Started).AddMinutes(-2).ToString("yyyy-MM-ddTHH:mm:ssZ")
    $to = $end.AddMinutes(8).ToString("yyyy-MM-ddTHH:mm:ssZ")
    Write-Host ("[labrun] Đếm alert sau {0:HH:mm:ss} UTC ({1:HH:mm:ss} giờ máy). Export trên máy host:" -f `
        $countAt, $countAt.ToLocalTime()) -ForegroundColor Cyan
    Write-Host "  python scripts/export_alerts.py $RunId $ScenarioType <desc> $($env:COMPUTERNAME.ToLower()) $from $to" -ForegroundColor Cyan
    Write-Host "[labrun] Chờ thấy event trên Discover rồi mới cleanup / revert snapshot." -ForegroundColor Cyan
}

function Invoke-LabVerify([string]$VerifyCommand) {
    # Xác nhận hành động đã có hiệu lực (vd. task đã tạo). Trả về chuỗi để ghi vào notes.
    if (-not $VerifyCommand) { return "" }
    $global:LASTEXITCODE = 0
    try {
        $out = (Invoke-Expression $VerifyCommand 2>&1 | Out-String).Trim()
        $ok = ($LASTEXITCODE -eq 0) -and $out
    } catch {
        $out = $_.Exception.Message; $ok = $false
    }
    $short = ($out -replace '\s+', ' ')
    if ($short.Length -gt 150) { $short = $short.Substring(0, 150) + "..." }
    if ($ok) {
        Write-Host "[labrun] verify OK: $short" -ForegroundColor DarkGreen
        return "verify=ok"
    }
    Write-Host "[labrun] verify FAIL: $short" -ForegroundColor Red
    return "verify=FAIL($short)"
}

function Invoke-LabRun {
    [CmdletBinding(DefaultParameterSetName = "Manual")]
    param(
        [Parameter(Mandatory)][string]$RunId,
        [Parameter(Mandatory)][string]$TechniqueId,
        [Parameter(Mandatory)][ValidateSet("attack", "benign")][string]$ScenarioType,
        [Parameter(Mandatory)][ValidateSet("dev", "holdout")][string]$Split,
        [Parameter(ParameterSetName = "Atomic", Mandatory)][int]$AtomicTestNumber,
        [Parameter(ParameterSetName = "Atomic")][string]$AtomicTechnique,   # khác TechniqueId khi mượn test (vd. T1105)
        [Parameter(ParameterSetName = "Atomic")][hashtable]$InputArgs = @{},
        [Parameter(ParameterSetName = "Manual", Mandatory)][string]$Command,
        [string]$VerifyCommand = "",
        [string]$DstHost = $LabConfig.DefaultDstHost,
        [string]$DstIp   = $LabConfig.DefaultDstIp,
        [string]$Ports   = "",
        [string]$Notes   = "",
        [switch]$SkipAgentCheck
    )
    Assert-NewRunId $RunId
    if ($SkipAgentCheck) { $Notes = "$Notes agent_check=skipped".Trim() } else { Test-LabAgent }

    $atomicName = ""; $atomicsVersion = ""
    if ($PSCmdlet.ParameterSetName -eq "Atomic") {
        if (-not $AtomicTechnique) { $AtomicTechnique = $TechniqueId }
        $yaml = Join-Path $LabConfig.AtomicsPath "$AtomicTechnique\$AtomicTechnique.yaml"
        $atomicName = (Get-AtomicTechnique -Path $yaml).atomic_tests[$AtomicTestNumber - 1].name
        $atomicsVersion = $LabConfig.AtomicsVersion
        $argText = ($InputArgs.GetEnumerator() | ForEach-Object { "$($_.Key)='$($_.Value)'" }) -join "; "
        $toolCmd = "Invoke-AtomicTest $AtomicTechnique -TestNumbers $AtomicTestNumber"
        if ($argText) { $toolCmd += " -InputArgs @{$argText}" }
        $source = "atomic_red_team"
        Write-Host "[labrun] $RunId -> $AtomicTechnique #$AtomicTestNumber '$atomicName'" -ForegroundColor Cyan
    } else {
        $toolCmd = $Command
        $source = if ($ScenarioType -eq "benign") { "lab_benign_activity" } else { "manual_lab_test" }
    }

    $start = Get-UtcNow
    $global:LASTEXITCODE = 0
    try {
        if ($PSCmdlet.ParameterSetName -eq "Atomic") {
            if ($InputArgs.Count) { Invoke-AtomicTest $AtomicTechnique -TestNumbers $AtomicTestNumber -InputArgs $InputArgs }
            else                  { Invoke-AtomicTest $AtomicTechnique -TestNumbers $AtomicTestNumber }
        } else {
            Invoke-Expression $Command
            if ($LASTEXITCODE) { $Notes = "$Notes exit=$LASTEXITCODE".Trim() }
        }
    } catch {
        $Notes = "$Notes ERROR: $($_.Exception.Message)".Trim()
    }
    $end = Get-UtcNow
    $Notes = "$Notes $(Invoke-LabVerify $VerifyCommand)".Trim()

    Add-LabRow -RunId $RunId -TechniqueId $TechniqueId -ScenarioType $ScenarioType -Split $Split -Source $source `
        -AtomicTest $atomicName -AtomicsVersion $atomicsVersion -ToolCmd $toolCmd `
        -DstHost $DstHost -DstIp $DstIp -Ports $Ports -Started $start -Ended $end -Notes $Notes
}

function Start-LabRun {
    param(
        [Parameter(Mandatory)][string]$RunId,
        [Parameter(Mandatory)][string]$TechniqueId,
        [Parameter(Mandatory)][ValidateSet("attack", "benign")][string]$ScenarioType,
        [Parameter(Mandatory)][ValidateSet("dev", "holdout")][string]$Split,
        [Parameter(Mandatory)][string]$Description,
        [string]$DstHost = $LabConfig.DefaultDstHost,
        [string]$DstIp   = $LabConfig.DefaultDstIp,
        [string]$Ports   = "",
        [switch]$SkipAgentCheck
    )
    Assert-NewRunId $RunId
    $notes = ""
    if ($SkipAgentCheck) { $notes = "agent_check=skipped" } else { Test-LabAgent }
    if (-not (Test-Path $LabConfig.StateDir)) { New-Item -ItemType Directory -Path $LabConfig.StateDir -Force | Out-Null }
    [ordered]@{
        RunId = $RunId; TechniqueId = $TechniqueId; ScenarioType = $ScenarioType; Split = $Split
        Description = $Description; DstHost = $DstHost; DstIp = $DstIp; Ports = $Ports
        Notes = $notes; Started = (Get-UtcNow)
    } | ConvertTo-Json | Set-Content -Path (Join-Path $LabConfig.StateDir "$RunId.json") -Encoding UTF8
    Write-Host "[labrun] $RunId bắt đầu. Xong thì gọi: Stop-LabRun -RunId $RunId" -ForegroundColor Cyan
}

function Stop-LabRun {
    param([Parameter(Mandatory)][string]$RunId, [string]$Notes = "", [string]$VerifyCommand = "")
    $path = Join-Path $LabConfig.StateDir "$RunId.json"
    if (-not (Test-Path $path)) { throw "Không thấy run đang mở: $RunId (đã Start-LabRun chưa?)" }
    $s = Get-Content $path -Raw | ConvertFrom-Json
    $source = if ($s.ScenarioType -eq "benign") { "lab_benign_activity" } else { "manual_lab_test" }
    $end = Get-UtcNow
    $allNotes = "$($s.Notes) $Notes $(Invoke-LabVerify $VerifyCommand)".Trim()
    Add-LabRow -RunId $s.RunId -TechniqueId $s.TechniqueId -ScenarioType $s.ScenarioType -Split $s.Split -Source $source `
        -ToolCmd $s.Description -DstHost $s.DstHost -DstIp $s.DstIp -Ports $s.Ports `
        -Started $s.Started -Ended $end -Notes $allNotes
    Remove-Item $path
}
