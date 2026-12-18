<#
.SYNOPSIS
    Read-only check for the December 2026 Windows and SQL Server security updates
    (Windows NetBIOS CVE-2026-125554, SQL Server CVE-2026-133381).

.DESCRIPTION
    Raiko IT - Check-December2026Patches.ps1 v1.0 (2026-12-17)
    Guide: https://raikoit.com/windows-netbios-cve-2026-125554-sql-server-cve-2026-133381/
    Source: https://github.com/raikoit/security-tools

    Run on a Windows PC or server. It checks:
      1. Whether this Windows version still gets security updates
      2. Whether the December 2026 cumulative update (or a later one) is installed
      3. A pending restart
      4. Every SQL Server instance on the machine against the December 2026 fixed builds
      5. Whether NetBIOS over TCP/IP is enabled on any network adapter (information only)

    Changes nothing. Writes a report to -OutputDir.

    The KB and build lists below come from public reporting, which disagreed in places.
    Confirm against Microsoft's Security Update Guide and edit the lists if needed.

    Free to use, MIT license, provided as-is. Only run on systems you are authorized to check.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\Check-December2026Patches.ps1

.EXAMPLE
    Invoke-Command -ComputerName pc01,sql01 -FilePath .\Check-December2026Patches.ps1
#>
[CmdletBinding()]
param([string]$OutputDir = (Join-Path $env:ProgramData 'RaikoIT\scans'))

$ToolVersion = '1.0'
$Guide = 'https://raikoit.com/windows-netbios-cve-2026-125554-sql-server-cve-2026-133381/'

# ---- Fix lists (edit if Microsoft's guidance differs) ---------------------------------
$LcuDate   = [datetime]'2026-12-08'
# December 8 cumulative updates, plus the December 10 out-of-band updates (which include them)
$LcuKBs    = @('KB5134786','KB5134640','KB5133464','KB5134635','KB5135566','KB5135564',
               'KB5143578','KB5143579','KB5143580','KB5143581','KB5143582','KB5143583',
               'KB5143584','KB5143587','KB5143588')
# OS build -> first fixed revision (UBR)
$LcuBuilds = @{ 14393 = 9782; 17763 = 9623; 20348 = 6016; 26200 = 10248 }
# Windows builds that no longer get security updates (without paid Extended Security Updates)
$EolBuilds = @{ 9200 = 'Windows Server 2012 / Windows 8'; 9600 = 'Windows Server 2012 R2 / Windows 8.1'
                19044 = 'Windows 10 21H2'; 19045 = 'Windows 10 22H2' }
# SQL Server December 2026 fixed builds: major version -> GDR branch, CU branch
$SqlFixed = @{
    14 = @{ Name = 'SQL Server 2017'; GDR = '14.0.2160.6'; CU = '14.0.3580.5' }
    15 = @{ Name = 'SQL Server 2019'; GDR = '15.0.2220.5'; CU = '15.0.4520.7' }
    16 = @{ Name = 'SQL Server 2022'; GDR = '16.0.1230.4'; CU = '16.0.4335.5' }
    17 = @{ Name = 'SQL Server 2025'; GDR = '17.0.1165.4'; CU = '17.0.5075.4' }
}
$SqlEol = @{ 13 = 'SQL Server 2016'; 12 = 'SQL Server 2014'; 11 = 'SQL Server 2012'; 10 = 'SQL Server 2008/2008 R2' }

# ---- Data gathering (mockable) ----------------------------------------------------------
function Get-RkOS {
    $cv = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    [pscustomobject]@{ Caption = $cv.ProductName; Build = [int]$cv.CurrentBuildNumber; UBR = [int]$cv.UBR }
}
function Get-RkHotfixes {
    Get-HotFix -ErrorAction SilentlyContinue | ForEach-Object { [pscustomobject]@{ HotFixID = $_.HotFixID; InstalledOn = $_.InstalledOn } }
}
function Get-RkPendingReboot {
    (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') -or
    (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired')
}
function Get-RkSqlInstances {
    $names = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Microsoft SQL Server\Instance Names\SQL' -ErrorAction SilentlyContinue
    if (-not $names) { return }
    $skip = 'PSPath','PSParentPath','PSChildName','PSDrive','PSProvider'
    foreach ($p in $names.PSObject.Properties | Where-Object { $skip -notcontains $_.Name }) {
        $setup = Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Microsoft SQL Server\$($p.Value)\Setup" -ErrorAction SilentlyContinue
        [pscustomobject]@{ Instance = $p.Name; Version = [string]$setup.PatchLevel; Edition = [string]$setup.Edition }
    }
}
function Get-RkNetbios {
    Get-CimInstance Win32_NetworkAdapterConfiguration -Filter 'IPEnabled=TRUE' -ErrorAction SilentlyContinue |
        ForEach-Object { [pscustomobject]@{ Adapter = $_.Description; Option = [int]$_.TcpipNetbiosOptions } }
}

# ---- Logic ------------------------------------------------------------------------------
function Test-RkLcu {
    param($OS, $Hotfixes)
    $hit = @($Hotfixes | Where-Object { $LcuKBs -contains $_.HotFixID })
    if ($hit.Count) { return [pscustomobject]@{ State = 'FIXED'; Why = "installed: $(($hit.HotFixID | Sort-Object -Unique) -join ', ')" } }
    if ($LcuBuilds.ContainsKey($OS.Build) -and $OS.UBR -ge $LcuBuilds[$OS.Build]) {
        return [pscustomobject]@{ State = 'FIXED'; Why = "OS build $($OS.Build).$($OS.UBR) >= $($OS.Build).$($LcuBuilds[$OS.Build])" }
    }
    $later = @($Hotfixes | Where-Object { $_.InstalledOn -and $_.InstalledOn -ge $LcuDate })
    if ($later.Count) { return [pscustomobject]@{ State = 'LIKELY'; Why = "no listed KB, but updates installed since $($LcuDate.ToString('yyyy-MM-dd')): $(($later.HotFixID | Sort-Object -Unique) -join ', ')" } }
    [pscustomobject]@{ State = 'MISSING'; Why = "OS build $($OS.Build).$($OS.UBR); nothing installed since $($LcuDate.ToString('yyyy-MM-dd'))" }
}

function Test-RkSql {
    param([string]$Version)
    try { $v = [version]$Version } catch { return [pscustomobject]@{ State = 'UNKNOWN'; Why = "could not read version '$Version'" } }
    if ($SqlEol.ContainsKey($v.Major)) { return [pscustomobject]@{ State = 'EOL'; Why = "$($SqlEol[$v.Major]) $Version is out of support and gets no fix" } }
    if (-not $SqlFixed.ContainsKey($v.Major)) { return [pscustomobject]@{ State = 'UNKNOWN'; Why = "version $Version not in the fixed-build list" } }
    $f = $SqlFixed[$v.Major]
    $gdr = [version]$f.GDR
    # GDR builds sit just above the RTM build; CU builds are numbered at least a thousand higher
    $branch = if ($v.Build -ge ([math]::Floor($gdr.Build / 1000) * 1000 + 1000)) { 'CU' } else { 'GDR' }
    $fix = [version]$f[$branch]
    if ($v -ge $fix) { [pscustomobject]@{ State = 'FIXED'; Why = "$($f.Name) $Version >= $fix ($branch branch)" } }
    else { [pscustomobject]@{ State = 'MISSING'; Why = "$($f.Name) $Version < $fix ($branch branch); install the December 2026 $branch security update" } }
}

function Invoke-RkCheck {
    $os = Get-RkOS
    $hf = @(Get-RkHotfixes)
    $items = New-Object System.Collections.Generic.List[object]
    function Add-Item($Level, $Check, $Detail) { $items.Add([pscustomobject]@{ Level = $Level; Check = $Check; Detail = $Detail }) }

    Add-Item 'INFO' 'Host' "$env:COMPUTERNAME - $($os.Caption) build $($os.Build).$($os.UBR)"
    if ($EolBuilds.ContainsKey($os.Build)) {
        if ($os.Build -ge 19044) {
            # Windows 10: LTSC editions and ESU-enrolled PCs still get updates, so this can't be a hard fail
            Add-Item 'CHECK' 'Support' "$($EolBuilds[$os.Build]): out of support since October 2025 unless it's an LTSC edition or enrolled in Extended Security Updates"
        } else {
            Add-Item 'ALERT' 'Support' "$($EolBuilds[$os.Build]) no longer gets security updates"
        }
    }
    $l = Test-RkLcu -OS $os -Hotfixes $hf
    $map = @{ FIXED = 'OK'; LIKELY = 'CHECK'; MISSING = 'ALERT' }
    Add-Item $map[$l.State] 'Windows December update (NetBIOS CVE-2026-125554)' $l.Why
    if (Get-RkPendingReboot) { Add-Item 'CHECK' 'Restart' 'A restart is pending. Updates do not take effect until the machine restarts.' }

    $sql = @(Get-RkSqlInstances)
    if (-not $sql.Count) { Add-Item 'OK' 'SQL Server' 'no SQL Server instances found' }
    foreach ($s in $sql) {
        $r = Test-RkSql $s.Version
        $lvl = @{ FIXED = 'OK'; MISSING = 'ALERT'; EOL = 'ALERT'; UNKNOWN = 'CHECK' }[$r.State]
        Add-Item $lvl "SQL Server ($($s.Instance))" "$($r.Why)$(if ($s.Edition) { " [$($s.Edition)]" })"
    }

    foreach ($n in @(Get-RkNetbios)) {
        $state = @{ 0 = 'default (on unless DHCP turns it off)'; 1 = 'enabled'; 2 = 'disabled' }[$n.Option]
        Add-Item 'INFO' 'NetBIOS over TCP/IP' "$($n.Adapter): $state"
    }

    $worst = if ($items.Level -contains 'ALERT') { 'ALERT' } elseif ($items.Level -contains 'CHECK') { 'CHECK' } else { 'OK' }
    [pscustomobject]@{ Computer = $env:COMPUTERNAME; Verdict = $worst; Items = $items; Tool = "Check-December2026Patches $ToolVersion"; Time = (Get-Date).ToString('s') }
}

if ($env:RAIKO_SELFTEST -eq '1') { return }

$result = Invoke-RkCheck
$colors = @{ OK = 'Green'; CHECK = 'Yellow'; ALERT = 'Red'; INFO = 'Gray' }
Write-Host ''
Write-Host "Raiko IT - December 2026 Windows / SQL Server patch check v$ToolVersion" -ForegroundColor Cyan
foreach ($i in $result.Items) {
    Write-Host ('  {0,-6}' -f $i.Level) -ForegroundColor $colors[$i.Level] -NoNewline
    Write-Host (' {0}: {1}' -f $i.Check, $i.Detail)
}
Write-Host ''
Write-Host ('  VERDICT: {0}' -f $result.Verdict) -ForegroundColor $colors[$result.Verdict]
Write-Host "  Guide:   $Guide"
try {
    $dir = Join-Path $OutputDir ("{0}_{1}_dec2026" -f $env:COMPUTERNAME, (Get-Date -Format 'yyyyMMdd-HHmmss'))
    New-Item -ItemType Directory -Path $dir -Force | Out-Null
    $result | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath (Join-Path $dir 'result.json') -Encoding UTF8
    $result.Items | ForEach-Object { '{0,-6} {1}: {2}' -f $_.Level, $_.Check, $_.Detail } | Set-Content -LiteralPath (Join-Path $dir 'summary.txt') -Encoding UTF8
    Write-Host "  Report:  $dir"
} catch { Write-Host "  (could not save report: $($_.Exception.Message))" -ForegroundColor Yellow }

$global:LASTEXITCODE = switch ($result.Verdict) { 'ALERT' { 3 } 'CHECK' { 1 } default { 0 } }
if ($MyInvocation.InvocationName -ne '.' -and -not $PSSenderInfo) { exit $global:LASTEXITCODE }
$result
