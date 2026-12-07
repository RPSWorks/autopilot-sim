<#
.SYNOPSIS
Runs INSIDE the ephemeral guest VM. Executes the staged payload and writes events.json.

.NOTES
Must stay Windows PowerShell 5.1 compatible (the guest's in-box shell): no ternary,
no ??, no ConvertFrom-Json -AsHashtable, no pipeline chain operators.

Order: guest_preflight -> settings_catalog -> script_exec -> app_install/detection_eval.
ASSUMPTION: sequential order approximates IME; real IME interleaves. Tune once we have
reference timings from a real device.
ASSUMPTION: reboot return codes (soft/hard) are recorded, not acted on.
#>
param(
    [string]$ManifestPath = 'C:\AutopilotSim\payload\manifest.json',
    [string]$OutPath = 'C:\AutopilotSim\telemetry\events.json'
)
$ErrorActionPreference = 'Stop'
$PayloadRoot = Split-Path -Parent $ManifestPath
$Manifest = Get-Content -LiteralPath $ManifestPath -Raw | ConvertFrom-Json
$Events = New-Object System.Collections.ArrayList
$AnyFailed = $false

function Get-Utc { (Get-Date).ToUniversalTime().ToString('o') }

function Add-SimEvent {
    param($Phase, $Name, $Start, $Status = 'ok', $ExitCode = $null, $Detail = $null)
    [void]$Events.Add([ordered]@{
        phase = $Phase; name = $Name; start = $Start; end = (Get-Utc)
        status = $Status; exit_code = $ExitCode; detail = $Detail
    })
    if ($Status -eq 'failed') { $script:AnyFailed = $true }
    Save-SimEvents
}

function Save-SimEvents {
    $doc = [ordered]@{ run_id = $Manifest.run_id; host = $env:COMPUTERNAME; events = @($Events) }
    $json = $doc | ConvertTo-Json -Depth 10
    [IO.File]::WriteAllText($OutPath, $json, (New-Object System.Text.UTF8Encoding($false)))
}

# ---------------------------------------------------------------- guardrail
# The guest must never be joined/enrolled anywhere. Abort before doing anything if it is.
$t = Get-Utc
$problems = @()
if ((Get-CimInstance Win32_ComputerSystem).PartOfDomain) { $problems += 'domain joined' }
$ds = (& dsregcmd.exe /status) -join "`n"
if ($ds -match 'AzureAdJoined\s*:\s*YES') { $problems += 'Entra joined' }
if ($ds -match 'EnterpriseJoined\s*:\s*YES') { $problems += 'enterprise joined' }
Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Enrollments' -ErrorAction SilentlyContinue | ForEach-Object {
    $p = Get-ItemProperty $_.PSPath -ErrorAction SilentlyContinue
    if ($p -and $p.PSObject.Properties['ProviderID'] -and $p.ProviderID -eq 'MS DM Server') { $problems += 'MDM enrolled' }
}
if ($problems.Count -gt 0) {
    Add-SimEvent 'guest_preflight' 'isolation' $t 'failed' $null @{ problems = $problems }
    exit 1
}
Add-SimEvent 'guest_preflight' 'isolation' $t 'ok' $null @{ checked = @('domain', 'entra', 'mdm') }

# ---------------------------------------------------------------- helpers
function Invoke-AsSystem {
    <# Runs a command line as SYSTEM via a one-shot scheduled task, like IME does for device context. #>
    param([string]$CommandLine, [string]$WorkDir, [int]$TimeoutMinutes = 60)
    $name = 'AutopilotSim-' + [guid]::NewGuid().ToString('N').Substring(0, 8)
    $action = New-ScheduledTaskAction -Execute "$env:SystemRoot\System32\cmd.exe" -Argument ('/s /c "' + $CommandLine + '"') -WorkingDirectory $WorkDir
    $principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
    $settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Minutes $TimeoutMinutes) -AllowStartIfOnBatteries
    Register-ScheduledTask -TaskName $name -Action $action -Principal $principal -Settings $settings | Out-Null
    try {
        Start-ScheduledTask -TaskName $name
        $deadline = (Get-Date).AddMinutes($TimeoutMinutes)
        do {
            Start-Sleep -Milliseconds 500
            $task = Get-ScheduledTask -TaskName $name
            $info = Get-ScheduledTaskInfo -TaskName $name
            # 267009 = running, 267011 = not yet run
            $pending = ($task.State -eq 'Running') -or ($info.LastTaskResult -in 267009, 267011)
        } while ($pending -and (Get-Date) -lt $deadline)
        if ($pending) { Stop-ScheduledTask -TaskName $name; return @{ exit = $null; timed_out = $true } }
        return @{ exit = [int64]$info.LastTaskResult; timed_out = $false }
    }
    finally {
        Unregister-ScheduledTask -TaskName $name -Confirm:$false -ErrorAction SilentlyContinue
    }
}

function Expand-SimPath {
    param([string]$Path, [bool]$Use32)
    if ($Use32 -and [Environment]::Is64BitOperatingSystem) {
        $Path = $Path -replace '%ProgramFiles%', ${env:ProgramFiles(x86)} -replace '%CommonProgramFiles%', ${env:CommonProgramFiles(x86)}
    }
    [Environment]::ExpandEnvironmentVariables($Path)
}

function Compare-SimValue {
    param($Actual, [string]$Operator, $Expected, [string]$Type)
    if (-not $Operator -or $Operator -eq 'notConfigured') { return $true }
    switch ($Type) {
        'version' { $a = [version]$Actual; $e = [version]$Expected }
        'integer' { $a = [int64]$Actual; $e = [int64]$Expected }
        'date'    { $a = [datetime]$Actual; $e = [datetime]$Expected }
        'size'    { $a = [double]$Actual; $e = [double]$Expected }
        default   { $a = [string]$Actual; $e = [string]$Expected }
    }
    switch ($Operator) {
        'equal' { return $a -eq $e }
        'notEqual' { return $a -ne $e }
        'greaterThan' { return $a -gt $e }
        'greaterThanOrEqual' { return $a -ge $e }
        'lessThan' { return $a -lt $e }
        'lessThanOrEqual' { return $a -le $e }
        default { throw "unknown operator $Operator" }
    }
}

function Test-SimRule {
    <# Evaluates one normalized rule (see src/autopilot_sim/intunewin/detection.py). #>
    param($Rule)
    switch ($Rule.kind) {
        'file' {
            $full = Join-Path (Expand-SimPath $Rule.path ([bool]$Rule.check_32bit_on_64)) $Rule.file_or_folder
            $exists = Test-Path -LiteralPath $full
            switch ($Rule.operation) {
                'exists' { return $exists }
                'doesNotExist' { return -not $exists }
                'notConfigured' { return $exists }
            }
            if (-not $exists) { return $false }
            $item = Get-Item -LiteralPath $full
            switch ($Rule.operation) {
                'version' { return Compare-SimValue $item.VersionInfo.FileVersionRaw $Rule.operator $Rule.value 'version' }
                'modifiedDate' { return Compare-SimValue $item.LastWriteTimeUtc $Rule.operator $Rule.value 'date' }
                'createdDate' { return Compare-SimValue $item.CreationTimeUtc $Rule.operator $Rule.value 'date' }
                'sizeInMB' { return Compare-SimValue ($item.Length / 1MB) $Rule.operator $Rule.value 'size' }
                default { throw "unsupported file operation $($Rule.operation)" }
            }
        }
        'registry' {
            $view = 'Registry64'
            if ($Rule.check_32bit_on_64) { $view = 'Registry32' }
            $hiveName, $sub = $Rule.key_path -split '\\', 2
            $hive = switch -Regex ($hiveName) {
                '^(HKEY_LOCAL_MACHINE|HKLM)$' { 'LocalMachine' }
                '^(HKEY_CURRENT_USER|HKCU)$' { 'CurrentUser' }
                '^(HKEY_CLASSES_ROOT|HKCR)$' { 'ClassesRoot' }
                default { throw "unsupported hive $hiveName" }
            }
            $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey($hive, $view)
            $key = $base.OpenSubKey($sub)
            $valueExists = $false; $value = $null
            if ($key -and $Rule.value_name) {
                $value = $key.GetValue($Rule.value_name, $null)
                $valueExists = $null -ne $value
            }
            elseif ($key) { $valueExists = $true }
            switch ($Rule.operation) {
                'exists' { return $valueExists }
                'doesNotExist' { return -not $valueExists }
                'notConfigured' { return $valueExists }
                'string' { return $valueExists -and (Compare-SimValue $value $Rule.operator $Rule.value 'string') }
                'integer' { return $valueExists -and (Compare-SimValue $value $Rule.operator $Rule.value 'integer') }
                'version' { return $valueExists -and (Compare-SimValue $value $Rule.operator $Rule.value 'version') }
                default { throw "unsupported registry operation $($Rule.operation)" }
            }
        }
        'msi' {
            $paths = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall'
            foreach ($p in $paths) {
                $k = Join-Path $p $Rule.product_code
                if (Test-Path $k) {
                    if (-not $Rule.version) { return $true }
                    return Compare-SimValue (Get-ItemProperty $k).DisplayVersion $Rule.version_operator $Rule.version 'version'
                }
            }
            return $false
        }
        'script' {
            # ASSUMPTION: detection scripts run as the PowerShell Direct admin, not SYSTEM.
            $tmp = Join-Path $env:TEMP ("apsim-detect-" + [guid]::NewGuid().ToString('N') + '.ps1')
            [IO.File]::WriteAllBytes($tmp, [Convert]::FromBase64String($Rule.script_b64))
            try {
                $exe = "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe"
                if ($Rule.run_as_32bit) { $exe = "$env:SystemRoot\SysWOW64\WindowsPowerShell\v1.0\powershell.exe" }
                $policy = 'Bypass'
                if ($Rule.enforce_signature_check) { $policy = 'AllSigned' }
                $out = & $exe -NoProfile -NonInteractive -ExecutionPolicy $policy -File $tmp 2>$null
                return ($LASTEXITCODE -eq 0) -and ([string]::Join('', @($out)).Trim().Length -gt 0)
            }
            finally { Remove-Item $tmp -Force -ErrorAction SilentlyContinue }
        }
        default { throw "unsupported rule kind $($Rule.kind)" }
    }
}

function Get-ReturnCodeType {
    param([int64]$Code, $ReturnCodes)
    foreach ($rc in @($ReturnCodes)) { if ([int64]$rc.returnCode -eq $Code) { return $rc.type } }
    $defaults = @{ 0 = 'success'; 1707 = 'success'; 3010 = 'softReboot'; 1641 = 'hardReboot'; 1618 = 'retry' }
    if ($defaults.ContainsKey($Code)) { return $defaults[$Code] }
    return 'failed'
}

# ---------------------------------------------------------------- settings catalog
foreach ($p in @($Manifest.settings_catalog)) {
    if (-not $p) { continue }
    $t = Get-Utc
    # ASSUMPTION: without MDM enrollment there is no CSP channel to apply Settings Catalog
    # policies. Recorded as 'simulated' with the setting count. TODO(Antigravity): evaluate
    # applying ./Device/Vendor/MSFT/Policy/Config settings through the MDM WMI bridge as SYSTEM.
    Add-SimEvent 'settings_catalog' $p.name $t 'simulated' $null @{ setting_count = $p.setting_count }
}

# ---------------------------------------------------------------- platform scripts
foreach ($s in @($Manifest.scripts)) {
    if (-not $s) { continue }
    $t = Get-Utc
    if ($s.run_as -eq 'user') {
        Add-SimEvent 'script_exec' $s.name $t 'skipped' $null @{ reason = 'user-context script; no user signed in' }
        continue
    }
    $file = Join-Path $PayloadRoot $s.file
    $exe = '%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe'
    if ($s.run_as_32bit) { $exe = '%SystemRoot%\SysWOW64\WindowsPowerShell\v1.0\powershell.exe' }
    $policy = 'Bypass'
    if ($s.enforce_signature_check) { $policy = 'AllSigned' }
    $r = Invoke-AsSystem -CommandLine "$exe -NoProfile -NonInteractive -ExecutionPolicy $policy -File `"$file`"" -WorkDir $PayloadRoot -TimeoutMinutes 30
    $status = 'ok'
    if ($r.timed_out -or $r.exit -ne 0) { $status = 'failed' }
    Add-SimEvent 'script_exec' $s.name $t $status $r.exit @{ timed_out = $r.timed_out }
}

# ---------------------------------------------------------------- Win32 apps
foreach ($app in @($Manifest.apps)) {
    if (-not $app) { continue }
    $t = Get-Utc
    if (-not $app.content_dir) {
        Add-SimEvent 'app_install' $app.name $t 'skipped' $null @{ reason = 'no content staged (no cdn_cache/intunewin source)' }
        continue
    }
    if ($app.run_as -eq 'user') {
        Add-SimEvent 'app_install' $app.name $t 'skipped' $null @{ reason = 'user-context install; no user signed in' }
        continue
    }
    $reqFailed = @()
    foreach ($rule in @($app.rules.requirement)) {
        if (-not $rule) { continue }
        try { if (-not (Test-SimRule $rule)) { $reqFailed += $rule.kind } } catch { $reqFailed += "$($rule.kind): $($_.Exception.Message)" }
    }
    if ($reqFailed.Count -gt 0) {
        Add-SimEvent 'app_install' $app.name $t 'skipped' $null @{ reason = 'requirements not met'; rules = $reqFailed }
        continue
    }

    $dir = Join-Path $PayloadRoot $app.content_dir
    $r = Invoke-AsSystem -CommandLine $app.install_command -WorkDir $dir -TimeoutMinutes ([int]$app.max_run_minutes)
    $type = 'timeout'
    if (-not $r.timed_out) { $type = Get-ReturnCodeType $r.exit $app.return_codes }
    $status = 'failed'
    if ($type -in 'success', 'softReboot', 'hardReboot') { $status = 'ok' }
    Add-SimEvent 'app_install' $app.name $t $status $r.exit @{ return_code_type = $type; esp_blocking = $app.esp_blocking }

    $t = Get-Utc
    $results = @()
    $detected = $true
    foreach ($rule in @($app.rules.detection)) {
        if (-not $rule) { continue }
        try { $ok = [bool](Test-SimRule $rule) } catch { $ok = $false; $results += "$($rule.kind) error: $($_.Exception.Message)" }
        $results += "$($rule.kind)=$ok"
        $detected = $detected -and $ok
    }
    $dstatus = 'failed'
    if ($detected) { $dstatus = 'ok' }
    Add-SimEvent 'detection_eval' $app.name $t $dstatus $null @{ rules = $results }
}

Save-SimEvents
if ($AnyFailed) { exit 1 } else { exit 0 }
