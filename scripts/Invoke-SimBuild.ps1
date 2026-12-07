#Requires -Version 7.2
<#
.SYNOPSIS
Runs one simulated Autopilot build in an ephemeral Hyper-V differencing-disk VM.

.DESCRIPTION
1. Takes the host-wide mutex Global\AutopilotSim-HyperV (exit 75 if busy).
2. Checks host readiness (exit 2 if not ready).
3. Branches a differencing child disk from Base.vhdx, creates a Gen 2 VM
   (Secure Boot + vTPM) on the NAT-only switch, boots it.
4. Copies the staged payload in and runs it over PowerShell Direct.
5. Copies guest telemetry out, ALWAYS tears the VM and child disk down,
   writes <RunDir>\telemetry.json, releases the mutex.

Called by src/autopilot_sim/hyperv/runner_bridge.py, or directly from a terminal.
Parameters and exit codes are a shared contract (AGENTS.md).

.EXAMPLE
pwsh -File scripts\Invoke-SimBuild.ps1 -RunId run-20261207-050000 -PayloadPath runs\run-20261207-050000\payload `
  -RunDir runs\run-20261207-050000 -BaseVhdx D:\Hyper-V\AutopilotSim\Base.vhdx -WorkDir D:\Hyper-V\AutopilotSim\work `
  -SwitchName AutopilotSim-NAT
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidatePattern('^run-\d{8}-\d{6}(-\d+)?$')][string]$RunId,
    [Parameter(Mandatory)][string]$PayloadPath,
    [Parameter(Mandatory)][string]$RunDir,
    [Parameter(Mandatory)][string]$BaseVhdx,
    [Parameter(Mandatory)][string]$WorkDir,
    [Parameter(Mandatory)][string]$SwitchName,
    [ValidateRange(2, 64)][int]$MemoryGB = 4,
    [ValidateRange(1, 32)][int]$CpuCount = 2,
    [int]$BootTimeoutSec = 900,
    [string]$GuestCredentialSecret = 'AutopilotSimGuestAdmin',
    [string]$UnattendPath
)
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'modules\AutopilotSim\AutopilotSim.psd1') -Force

$EXIT_OK = 0; $EXIT_PHASE_FAILED = 1; $EXIT_NOT_READY = 2; $EXIT_BUSY = 75
New-Item -ItemType Directory -Path $RunDir -Force | Out-Null

# ---- host-wide Hyper-V mutex -------------------------------------------------
$mutex = [System.Threading.Mutex]::new($false, 'Global\AutopilotSim-HyperV')
$owned = $false
try { $owned = $mutex.WaitOne(0) }
catch [System.Threading.AbandonedMutexException] { $owned = $true }  # previous holder died; we own it now
if (-not $owned) {
    Write-Warning 'Another autopilot-sim build holds Global\AutopilotSim-HyperV.'
    $mutex.Dispose()
    exit $EXIT_BUSY
}

$events = [System.Collections.Generic.List[object]]::new()
$exitCode = $EXIT_OK
$vm = $null
$session = $null
try {
    $ready = & (Join-Path $PSScriptRoot 'Test-SimHostReadiness.ps1') -BaseVhdx $BaseVhdx -WorkDir $WorkDir `
        -SwitchName $SwitchName -GuestCredentialSecret $GuestCredentialSecret -PassThru
    if (-not $ready.Ready) {
        $ready.Checks | Where-Object { -not $_.Ok } | Format-Table -AutoSize | Out-String | Write-Host
        $exitCode = $EXIT_NOT_READY
        throw 'Host is not ready for a simulated build.'
    }
    $cred = Get-SimGuestCredential -SecretName $GuestCredentialSecret

    $vm = Measure-SimStep -Events $events -Phase vm_provision -Name "apsim-$RunId" -ScriptBlock {
        New-SimDifferencingVM -RunId $RunId -BaseVhdx $BaseVhdx -WorkDir $WorkDir -SwitchName $SwitchName `
            -MemoryGB $MemoryGB -CpuCount $CpuCount -UnattendPath $UnattendPath
    }

    $attempts = Measure-SimStep -Events $events -Phase vm_boot -Name $vm.Name -ScriptBlock {
        Start-VM -Name $vm.Name
        Wait-SimGuestReady -VMName $vm.Name -Credential $cred -TimeoutSec $BootTimeoutSec
    }
    Write-Host "Guest ready after $attempts PowerShell Direct attempts."

    $payloadBytes = (Get-ChildItem -LiteralPath $PayloadPath -Recurse -File | Measure-Object Length -Sum).Sum
    $session = Measure-SimStep -Events $events -Phase payload_copy -Name 'PowerShell Direct copy' -Bytes $payloadBytes -ScriptBlock {
        Send-SimPayload -VMName $vm.Name -Credential $cred -PayloadPath $PayloadPath
    }

    $guestExit = Invoke-Command -Session $session -ScriptBlock {
        & 'C:\AutopilotSim\Invoke-SimGuestBuild.ps1' -ManifestPath 'C:\AutopilotSim\payload\manifest.json' `
            -OutPath 'C:\AutopilotSim\telemetry\events.json'
        $LASTEXITCODE
    }
    Get-SimTelemetry -Session $session -RunDir $RunDir | Out-Null
    if ($guestExit -ne 0) { $exitCode = $EXIT_PHASE_FAILED }
}
catch {
    Write-Host "ERROR: $($_.Exception.Message)"
    if ($exitCode -eq $EXIT_OK) { $exitCode = $EXIT_PHASE_FAILED }
}
finally {
    if ($session) { Remove-PSSession $session -ErrorAction SilentlyContinue }
    if ($vm) {
        try {
            Measure-SimStep -Events $events -Phase vm_teardown -Name $vm.Name -ScriptBlock {
                Remove-SimDifferencingVM -Name $vm.Name -ChildDisk $vm.ChildDisk -VmDir $vm.VmDir
            }
        }
        catch {
            Write-Host "TEARDOWN FAILED: $($_.Exception.Message). Remove VM '$($vm.Name)' manually."
            $exitCode = $EXIT_PHASE_FAILED
        }
    }
    try { Write-SimTelemetry -RunId $RunId -RunDir $RunDir -HostEvents $events | Out-Null }
    catch { Write-Host "Could not write telemetry.json: $($_.Exception.Message)" }
    $mutex.ReleaseMutex()
    $mutex.Dispose()
}
exit $exitCode
