function New-SimDifferencingVM {
    <#
    .SYNOPSIS
    Creates an ephemeral Gen 2 VM (Secure Boot + vTPM) on a differencing child of Base.vhdx.

    .DESCRIPTION
    Base.vhdx is only ever the *parent*; all guest writes land in the child disk,
    which Remove-SimDifferencingVM deletes after the run. The VM gets no checkpoints,
    no automatic start, and is attached only to the NAT switch.
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)][string]$RunId,
        [Parameter(Mandatory)][string]$BaseVhdx,
        [Parameter(Mandatory)][string]$WorkDir,
        [Parameter(Mandatory)][string]$SwitchName,
        [int]$MemoryGB = 4,
        [int]$CpuCount = 2,
        [string]$UnattendPath
    )
    $name = "apsim-$RunId"
    if (Get-VM -Name $name -ErrorAction SilentlyContinue) { throw "VM '$name' already exists." }

    $vmDir = Join-Path $WorkDir $name
    New-Item -ItemType Directory -Path $vmDir -Force | Out-Null
    $child = Join-Path $vmDir "$name.avhdx"

    if (-not $PSCmdlet.ShouldProcess($name, 'Create differencing disk and VM')) { return }

    # ASSUMPTION: New-VHD accepts the .avhdx extension for a differencing disk (requested naming).
    # If it refuses, fall back to .vhdx; the on-disk format is identical. Verify on first live run.
    try {
        New-VHD -Path $child -ParentPath $BaseVhdx -Differencing -ErrorAction Stop | Out-Null
    }
    catch {
        Write-Warning "New-VHD refused .avhdx ($($_.Exception.Message)); using .vhdx"
        $child = [IO.Path]::ChangeExtension($child, '.vhdx')
        New-VHD -Path $child -ParentPath $BaseVhdx -Differencing -ErrorAction Stop | Out-Null
    }

    if ($UnattendPath) {
        # Writes into the CHILD disk only, so OOBE completes without touching Base.vhdx.
        $disk = Mount-VHD -Path $child -Passthru | Get-Disk
        try {
            $part = $disk | Get-Partition | Where-Object Type -EQ 'Basic' | Sort-Object Size -Descending | Select-Object -First 1
            if (-not $part.DriveLetter -or $part.DriveLetter -eq [char]0) {
                $part | Add-PartitionAccessPath -AssignDriveLetter
                $part = Get-Partition -DiskNumber $disk.Number -PartitionNumber $part.PartitionNumber
            }
            $panther = "$($part.DriveLetter):\Windows\Panther"
            if (-not (Test-Path "$($part.DriveLetter):\Windows")) { throw 'Windows volume not found on child disk.' }
            New-Item -ItemType Directory -Path $panther -Force | Out-Null
            Copy-Item -Path $UnattendPath -Destination (Join-Path $panther 'unattend.xml') -Force
        }
        finally {
            Dismount-VHD -Path $child
        }
    }

    $vm = New-VM -Name $name -Generation 2 -MemoryStartupBytes ([int64]$MemoryGB * 1GB) -VHDPath $child `
        -SwitchName $SwitchName -Path $WorkDir
    Set-VM -VM $vm -ProcessorCount $CpuCount -StaticMemory -CheckpointType Disabled `
        -AutomaticCheckpointsEnabled $false -AutomaticStartAction Nothing -AutomaticStopAction TurnOff `
        -Notes "autopilot-sim $RunId - ephemeral, deleted after run"
    Set-VMFirmware -VM $vm -EnableSecureBoot On -SecureBootTemplate MicrosoftWindows
    Set-VMKeyProtector -VM $vm -NewLocalKeyProtector
    Enable-VMTPM -VM $vm
    # PowerShell Direct runs over VMBus; Guest Service Interface is only for Copy-VMFile fallback.
    Enable-VMIntegrationService -VM $vm -Name 'Guest Service Interface' -ErrorAction SilentlyContinue

    [pscustomobject]@{
        Name      = $name
        ChildDisk = $child
        VmDir     = $vmDir
        BaseVhdx  = $BaseVhdx
    }
}
