function Remove-SimDifferencingVM {
    <#
    .SYNOPSIS
    Turns off and deletes an apsim-* VM and its differencing disk. Refuses to delete anything else.

    .DESCRIPTION
    Safety rules: only VMs named apsim-*, only disks whose VhdType is Differencing,
    only folders named apsim-*. A parent/base disk can never be removed by this function.
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)][ValidatePattern('^apsim-')][string]$Name,
        [string[]]$ChildDisk,
        [string]$VmDir
    )
    $disks = [System.Collections.Generic.List[string]]::new()
    foreach ($c in @($ChildDisk)) { if ($c -and -not $disks.Contains($c)) { $disks.Add($c) } }

    $vm = Get-VM -Name $Name -ErrorAction SilentlyContinue
    if ($vm -and $PSCmdlet.ShouldProcess($Name, 'Turn off and remove VM')) {
        if ($vm.State -ne 'Off') { Stop-VM -VM $vm -TurnOff -Force }
        foreach ($p in (Get-VMHardDiskDrive -VM $vm).Path) { if ($p -and -not $disks.Contains($p)) { $disks.Add($p) } }
        Remove-VM -VM $vm -Force
    }

    foreach ($d in $disks) {
        if (-not (Test-Path -LiteralPath $d)) { continue }
        $info = Get-VHD -Path $d
        if ($info.VhdType -ne 'Differencing') {
            throw "Refusing to delete '$d': VhdType is $($info.VhdType), not Differencing."
        }
        if ($PSCmdlet.ShouldProcess($d, 'Delete differencing disk')) {
            Remove-Item -LiteralPath $d -Force
        }
    }

    if ($VmDir -and (Test-Path -LiteralPath $VmDir)) {
        if ((Split-Path $VmDir -Leaf) -notlike 'apsim-*') { throw "Refusing to delete folder '$VmDir'." }
        if ($PSCmdlet.ShouldProcess($VmDir, 'Delete VM folder')) {
            Remove-Item -LiteralPath $VmDir -Recurse -Force
        }
    }

    if (Get-VM -Name $Name -ErrorAction SilentlyContinue) { throw "VM '$Name' still exists after removal." }
    foreach ($d in $disks) { if (Test-Path -LiteralPath $d) { throw "Disk '$d' still exists after removal." } }
}
