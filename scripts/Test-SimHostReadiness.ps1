#Requires -Version 7.2
<#
.SYNOPSIS
Read-only checks that this host can run an isolated simulated build. Changes nothing.

.DESCRIPTION
Exit 0 when ready, 2 when not (same code Invoke-SimBuild.ps1 uses).
With -PassThru, returns [pscustomobject]@{ Ready; Checks } instead of exiting.

.EXAMPLE
pwsh -File scripts\Test-SimHostReadiness.ps1 -BaseVhdx D:\Hyper-V\AutopilotSim\Base.vhdx `
  -WorkDir D:\Hyper-V\AutopilotSim\work -SwitchName AutopilotSim-NAT
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$BaseVhdx,
    [Parameter(Mandatory)][string]$WorkDir,
    [Parameter(Mandatory)][string]$SwitchName,
    [string]$GuestCredentialSecret = 'AutopilotSimGuestAdmin',
    [int]$MinFreeGB = 20,
    [switch]$PassThru
)
$ErrorActionPreference = 'Stop'
$checks = [System.Collections.Generic.List[object]]::new()
function Add-Check([string]$Name, [bool]$Ok, [string]$Detail, [string]$Severity = 'error') {
    $checks.Add([pscustomobject]@{ Check = $Name; Ok = $Ok; Severity = $Severity; Detail = $Detail })
}

function Test-InSubnet([string]$Ip, [string]$Cidr) {
    $net, $bits = $Cidr -split '/'
    $toInt = { param($a) $b = ([Net.IPAddress]$a).GetAddressBytes(); [Array]::Reverse($b); [BitConverter]::ToUInt32($b, 0) }
    $mask = if ([int]$bits -eq 0) { [uint32]0 } else { [uint32]([uint32]::MaxValue -shl (32 - [int]$bits)) }
    ((& $toInt $Ip) -band $mask) -eq ((& $toInt $net) -band $mask)
}

# PowerShell
Add-Check 'PowerShell 7.2+' ($PSVersionTable.PSVersion -ge [version]'7.2') "$($PSVersionTable.PSVersion)"

# Rights: elevated admin or Hyper-V Administrators (S-1-5-32-578)
$id = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = [Security.Principal.WindowsPrincipal]::new($id)
$isAdmin = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
$isHvAdmin = $id.Groups.Value -contains 'S-1-5-32-578'
Add-Check 'Hyper-V rights' ($isAdmin -or $isHvAdmin) "admin=$isAdmin hyperVAdmins=$isHvAdmin"

# Hyper-V
$hvModule = [bool](Get-Module -ListAvailable -Name Hyper-V)
$vmms = Get-Service vmms -ErrorAction SilentlyContinue
Add-Check 'Hyper-V module' $hvModule 'Get-Module -ListAvailable Hyper-V'
Add-Check 'vmms running' ($vmms -and $vmms.Status -eq 'Running') "$($vmms.Status)"

$hvOk = $hvModule -and $vmms -and $vmms.Status -eq 'Running' -and ($isAdmin -or $isHvAdmin)
if ($hvOk) { Import-Module Hyper-V -ErrorAction Stop }

# Base disk: exists, is a parent-capable disk, not attached, not in use, ideally read-only
if (Test-Path -LiteralPath $BaseVhdx) {
    Add-Check 'Base.vhdx exists' $true $BaseVhdx
    Add-Check 'Base is .vhdx' ($BaseVhdx -like '*.vhdx') 'Gen 2 VMs need VHDX'
    $item = Get-Item -LiteralPath $BaseVhdx
    Add-Check 'Base read-only attribute' $item.IsReadOnly 'Recommended: attrib +R Base.vhdx so nothing can write it' 'warn'
    if ($hvOk) {
        $vhd = Get-VHD -Path $BaseVhdx
        Add-Check 'Base not differencing' ($vhd.VhdType -ne 'Differencing') "VhdType=$($vhd.VhdType)"
        Add-Check 'Base not mounted' (-not $vhd.Attached) "Attached=$($vhd.Attached)"
        $users = Get-VM | Get-VMHardDiskDrive | Where-Object Path -EQ $BaseVhdx
        Add-Check 'Base not attached to a VM' (-not $users) (($users.VMName) -join ', ')
    }
    # ASSUMPTION: Base.vhdx is sysprepped (/generalize /oobe), Gen 2/UEFI, workgroup (never domain or Entra joined),
    # and its OOBE is completed by an unattend.xml (baked in, or -UnattendPath). Not verifiable from the host.
}
else {
    Add-Check 'Base.vhdx exists' $false $BaseVhdx
}

# Switch: Internal + NetNat only (no External switch for the guest)
if ($hvOk) {
    $sw = Get-VMSwitch -Name $SwitchName -ErrorAction SilentlyContinue
    if (-not $sw) {
        Add-Check 'vSwitch exists' $false "$SwitchName not found"
    }
    else {
        Add-Check 'vSwitch is Internal (NAT)' ($sw.SwitchType -eq 'Internal') "SwitchType=$($sw.SwitchType)"
        $ip = Get-NetIPAddress -InterfaceAlias "vEthernet ($SwitchName)" -AddressFamily IPv4 -ErrorAction SilentlyContinue |
            Select-Object -First 1
        $nat = Get-NetNat -ErrorAction SilentlyContinue |
            Where-Object { $ip -and (Test-InSubnet $ip.IPAddress $_.InternalIPInterfaceAddressPrefix) }
        Add-Check 'NetNat covers switch subnet' ([bool]$nat) "hostIp=$($ip.IPAddress) nat=$($nat.Name)"
        # NAT hides the guest but does not stop it reaching what the host can reach. The guest-side
        # preflight (domain/Entra/MDM join check) and a workgroup base image are what keep it off corp AD.
        Add-Check 'Isolation reminder' $true 'NAT guest can reach anything the host routes to; keep base image workgroup and no corp DNS' 'warn'
    }

    $orphans = Get-VM -Name 'apsim-*' -ErrorAction SilentlyContinue
    Add-Check 'No orphaned apsim-* VMs' (-not $orphans) (($orphans.Name) -join ', ') 'warn'
}

# Work dir and free space
if (Test-Path -LiteralPath $WorkDir) {
    $drive = [IO.DriveInfo]::new([IO.Path]::GetPathRoot((Resolve-Path $WorkDir).Path))
    $freeGB = [math]::Round($drive.AvailableFreeSpace / 1GB, 1)
    Add-Check "Free space >= $MinFreeGB GB" ($freeGB -ge $MinFreeGB) "$freeGB GB free on $($drive.Name)"
}
else {
    Add-Check 'Work dir exists' $false $WorkDir
}

# Guest credential in SecretManagement (presence only; value is not read here)
$sm = [bool](Get-Module -ListAvailable -Name Microsoft.PowerShell.SecretManagement)
Add-Check 'SecretManagement installed' $sm 'Install-Module Microsoft.PowerShell.SecretManagement, Microsoft.PowerShell.SecretStore'
if ($sm) {
    $info = Get-SecretInfo -Name $GuestCredentialSecret -ErrorAction SilentlyContinue
    Add-Check 'Guest credential secret' ([bool]$info) "$GuestCredentialSecret (type $($info.Type))"
}

$ready = -not ($checks | Where-Object { -not $_.Ok -and $_.Severity -eq 'error' })
if ($PassThru) { return [pscustomobject]@{ Ready = $ready; Checks = $checks } }
$checks | Format-Table -AutoSize
if ($ready) { Write-Host 'Host is READY.'; exit 0 } else { Write-Host 'Host is NOT ready.'; exit 2 }
