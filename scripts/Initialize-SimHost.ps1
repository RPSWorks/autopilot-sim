#Requires -Version 7.2
#Requires -RunAsAdministrator
<#
.SYNOPSIS
One-time, elevated host setup for autopilot-sim. Safe to re-run; each step skips if already done.

.DESCRIPTION
1. Checks Hyper-V is enabled (does not enable it: that needs a reboot, so it tells you the command).
2. Creates the work folder.
3. Creates an Internal vSwitch + NetNat (default 192.168.250.0/24). No External switch, no DHCP.
4. Installs SecretManagement/SecretStore for the current user and stores the guest local-admin
   credential as a PSCredential secret (you type it once).
5. If -IsoPath is given: builds Base.vhdx straight from a Windows 11 Enterprise ISO
   (applies install.wim to a GPT/UEFI VHDX; a freshly applied image is already generalized,
   so no manual install or sysprep), writes an unattend.xml that skips OOBE and creates the
   local admin, and marks Base.vhdx read-only.
6. Writes/updates the [hyperv] section of config/sim.toml.

Nothing here touches Entra, Intune or AD.

.EXAMPLE
# elevated PowerShell 7
.\scripts\Initialize-SimHost.ps1 -IsoPath D:\ISO\Win11_Enterprise_Eval_x64.iso
#>
[CmdletBinding()]
param(
    [string]$Root = 'D:\Hyper-V\AutopilotSim',
    [string]$SwitchName = 'AutopilotSim-NAT',
    [string]$NatPrefix = '192.168.250.0/24',
    [string]$HostGatewayIp = '192.168.250.1',
    [string]$GuestCredentialSecret = 'AutopilotSimGuestAdmin',
    [string]$GuestAdminName = 'simadmin',
    [string]$IsoPath,
    [string]$Edition = 'Windows 11 Enterprise*',
    [int]$BaseSizeGB = 64
)
$ErrorActionPreference = 'Stop'
$repo = Split-Path $PSScriptRoot -Parent
$work = Join-Path $Root 'work'
$base = Join-Path $Root 'Base.vhdx'
function Step([string]$m) { Write-Host "`n== $m" -ForegroundColor Cyan }

# 1. Hyper-V -----------------------------------------------------------------
Step 'Hyper-V'
$feature = Get-WindowsOptionalFeature -Online -FeatureName Microsoft-Hyper-V-All
if ($feature.State -ne 'Enabled') {
    Write-Warning 'Hyper-V is not enabled. Run this, reboot, then re-run this script:'
    Write-Host '  Enable-WindowsOptionalFeature -Online -FeatureName Microsoft-Hyper-V-All -All'
    exit 2
}
Import-Module Hyper-V
Write-Host 'enabled'

# 2. Folders -------------------------------------------------------------------
Step 'Folders'
New-Item -ItemType Directory -Force -Path $Root, $work | Out-Null
Write-Host $work

# 3. NAT switch ------------------------------------------------------------------
Step "NAT switch $SwitchName ($NatPrefix)"
if (-not (Get-VMSwitch -Name $SwitchName -ErrorAction SilentlyContinue)) {
    New-VMSwitch -Name $SwitchName -SwitchType Internal | Out-Null
    Write-Host 'created Internal switch'
}
$alias = "vEthernet ($SwitchName)"
$bits = [int]($NatPrefix -split '/')[1]
if (-not (Get-NetIPAddress -InterfaceAlias $alias -IPAddress $HostGatewayIp -ErrorAction SilentlyContinue)) {
    New-NetIPAddress -InterfaceAlias $alias -IPAddress $HostGatewayIp -PrefixLength $bits | Out-Null
    Write-Host "host gateway $HostGatewayIp/$bits"
}
$nat = Get-NetNat -ErrorAction SilentlyContinue | Where-Object InternalIPInterfaceAddressPrefix -EQ $NatPrefix
if (-not $nat) {
    # Windows supports one NetNat per host in most builds; an existing one with another prefix must be removed by you.
    New-NetNat -Name $SwitchName -InternalIPInterfaceAddressPrefix $NatPrefix | Out-Null
    Write-Host 'created NetNat'
}
Write-Host 'ok (guest gets a static IP from Invoke-SimBuild; there is no DHCP on this switch)'

# 4. Guest credential --------------------------------------------------------------
Step "Guest credential secret '$GuestCredentialSecret'"
foreach ($m in 'Microsoft.PowerShell.SecretManagement', 'Microsoft.PowerShell.SecretStore') {
    if (-not (Get-Module -ListAvailable -Name $m)) { Install-Module $m -Scope CurrentUser -Repository PSGallery -Force }
}
Import-Module Microsoft.PowerShell.SecretManagement, Microsoft.PowerShell.SecretStore
if (-not (Get-SecretVault -ErrorAction SilentlyContinue)) {
    Register-SecretVault -Name LocalStore -ModuleName Microsoft.PowerShell.SecretStore -DefaultVault
    # The runner is started non-interactively by the MCP server, so a store that prompts for a
    # password would block it. Only applied to the vault this script just created; an existing
    # vault of yours is left as is (unlock it before a run, or set this yourself).
    # Trade-off: the throwaway-VM credential is protected by your Windows profile, not a password.
    Set-SecretStoreConfiguration -Scope CurrentUser -Authentication None -Interaction None -Confirm:$false
}
$cred = $null
if (Get-SecretInfo -Name $GuestCredentialSecret -ErrorAction SilentlyContinue) {
    $cred = Get-Secret -Name $GuestCredentialSecret
    Write-Host "already stored (user $($cred.UserName))"
}
else {
    $cred = Get-Credential -UserName $GuestAdminName -Message 'Local admin for the throwaway guest VM (not a real account)'
    Set-Secret -Name $GuestCredentialSecret -Secret $cred
    Write-Host 'stored'
}

# 5. Base.vhdx from ISO ---------------------------------------------------------------
Step 'Base.vhdx'
if (Test-Path -LiteralPath $base) {
    Write-Host "exists: $base (delete it yourself to rebuild)"
}
elseif (-not $IsoPath) {
    Write-Warning 'No Base.vhdx and no -IsoPath. Re-run with -IsoPath <Windows 11 Enterprise ISO>.'
}
else {
    $iso = Mount-DiskImage -ImagePath (Resolve-Path $IsoPath) -PassThru
    try {
        $isoLetter = ($iso | Get-Volume).DriveLetter
        $wim = @("${isoLetter}:\sources\install.wim", "${isoLetter}:\sources\install.esd") | Where-Object { Test-Path $_ } | Select-Object -First 1
        if (-not $wim) { throw 'No install.wim/esd in the ISO.' }
        $image = Get-WindowsImage -ImagePath $wim | Where-Object ImageName -Like $Edition | Select-Object -First 1
        if (-not $image) { throw "No image matching '$Edition' in $wim. Available: $((Get-WindowsImage -ImagePath $wim).ImageName -join ', ')" }
        Write-Host "applying '$($image.ImageName)' (index $($image.ImageIndex)); this takes several minutes"

        New-VHD -Path $base -SizeBytes ([int64]$BaseSizeGB * 1GB) -Dynamic | Out-Null
        $disk = Mount-VHD -Path $base -Passthru | Get-Disk
        try {
            Initialize-Disk -Number $disk.Number -PartitionStyle GPT
            $efi = New-Partition -DiskNumber $disk.Number -Size 260MB -GptType '{c12a7328-f81f-11d2-ba4b-00a0c93ec93b}' -AssignDriveLetter
            Format-Volume -Partition $efi -FileSystem FAT32 -NewFileSystemLabel System -Confirm:$false | Out-Null
            New-Partition -DiskNumber $disk.Number -Size 16MB -GptType '{e3c9e316-0b5c-4db8-817d-f92df00215ae}' | Out-Null
            $os = New-Partition -DiskNumber $disk.Number -UseMaximumSize -AssignDriveLetter
            Format-Volume -Partition $os -FileSystem NTFS -NewFileSystemLabel Windows -Confirm:$false | Out-Null
            $osRoot = "$($os.DriveLetter):\"
            $efiRoot = "$($efi.DriveLetter):"

            Expand-WindowsImage -ImagePath $wim -Index $image.ImageIndex -ApplyPath $osRoot | Out-Null
            & bcdboot.exe "${osRoot}Windows" /s $efiRoot /f UEFI | Out-Host
            if ($LASTEXITCODE -ne 0) { throw "bcdboot failed ($LASTEXITCODE)" }

            # unattend: skip OOBE, create the local admin, workgroup only. Password is base64-encoded
            # (Windows' own unattend format, not encryption); Base.vhdx stays on this host.
            $pwB64 = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($cred.GetNetworkCredential().Password + 'Password'))
            $user = $cred.UserName.Split('\')[-1]
            $arch = 'amd64'
            $unattend = @"
<?xml version="1.0" encoding="utf-8"?>
<unattend xmlns="urn:schemas-microsoft-com:unattend" xmlns:wcm="http://schemas.microsoft.com/WMIConfig/2002/State">
  <settings pass="specialize">
    <component name="Microsoft-Windows-Shell-Setup" processorArchitecture="$arch" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS">
      <ComputerName>*</ComputerName>
    </component>
  </settings>
  <settings pass="oobeSystem">
    <component name="Microsoft-Windows-International-Core" processorArchitecture="$arch" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS">
      <InputLocale>en-US</InputLocale><SystemLocale>en-US</SystemLocale><UILanguage>en-US</UILanguage><UserLocale>en-US</UserLocale>
    </component>
    <component name="Microsoft-Windows-Shell-Setup" processorArchitecture="$arch" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS">
      <OOBE>
        <HideEULAPage>true</HideEULAPage>
        <HideOEMRegistrationScreen>true</HideOEMRegistrationScreen>
        <HideOnlineAccountScreens>true</HideOnlineAccountScreens>
        <HideWirelessSetupInOOBE>true</HideWirelessSetupInOOBE>
        <ProtectYourPC>3</ProtectYourPC>
      </OOBE>
      <UserAccounts>
        <LocalAccounts>
          <LocalAccount wcm:action="add">
            <Name>$user</Name><Group>Administrators</Group>
            <Password><Value>$pwB64</Value><PlainText>false</PlainText></Password>
          </LocalAccount>
        </LocalAccounts>
      </UserAccounts>
    </component>
  </settings>
</unattend>
"@
            $panther = Join-Path $osRoot 'Windows\Panther'
            New-Item -ItemType Directory -Force -Path $panther | Out-Null
            Set-Content -LiteralPath (Join-Path $panther 'unattend.xml') -Value $unattend -Encoding utf8
        }
        finally {
            Dismount-VHD -Path $base
        }
        Set-ItemProperty -LiteralPath $base -Name IsReadOnly -Value $true
        Write-Host "built and marked read-only: $base"
        # ASSUMPTION: first boot of each differencing child runs specialize + OOBE from this unattend
        # (a few minutes, counted in the vm_boot phase). Verify on the first live run.
    }
    finally {
        Dismount-DiskImage -ImagePath (Resolve-Path $IsoPath) | Out-Null
    }
}

# 6. config/sim.toml -----------------------------------------------------------------------
Step 'config/sim.toml'
$cfgPath = Join-Path $repo 'config\sim.toml'
if (-not (Test-Path $cfgPath)) { Copy-Item (Join-Path $repo 'config\sim.example.toml') $cfgPath }
$text = Get-Content -LiteralPath $cfgPath -Raw
$esc = { param($p) $p.Replace('\', '\\') }
$text = $text -replace '(?m)^base_vhdx\s*=.*$', ("base_vhdx = `"$(& $esc $base)`"")
$text = $text -replace '(?m)^work_dir\s*=.*$', ("work_dir = `"$(& $esc $work)`"")
$text = $text -replace '(?m)^switch_name\s*=.*$', ("switch_name = `"$SwitchName`"")
$text = $text -replace '(?m)^guest_credential_secret\s*=.*$', ("guest_credential_secret = `"$GuestCredentialSecret`"")
Set-Content -LiteralPath $cfgPath -Value $text -Encoding utf8NoBOM
Write-Host $cfgPath

Step 'Readiness'
& (Join-Path $PSScriptRoot 'Test-SimHostReadiness.ps1') -BaseVhdx $base -WorkDir $work -SwitchName $SwitchName -GuestCredentialSecret $GuestCredentialSecret
