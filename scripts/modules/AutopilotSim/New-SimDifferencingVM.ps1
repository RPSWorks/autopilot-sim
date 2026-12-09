function New-SimDifferencingVM {
    <#
    .SYNOPSIS
    Creates an ephemeral Gen 2 VM (Secure Boot + vTPM) on a differencing child of Base.vhdx.

    .DESCRIPTION
    Base.vhdx is only ever the *parent*; all guest writes land in the child disk,
    which Remove-SimDifferencingVM deletes after the run. The VM gets no checkpoints,
    no automatic start, and is attached only to the NAT switch.

    The unattend.xml (OOBE skip + local admin) is written into the CHILD disk only,
    from -UnattendXml or -UnattendPath, so the base image never holds a password.

    If any step fails after the child disk exists, everything created so far is
    removed before the error is rethrown, so a failed provision leaves nothing behind.
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)][string]$RunId,
        [Parameter(Mandatory)][string]$BaseVhdx,
        [Parameter(Mandatory)][string]$WorkDir,
        [Parameter(Mandatory)][string]$SwitchName,
        [int]$MemoryGB = 4,
        [int]$CpuCount = 2,
        [string]$UnattendPath,
        [string]$UnattendXml
    )
    $name = "apsim-$RunId"
    if (Get-VM -Name $name -ErrorAction SilentlyContinue) { throw "VM '$name' already exists." }
    if (-not $PSCmdlet.ShouldProcess($name, 'Create differencing disk and VM')) { return }

    $vmDir = Join-Path $WorkDir $name
    $child = Join-Path $vmDir "$name.avhdx"
    $candidates = @($child, [IO.Path]::ChangeExtension($child, '.vhdx'))
    New-Item -ItemType Directory -Path $vmDir -Force | Out-Null

    try {
        # ASSUMPTION: New-VHD accepts the .avhdx extension for a differencing disk (requested naming).
        # If it refuses, fall back to .vhdx; the on-disk format is identical. Verify on first live run.
        try {
            New-VHD -Path $child -ParentPath $BaseVhdx -Differencing -ErrorAction Stop | Out-Null
        }
        catch {
            Write-Warning "New-VHD refused .avhdx ($($_.Exception.Message)); using .vhdx"
            $child = $candidates[1]
            New-VHD -Path $child -ParentPath $BaseVhdx -Differencing -ErrorAction Stop | Out-Null
        }

        if ($UnattendXml -or $UnattendPath) {
            $disk = Mount-VHD -Path $child -Passthru | Get-Disk
            try {
                $part = $disk | Get-Partition | Where-Object Type -EQ 'Basic' | Sort-Object Size -Descending | Select-Object -First 1
                if (-not $part.DriveLetter -or $part.DriveLetter -eq [char]0) {
                    $part | Add-PartitionAccessPath -AssignDriveLetter
                    $part = Get-Partition -DiskNumber $disk.Number -PartitionNumber $part.PartitionNumber
                }
                if (-not (Test-Path "$($part.DriveLetter):\Windows")) { throw 'Windows volume not found on child disk.' }
                $panther = "$($part.DriveLetter):\Windows\Panther"
                New-Item -ItemType Directory -Path $panther -Force | Out-Null
                $target = Join-Path $panther 'unattend.xml'
                if ($UnattendXml) { Set-Content -LiteralPath $target -Value $UnattendXml -Encoding utf8 }
                else { Copy-Item -Path $UnattendPath -Destination $target -Force }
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
    }
    catch {
        $err = $_
        Write-Warning "Provisioning $name failed ($($err.Exception.Message)); removing what was created."
        try { Remove-SimDifferencingVM -Name $name -ChildDisk $candidates -VmDir $vmDir -Confirm:$false }
        catch { Write-Warning "Cleanup after failed provision also failed: $($_.Exception.Message)" }
        throw $err
    }

    [pscustomobject]@{
        Name      = $name
        ChildDisk = $child
        VmDir     = $vmDir
        BaseVhdx  = $BaseVhdx
    }
}

function New-SimUnattendXml {
    <#
    .SYNOPSIS
    Builds the per-run unattend.xml (skip OOBE, create the local admin, workgroup only).

    .NOTES
    Windows' unattend format stores the password Base64-encoded (UTF-16LE + "Password"), which is
    an encoding, not encryption. That is why it is written only into each run's child disk, which
    is deleted at the end of the run, and never into Base.vhdx.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][pscredential]$Credential,
        [string]$Architecture = 'amd64',
        [string]$Locale = 'en-US'
    )
    $esc = { param([string]$s) [System.Security.SecurityElement]::Escape($s) }
    $user = & $esc ($Credential.UserName.Split('\')[-1])
    $pw = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($Credential.GetNetworkCredential().Password + 'Password'))
    $arch = & $esc $Architecture
    $loc = & $esc $Locale
    @"
<?xml version="1.0" encoding="utf-8"?>
<unattend xmlns="urn:schemas-microsoft-com:unattend" xmlns:wcm="http://schemas.microsoft.com/WMIConfig/2002/State">
  <settings pass="specialize">
    <component name="Microsoft-Windows-Shell-Setup" processorArchitecture="$arch" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS">
      <ComputerName>*</ComputerName>
    </component>
  </settings>
  <settings pass="oobeSystem">
    <component name="Microsoft-Windows-International-Core" processorArchitecture="$arch" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS">
      <InputLocale>$loc</InputLocale><SystemLocale>$loc</SystemLocale><UILanguage>$loc</UILanguage><UserLocale>$loc</UserLocale>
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
            <Password><Value>$pw</Value><PlainText>false</PlainText></Password>
          </LocalAccount>
        </LocalAccounts>
      </UserAccounts>
    </component>
  </settings>
</unattend>
"@
}
