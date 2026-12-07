function Send-SimPayload {
    <#
    .SYNOPSIS
    Opens a PowerShell Direct session to the guest and copies the staged payload plus the guest runner.
    Returns the open PSSession (caller removes it).
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$VMName,
        [Parameter(Mandatory)][pscredential]$Credential,
        [Parameter(Mandatory)][string]$PayloadPath,
        [string]$GuestRoot = 'C:\AutopilotSim'
    )
    if (-not (Test-Path -LiteralPath (Join-Path $PayloadPath 'manifest.json'))) {
        throw "No manifest.json in $PayloadPath"
    }
    $session = New-PSSession -VMName $VMName -Credential $Credential -ErrorAction Stop
    try {
        Invoke-Command -Session $session -ArgumentList $GuestRoot -ScriptBlock {
            param($root)
            Remove-Item -LiteralPath $root -Recurse -Force -ErrorAction SilentlyContinue
            New-Item -ItemType Directory -Force -Path "$root\payload", "$root\telemetry" | Out-Null
        }
        Copy-Item -ToSession $session -Path (Join-Path $PayloadPath '*') -Destination "$GuestRoot\payload" -Recurse -Force
        $guestScript = Join-Path $PSScriptRoot 'guest\Invoke-SimGuestBuild.ps1'
        Copy-Item -ToSession $session -Path $guestScript -Destination "$GuestRoot\Invoke-SimGuestBuild.ps1" -Force
        return $session
    }
    catch {
        Remove-PSSession $session -ErrorAction SilentlyContinue
        throw
    }
}
