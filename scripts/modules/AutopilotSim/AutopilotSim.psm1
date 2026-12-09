#Requires -Version 7.2
Set-StrictMode -Version Latest

# Public functions live one-per-file next to this module. The guest\ folder is
# copied into the VM and is never loaded on the host.
foreach ($file in Get-ChildItem -Path $PSScriptRoot -Filter '*.ps1' -File) {
    . $file.FullName
}

$script:VmPrefix = 'apsim-'

function New-SimEvent {
    <# One telemetry event in the shape AGENTS.md "Telemetry contract" defines. #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Phase,
        [Parameter(Mandatory)][string]$Name,
        [Parameter(Mandatory)][datetime]$Start,
        [datetime]$End = (Get-Date),
        [ValidateSet('ok', 'failed', 'skipped', 'simulated')][string]$Status = 'ok',
        [Nullable[int]]$ExitCode,
        [Nullable[long]]$Bytes,
        [hashtable]$Detail
    )
    [ordered]@{
        source    = 'host'
        phase     = $Phase
        name      = $Name
        start     = $Start.ToUniversalTime().ToString('o')
        end       = $End.ToUniversalTime().ToString('o')
        status    = $Status
        exit_code = $ExitCode
        bytes     = $Bytes
        detail    = $Detail
    }
}

function Measure-SimStep {
    <# Runs a script block, appends a host event to $Events, and rethrows on failure. #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][System.Collections.Generic.List[object]]$Events,
        [Parameter(Mandatory)][string]$Phase,
        [Parameter(Mandatory)][string]$Name,
        [Parameter(Mandatory)][scriptblock]$ScriptBlock,
        [Nullable[long]]$Bytes,
        [hashtable]$Detail = @{}
    )
    $start = Get-Date
    try {
        $result = & $ScriptBlock
        $Events.Add((New-SimEvent -Phase $Phase -Name $Name -Start $start -Status ok -Bytes $Bytes -Detail $Detail))
        return $result
    }
    catch {
        $Detail['error'] = $_.Exception.Message
        $Events.Add((New-SimEvent -Phase $Phase -Name $Name -Start $start -Status failed -Bytes $Bytes -Detail $Detail))
        throw
    }
}

function Get-SimGuestCredential {
    <# Local admin of the base image, from SecretManagement. Never from a file or a parameter string. #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$SecretName)
    Import-Module Microsoft.PowerShell.SecretManagement -ErrorAction Stop
    $secret = Get-Secret -Name $SecretName -ErrorAction Stop
    if ($secret -isnot [pscredential]) {
        throw "Secret '$SecretName' must be stored as a PSCredential (Set-Secret -Name $SecretName -Secret (Get-Credential))."
    }
    $secret
}

function Wait-SimGuestReady {
    <# Polls PowerShell Direct until the guest answers. Covers OOBE/specialize after sysprep. #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$VMName,
        [Parameter(Mandatory)][pscredential]$Credential,
        [int]$TimeoutSec = 900,
        [int]$PollSec = 5
    )
    $deadline = (Get-Date).AddSeconds($TimeoutSec)
    $attempts = 0
    while ((Get-Date) -lt $deadline) {
        $attempts++
        try {
            $null = Invoke-Command -VMName $VMName -Credential $Credential -ScriptBlock { $env:COMPUTERNAME } -ErrorAction Stop
            return $attempts
        }
        catch {
            Start-Sleep -Seconds $PollSec
        }
    }
    throw "Guest '$VMName' did not answer PowerShell Direct within $TimeoutSec s ($attempts attempts)."
}

Export-ModuleMember -Function New-SimDifferencingVM, New-SimUnattendXml, Remove-SimDifferencingVM, Send-SimPayload, Get-SimTelemetry, `
    Write-SimTelemetry, Wait-SimGuestReady, Get-SimGuestCredential, Measure-SimStep, New-SimEvent
