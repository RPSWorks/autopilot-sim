function Get-SimTelemetry {
    <# Copies the guest's events.json out over PowerShell Direct into the run folder. #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][System.Management.Automation.Runspaces.PSSession]$Session,
        [Parameter(Mandatory)][string]$RunDir,
        [string]$GuestRoot = 'C:\AutopilotSim'
    )
    $dest = Join-Path $RunDir 'guest-events.json'
    Copy-Item -FromSession $Session -Path "$GuestRoot\telemetry\events.json" -Destination $dest -Force -ErrorAction Stop
    $dest
}

function Write-SimTelemetry {
    <#
    .SYNOPSIS
    Merges host events with guest-events.json (if any) into telemetry.json, the file
    the Python server ingests. Format: AGENTS.md "Telemetry contract".
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$RunId,
        [Parameter(Mandatory)][string]$RunDir,
        [Parameter(Mandatory)][System.Collections.Generic.List[object]]$HostEvents
    )
    $all = [System.Collections.Generic.List[object]]::new()
    foreach ($e in $HostEvents) { $all.Add($e) }

    $guestFile = Join-Path $RunDir 'guest-events.json'
    if (Test-Path -LiteralPath $guestFile) {
        $guest = Get-Content -LiteralPath $guestFile -Raw | ConvertFrom-Json -AsHashtable
        foreach ($e in @($guest['events'])) { $e['source'] = 'guest'; $all.Add($e) }
    }

    $doc = [ordered]@{
        run_id = $RunId
        host   = $env:COMPUTERNAME
        events = @($all | Sort-Object { $_['start'] })
    }
    $out = Join-Path $RunDir 'telemetry.json'
    $doc | ConvertTo-Json -Depth 10 | Set-Content -LiteralPath $out -Encoding utf8NoBOM
    $out
}
