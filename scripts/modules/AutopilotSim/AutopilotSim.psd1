@{
    RootModule        = 'AutopilotSim.psm1'
    ModuleVersion     = '0.1.0'
    GUID              = '5d0f2b8e-6a7c-4f4e-9a51-3c2b7e0d9a14'
    Author            = 'autopilot-sim'
    Description       = 'Hyper-V differencing-disk runner for autopilot-sim. Ephemeral VMs only; never writes Base.vhdx.'
    PowerShellVersion = '7.2'
    # ASSUMPTION: the in-box Hyper-V module (v2) loads natively in PowerShell 7 on Windows 11.
    RequiredModules   = @()
    FunctionsToExport = @(
        'New-SimDifferencingVM'
        'New-SimUnattendXml'
        'Remove-SimDifferencingVM'
        'Send-SimPayload'
        'Get-SimTelemetry'
        'Write-SimTelemetry'
        'Wait-SimGuestReady'
        'Get-SimGuestCredential'
        'Measure-SimStep'
        'New-SimEvent'
    )
    CmdletsToExport   = @()
    VariablesToExport = @()
    AliasesToExport   = @()
}
