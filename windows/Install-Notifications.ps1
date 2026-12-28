#Requires -Version 5.1
param([switch]$Remove)
$ErrorActionPreference = 'Stop'
$name = 'TriageLoom Desktop Notifications'
$key = 'HKCU:\Software\Classes\AppUserModelId\TriageLoom.Desktop'
$scriptFile = Join-Path $PSScriptRoot 'Notify.ps1'
$exe = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
$account = [Security.Principal.WindowsIdentity]::GetCurrent().Name
$task = Get-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue
if ($task -and $task.Actions.Arguments -notlike "*$scriptFile*") { throw 'Task name already in use.' }
if ($Remove) {
    if ($task) {
        Stop-ScheduledTask -TaskName $name
        Unregister-ScheduledTask -TaskName $name -Confirm:$false
    }
    if (Test-Path $key) { Remove-Item -LiteralPath $key }
    return
}
[void](New-Item -Path $key -Force)
[void](New-ItemProperty -Path $key -Name DisplayName -Value 'TriageLoom' -PropertyType String -Force)
$arguments = '-NoProfile -NonInteractive -WindowStyle Hidden -File "' + $scriptFile + '"'
$action = New-ScheduledTaskAction -Execute $exe -Argument $arguments
$trigger = New-ScheduledTaskTrigger -AtLogOn -User $account
$principal = New-ScheduledTaskPrincipal -UserId $account -LogonType Interactive -RunLevel Limited
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit ([TimeSpan]::Zero) -MultipleInstances IgnoreNew -RestartCount 5 -RestartInterval (New-TimeSpan -Minutes 1)
if ($task) { Stop-ScheduledTask -TaskName $name }
[void](Register-ScheduledTask -TaskName $name -Action $action -Trigger $trigger -Settings $settings -Principal $principal -Description 'Show local TriageLoom investigation notifications while signed in.' -Force)
Start-ScheduledTask -TaskName $name
