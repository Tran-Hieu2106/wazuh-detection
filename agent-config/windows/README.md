# Windows endpoint logging settings (configuration B)

Run in an elevated PowerShell on win-ep01:

    auditpol /set /subcategory:"Process Creation" /success:enable
    reg add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit" /v ProcessCreationIncludeCmdLine_Enabled /t REG_DWORD /d 1 /f
    New-Item -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging" -Force | Out-Null
    Set-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging" -Name EnableScriptBlockLogging -Value 1 -Type DWord

The Wazuh agent collects Sysmon and PowerShell/Operational through the windows group agent.conf (agent.conf in this folder).