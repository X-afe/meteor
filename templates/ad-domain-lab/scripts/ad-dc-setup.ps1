# SPDX-License-Identifier: MIT
<#
.SYNOPSIS
    Promotes a Windows Server 2022 VM to an Active Directory Forest Root Domain Controller.
#>
[CmdletBinding()]
param(
    [string]$DomainName = "meteor.local",
    [string]$NetBIOSName = "",
    [string]$AdminPassword = ""
)

$ErrorActionPreference = "Stop"

if ([string]::IsNullOrWhiteSpace($DomainName)) {
    throw "DomainName must not be empty."
}
if ([string]::IsNullOrWhiteSpace($AdminPassword)) {
    throw "AdminPassword is required for SafeModeAdministratorPassword."
}

if ([string]::IsNullOrWhiteSpace($NetBIOSName)) {
    $firstLabel = ($DomainName.Split(".")[0]).ToUpperInvariant()
    $NetBIOSName = ($firstLabel -replace "[^A-Z0-9-]", "")
    if ($NetBIOSName.Length -gt 15) {
        $NetBIOSName = $NetBIOSName.Substring(0, 15)
    }
    if ([string]::IsNullOrWhiteSpace($NetBIOSName)) {
        $NetBIOSName = "METEOR"
    }
}

$existingRole = Get-WindowsFeature -Name AD-Domain-Services
if (-not $existingRole.Installed) {
    Install-WindowsFeature -Name AD-Domain-Services -IncludeManagementTools | Out-Null
}

Import-Module ADDSDeployment

$cs = Get-CimInstance -ClassName Win32_ComputerSystem
if ($cs.DomainRole -ge 4) {
    Write-Output "Host is already an Active Directory Domain Controller ($($cs.Domain))."
    exit 0
}

$securePass = ConvertTo-SecureString -String $AdminPassword -AsPlainText -Force
Install-ADDSForest `
    -DomainName $DomainName `
    -DomainNetbiosName $NetBIOSName `
    -SafeModeAdministratorPassword $securePass `
    -InstallDns:$true `
    -NoRebootOnCompletion:$true `
    -Force:$true

exit 3010
