# SPDX-License-Identifier: MIT
<#
.SYNOPSIS
    Configures DNS toward the lab Domain Controller and joins a Windows VM to the AD domain.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$DCIP,
    [string]$DomainName = "meteor.local",
    [string]$AdminUser = "Administrator",
    [string]$AdminPassword = ""
)

$ErrorActionPreference = "Stop"

if ([string]::IsNullOrWhiteSpace($DCIP)) {
    throw "DCIP must not be empty."
}
if ([string]::IsNullOrWhiteSpace($DomainName)) {
    throw "DomainName must not be empty."
}
if ([string]::IsNullOrWhiteSpace($AdminPassword)) {
    throw "AdminPassword is required to join domain '$DomainName'."
}

$cs = Get-CimInstance -ClassName Win32_ComputerSystem
if ($cs.PartOfDomain -and $cs.Domain -ieq $DomainName) {
    Write-Output "Host is already joined to domain '$DomainName'."
    exit 0
}

$adapters = Get-NetAdapter | Where-Object { $_.Status -eq "Up" }
foreach ($ad in $adapters) {
    Set-DnsClientServerAddress -InterfaceIndex $ad.InterfaceIndex -ServerAddresses $DCIP -ErrorAction SilentlyContinue
}

$deadline = (Get-Date).AddSeconds(180)
$ready = $false
while ((Get-Date) -lt $deadline) {
    try {
        $tcp = New-Object System.Net.Sockets.TcpClient
        $ar = $tcp.BeginConnect($DCIP, 389, $null, $null)
        if ($ar.AsyncWaitHandle.WaitOne(2000, $false)) {
            $tcp.EndConnect($ar)
            $tcp.Close()
            $dnsOk = Resolve-DnsName -Name $DomainName -Server $DCIP -ErrorAction SilentlyContinue
            if ($dnsOk) {
                $ready = $true
                break
            }
        } else {
            $tcp.Close()
        }
    } catch {
        # Domain Controller services still starting after promotion reboot.
    }
    Start-Sleep -Seconds 3
}

if (-not $ready) {
    throw "Timed out waiting for Domain Controller '$DomainName' at '$DCIP:389'."
}

$securePass = ConvertTo-SecureString -String $AdminPassword -AsPlainText -Force
$cred = New-Object System.Management.Automation.PSCredential("$DomainName\$AdminUser", $securePass)
Add-Computer -DomainName $DomainName -Credential $cred -Force -ErrorAction Stop

exit 3010
