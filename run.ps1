# Starts the PQC TLS Lab GUI at http://127.0.0.1:8088
# Packet capture needs administrator rights when Npcap is in "administrators only" mode,
# so this script asks Windows to run it elevated (you approve the prompt). Use -NoAdmin to skip capture.
param([switch]$NoAdmin)

$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)

if (-not $isAdmin -and -not $NoAdmin) {
    Write-Host "Asking Windows for administrator rights (needed for Wireshark capture)..."
    $shell = (Get-Process -Id $PID).Path
    Start-Process $shell -Verb RunAs -ArgumentList "-NoExit", "-ExecutionPolicy", "Bypass", "-File", "`"$($MyInvocation.MyCommand.Path)`""
    exit
}

Set-Location $here
python app.py
