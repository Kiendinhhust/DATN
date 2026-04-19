# Remediation: Disable SMBv1 (CIS Benchmark for Windows)
# Backup is handled by the agent BEFORE calling this script.
#Requires -RunAsAdministrator

Write-Host "[DATN] Disabling SMBv1 protocol..."

try {
    # Disable SMBv1 server
    Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force -ErrorAction Stop
    Write-Host "[DATN] SMBv1 Server disabled."

    # Disable SMBv1 client via registry
    Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters" `
        -Name "EnableSecuritySignature" -Value 1 -Type DWord -Force

    # Disable via Windows Features (Windows 10/Server 2016+)
    $feature = Get-WindowsOptionalFeature -Online -FeatureName SMB1Protocol -ErrorAction SilentlyContinue
    if ($feature -and $feature.State -eq "Enabled") {
        Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol -NoRestart -ErrorAction Stop
        Write-Host "[DATN] SMBv1 Windows Feature disabled."
    }

    Write-Host "[DATN] SMBv1 disabled successfully. Reboot may be required."
    exit 0
} catch {
    Write-Error "[DATN] Failed to disable SMBv1: $_"
    exit 1
}
