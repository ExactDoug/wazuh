
<#
.SYNOPSIS
    Wazuh Agent Production Installer + Remote Command Enablement

.DESCRIPTION
    - Detect existing Wazuh Agent installation
    - Download and install Wazuh Agent MSI
    - Enable Wazuh Remote Commands
    - Backup local_internal_options.conf before modification
    - Restart Wazuh service only when required
    - Verify configuration and service status
    - Maintain installation logs

.AUTHOR
    SOC Automation
#>

param(
    [string]$WazuhManager = "172.25.33.2",

    [string]$WazuhVersionUrl = "https://packages.wazuh.com/4.x/windows/wazuh-agent-4.14.10-1.msi",

    [switch]$ForceReinstall,

    [string]$LogFile = "$env:TEMP\wazuh-install.log"
)

$ErrorActionPreference = "Stop"

$ServiceName = "WazuhSvc"
$MsiPath = "$env:TEMP\wazuh-agent.msi"

# --------------------------------------------------
# Logging
# --------------------------------------------------

function Write-Log {
    param(
        [string]$Message,
        [string]$Level = "INFO"
    )

    $Time = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
    $LogEntry = "[$Time] [$Level] $Message"

    Add-Content -Path $LogFile -Value $LogEntry
    Write-Host $LogEntry
}

# --------------------------------------------------
# Administrator Check
# --------------------------------------------------

$Identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$Principal = New-Object Security.Principal.WindowsPrincipal($Identity)

if (-not $Principal.IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator
)) {
    Write-Host "ERROR: Run as Administrator." -ForegroundColor Red
    exit 1
}

# --------------------------------------------------
# Find Existing Wazuh Installation
# --------------------------------------------------

function Get-WazuhInstallInfo {

    $RegistryPaths = @(
        "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*",
        "HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*"
    )

    $Entries = foreach ($Path in $RegistryPaths) {
        Get-ItemProperty -Path $Path -ErrorAction SilentlyContinue |
            Where-Object {
                $_.DisplayName -like "*Wazuh*Agent*"
            }
    }

    $Entries = @($Entries)

    $Service = Get-CimInstance Win32_Service `
        -Filter "Name='$ServiceName'" `
        -ErrorAction SilentlyContinue

    $InstallDir = $null

    if ($Service -and $Service.PathName -match '^\s*"?(.+?\.exe)"?(?:\s|$)') {
        $InstallDir = Split-Path $Matches[1] -Parent
    }

    if (-not $InstallDir -and $Entries.Count -gt 0) {
        $InstallDir = $Entries[0].InstallLocation
    }

    if (-not $InstallDir) {
        $InstallDir = Join-Path ${env:ProgramFiles(x86)} "ossec-agent"
    }

    [PSCustomObject]@{
        Installed  = ($null -ne $Service -or $Entries.Count -gt 0)
        Service    = $Service
        InstallDir = $InstallDir
        Entries    = $Entries
    }
}

# --------------------------------------------------
# Uninstall Existing Agent
# --------------------------------------------------

function Remove-ExistingWazuh {

    $Info = Get-WazuhInstallInfo

    if (-not $Info.Installed) {
        return
    }

    Write-Log "Removing existing Wazuh Agent..."

    $Product = $Info.Entries |
        Where-Object {
            $_.PSChildName -match '^\{[0-9A-Fa-f-]{36}\}$'
        } |
        Select-Object -First 1

    if (-not $Product) {
        throw "Cannot identify Wazuh MSI ProductCode for safe removal."
    }

    $ProductCode = $Product.PSChildName

    $Process = Start-Process msiexec.exe `
        -ArgumentList @(
            "/x"
            $ProductCode
            "/qn"
            "/norestart"
        ) `
        -Wait `
        -PassThru

    if ($Process.ExitCode -notin @(0, 3010)) {
        throw "Wazuh uninstall failed. Exit code: $($Process.ExitCode)"
    }

    Write-Log "Existing Wazuh Agent removed."

    Start-Sleep -Seconds 3
}

# --------------------------------------------------
# Install Wazuh Agent
# --------------------------------------------------

function Install-WazuhAgent {

    Write-Log "Downloading Wazuh Agent MSI..."

    [Net.ServicePointManager]::SecurityProtocol = `
        [Net.ServicePointManager]::SecurityProtocol -bor `
        [Net.SecurityProtocolType]::Tls12

    Invoke-WebRequest `
        -Uri $WazuhVersionUrl `
        -OutFile $MsiPath `
        -UseBasicParsing

    if (-not (Test-Path $MsiPath)) {
        throw "MSI download failed."
    }

    if ((Get-Item $MsiPath).Length -eq 0) {
        throw "Downloaded MSI is empty."
    }

    Write-Log "MSI download completed."

    Write-Log "Installing Wazuh Agent..."

    $Arguments = @(
        "/i"
        "`"$MsiPath`""
        "/qn"
        "/norestart"
        "WAZUH_MANAGER=`"$WazuhManager`""
    )

    $Process = Start-Process msiexec.exe `
        -ArgumentList $Arguments `
        -Wait `
        -PassThru

    if ($Process.ExitCode -notin @(0, 3010)) {
        throw "Wazuh installation failed. Exit code: $($Process.ExitCode)"
    }

    if ($Process.ExitCode -eq 3010) {
        Write-Log "MSI installation requests a reboot." "WARNING"
    }

    Write-Log "Wazuh Agent installation completed."
}

# --------------------------------------------------
# Enable Remote Commands
# --------------------------------------------------

function Enable-WazuhRemoteCommands {

    $Info = Get-WazuhInstallInfo

    $InstallDir = $Info.InstallDir

    if (-not (Test-Path $InstallDir)) {
        throw "Wazuh installation directory not found: $InstallDir"
    }

    $ConfigFile = Join-Path $InstallDir "local_internal_options.conf"

    Write-Log "Remote Command configuration: $ConfigFile"

    if (-not (Test-Path $ConfigFile)) {
        New-Item -Path $ConfigFile -ItemType File -Force | Out-Null
        Write-Log "Created local_internal_options.conf"
    }

    $Options = [ordered]@{
        "wazuh_command.remote_commands" = "1"
        "logcollector.remote_commands"  = "1"
    }

    $Lines = [System.Collections.Generic.List[string]]::new()

    Get-Content -Path $ConfigFile | ForEach-Object {
        $Lines.Add($_)
    }

    $Changed = $false

    foreach ($Key in $Options.Keys) {

        $Value = $Options[$Key]
        $Pattern = "^\s*$([regex]::Escape($Key))\s*="

        $Matches = @()

        for ($i = 0; $i -lt $Lines.Count; $i++) {
            if ($Lines[$i] -match $Pattern) {
                $Matches += $i
            }
        }

        if ($Matches.Count -eq 0) {

            $Lines.Add("$Key=$Value")

            Write-Log "Enabled: $Key=$Value"

            $Changed = $true

        }
        else {

            $FirstIndex = $Matches[0]

            if ($Lines[$FirstIndex] -ne "$Key=$Value") {

                $Lines[$FirstIndex] = "$Key=$Value"

                Write-Log "Updated: $Key=$Value"

                $Changed = $true

            }

            # Remove duplicate active entries
            if ($Matches.Count -gt 1) {

                foreach ($Index in ($Matches | Sort-Object -Descending | Select-Object -Skip 1)) {
                    $Lines.RemoveAt($Index)
                    $Changed = $true
                }

                Write-Log "Removed duplicate entries: $Key"
            }

            if (-not $Changed) {
                Write-Log "Already enabled: $Key"
            }
        }
    }

    if ($Changed) {

        # Backup original configuration
        $BackupFile = "$ConfigFile.bak-$(Get-Date -Format 'yyyyMMdd-HHmmss')"

        Copy-Item -Path $ConfigFile -Destination $BackupFile -Force

        Write-Log "Configuration backup: $BackupFile"

        # Write updated configuration
        $TempFile = "$ConfigFile.tmp"

        $Lines | Set-Content -Path $TempFile -Encoding ASCII

        Move-Item -Path $TempFile -Destination $ConfigFile -Force

        Write-Log "Remote Command configuration saved."

    }
    else {

        Write-Log "Remote Command configuration already correct."

    }

    return $Changed
}

# --------------------------------------------------
# Verify Configuration
# --------------------------------------------------

function Verify-WazuhConfiguration {

    $Info = Get-WazuhInstallInfo

    $ConfigFile = Join-Path $Info.InstallDir "local_internal_options.conf"

    if (-not (Test-Path $ConfigFile)) {
        throw "Remote Command configuration file missing."
    }

    $Content = Get-Content $ConfigFile -Raw

    $Required = @(
        "wazuh_command.remote_commands"
        "logcollector.remote_commands"
    )

    foreach ($Key in $Required) {

        $Pattern = "(?m)^\s*$([regex]::Escape($Key))\s*=\s*1\s*$"

        if ($Content -notmatch $Pattern) {
            throw "Verification failed: $Key is not enabled."
        }

        Write-Log "Verified: $Key=1"
    }
}

# --------------------------------------------------
# Start / Restart Wazuh Service
# --------------------------------------------------

function Start-WazuhAgent {

    $Service = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue

    if (-not $Service) {
        throw "WazuhSvc service not found."
    }

    if ($Service.Status -eq "Running") {

        if ($script:ConfigChanged) {

            Write-Log "Restarting Wazuh Agent to apply configuration..."

            Restart-Service -Name $ServiceName -Force

        }
        else {

            Write-Log "Wazuh Agent already running. Restart not required."

        }

    }
    else {

        Write-Log "Starting Wazuh Agent..."

        Start-Service -Name $ServiceName

    }

    $Service = Get-Service -Name $ServiceName

    if ($Service.Status -ne "Running") {
        throw "Wazuh Agent failed to start."
    }

    Write-Log "Wazuh Agent service is RUNNING."
}

# --------------------------------------------------
# MAIN
# --------------------------------------------------

try {

    Write-Log "============================================"
    Write-Log "Wazuh Production Installer Started"
    Write-Log "============================================"

    $Info = Get-WazuhInstallInfo

    # Existing installation
    if ($Info.Installed) {

        if ($ForceReinstall) {

            Write-Log "ForceReinstall enabled."

            Remove-ExistingWazuh

            Install-WazuhAgent

        }
        else {

            Write-Log "Wazuh Agent already installed."
            Write-Log "Skipping MSI installation."

        }

    }
    else {

        Write-Log "Wazuh Agent not found."

        Install-WazuhAgent

    }

    # Enable Remote Commands
    Write-Log "Configuring Wazuh Remote Commands..."

    $script:ConfigChanged = Enable-WazuhRemoteCommands

    # Verify
    Verify-WazuhConfiguration

    # Start / Restart service
    Start-WazuhAgent

    # Final status
    Write-Log "============================================"
    Write-Log "INSTALLATION SUCCESSFUL"
    Write-Log "Remote Commands: ENABLED"
    Write-Log "Wazuh Service: RUNNING"
    Write-Log "============================================"

    exit 0

}
catch {

    Write-Log "ERROR: $($_.Exception.Message)" "ERROR"

    Write-Log "INSTALLATION FAILED" "ERROR"

    exit 1

}
