
<#
.SYNOPSIS
    Wazuh Agent Production Installer + Remote Command Enablement

.DESCRIPTION
    - Detect existing Wazuh Agent installation
    - Download and install Wazuh Agent MSI
    - Enable Remote Command options
    - Backup configuration before modification
    - Remove duplicate configuration entries
    - Restart Wazuh Agent only when required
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
$MsiLogFile = "$env:TEMP\wazuh-agent-msi.log"

$script:ConfigChanged = $false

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
# Logging
# --------------------------------------------------

$LogDirectory = Split-Path -Path $LogFile -Parent

if ($LogDirectory -and -not (Test-Path -LiteralPath $LogDirectory)) {
    New-Item -ItemType Directory -Path $LogDirectory -Force | Out-Null
}

function Write-Log {
    param(
        [string]$Message,
        [string]$Level = "INFO"
    )

    $Time = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
    $Entry = "[$Time] [$Level] $Message"

    Add-Content -LiteralPath $LogFile -Value $Entry
    Write-Host $Entry
}

# --------------------------------------------------
# Detect Wazuh Installation
# --------------------------------------------------

function Get-WazuhInstallInfo {

    $RegistryPaths = @(
        "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*",
        "HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*"
    )

    $Entries = @(
        foreach ($Path in $RegistryPaths) {
            Get-ItemProperty -Path $Path -ErrorAction SilentlyContinue |
                Where-Object {
                    $_.DisplayName -like "*Wazuh*Agent*"
                }
        }
    )

    $Service = Get-CimInstance Win32_Service `
        -Filter "Name='$ServiceName'" `
        -ErrorAction SilentlyContinue

    $InstallDir = $null

    if ($Service -and $Service.PathName -match '^\s*"?(.+?\.exe)"?(?:\s|$)') {

        $AgentExe = $Matches[1]

        if (Test-Path -LiteralPath $AgentExe) {
            $InstallDir = Split-Path -Path $AgentExe -Parent
        }
    }

    if (-not $InstallDir) {

        $EntryWithLocation = $Entries |
            Where-Object {
                -not [string]::IsNullOrWhiteSpace($_.InstallLocation)
            } |
            Select-Object -First 1

        if ($EntryWithLocation) {
            $InstallDir = $EntryWithLocation.InstallLocation.Trim('"')
        }
    }

    if (-not $InstallDir) {

        $ProgramFilesX86 = [Environment]::GetEnvironmentVariable(
            "ProgramFiles(x86)"
        )

        if ($ProgramFilesX86) {
            $InstallDir = Join-Path $ProgramFilesX86 "ossec-agent"
        }
        else {
            $InstallDir = Join-Path $env:ProgramFiles "ossec-agent"
        }
    }

    [PSCustomObject]@{
        Installed  = (($null -ne $Service) -or ($Entries.Count -gt 0))
        Service    = $Service
        InstallDir = $InstallDir
        Entries    = $Entries
    }
}

# --------------------------------------------------
# Remove Existing Wazuh Agent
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
        throw "Cannot identify Wazuh MSI ProductCode."
    }

    $ProductCode = $Product.PSChildName

    $Arguments = "/x $ProductCode /qn /norestart /l*v `"$MsiLogFile`""

    $Process = Start-Process msiexec.exe `
        -ArgumentList $Arguments `
        -Wait `
        -PassThru

    if ($Process.ExitCode -notin @(0, 3010)) {
        throw "Wazuh uninstall failed. Exit code: $($Process.ExitCode)"
    }

    if ($Process.ExitCode -eq 3010) {
        Write-Log "Uninstall completed. Reboot required." "WARNING"
    }

    Write-Log "Existing Wazuh Agent removed."

    Start-Sleep -Seconds 3
}

# --------------------------------------------------
# Download and Install Wazuh Agent
# --------------------------------------------------

function Install-WazuhAgent {

    Write-Log "Downloading Wazuh Agent MSI..."

    [Net.ServicePointManager]::SecurityProtocol = `
        [Net.ServicePointManager]::SecurityProtocol -bor `
        [Net.SecurityProtocolType]::Tls12

    if (Test-Path $MsiPath) {
        Remove-Item $MsiPath -Force
    }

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

    $Arguments = "/i `"$MsiPath`" /qn /norestart WAZUH_MANAGER=`"$WazuhManager`" /l*v `"$MsiLogFile`""

    $Process = Start-Process msiexec.exe `
        -ArgumentList $Arguments `
        -Wait `
        -PassThru

    if ($Process.ExitCode -notin @(0, 3010)) {
        throw "Wazuh installation failed. Exit code: $($Process.ExitCode)"
    }

    if ($Process.ExitCode -eq 3010) {
        Write-Log "Installation completed. Reboot required." "WARNING"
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

    $ConfigExisted = Test-Path -LiteralPath $ConfigFile

    if (-not $ConfigExisted) {

        New-Item -Path $ConfigFile -ItemType File -Force | Out-Null

        Write-Log "Created local_internal_options.conf"
    }

    $Options = [ordered]@{
        "wazuh_command.remote_commands" = "1"
        "logcollector.remote_commands"  = "1"
    }

    $Lines = New-Object 'System.Collections.Generic.List[string]'

    Get-Content -LiteralPath $ConfigFile -Encoding Default |
        ForEach-Object {
            $Lines.Add([string]$_)
        }

    $Changed = $false

    foreach ($Key in $Options.Keys) {

        $Value = $Options[$Key]

        $Pattern = "^\s*$([regex]::Escape($Key))\s*="

        # Use a separate variable to avoid PowerShell's
        # automatic $Matches variable collision.

        $MatchingIndices = New-Object 'System.Collections.Generic.List[int]'

        for ($i = 0; $i -lt $Lines.Count; $i++) {

            if ($Lines[$i] -match $Pattern) {
                [void]$MatchingIndices.Add($i)
            }
        }

        if ($MatchingIndices.Count -eq 0) {

            $Lines.Add("$Key=$Value")

            Write-Log "Enabled: $Key=$Value"

            $Changed = $true
        }
        else {

            $FirstIndex = $MatchingIndices[0]
            $ExpectedLine = "$Key=$Value"

            if ($Lines[$FirstIndex] -ne $ExpectedLine) {

                $Lines[$FirstIndex] = $ExpectedLine

                Write-Log "Updated: $Key=$Value"

                $Changed = $true
            }
            else {

                Write-Log "Already enabled: $Key"
            }

            # Remove duplicate entries without deleting
            # the first valid configuration entry.

            for ($j = $MatchingIndices.Count - 1; $j -ge 1; $j--) {

                $DuplicateIndex = $MatchingIndices[$j]

                $Lines.RemoveAt($DuplicateIndex)

                Write-Log "Removed duplicate: $Key"

                $Changed = $true
            }
        }
    }

    if ($Changed) {

        if ($ConfigExisted) {

            $BackupFile = "$ConfigFile.bak-$(Get-Date -Format 'yyyyMMdd-HHmmssfff')"

            Copy-Item `
                -LiteralPath $ConfigFile `
                -Destination $BackupFile `
                -Force

            Write-Log "Configuration backup: $BackupFile"
        }

        $TempFile = "$ConfigFile.tmp"

        $Lines.ToArray() |
            Set-Content -LiteralPath $TempFile -Encoding Default

        Move-Item `
            -LiteralPath $TempFile `
            -Destination $ConfigFile `
            -Force

        Write-Log "Remote Command configuration saved."
    }
    else {

        Write-Log "Remote Command configuration already correct."
    }

    return [bool]$Changed
}

# --------------------------------------------------
# Verify Configuration
# --------------------------------------------------

function Verify-WazuhConfiguration {

    $Info = Get-WazuhInstallInfo

    $ConfigFile = Join-Path $Info.InstallDir "local_internal_options.conf"

    if (-not (Test-Path $ConfigFile)) {
        throw "Configuration file missing."
    }

    $Content = Get-Content -LiteralPath $ConfigFile

    $Required = @(
        "wazuh_command.remote_commands"
        "logcollector.remote_commands"
    )

    foreach ($Key in $Required) {

        $Pattern = "^\s*$([regex]::Escape($Key))\s*=\s*1\s*$"

        $ValidEntries = @(
            $Content | Where-Object {
                $_ -match $Pattern
            }
        )

        if ($ValidEntries.Count -ne 1) {
            throw "Verification failed: $Key is not correctly enabled."
        }

        Write-Log "Verified: $Key=1"
    }
}

# --------------------------------------------------
# Start / Restart Wazuh Agent
# --------------------------------------------------

function Start-WazuhAgent {

    $Service = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue

    if (-not $Service) {
        throw "WazuhSvc service not found."
    }

    if ($Service.Status -eq "Running") {

        if ($script:ConfigChanged) {

            Write-Log "Restarting Wazuh Agent..."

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

    $Service.WaitForStatus(
        [System.ServiceProcess.ServiceControllerStatus]::Running,
        [TimeSpan]::FromSeconds(30)
    )

    $Service.Refresh()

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
    Write-Log "Manager: $WazuhManager"
    Write-Log "============================================"

    $Info = Get-WazuhInstallInfo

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

    # Start / Restart

    Start-WazuhAgent

    # Final Status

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
