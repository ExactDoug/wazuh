# hybrid_sync_usb.ps1  (v3 - STORAGE-ONLY USB device control, self-installing)
#
# ONE file does everything. Run it once, elevated, from anywhere:
#
#     powershell -ExecutionPolicy Bypass -File .\hybrid_sync_usb.ps1
#
# Execution modes:
#   INSTALL MODE - run an elevated distribution copy outside both the install
#                  path and the Active Response bin path. Prepares an ownership
#                  journal, copies engine files, runs first sync, registers tasks.
#   SYNC MODE    - the installed copy or Active Response bin copy. Neither
#                  automatically adopts legacy policy; only the installed copy
#                  may receive -ActivatePolicy from the explicit installer.
# For a reviewed legacy v3 migration, see POLICY-OWNERSHIP-RECOVERY.md.
# Do NOT publish this ownership-aware release to the old fleet's shared engine
# filename. The ownership-aware distribution and shared-update filename is
# hybrid_sync_usb_owned.ps1. Installed and Active Response paths are unchanged.
#
# WHAT IT ENFORCES: the Windows Device Installation Restrictions policy, scoped
# to USB MASS STORAGE ONLY. Keyboards, mice, cameras, Bluetooth, hubs, printers
# and phones are NEVER touched by this policy in any way (no DenyUnspecified,
# no class lists) - they are structurally outside it.
#
# DESIGN (v3 - replaces the old DenyUnspecified block-all design):
#   DENY  : DenyDeviceIDs = "USB\Class_08" (the USB mass-storage interface
#           class, matched via the device's COMPATIBLE IDs) with
#           DenyDeviceIDsRetroactive=1 so already-installed drives are also
#           yanked when policy applies - not just new installs.
#   ALLOW : AllowInstanceIDs = the full instance paths (VID&PID\SERIAL) of the
#           whitelisted drives. With AllowDenyLayered=1 Windows evaluates
#           Instance-ID allows ABOVE Device-ID denies, so the whitelist wins.
#           (A plain AllowDeviceIDs VID&PID allow can NOT win here: allow and
#           deny at the same Device-ID layer -> deny takes precedence.)
#           Verified live: whitelisted stick mounts as a drive letter, and NO
#           storage-layer IDs are needed - once the deny is scoped to Class_08,
#           the USBSTOR disk / STORAGE volume children aren't denied by anything.
#   PURGE : every sync also deletes the cached devnodes of NON-whitelisted USB
#           storage (present AND absent). Windows only re-checks this policy at
#           INSTALL time, so a stick that was ever used before keeps its old
#           devnode and would sail straight through on replug - THE bug that
#           made the whitelist look ignored. With the devnode purged, every
#           plug of a non-whitelisted stick is a fresh install -> blocked.
#
# Whitelist line formats (one device per line, # = comment):
#   0781:556b                          Linux style VID:PID
#   USB\VID_0781&PID_556B              Windows hardware ID
#   USB\VID_0781&PID_556B\070B7C86...  full instance path = pin ONE exact stick
#
# Serial resolution: the policy needs full instance paths, but the whitelist
# holds VID:PID. Serials are resolved from every devnode Windows has ever seen
# for that VID:PID (present or not) and remembered in a local cache, so a
# whitelisted drive keeps working even while unplugged and across port moves.
#
# CENTRAL UPDATE: ownership-aware, active installations accept compatible
# manager-pushed updates. Legacy deployments require explicit migration first.

param(
    [switch]$ActivatePolicy,
    [switch]$ReviewedLegacyMigration
)

$journal = "HKLM:\SOFTWARE\WazuhUsbSync"
$regPath = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\DeviceInstall\Restrictions"

# BEGIN USB_POLICY_OWNERSHIP_V1
# Identical in install/sync and uninstall; no extra deployment dependency.
function Get-UsbValue($Path, $Name) {
    if (Test-Path -LiteralPath $Path -ErrorAction Stop) {
        $key = Get-Item -LiteralPath $Path -ErrorAction Stop
        if ($key.GetValueNames() -contains $Name) {
            return [pscustomobject]@{Kind=$key.GetValueKind($Name).ToString(); Value=$key.GetValue($Name)}
        }
    }
}
function Get-UsbPath($Root, $Section) {
    if ($Section -eq 'Root') { return $Root }
    if ($Section -in @('DenyDeviceIDs','AllowInstanceIDs')) { return "$Root\$Section" }
    throw "Unknown policy section $Section"
}
function Test-UsbMatch($Current,$Kind,$Value) {
    return ($null -ne $Current -and $Current.Kind -eq $Kind -and $Current.Value -ceq $Value)
}
function Ensure-UsbRegistryKey($Path) {
    if (Test-Path -LiteralPath $Path -ErrorAction Stop) { return }
    $parent = Split-Path -Path $Path -Parent
    if (-not $parent -or $parent -eq $Path) { throw "Missing registry parent: $Path" }
    Ensure-UsbRegistryKey $parent
    if (-not (Test-Path -LiteralPath $Path -ErrorAction Stop)) {
        New-Item -Path $Path -ErrorAction Stop | Out-Null
    }
}
function Set-NewUsbValue($Path,$Name,$Kind,$Value) {
    Ensure-UsbRegistryKey $Path
    if (Get-UsbValue $Path $Name) { throw "Existing value preserved: $Path\$Name" }
    New-ItemProperty -LiteralPath $Path -Name $Name -PropertyType $Kind -Value $Value -ErrorAction Stop | Out-Null
    if (-not (Test-UsbMatch (Get-UsbValue $Path $Name) $Kind $Value)) { throw "Write verification failed: $Path\$Name" }
}
function Read-UsbJournal($Journal) {
    $raw = Get-UsbValue $Journal 'Ownership'
    if (-not $raw) { return $null }
    if ($raw.Kind -ne 'String') { throw 'Invalid USB policy ownership journal type' }
    $state = ConvertFrom-Json -InputObject $raw.Value -ErrorAction Stop
    if ($state.Version -ne 1 -or $state.Active -isnot [bool] -or $null -eq $state.Entries) { throw 'Invalid ownership journal schema' }
    $seen = @{}
    foreach ($e in @($state.Entries)) {
        $id = "$($e.Section)|$($e.Name)"
        if ($seen.ContainsKey($id) -or $e.Pending -isnot [bool]) { throw "Invalid ownership record: $id" }
        $seen[$id] = $true
        if ($e.Section -eq 'Root') {
            if ($e.Name -notin @('AllowDenyLayered','DenyDeviceIDs','DenyDeviceIDsRetroactive','AllowInstanceIDs') -or
                $e.Kind -ne 'DWord' -or $e.Value -ne 1) { throw "Invalid flag record: $id" }
        } elseif ($e.Section -in @('DenyDeviceIDs','AllowInstanceIDs')) {
            if ($e.Name -notmatch '^[1-9][0-9]*$' -or $e.Kind -ne 'String' -or $e.Value -isnot [string] -or
                ($e.Section -eq 'DenyDeviceIDs' -and $e.Value -ine 'USB\Class_08') -or
                ($e.Section -eq 'AllowInstanceIDs' -and $e.Value -notmatch '^USB\\VID_[0-9A-F]{4}&PID_[0-9A-F]{4}(&MI_[0-9A-F]{2})?\\.+$')) { throw "Invalid list record: $id" }
        } else { throw "Invalid section: $id" }
    }
    return $state
}
function Save-UsbJournal($Journal,$State) {
    Ensure-UsbRegistryKey $Journal
    $json = ConvertTo-Json -InputObject $State -Depth 6 -Compress -ErrorAction Stop
    New-ItemProperty -LiteralPath $Journal -Name Ownership -PropertyType String -Value $json -Force -ErrorAction Stop | Out-Null
    if ((Get-UsbValue $Journal 'Ownership').Value -cne $json) { throw 'Ownership journal readback failed' }
}
function Find-UsbOwner($State,$Section,$Name) {
    $State.Entries | Where-Object { $_.Section -eq $Section -and $_.Name -eq $Name } | Select-Object -First 1
}
function Get-ForeignUsbPolicy {
    param($Root,$State,[switch]$IgnoreCompatible,[string[]]$Allowed=@())
    foreach ($section in @('Root','DenyDeviceIDs','AllowInstanceIDs')) {
        $path = Get-UsbPath $Root $section
        if (-not (Test-Path -LiteralPath $path -ErrorAction Stop)) { continue }
        foreach ($name in (Get-Item -LiteralPath $path -ErrorAction Stop).GetValueNames()) {
            $owner = Find-UsbOwner $State $section $name
            $current = Get-UsbValue $path $name
            if ($owner -and (Test-UsbMatch $current $owner.Kind $owner.Value)) { continue }
            # Compatible existing values are borrowed for enforcement, NOT owned.
            # A formerly requested external allow becomes a conflict on revocation.
            if ($IgnoreCompatible -and -not $owner) {
                if ($section -eq 'Root' -and $name -in @('DenyDeviceIDs','DenyDeviceIDsRetroactive','AllowDenyLayered','AllowInstanceIDs') -and
                    (Test-UsbMatch $current 'DWord' 1)) { continue }
                if ($name -match '^[1-9][0-9]*$' -and $current.Kind -eq 'String') {
                    if ($section -eq 'DenyDeviceIDs' -and $current.Value -ieq 'USB\Class_08') { continue }
                    if ($section -eq 'AllowInstanceIDs' -and $Allowed -contains $current.Value) { continue }
                }
            }
            "$section\$name"
        }
        foreach ($child in @(Get-ChildItem -LiteralPath $path -ErrorAction Stop)) {
            if ($section -ne 'Root' -or $child.PSChildName -notin @('DenyDeviceIDs','AllowInstanceIDs')) { "$section\$($child.PSChildName)" }
        }
    }
}
# Reconciliation scope is independent of ownership/cleanup scope. The latter
# remains conservative about every foreign value. For device operations,
# distinguish restrictions that cannot authorize a storage node from rules
# that might conflict with the particular node.
function Test-UsbStorageNode($Device) {
    if ($Device.Service -in @('USBSTOR','UASPSTOR')) { return $true }
    foreach ($id in @($Device.CompatibleID)) {
        if ($id -match '^USB\\Class_08(?:&|$)') { return $true }
    }
    return $false
}
function Get-UsbDevicePolicyConflicts($Root,[string[]]$Foreign,$Device,[bool]$Grant) {
    $ids = @(@($Device.HardwareID) + @($Device.CompatibleID) | Where-Object { $_ })
    foreach ($rule in @($Foreign)) {
        # Global deny-only flags cannot authorize a revoked device. For
        # grants defer to other administrators' potentially applicable rules.
        if ($rule -match '^Root\\(DenyUnspecified|DenyRemovableDevices|DenyDeviceIDsRetroactive|DenyInstanceIDsRetroactive|DenyDeviceClassesRetroactive)$') {
            if ($Grant) { $rule }
            continue
        }
        if ($rule -match '^(AllowInstanceIDs|DenyDeviceIDs)\\([1-9][0-9]*)$') {
            $section = $Matches[1]; $name = $Matches[2]
            $v = Get-UsbValue (Get-UsbPath $Root $section) $name
            if (-not $v -or $v.Kind -ne 'String') { $rule; continue }
            if ($section -eq 'AllowInstanceIDs') {
                # A separate exact authorization is not ours to override.
                if ($v.Value -ieq $Device.InstanceId) { $rule }
                continue
            }
            # A deny does not authorize a revoked device. For a grant,
            # only recognize clearly different USB interface classes as
            # unrelated; otherwise conservatively defer to external policy.
            if (-not $Grant) { continue }
            if ($v.Value -match '^USB\\Class_([0-9A-F]{2})(?:&[A-Za-z0-9_]+)*$' -and
                $Matches[1] -ine '08' -and $ids.Count -gt 0 -and $ids -notcontains $v.Value) { continue }
            $rule
            continue
        }
        if ($rule -match '^Root\\(AllowDeviceIDs|DenyInstanceIDs|AllowDeviceClasses|DenyDeviceClasses)$') {
            # A root child is reported using the same notation as a root
            # flag. Inspect it as a list; do not treat unknown schemas as safe.
            $section = $Matches[1]
            $path = "$Root\$section"
            if (-not (Test-Path -LiteralPath $path -ErrorAction Stop)) { $rule; continue }
            if ($section -like 'Deny*' -and -not $Grant) { continue }
            if ($section -notin @('AllowDeviceIDs','DenyInstanceIDs')) { $rule; continue }
            $unsafe = $false
            $key = Get-Item -LiteralPath $path -ErrorAction Stop
            foreach ($name in $key.GetValueNames()) {
                $v = Get-UsbValue $path $name
                if ($name -notmatch '^[1-9][0-9]*$' -or $v.Kind -ne 'String') { $unsafe = $true; break }
                if ($section -eq 'DenyInstanceIDs') {
                    if ($v.Value -ieq $Device.InstanceId) { $unsafe = $true; break }
                } elseif ($ids.Count -eq 0 -or $ids -contains $v.Value -or
                    $v.Value -notmatch '^USB\\Class_(?!08)[0-9A-F]{2}(?:&[A-Za-z0-9_]+)*$') {
                    # Only known-disjoint USB classes are excluded. An
                    # unfamiliar or broader external allow may be relevant.
                    $unsafe = $true; break
                }
            }
            if ($unsafe -or @(Get-ChildItem -LiteralPath $path -ErrorAction Stop).Count -gt 0) { $rule }
            continue
        }
        # Unknown global settings/classes/schema remain a conflict.
        $rule
    }
}
function Get-UsbReconciliationPlan($Root,[string[]]$Foreign,$Devices,$PresentIds,[string[]]$Allowed) {
    foreach ($dev in @($Devices)) {
        if (-not $dev.InstanceId -or -not (Test-UsbStorageNode $dev)) { continue }
        $grant = $Allowed -contains $dev.InstanceId
        if ($grant -and (-not $PresentIds[$dev.InstanceId.ToUpperInvariant()] -or $dev.Status -eq 'OK')) { continue }
        $conflicts = @(Get-UsbDevicePolicyConflicts $Root $Foreign $dev $grant | Select-Object -Unique)
        [pscustomobject]@{InstanceId=$dev.InstanceId; Grant=$grant; Conflicts=$conflicts}
    }
}
function Get-UsbMutexTimeoutExitCode([bool]$Activate) {
    if ($Activate) { return 1 }
    return 0 # ordinary overlapping trigger; no new health result
}
# Actual install orchestration calls this before replacing task definitions.
function Invoke-UsbFirstSync([scriptblock]$RunFirstSync,[scriptblock]$ConfigureTasks) {
    $code = & $RunFirstSync
    if ($code -notin @(0,3010)) { return 1 }
    & $ConfigureTasks | Out-Null
    return [int]$code
}
function Invoke-UsbVerifiedPolicyRefresh($Root,$State,[string[]]$Allowed,[scriptblock]$Refresh) {
    $code = & $Refresh
    if ($code -ne 0) { throw "gpupdate failed with exit code $code" }
    Assert-UsbPolicyReadback $Root $State $Allowed
}
function Add-OwnedUsbValue($Root,$Journal,$State,$Section,$Name,$Kind,$Value) {
    $path = Get-UsbPath $Root $Section
    $current = Get-UsbValue $path $Name
    if (Test-UsbMatch $current $Kind $Value) { return } # borrow; never claim an existing value
    if ($current -or (Find-UsbOwner $State $Section $Name)) { throw "Policy conflict: $path\$Name" }
    $entry = [pscustomobject]@{Section=$Section; Name=$Name; Kind=$Kind; Value=$Value; Pending=$true}
    $State.Entries = @($State.Entries) + $entry
    Save-UsbJournal $Journal $State
    Set-NewUsbValue $path $Name $Kind $Value
    $entry.Pending = $false
    Save-UsbJournal $Journal $State
}
function Remove-OwnedUsbValue($Root,$Journal,$State,$Entry) {
    $path = Get-UsbPath $Root $Entry.Section
    $current = Get-UsbValue $path $Entry.Name
    if ($current) {
        if ($Entry.Pending) { throw "Pending write has uncertain ownership: $path\$($Entry.Name)" }
        if (-not (Test-UsbMatch $current $Entry.Kind $Entry.Value)) { throw "Ownership conflict; preserving changed value: $path\$($Entry.Name)" }
        Remove-ItemProperty -LiteralPath $path -Name $Entry.Name -ErrorAction Stop
        if (Get-UsbValue $path $Entry.Name) { throw "Removal verification failed: $path\$($Entry.Name)" }
    }
    $State.Entries = @($State.Entries | Where-Object { $_.Section -ne $Entry.Section -or $_.Name -ne $Entry.Name })
    Save-UsbJournal $Journal $State
}
function Add-UsbListItem($Root,$Journal,$State,$Section,[string]$Value) {
    $path = Get-UsbPath $Root $Section
    $names = @()
    if (Test-Path -LiteralPath $path -ErrorAction Stop) { $names = @((Get-Item -LiteralPath $path -ErrorAction Stop).GetValueNames()) }
    foreach ($name in $names) {
        $v = Get-UsbValue $path $name
        if ($v.Kind -eq 'String' -and $v.Value -ieq $Value) { return }
    }
    $i = 1
    while ($names -contains [string]$i) { $i++ }
    Add-OwnedUsbValue $Root $Journal $State $Section ([string]$i) 'String' $Value
}
function Get-ValidUsbInstanceIds([string[]]$Allowed) {
    foreach ($id in @($Allowed)) {
        if ($id -match '^USB\\VID_[0-9A-F]{4}&PID_[0-9A-F]{4}(&MI_[0-9A-F]{2})?\\[^\\|\r\n]+$') { $id.ToUpperInvariant() }
        else { Write-Warning "Ignoring invalid USB instance ID: $id" }
    }
}
# Explicit operator recovery, never guesses ownership or edits policy itself.
function Resolve-UsbOwnershipRecord($Root,$Journal,$State,$Section,$Name,$Disposition) {
    $entry = Find-UsbOwner $State $Section $Name
    if (-not $entry) { throw "No ownership record: $Section\$Name" }
    if ($Disposition -eq 'ConfirmOwned') {
        if (-not (Test-UsbMatch (Get-UsbValue (Get-UsbPath $Root $Section) $Name) $entry.Kind $entry.Value)) {
            throw 'Cannot confirm ownership: live value differs from recorded value'
        }
        $entry.Pending = $false
    } elseif ($Disposition -eq 'KeepForeign') {
        $State.Entries = @($State.Entries | Where-Object { $_.Section -ne $Section -or $_.Name -ne $Name })
    } else { throw 'Choose ConfirmOwned or KeepForeign' }
    Save-UsbJournal $Journal $State
}
function Initialize-UsbPolicyState($Journal,[bool]$Activate,[bool]$HasLegacyState) {
    $state = Read-UsbJournal $Journal
    if (-not $state) {
        if (-not $Activate -or $HasLegacyState) { throw 'Missing ownership journal: explicit fresh install or manual legacy review required' }
        $state = [pscustomobject]@{Version=1; Active=$true; Entries=@()}
        Save-UsbJournal $Journal $state
    } elseif (-not $state.Active) {
        if (-not $Activate -or @($state.Entries).Count -gt 0) { throw 'Inactive or incomplete uninstall; resolve ownership conflicts before reinstalling' }
        $state.Active = $true
        Save-UsbJournal $Journal $state
    }
    return $state
}
# An inactive empty journal is a durable bootstrap marker. Create it before
# copying engine files, but do not let scheduled/AR invocations activate it.
function Prepare-UsbInstallation($Journal,[bool]$LegacyDetected,[bool]$ReviewedLegacy) {
    $state = Read-UsbJournal $Journal
    if ($state) {
        if (-not $state.Active -and @($state.Entries).Count -gt 0) {
            throw 'Incomplete uninstall; resolve ownership conflicts before reinstalling'
        }
        return $state
    }
    if ($LegacyDetected -and -not $ReviewedLegacy) {
        throw 'LEGACY_MIGRATION_REQUIRED: reviewed legacy migration is required before installing'
    }
    $state = [pscustomobject]@{Version=1; Active=$false; Entries=@()}
    Save-UsbJournal $Journal $state
    return $state
}
function Get-UsbPnPOutcome([int]$ExitCode) {
    if ($ExitCode -eq 0) { return 'Success' }
    if ($ExitCode -eq 3010) { return 'RebootRequired' }
    return 'Failure'
}
# Keep status separate from ownership. A failed status write must not erase
# the journal or convert a failed sync into a success.
function Save-UsbHealth($Journal,[string]$Status,[string]$Detail) {
    Ensure-UsbRegistryKey $Journal
    $health = [pscustomobject]@{
        Status=$Status; Detail=$Detail; Utc=[DateTime]::UtcNow.ToString('o')
    }
    New-ItemProperty -LiteralPath $Journal -Name Health -PropertyType String -Value (ConvertTo-Json -InputObject $health -Compress) -Force -ErrorAction Stop | Out-Null
}
function Get-UsbExecutionMode($CurrentPath,$InstallPath,$ArPath,[bool]$Activate) {
    if ($CurrentPath -ieq $ArPath) {
        if ($Activate) { throw 'Active Response cannot activate policy' }
        return 'Sync'
    }
    if ($CurrentPath -ieq $InstallPath) { return 'Sync' }
    return 'Install'
}
function Test-UsbSharedEngine([string]$Content) {
    return ($Content -match '(?m)^# BEGIN USB_POLICY_OWNERSHIP_V1\s*$' -and
        $Content -match '(?m)^# END USB_POLICY_OWNERSHIP_V1\s*$')
}
function Assert-UsbPolicyReadback($Root,$State,[string[]]$Allowed) {
    foreach ($flag in @('DenyDeviceIDs','DenyDeviceIDsRetroactive','AllowDenyLayered','AllowInstanceIDs')) {
        if (-not (Test-UsbMatch (Get-UsbValue $Root $flag) 'DWord' 1)) { throw "Policy refresh changed required flag: $flag" }
    }
    foreach ($entry in @($State.Entries)) {
        if (-not (Test-UsbMatch (Get-UsbValue (Get-UsbPath $Root $entry.Section) $entry.Name) $entry.Kind $entry.Value)) {
            throw "Policy refresh changed owned value: $($entry.Section)\$($entry.Name)"
        }
    }
    foreach ($section in @('DenyDeviceIDs','AllowInstanceIDs')) {
        $expected = if ($section -eq 'DenyDeviceIDs') { @('USB\Class_08') } else { $Allowed }
        $path = Get-UsbPath $Root $section
        $actual = @()
        if (Test-Path -LiteralPath $path -ErrorAction Stop) {
            $actual = @((Get-Item -LiteralPath $path -ErrorAction Stop).GetValueNames() | ForEach-Object {
                $value = Get-UsbValue $path $_
                if ($_ -match '^[1-9][0-9]*$' -and $value.Kind -eq 'String') { $value.Value }
            })
        }
        foreach ($id in $expected) { if ($actual -notcontains $id) { throw "Missing required entry after policy refresh: $id" } }
    }
}
function Sync-OwnedUsbPolicy($Root,$Journal,$State,[string[]]$Allowed) {
    if (-not $State.Active) { throw 'Inactive ownership journal; explicit installation required' }
    $Allowed = @(Get-ValidUsbInstanceIds $Allowed | Select-Object -Unique)
    foreach ($entry in @($State.Entries)) {
        $current = Get-UsbValue (Get-UsbPath $Root $entry.Section) $entry.Name
        if (-not (Test-UsbMatch $current $entry.Kind $entry.Value)) {
            if (-not $current) { Remove-OwnedUsbValue $Root $Journal $State $entry }
            else { throw "Ownership conflict: $($entry.Section)\$($entry.Name)" }
        } elseif ($entry.Pending) {
            throw "Pending write has uncertain ownership: $($entry.Section)\$($entry.Name). Use documented ResolveRecord recovery."
        }
    }
    $flags = @('DenyDeviceIDs','DenyDeviceIDsRetroactive','AllowDenyLayered','AllowInstanceIDs')
    $foreign = @(Get-ForeignUsbPolicy $Root $State -IgnoreCompatible -Allowed $Allowed)
    foreach ($flag in $flags) {
        $current = Get-UsbValue $Root $flag
        if ($current -and -not (Test-UsbMatch $current 'DWord' 1)) { throw "Conflicting existing shared flag: $flag" }
        if (-not $current -and $foreign.Count -gt 0) { throw "Cannot enable shared flag $flag with existing foreign policies: $($foreign -join ', ')" }
    }
    Add-UsbListItem $Root $Journal $State 'DenyDeviceIDs' 'USB\Class_08'
    foreach ($flag in $flags) { Add-OwnedUsbValue $Root $Journal $State 'Root' $flag 'DWord' 1 }
    foreach ($entry in @($State.Entries | Where-Object { $_.Section -eq 'AllowInstanceIDs' -and $_.Value -notin $Allowed })) {
        Remove-OwnedUsbValue $Root $Journal $State $entry
    }
    foreach ($id in @($Allowed | Select-Object -Unique)) { Add-UsbListItem $Root $Journal $State 'AllowInstanceIDs' $id }
}
function Undo-OwnedUsbPolicy($Root,$Journal,$State) {
    $State.Active = $false
    Save-UsbJournal $Journal $State
    $errors = @()
    $removed = @()
    foreach ($entry in @($State.Entries | Where-Object { $_.Section -ne 'Root' })) {
        try { Remove-OwnedUsbValue $Root $Journal $State $entry; $removed += $entry }
        catch { $errors += $_.Exception.Message }
    }
    $foreign = @(Get-ForeignUsbPolicy $Root $State)
    foreach ($entry in @($State.Entries | Where-Object { $_.Section -eq 'Root' })) {
        try {
            if ((Get-UsbValue $Root $entry.Name) -and ($foreign.Count -gt 0 -or $errors.Count -gt 0)) {
                throw "Shared flag $($entry.Name) retained due to foreign or unresolved policy ($($foreign -join ', '))"
            }
            Remove-OwnedUsbValue $Root $Journal $State $entry
            $removed += $entry
        } catch { $errors += $_.Exception.Message }
    }
    return [pscustomobject]@{Errors=@($errors); Removed=@($removed)}
}
# END USB_POLICY_OWNERSHIP_V1

$whitelistFile = "C:\Program Files (x86)\ossec-agent\shared\usb_whitelist.txt"
$logFile       = "C:\Program Files (x86)\ossec-agent\active-response\active-responses.log"
$workDir       = "C:\ProgramData\WazuhUsbSync"
$cacheFile     = "$workDir\instance_cache.txt"
$stateFile     = "$workDir\applied_state.txt"
$localLog      = "$workDir\usb-sync.log"
$installPath   = "$workDir\hybrid_sync_usb.ps1"
$sharedSelf    = "C:\Program Files (x86)\ossec-agent\shared\hybrid_sync_usb_owned.ps1"
$taskSync      = "Wazuh USB Sync v3"
$taskPlug      = "Wazuh USB Sync v3 OnPlug"

# LOGGING GOTCHA (confirmed live: v3 ran at 14:29/14:31/15:02 and wrote ZERO
# lines - active-responses.log's LastWriteTime stayed at 13:13). The Wazuh agent
# holds that file open, and the old retry loop swallowed the failure silently,
# so every run looked successful while the entire audit trail was lost.
# Measured, NOT assumed: if the holder denies write-sharing, FileShare.ReadWrite
# on OUR side does not rescue the append either - it fails exactly like
# Add-Content. So the agent log can only ever be BEST-EFFORT here.
# The real fix is the workdir log below: nothing else holds it, so it always
# succeeds. Ship USB events to the manager by pointing a <localfile> at it
# (see agent.conf) rather than relying on active-responses.log.
function Write-Log($message) {
    $timestamp = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
    $logMessage = "$timestamp - hybrid_sync_usb - $message"
    Write-Host $logMessage

    # own log first - must never fail
    try {
        if (-not (Test-Path $workDir)) { New-Item -ItemType Directory -Path $workDir -Force | Out-Null }
        $fs = New-Object System.IO.FileStream($localLog, [System.IO.FileMode]::Append, [System.IO.FileAccess]::Write, [System.IO.FileShare]::ReadWrite)
        $sw = New-Object System.IO.StreamWriter($fs)
        $sw.WriteLine($logMessage); $sw.Flush(); $sw.Close(); $fs.Close()
    } catch { }

    # Wazuh AR log (best-effort only - see note above)
    try {
        $fs = New-Object System.IO.FileStream($logFile, [System.IO.FileMode]::Append, [System.IO.FileAccess]::Write, [System.IO.FileShare]::ReadWrite)
        $sw = New-Object System.IO.StreamWriter($fs)
        $sw.WriteLine($logMessage); $sw.Flush(); $sw.Close(); $fs.Close()
    } catch { }
}

function Write-UsbHealth([string]$Status,[string]$Detail) {
    Write-Log "USB_POLICY_STATUS=$Status $Detail"
    try { Save-UsbHealth $journal $Status $Detail }
    catch { Write-Warning "USB policy health persistence failed: $($_.Exception.Message)" }
}

function Install-UsbEngineFile([string]$Source,[string]$Destination) {
    $parent = Split-Path -Path $Destination -Parent
    if (-not (Test-Path -LiteralPath $parent)) { New-Item -ItemType Directory -Path $parent -Force -ErrorAction Stop | Out-Null }
    $stage = Join-Path $parent ('.usb-engine-' + [guid]::NewGuid().ToString('N') + '.tmp')
    try {
        Copy-Item -LiteralPath $Source -Destination $stage -ErrorAction Stop
        if (Test-Path -LiteralPath $Destination) {
            [System.IO.File]::Replace($stage,$Destination,$null)
        } else {
            [System.IO.File]::Move($stage,$Destination)
        }
    } finally {
        if (Test-Path -LiteralPath $stage) { Remove-Item -LiteralPath $stage -Force -ErrorAction SilentlyContinue }
    }
}
function Test-IsAdmin {
    ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator)
}

# ============================================================================
# MODE DETECTION - installed and Active Response copies sync; distribution copies install
# ============================================================================
$arPath = 'C:\Program Files (x86)\ossec-agent\active-response\bin\hybrid_sync_usb.ps1'
$amInstalledCopy = (Get-UsbExecutionMode $PSCommandPath $installPath $arPath ([bool]$ActivatePolicy)) -eq 'Sync'
if ($amInstalledCopy -and $ReviewedLegacyMigration) { throw 'Run reviewed migration from an elevated distribution copy, not a sync path' }

if (-not $amInstalledCopy) {

    # ======================= INSTALL MODE ===================================
    Write-Host "=== USB storage-only control v3 - install ===" -ForegroundColor Cyan
    if (-not (Test-IsAdmin)) {
        Write-Host "ERROR: must run as Administrator (right-click PowerShell -> Run as administrator)." -ForegroundColor Red
        exit 1
    }

    # Legacy v1/v2 watchers require manual retirement. For v3, an operator
    # may explicitly migrate after reviewing and preserving external policy.
    # Never infer ownership from a legacy registry value or a cached device.
    try {
        $existing = Read-UsbJournal $journal
        $older = (Test-Path 'C:\ProgramData\Wazuh\hybrid_sync_usb_v2.ps1') -or
            [bool](Get-ScheduledTask -TaskName 'Wazuh Hybrid USB Sync' -ErrorAction SilentlyContinue)
        if ($older) { throw 'LEGACY_MIGRATION_REQUIRED: retire the v1/v2 installation and watcher manually before proceeding' }
        $legacy = (Test-Path $installPath) -or (Test-Path $stateFile) -or (Test-Path $cacheFile) -or
            (Test-Path $arPath) -or [bool](Get-ScheduledTask -TaskName $taskSync -ErrorAction SilentlyContinue) -or
            [bool](Get-ScheduledTask -TaskName $taskPlug -ErrorAction SilentlyContinue)
        if (-not $existing -and $legacy -and -not $ReviewedLegacyMigration) {
            throw 'LEGACY_MIGRATION_REQUIRED: review existing policy and run the documented migration'
        }
        if ($existing -and -not $existing.Active -and @($existing.Entries).Count -gt 0) {
            throw 'Incomplete uninstall; resolve ownership conflicts before reinstalling'
        }
        # Do not unregister existing tasks: a failed first sync must not
        # disable ongoing enforcement. Existing names/paths remain compatible.
        # Serialize journal preparation with sync/uninstall. Release before
        # first sync, which must acquire the same mutex in its child process.
        $installMutex = New-Object System.Threading.Mutex($false, 'Global\WazuhUsbSyncV3')
        $installLocked = $false
        try {
            try { $installLocked = $installMutex.WaitOne(30000) }
            catch [System.Threading.AbandonedMutexException] { $installLocked = $true }
            if (-not $installLocked) { throw 'USB synchronization still running; retry installation' }
            $null = Prepare-UsbInstallation $journal ([bool]$legacy) ([bool]$ReviewedLegacyMigration)
            Install-UsbEngineFile $PSCommandPath $installPath
            Install-UsbEngineFile $PSCommandPath $arPath
            Write-Host "[3] installed engine and Active Response copy"
        } finally {
            if ($installLocked) { [void]$installMutex.ReleaseMutex() }
            $installMutex.Dispose()
        }
    } catch {
        $status = if ($_.Exception.Message -like 'LEGACY_MIGRATION_REQUIRED:*') { 'LEGACY_MIGRATION_REQUIRED' } else { 'INSTALL_INCOMPLETE' }
        Write-UsbHealth $status $_.Exception.Message
        exit 1
    }

    # First sync before replacing task definitions; retain existing tasks on
    # failure. The child must acquire the mutex, so the installer released it.
    Write-Host "[4] running first sync..." -ForegroundColor Cyan
    try {
        $initialResult = Invoke-UsbFirstSync {
            & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $installPath -ActivatePolicy | Out-Host
            return $LASTEXITCODE
        } {
            # [4] scheduled tasks (SYSTEM) -----------------------------------------
            # WHY Task Scheduler and not a Wazuh <wodle name="command">:
            #   * a wodle needs wazuh_command.remote_commands=1 set LOCALLY on every
            #     agent (Wazuh refuses to let a manager enable remote execution), which
            #     defeats the point of a centrally-managed rollout;
            #   * a wodle can only POLL on a fixed interval, so it could never react to
            #     a device being plugged in. The ONEVENT task below can.
            $runArgs   = "-NoProfile -ExecutionPolicy Bypass -File `"$installPath`""
            $action    = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument $runArgs
            $trgBoot   = New-ScheduledTaskTrigger -AtStartup
            $trgRepeat = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(2) `
                         -RepetitionInterval (New-TimeSpan -Minutes 5) -RepetitionDuration (New-TimeSpan -Days 3650)
            $principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
            $settings  = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
                         -MultipleInstances IgnoreNew -ExecutionTimeLimit (New-TimeSpan -Minutes 10)
            Register-ScheduledTask -TaskName $taskSync -Action $action -Trigger $trgBoot, $trgRepeat `
                -Principal $principal -Settings $settings -Force -ErrorAction Stop | Out-Null
            Write-Host "[4] registered '$taskSync' (at startup + every 5 min)"

            # on-plug trigger: Kernel-PnP configuration events = device arrival/install.
            # schtasks (not Register-ScheduledTask) because only it exposes ONEVENT simply.
            $xpath = "*[System[Provider[@Name='Microsoft-Windows-Kernel-PnP'] and (EventID=400 or EventID=410 or EventID=411 or EventID=430)]]"
            & schtasks.exe /Create /F /TN "$taskPlug" /RU "SYSTEM" /RL HIGHEST /SC ONEVENT `
                /EC "Microsoft-Windows-Kernel-PnP/Configuration" /MO $xpath `
                /TR "powershell.exe $runArgs" | Out-Null
            if ($LASTEXITCODE -eq 0) {
                Write-Host "[4] registered '$taskPlug' (device-plug event -> instant sync)"
            } else {
                throw "On-plug task registration failed ($LASTEXITCODE); periodic synchronization task retained"
            }

        }
    } catch {
        Write-UsbHealth 'INSTALL_INCOMPLETE' "$($_.Exception.Message); existing task definitions were not explicitly removed"
        exit 1
    }
    if ($initialResult -notin @(0,3010)) {
        Write-Log "INSTALL INCOMPLETE: first sync failed; existing scheduled tasks retained, no new tasks registered. Review USB_POLICY_STATUS and retry."
        exit 1
    }
    $firstSyncReboot = ($initialResult -eq 3010)

    # [6] verification ------------------------------------------------------
    Write-Host ""
    Write-Host "=== verification ===" -ForegroundColor Cyan
    $reg = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\DeviceInstall\Restrictions"
    Write-Host "--- policy root (foreign settings may remain) ---"
    Get-ItemProperty $reg -ErrorAction SilentlyContinue |
        Select-Object AllowDenyLayered, DenyDeviceIDs, DenyDeviceIDsRetroactive, AllowInstanceIDs, DenyUnspecified | Format-List
    Write-Host "--- deny list (USB\Class_08 and any foreign entries) ---"
    (Get-Item "$reg\DenyDeviceIDs" -ErrorAction SilentlyContinue).Property | ForEach-Object {
        "  $_ = $((Get-ItemProperty "$reg\DenyDeviceIDs").$_)"
    }
    Write-Host "--- allowed instance paths (your whitelisted drives' serials) ---"
    (Get-Item "$reg\AllowInstanceIDs" -ErrorAction SilentlyContinue).Property | ForEach-Object {
        "  $_ = $((Get-ItemProperty "$reg\AllowInstanceIDs").$_)"
    }
    Write-Host "--- scheduled tasks ---"
    Get-ScheduledTask -ErrorAction SilentlyContinue | Where-Object { $_.TaskName -in @($taskSync, $taskPlug) } |
        Select-Object TaskName, State | Format-Table -AutoSize
    Write-Host "--- devices in error state (expect NONE except blocked non-whitelisted sticks) ---"
    Get-CimInstance Win32_PnPEntity -Filter "ConfigManagerErrorCode <> 0" |
        Select-Object Name, ConfigManagerErrorCode | Format-Table -AutoSize

    Write-Host "DONE. Sync completed; review log for policy conflicts." -ForegroundColor Green
    Write-Host "Existing external policies have not been removed."
    Write-Host "Log: $localLog"
    if ($firstSyncReboot) { Write-Warning "Reboot required to complete device reconciliation; no automatic reboot performed."; exit 3010 }
    exit 0
}

# ============================================================================
# SYNC MODE - running as the installed copy (scheduled task, SYSTEM)
# ============================================================================

# ---- single-instance guard (5-min task + on-plug task can fire together) ----
$mutex = New-Object System.Threading.Mutex($false, 'Global\WazuhUsbSyncV3')
$gotMutex = $false
try { $gotMutex = $mutex.WaitOne(30000) } catch [System.Threading.AbandonedMutexException] { $gotMutex = $true }
if (-not $gotMutex) { Write-Log "another sync is still running after 30s - skipping this trigger"; $mutex.Dispose(); exit (Get-UsbMutexTimeoutExitCode ([bool]$ActivatePolicy)) }

try {

if (-not (Test-Path $workDir)) { New-Item -ItemType Directory -Path $workDir -Force | Out-Null }

try {
    $policyState = Initialize-UsbPolicyState $journal ([bool]$ActivatePolicy) ((Test-Path $stateFile) -or (Test-Path $cacheFile))
} catch {
    # A v3 engine may already have overwritten itself before this release
    # gets control. Preserve policy and report that enforcement is stale.
    $status = if ($_.Exception.Message -like 'Missing ownership journal:*') { 'LEGACY_MIGRATION_REQUIRED' } else { 'POLICY_NOT_APPLIED' }
    Write-UsbHealth $status "$($_.Exception.Message); whitelist enforcement not verified"
    exit 1
}

# ---- central self-update from the manager-pushed shared copy ----
# Only ever runs in sync mode, so it can never overwrite the copy you launched
# the install from (e.g. the one on your Desktop).
try {
    if (-not $ActivatePolicy -and ($PSCommandPath -ieq $installPath) -and (Test-Path $sharedSelf)) {
        if (-not (Test-UsbSharedEngine (Get-Content -LiteralPath $sharedSelf -Raw -ErrorAction Stop))) {
            throw 'Refusing shared engine without ownership-aware policy support'
        }
        $newHash = (Get-FileHash -Path $sharedSelf -Algorithm SHA256).Hash
        $curHash = (Get-FileHash -Path $installPath -Algorithm SHA256).Hash
        if ($newHash -ne $curHash) {
            Install-UsbEngineFile $sharedSelf $installPath
            Install-UsbEngineFile $sharedSelf $arPath
            Write-Log "self-updated from manager-pushed shared copy (takes effect next run)"
        }
    }
} catch { Write-Log "self-update check failed: $($_.Exception.Message)" }

# ---- read whitelist (FAIL-SECURE: missing file = allow nothing) ----
if (Test-Path $whitelistFile) {
    $rawLines = Get-Content $whitelistFile
} else {
    Write-Log "WARNING: whitelist file not found ($whitelistFile) - allowing NO storage device (fail-secure). Non-storage USB is unaffected."
    $rawLines = @()
}

$wantedPairs = @()      # "USB\VID_XXXX&PID_YYYY" (upper)
$directInstances = @()  # full instance paths given verbatim in the whitelist
foreach ($raw in $rawLines) {
    $line = ($raw -split '#')[0].Trim()
    if (-not $line) { continue }
    if ($line -match '^([0-9a-fA-F]{4}):([0-9a-fA-F]{4})$') {
        $wantedPairs += ("USB\VID_$($matches[1])&PID_$($matches[2])").ToUpper()
    } elseif ($line -match '^USB\\VID_[0-9a-fA-F]{4}&PID_[0-9a-fA-F]{4}$') {
        $wantedPairs += $line.ToUpper()
    } elseif ($line -match '^USB\\VID_([0-9a-fA-F]{4})&PID_([0-9a-fA-F]{4})(&MI_[0-9a-fA-F]{2})?\\.+') {
        $directInstances += $line.ToUpperInvariant()
    } elseif ($line -match '^(USBSTOR\\GenDisk|STORAGE\\Volume)$') {
        # legacy v2 storage-layer entries - no longer needed, ignore quietly
    } else {
        Write-Log "ignored malformed whitelist line: $line"
    }
}
$wantedPairs = @($wantedPairs | Select-Object -Unique)

# ---- enumerate every USB devnode Windows knows (present AND absent) ----
$allUsbNodes = @(Get-PnpDevice -ErrorAction Stop |
    Where-Object { $_.InstanceId -like 'USB\VID_*' })
$presentIds = @{}
Get-PnpDevice -PresentOnly -ErrorAction Stop | ForEach-Object { $presentIds[$_.InstanceId.ToUpper()] = $true }

function Get-VidPidPair($instanceId) {
    if ($instanceId -match '^USB\\VID_([0-9a-fA-F]{4})&PID_([0-9a-fA-F]{4})') {
        return ("USB\VID_$($matches[1])&PID_$($matches[2])").ToUpper()
    }
    return $null
}
# ---- resolve whitelist VID:PID -> full instance paths ----
$resolved = @()
foreach ($dev in $allUsbNodes) {
    $pair = Get-VidPidPair $dev.InstanceId
    if ($pair -and ($wantedPairs -contains $pair)) {
        $resolved += "$pair|$($dev.InstanceId.ToUpper())"
    }
}
# cache: keeps serials of whitelisted drives across unplugs / devnode purges;
# entries whose VID:PID is no longer whitelisted are dropped (= revocation)
$cached = @()
if (Test-Path $cacheFile) {
    $cached = @(Get-Content $cacheFile | Where-Object { $_ -match '^USB\\VID_[0-9A-F]{4}&PID_[0-9A-F]{4}\|USB\\' })
}
$union = @($cached + $resolved | Where-Object { $wantedPairs -contains ($_ -split '\|')[0] } | Select-Object -Unique)
Set-Content -Path $cacheFile -Value $union -Encoding ascii

$allowInstances = @(Get-ValidUsbInstanceIds (@($union | ForEach-Object { ($_ -split '\|')[1] }) + @($directInstances)) | Select-Object -Unique)

# Snapshot the relevant revocations before mutating the journal. External
# rules may authorize devices independently; don't remove their devnodes.
$revokedOwned = @($policyState.Entries | Where-Object {
    $_.Section -eq 'AllowInstanceIDs' -and $_.Value -notin $allowInstances
} | ForEach-Object { $_.Value })
# ---- apply only owned registry policy values ----
try {
    Sync-OwnedUsbPolicy $regPath $journal $policyState $allowInstances
    Invoke-UsbVerifiedPolicyRefresh $regPath $policyState $allowInstances {
        & gpupdate.exe /target:computer /force | Out-Null
        return $LASTEXITCODE
    }
    $foreign = @(Get-ForeignUsbPolicy $regPath $policyState -IgnoreCompatible -Allowed $allowInstances)
} catch { Write-UsbHealth 'POLICY_NOT_VERIFIED' "$($_.Exception.Message); revoked owned instance IDs: [$($revokedOwned -join '; ')]; device access not verified"; exit 1 }

# ---- reconcile plugged/cached devices with the new policy ----
# Windows enforces at INSTALL time only, so flip state ourselves:
#   PURGE - devnode of NON-whitelisted storage (present or absent) -> delete it.
#           Present drive unmounts NOW; any later plug is a fresh install -> blocked.
#   GRANT - a present but BLOCKED device that is now whitelisted -> delete its
#           blocked devnode + rescan = fresh install -> allowed -> mounts.
$plan = @(Get-UsbReconciliationPlan $regPath $foreign $allUsbNodes $presentIds $allowInstances)
$blocked = @($plan | Where-Object { @($_.Conflicts).Count -gt 0 })
$purge = @($plan | Where-Object { @($_.Conflicts).Count -eq 0 } | ForEach-Object { $_.InstanceId } | Select-Object -Unique)
foreach ($item in $blocked) {
    Write-Log "External policy conflict for $($item.InstanceId): $($item.Conflicts -join ', ')"
}
$rescan = $false
$reconcileFailed = $false
$rebootRequired = $false
foreach ($id in $purge) {
    & pnputil /remove-device "$id" 2>&1 | Out-Null
    $code = $LASTEXITCODE
    $outcome = Get-UsbPnPOutcome $code
    if ($outcome -eq 'Failure') { Write-Log "Device removal failed ($code): $id"; $reconcileFailed = $true; continue }
    if ($outcome -eq 'RebootRequired') { $rebootRequired = $true; Write-Log "Device removal requires reboot: $id" }
    if ($presentIds[$id.ToUpper()]) { $rescan = $true }
    Write-Log "re-triggered devnode: $id"
}
if ($rescan) {
    & pnputil /scan-devices 2>&1 | Out-Null
    $code = $LASTEXITCODE
    $outcome = Get-UsbPnPOutcome $code
    if ($outcome -eq 'Failure') { Write-Log "Device rescan failed ($code)"; $reconcileFailed = $true }
    if ($outcome -eq 'RebootRequired') { $rebootRequired = $true; Write-Log 'Device rescan requires reboot' }
}
if ($reconcileFailed) { Write-UsbHealth 'RECONCILIATION_FAILED' "One or more PnP operations failed; hardware access not verified; reboot requested=$rebootRequired"; exit 1 }
$externalRevoked = @($foreign | Where-Object { $_ -match '^AllowInstanceIDs\\[1-9][0-9]*$' } | ForEach-Object {
    $name = ($_ -split '\\',2)[1]
    $v = Get-UsbValue "$regPath\AllowInstanceIDs" $name
    if ($v -and $v.Kind -eq 'String' -and $v.Value -in $revokedOwned) { $v.Value }
})
if ($blocked.Count -gt 0 -or $externalRevoked.Count -gt 0) {
    $affected = @(@($blocked | ForEach-Object { $_.InstanceId }) + $externalRevoked | Select-Object -Unique)
    Write-UsbHealth 'REVOCATION_NOT_VERIFIED' "Reconciled nonconflicting storage devices; external policy prevented reconciliation of [$($affected -join '; ')]; revoked owned instances: [$($revokedOwned -join '; ')]; reboot requested=$rebootRequired; hardware access not verified"
    exit 1
}
if ($foreign.Count -gt 0) { Write-Log "Foreign policy retained: $($foreign -join ', '); no conflicting observed storage reconciliation candidates" }
if ($rebootRequired) { Write-UsbHealth 'REBOOT_REQUIRED' "Policy read back; reboot needed to complete device reconciliation; hardware access not verified"; exit 3010 }
Write-UsbHealth 'REGISTRY_VERIFIED' "Policy read back and requested PnP operations completed; hardware access not independently verified"
exit 0

} catch {
    Write-UsbHealth 'SYNC_FAILED' "$($_.Exception.Message); hardware access not verified"
    exit 1
} finally {
    if ($gotMutex) { [void]$mutex.ReleaseMutex() }
    $mutex.Dispose()
}
