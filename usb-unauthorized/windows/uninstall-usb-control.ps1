#Requires -RunAsAdministrator
param(
    [ValidateSet('Root','DenyDeviceIDs','AllowInstanceIDs')][string]$ResolveRecordSection,
    [string]$ResolveRecordName,
    [ValidateSet('ConfirmOwned','KeepForeign')][string]$ResolveRecordAs
)
$ErrorActionPreference = 'Stop'
$regPath = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\DeviceInstall\Restrictions"
$journal = "HKLM:\SOFTWARE\WazuhUsbSync"
$workDir = "C:\ProgramData\WazuhUsbSync"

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

$mutex = New-Object System.Threading.Mutex($false, 'Global\WazuhUsbSyncV3')
$locked = $false
try {
    try { $locked = $mutex.WaitOne(30000) }
    catch [System.Threading.AbandonedMutexException] { $locked = $true }
    if (-not $locked) { throw 'USB synchronization still running; retry cleanup' }
    $state = Read-UsbJournal $journal
    if (-not $state) { throw 'No ownership journal; policies and legacy files preserved. Manual review required.' }
    if ($ResolveRecordSection -or $ResolveRecordName -or $ResolveRecordAs) {
        if (-not ($ResolveRecordSection -and $ResolveRecordName -and $ResolveRecordAs)) { throw 'Supply all three ResolveRecord parameters' }
        Resolve-UsbOwnershipRecord $regPath $journal $state $ResolveRecordSection $ResolveRecordName $ResolveRecordAs
        Write-Host 'Ownership metadata updated; device policy was not changed. Run sync or uninstall again.'
        exit 0
    }
    $state.Active = $false
    Save-UsbJournal $journal $state
    foreach ($name in @('Wazuh USB Sync v3','Wazuh USB Sync v3 OnPlug')) {
        $task = Get-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue
        if ($task) {
            if ($task.State -eq 'Running') { Stop-ScheduledTask -InputObject $task -ErrorAction Stop }
            Unregister-ScheduledTask -InputObject $task -Confirm:$false -ErrorAction Stop
        }
    }
    $result = Undo-OwnedUsbPolicy $regPath $journal $state
    foreach ($message in $result.Errors) { Write-Warning $message }
    & gpupdate.exe /target:computer /force | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "Computer policy refresh failed: $LASTEXITCODE" }
    $refreshConflicts = @()
    foreach ($entry in $result.Removed) {
        if (Get-UsbValue (Get-UsbPath $regPath $entry.Section) $entry.Name) { $refreshConflicts += "$($entry.Section)\$($entry.Name)" }
    }
    if ($refreshConflicts.Count -gt 0) { Write-Warning "Policy refresh repopulated values: $($refreshConflicts -join ', ')" }
    if ($result.Errors.Count -gt 0 -or $refreshConflicts.Count -gt 0) { throw 'Cleanup incomplete; unresolved ownership records and external policy preserved.' }
    # Preserve logs, cache and inactive journal for audit/retry. Do not change
    # shared agent configuration, remove unrelated tasks or enable other devices.
    foreach ($path in @("$workDir\hybrid_sync_usb.ps1",'C:\Program Files (x86)\ossec-agent\active-response\bin\hybrid_sync_usb.ps1')) {
        if (Test-Path -LiteralPath $path) { Remove-Item -LiteralPath $path -ErrorAction Stop; Write-Host "Removed $path" }
    }
    & pnputil.exe /scan-devices | Out-Null
    $code = $LASTEXITCODE
    $outcome = Get-UsbPnPOutcome $code
    if ($outcome -eq 'Failure') { throw "Device rescan failed: $code" }
    if ($outcome -eq 'RebootRequired') {
        Save-UsbHealth $journal 'UNINSTALLED_REBOOT_REQUIRED' 'Owned policy removed; rescan requires reboot; external policy may remain effective'
        Write-Warning 'Owned policy removed; device rescan requires reboot. No automatic reboot performed.'
        exit 3010
    }
    Save-UsbHealth $journal 'UNINSTALLED' 'Owned policy removed; external policy may remain effective'
    Write-Host 'Owned USB policy removed. External policies may still restrict devices.'
    exit 0
} catch {
    Write-Warning "USB cleanup not completed: $($_.Exception.Message)"
    if ($locked) { try { Save-UsbHealth $journal 'UNINSTALL_INCOMPLETE' $_.Exception.Message } catch { Write-Warning "Unable to persist cleanup status: $($_.Exception.Message)" } }
    exit 1
} finally {
    if ($locked) { [void]$mutex.ReleaseMutex() }
    $mutex.Dispose()
}
