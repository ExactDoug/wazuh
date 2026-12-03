#Requires -RunAsAdministrator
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
function Get-ForeignUsbPolicy($Root,$State) {
    foreach ($section in @('Root','DenyDeviceIDs','AllowInstanceIDs')) {
        $path = Get-UsbPath $Root $section
        if (-not (Test-Path -LiteralPath $path -ErrorAction Stop)) { continue }
        foreach ($name in (Get-Item -LiteralPath $path -ErrorAction Stop).GetValueNames()) {
            $owner = Find-UsbOwner $State $section $name
            if (-not $owner -or -not (Test-UsbMatch (Get-UsbValue $path $name) $owner.Kind $owner.Value)) { "$section\$name" }
        }
        foreach ($child in @(Get-ChildItem -LiteralPath $path -ErrorAction Stop)) {
            if ($section -ne 'Root' -or $child.PSChildName -notin @('DenyDeviceIDs','AllowInstanceIDs')) { "$section\$($child.PSChildName)" }
        }
    }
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
function Sync-OwnedUsbPolicy($Root,$Journal,$State,[string[]]$Allowed) {
    if (-not $State.Active) { throw 'Inactive ownership journal; explicit installation required' }
    foreach ($entry in @($State.Entries)) {
        $current = Get-UsbValue (Get-UsbPath $Root $entry.Section) $entry.Name
        if (-not (Test-UsbMatch $current $entry.Kind $entry.Value)) {
            if ($entry.Pending -and -not $current) { Remove-OwnedUsbValue $Root $Journal $State $entry }
            else { throw "Ownership conflict: $($entry.Section)\$($entry.Name)" }
        } elseif ($entry.Pending) {
            throw "Pending write has uncertain ownership: $($entry.Section)\$($entry.Name)"
        }
    }
    $flags = @('DenyDeviceIDs','DenyDeviceIDsRetroactive','AllowDenyLayered','AllowInstanceIDs')
    $foreign = @(Get-ForeignUsbPolicy $Root $State)
    foreach ($flag in $flags) {
        $current = Get-UsbValue $Root $flag
        if ($current -and -not (Test-UsbMatch $current 'DWord' 1)) { throw "Conflicting existing shared flag: $flag" }
        if (-not $current -and $foreign.Count -gt 0) { throw "Cannot enable shared flag $flag with existing foreign policies: $($foreign -join ', ')" }
    }
    foreach ($id in @($Allowed)) {
        if ($id -notmatch '^USB\\VID_[0-9A-F]{4}&PID_[0-9A-F]{4}(&MI_[0-9A-F]{2})?\\.+$') { throw "Invalid instance ID: $id" }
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
    if ($LASTEXITCODE -ne 0) { throw "Device rescan failed: $LASTEXITCODE" }
    Write-Host 'Owned USB policy removed. External policies may still restrict devices.'
    exit 0
} catch {
    Write-Warning "USB cleanup not completed: $($_.Exception.Message)"
    exit 1
} finally {
    if ($locked) { [void]$mutex.ReleaseMutex() }
    $mutex.Dispose()
}
