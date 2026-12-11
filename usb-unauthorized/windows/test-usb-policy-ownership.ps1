# Run on Windows PowerShell 5.1 or PowerShell 7 for Windows.
# Uses a disposable HKCU registry subtree, never the actual device policy.
$ErrorActionPreference = 'Stop'
$installer = Join-Path $PSScriptRoot 'hybrid_sync_usb_owned.ps1'
$uninstaller = Join-Path $PSScriptRoot 'uninstall-usb-control.ps1'
foreach ($file in @($installer,$uninstaller,$PSCommandPath)) {
    $tokens = $null; $errors = $null
    $null = [System.Management.Automation.Language.Parser]::ParseFile($file,[ref]$tokens,[ref]$errors)
    if ($errors.Count) { throw "Parse errors in $file : $errors" }
}
$pattern = '(?ms)^# BEGIN USB_POLICY_OWNERSHIP_V1\r?\n.*?^# END USB_POLICY_OWNERSHIP_V1'
$first = [regex]::Match((Get-Content -LiteralPath $installer -Raw),$pattern)
$second = [regex]::Match((Get-Content -LiteralPath $uninstaller -Raw),$pattern)
if (-not $first.Success -or -not $second.Success -or $first.Value -cne $second.Value) {
    throw 'Ownership helper blocks differ'
}
. ([scriptblock]::Create($first.Value))

function Assert-True($Condition,[string]$Message) {
    if (-not $Condition) { throw "Assertion failed: $Message" }
}
function New-State { [pscustomobject]@{Version=1; Active=$true; Entries=@()} }
function Assert-Throws([scriptblock]$Action,[string]$Message) {
    $threw = $false
    try { & $Action } catch { $threw = $true }
    Assert-True $threw $Message
}
$base = "HKCU:\Software\WazuhUsbOwnershipTest-$([guid]::NewGuid())"
$flags = @('DenyDeviceIDs','DenyDeviceIDsRetroactive','AllowDenyLayered','AllowInstanceIDs')
$idA = 'USB\VID_0781&PID_556B\SERIAL_A'
$idB = 'USB\VID_0781&PID_556B\SERIAL_B'
$idC = 'USB\VID_0781&PID_556B\SERIAL_C'
try {
    # Fresh installation, re-sync, revocation, uninstall and repeated uninstall.
    $root = "$base\fresh\Restrictions"; $journal = "$base\fresh\Journal"
    $state = New-State
    Sync-OwnedUsbPolicy $root $journal $state @($idA,$idB)
    Assert-True (@($state.Entries).Count -eq 7) 'four flags, one deny and two allows owned'
    $state = Read-UsbJournal $journal
    Sync-OwnedUsbPolicy $root $journal $state @($idB)
    Assert-True (@($state.Entries).Count -eq 6) 'only obsolete owned allow removed'
    $result = Undo-OwnedUsbPolicy $root $journal $state
    Assert-True ($result.Errors.Count -eq 0) 'fresh uninstall succeeds'
    Assert-True (@($state.Entries).Count -eq 0) 'no remaining owned entries'
    Assert-True (-not (Get-UsbValue $root 'AllowDenyLayered')) 'created flag removed'
    $state = Read-UsbJournal $journal
    Assert-True (-not $state.Active) 'inactive journal persisted'
    Assert-Throws { Sync-OwnedUsbPolicy $root $journal $state @($idA) } 'inactive sync refused'
    $result = Undo-OwnedUsbPolicy $root $journal $state
    Assert-True ($result.Errors.Count -eq 0) 'repeat uninstall succeeds'

    # Existing compatible flags and mixed lists must survive.
    $root = "$base\mixed\Restrictions"; $journal = "$base\mixed\Journal"
    foreach ($flag in $flags) { Set-NewUsbValue $root $flag 'DWord' 1 }
    Set-NewUsbValue $root 'DenyUnspecified' 'DWord' 1
    Set-NewUsbValue "$root\DenyDeviceIDs" '1' 'String' 'USB\Class_03'
    Set-NewUsbValue "$root\AllowInstanceIDs" '1' 'String' $idC
    $state = New-State
    Sync-OwnedUsbPolicy $root $journal $state @($idA,$idC)
    Assert-True (@($state.Entries).Count -eq 2) 'borrow existing flags and matching allow'
    Sync-OwnedUsbPolicy $root $journal $state @($idB)
    Assert-True ((Get-UsbValue "$root\AllowInstanceIDs" '1').Value -eq $idC) 'foreign allow survives sync'
    $result = Undo-OwnedUsbPolicy $root $journal $state
    Assert-True ($result.Errors.Count -eq 0) 'mixed policy cleanup succeeds'
    Assert-True ((Get-UsbValue "$root\DenyDeviceIDs" '1').Value -eq 'USB\Class_03') 'foreign deny retained'
    Assert-True ((Get-UsbValue $root 'DenyUnspecified').Value -eq 1) 'foreign root policy retained'
    Assert-True ((Get-UsbValue "$root\AllowInstanceIDs" '1').Value -eq $idC) 'foreign allow retained'
    foreach ($flag in $flags) { Assert-True ((Get-UsbValue $root $flag).Value -eq 1) "borrowed flag retained: $flag" }

    # Existing disabled flag cannot be safely changed or restored by guessing.
    $root = "$base\conflict\Restrictions"; $journal = "$base\conflict\Journal"
    Set-NewUsbValue $root 'AllowDenyLayered' 'DWord' 0
    $state = New-State
    Assert-Throws { Sync-OwnedUsbPolicy $root $journal $state @($idA) } 'conflicting flag refused'
    Assert-True ((Get-UsbValue $root 'AllowDenyLayered').Value -eq 0) 'existing flag unchanged'
    Assert-True (-not (Get-UsbValue "$root\DenyDeviceIDs" '1')) 'no partial deny on preflight conflict'

    # Changed list entry and newly added foreign policy must not be removed.
    $root = "$base\changed\Restrictions"; $journal = "$base\changed\Journal"
    $state = New-State
    Sync-OwnedUsbPolicy $root $journal $state @($idA)
    Set-ItemProperty -LiteralPath "$root\AllowInstanceIDs" -Name '1' -Value $idC
    Set-NewUsbValue "$root\DenyDeviceIDs" '2' 'String' 'USB\Class_03'
    $result = Undo-OwnedUsbPolicy $root $journal $state
    Assert-True ($result.Errors.Count -gt 0) 'ownership conflict reported'
    Assert-True ((Get-UsbValue "$root\AllowInstanceIDs" '1').Value -eq $idC) 'changed entry preserved'
    Assert-True ((Get-UsbValue "$root\DenyDeviceIDs" '2').Value -eq 'USB\Class_03') 'new foreign deny preserved'
    Assert-True ((Get-UsbValue $root 'DenyDeviceIDs').Value -eq 1) 'shared enabling flag preserved'
    Assert-True (@((Read-UsbJournal $journal).Entries).Count -gt 0) 'unresolved ownership retained'

    # Missing/corrupt journal and uncertain interrupted write.
    $root = "$base\unknown\Restrictions"; $journal = "$base\unknown\Journal"
    Assert-True ($null -eq (Read-UsbJournal $journal)) 'missing journal detected'
    $state = New-State
    $state.Entries = @([pscustomobject]@{Section='DenyDeviceIDs'; Name='1'; Kind='String'; Value='USB\Class_08'; Pending=$true})
    Save-UsbJournal $journal $state
    Set-NewUsbValue "$root\DenyDeviceIDs" '1' 'String' 'USB\Class_08'
    Assert-Throws { Sync-OwnedUsbPolicy $root $journal $state @() } 'ambiguous pending write refused'
    $result = Undo-OwnedUsbPolicy $root $journal $state
    Assert-True ($result.Errors.Count -gt 0) 'ambiguous uninstall reported'
    Assert-True ((Get-UsbValue "$root\DenyDeviceIDs" '1').Value -eq 'USB\Class_08') 'uncertain value preserved'
    Set-ItemProperty -LiteralPath $journal -Name Ownership -Value '{"Version":999}'
    Assert-Throws { Read-UsbJournal $journal } 'invalid metadata rejected'
    # Compatible borrowed values must not inhibit reconciliation or become owned.
    $root = "$base\borrowed\Restrictions"; $journal = "$base\borrowed\Journal"
    foreach ($flag in $flags) { Set-NewUsbValue $root $flag 'DWord' 1 }
    Set-NewUsbValue "$root\DenyDeviceIDs" '1' 'String' 'USB\Class_08'
    Set-NewUsbValue "$root\AllowInstanceIDs" '1' 'String' $idC
    $state = New-State
    Sync-OwnedUsbPolicy $root $journal $state @($idA,$idC)
    Assert-True (@(Get-ForeignUsbPolicy $root $state -IgnoreCompatible -Allowed @($idA,$idC)).Count -eq 0) 'compatible borrowed rules permit reconcile'
    Assert-True (@($state.Entries).Count -eq 1) 'only new allow owned'
    Assert-UsbPolicyReadback $root $state @($idA,$idC)
    Sync-OwnedUsbPolicy $root $journal $state @($idB,'INVALID')
    Assert-True (@($state.Entries).Count -eq 1) 'malformed entry did not prevent revocation'
    Assert-True (@(Get-ForeignUsbPolicy $root $state -IgnoreCompatible -Allowed @($idB)).Count -eq 1) 'revoked borrowed allow reported as foreign'
    Assert-UsbPolicyReadback $root $state @($idB)
    Set-ItemProperty -LiteralPath $root -Name AllowDenyLayered -Value 0
    Assert-Throws { Assert-UsbPolicyReadback $root $state @($idB) } 'GPO readback drift detected'
    Set-ItemProperty -LiteralPath $root -Name AllowDenyLayered -Value 1
    $result = Undo-OwnedUsbPolicy $root $journal $state
    Assert-True ($result.Errors.Count -eq 0) 'borrowed cleanup succeeds'
    Assert-True ((Get-UsbValue "$root\AllowInstanceIDs" '1').Value -eq $idC) 'borrowed allow still present'

    # Explicit recovery of an ambiguous journal record never changes live policy.
    $root = "$base\repair\Restrictions"; $journal = "$base\repair\Journal"
    $state = New-State
    $state.Entries = @([pscustomobject]@{Section='DenyDeviceIDs'; Name='1'; Kind='String'; Value='USB\Class_08'; Pending=$true})
    Save-UsbJournal $journal $state
    Set-NewUsbValue "$root\DenyDeviceIDs" '1' 'String' 'USB\Class_08'
    Resolve-UsbOwnershipRecord $root $journal $state 'DenyDeviceIDs' '1' 'ConfirmOwned'
    Assert-True (-not (Read-UsbJournal $journal).Entries[0].Pending) 'confirmed record no longer pending'
    $result = Undo-OwnedUsbPolicy $root $journal $state
    Assert-True ($result.Errors.Count -eq 0) 'confirmed record can be cleaned up'
    Assert-True (-not (Get-UsbValue "$root\DenyDeviceIDs" '1')) 'confirmed owned value removed'
    $state = New-State
    $state.Entries = @([pscustomobject]@{Section='DenyDeviceIDs'; Name='1'; Kind='String'; Value='USB\Class_08'; Pending=$true})
    Save-UsbJournal $journal $state
    Set-NewUsbValue "$root\DenyDeviceIDs" '1' 'String' 'USB\Class_08'
    Resolve-UsbOwnershipRecord $root $journal $state 'DenyDeviceIDs' '1' 'KeepForeign'
    Assert-True (@((Read-UsbJournal $journal).Entries).Count -eq 0) 'foreign record relinquished'
    Assert-True ((Get-UsbValue "$root\DenyDeviceIDs" '1').Value -eq 'USB\Class_08') 'foreign value untouched'

    # Lifecycle decisions are exercised without touching scheduled tasks or HKLM.
    $journal = "$base\lifecycle\Journal"
    Assert-Throws { Initialize-UsbPolicyState $journal $false $false } 'scheduled sync cannot bootstrap'
    Assert-Throws { Initialize-UsbPolicyState $journal $true $true } 'legacy bootstrap refused'
    $state = Initialize-UsbPolicyState $journal $true $false
    Assert-True $state.Active 'explicit activation succeeds'
    $state.Active = $false
    Save-UsbJournal $journal $state
    Assert-Throws { Initialize-UsbPolicyState $journal $false $false } 'inactive sync refused'
    Assert-True (Initialize-UsbPolicyState $journal $true $false).Active 'explicit reactivation succeeds'
    Assert-True ((Get-UsbExecutionMode 'C:\AR\engine.ps1' 'C:\Installed\engine.ps1' 'C:\AR\engine.ps1' $false) -eq 'Sync') 'AR runs sync'
    Assert-Throws { Get-UsbExecutionMode 'C:\AR\engine.ps1' 'C:\Installed\engine.ps1' 'C:\AR\engine.ps1' $true } 'AR cannot activate'
    Assert-True ((Get-UsbExecutionMode 'C:\Other\engine.ps1' 'C:\Installed\engine.ps1' 'C:\AR\engine.ps1' $false) -eq 'Install') 'external path installs'
    Assert-True (Test-UsbSharedEngine $first.Value) 'current ownership marker accepted'
    Assert-True (-not (Test-UsbSharedEngine 'legacy engine')) 'legacy self-update refused'
    # Legacy migration and failed-first-install retry: never claim live policy.
    $journal = "$base\migration\Journal"; $root = "$base\migration\Restrictions"
    Set-NewUsbValue $root 'DenyDeviceIDs' 'DWord' 1
    Assert-Throws { Prepare-UsbInstallation $journal $true $false } 'unreviewed legacy migration refused'
    Assert-True ($null -eq (Read-UsbJournal $journal)) 'refusal did not create ownership'
    $state = Prepare-UsbInstallation $journal $true $true
    Assert-True (-not $state.Active -and @($state.Entries).Count -eq 0) 'reviewed migration creates inactive empty journal'
    Assert-True ((Get-UsbValue $root 'DenyDeviceIDs').Value -eq 1) 'legacy policy remains unchanged'
    $state = Prepare-UsbInstallation $journal $true $false
    Assert-True (-not $state.Active) 'retry after engine copy failure allowed'
    Assert-Throws { Initialize-UsbPolicyState $journal $false $true } 'scheduled sync cannot activate prepared journal'
    $state = Initialize-UsbPolicyState $journal $true $true
    Assert-True $state.Active 'explicit installation activates prepared journal even with legacy artifacts'
    $journal = "$base\freshretry\Journal"
    $state = Prepare-UsbInstallation $journal $false $false
    Assert-True (-not $state.Active) 'fresh installer prepares journal before copying'
    $state = Prepare-UsbInstallation $journal $true $false
    Assert-True (-not $state.Active) 'fresh retry does not misclassify its own copy as legacy'
    Assert-True ((Get-UsbPnPOutcome 0) -eq 'Success') 'PnP success'
    Assert-True ((Get-UsbPnPOutcome 3010) -eq 'RebootRequired') 'PnP reboot required is not failure'
    Assert-True ((Get-UsbPnPOutcome 5) -eq 'Failure') 'PnP real error remains failure'
    $beforeHealth = (Get-UsbValue $journal 'Ownership').Value
    Save-UsbHealth $journal 'LEGACY_MIGRATION_REQUIRED' 'test signal'
    $health = ConvertFrom-Json -InputObject (Get-UsbValue $journal 'Health').Value
    Assert-True ($health.Status -eq 'LEGACY_MIGRATION_REQUIRED') 'machine-readable health persisted'
    Assert-True ((Get-UsbValue $journal 'Ownership').Value -ceq $beforeHealth) 'health does not change ownership'
    # Per-device reconciliation, with independent foreign rules preserved.
    $root = "$base\reconcile\Restrictions"; $journal = "$base\reconcile\Journal"
    $state = New-State
    Sync-OwnedUsbPolicy $root $journal $state @($idB)
    Set-NewUsbValue "$root\DenyDeviceIDs" '2' 'String' 'USB\Class_03'
    Set-NewUsbValue "$root\AllowInstanceIDs" '2' 'String' $idC
    $a = [pscustomobject]@{InstanceId=$idA; Service='USBSTOR'; CompatibleID=@('USB\Class_08'); HardwareID=@('USB\VID_0781&PID_556B'); Status='OK'}
    $b = [pscustomobject]@{InstanceId=$idB; Service='UASPSTOR'; CompatibleID=@('USB\Class_08'); HardwareID=@('USB\VID_0781&PID_556B'); Status='Error'}
    $c = [pscustomobject]@{InstanceId=$idC; Service='USBSTOR'; CompatibleID=@('USB\Class_08'); HardwareID=@('USB\VID_0781&PID_556B'); Status='OK'}
    $hid = [pscustomobject]@{InstanceId='USB\VID_1234&PID_5678\HID'; Service='HidUsb'; CompatibleID=@('USB\Class_03'); Status='Error'}
    $present = @{}; foreach ($dev in @($a,$b,$c,$hid)) { $present[$dev.InstanceId] = $true }
    $foreign = @(Get-ForeignUsbPolicy $root $state -IgnoreCompatible -Allowed @($idB))
    $plan = @(Get-UsbReconciliationPlan $root $foreign @($a,$b,$c,$hid) $present @($idB,$hid.InstanceId))
    Assert-True ($plan.Count -eq 3) 'non-storage node never selected'
    Assert-True (@(($plan | Where-Object InstanceId -eq $idA).Conflicts).Count -eq 0) 'unrelated deny and other instance allow do not suppress revocation'
    Assert-True (@(($plan | Where-Object InstanceId -eq $idB).Conflicts).Count -eq 0) 'unrelated deny does not suppress storage grant'
    Assert-True (@(($plan | Where-Object InstanceId -eq $idC).Conflicts).Count -gt 0) 'external exact allow protected'
    Set-NewUsbValue $root 'DenyUnspecified' 'DWord' 1
    $foreign = @(Get-ForeignUsbPolicy $root $state -IgnoreCompatible -Allowed @($idB))
    $plan = @(Get-UsbReconciliationPlan $root $foreign @($a,$b) $present @($idB))
    Assert-True (@(($plan | Where-Object InstanceId -eq $idA).Conflicts).Count -eq 0) 'deny-only global policy does not suppress revoke'
    Assert-True (@(($plan | Where-Object InstanceId -eq $idB).Conflicts).Count -gt 0) 'potentially applicable global deny defers grant'
    Set-NewUsbValue $root 'AllowDeviceIDs' 'DWord' 1
    Set-NewUsbValue "$root\AllowDeviceIDs" '1' 'String' 'USB\Class_03'
    $foreign = @(Get-ForeignUsbPolicy $root $state -IgnoreCompatible -Allowed @($idB))
    $plan = @(Get-UsbReconciliationPlan $root $foreign @($a) $present @($idB))
    Assert-True (@($plan[0].Conflicts).Count -eq 0) 'unrelated external device-ID allow does not suppress revoke'
    Set-ItemProperty -LiteralPath "$root\AllowDeviceIDs" -Name '1' -Value 'USB\VID_0781&PID_556B'
    $plan = @(Get-UsbReconciliationPlan $root $foreign @($a) $present @($idB))
    Assert-True (@($plan[0].Conflicts).Count -gt 0) 'potentially applicable external allow protected'

    # Exercise production orchestration with injected process/task boundaries.
    $trace = [System.Collections.Generic.List[string]]::new()
    $code = Invoke-UsbFirstSync { $trace.Add('first-sync'); return 1 } { $trace.Add('tasks') }
    Assert-True ($code -eq 1 -and ($trace -join ',') -eq 'first-sync') 'failed first sync does not replace tasks'
    $trace.Clear()
    $code = Invoke-UsbFirstSync { $trace.Add('first-sync'); return 3010 } { $trace.Add('tasks') }
    Assert-True ($code -eq 3010 -and ($trace -join ',') -eq 'first-sync,tasks') 'reboot-required first sync configures tasks'
    Assert-Throws { Invoke-UsbFirstSync { return 0 } { throw 'task registration failed' } } 'task failure propagated'
    Assert-True ((Get-UsbMutexTimeoutExitCode $false) -eq 0) 'ordinary overlap is not failure'
    Assert-True ((Get-UsbMutexTimeoutExitCode $true) -eq 1) 'first sync must not report success without mutex'
    $trace.Clear()
    Invoke-UsbVerifiedPolicyRefresh $root $state @($idB) { $trace.Add('refresh'); return 0 }
    Assert-True (($trace -join ',') -eq 'refresh') 'refresh invoked before verified readback'
    Assert-Throws { Invoke-UsbVerifiedPolicyRefresh $root $state @($idB) { return 1 } } 'refresh failure propagated'
    Assert-Throws { Invoke-UsbVerifiedPolicyRefresh $root $state @($idB) { Set-ItemProperty -LiteralPath $root -Name AllowDenyLayered -Value 0; return 0 } } 'refresh-induced drift detected'

    # Verify the production wiring, not just helper behavior.
    $source = Get-Content -LiteralPath $installer -Raw
    Assert-True ($source -notmatch '(?im)^\s*Unregister-ScheduledTask\b') 'installer never unregisters existing tasks'
    Assert-True ($source -match 'Invoke-UsbFirstSync\s*\{\s*& powershell\.exe[^\r\n]+-ActivatePolicy') 'real first-sync child handoff wired'
    Assert-True ($source -match 'Invoke-UsbVerifiedPolicyRefresh\s+\$regPath\s+\$policyState\s+\$allowInstances') 'real refresh wrapper wired'
    Assert-True ($source -match 'Get-UsbReconciliationPlan\s+\$regPath\s+\$foreign') 'real reconciliation plan wired'
    Assert-True ($source -match '\$sharedSelf\s*=\s*"[^"\r\n]+\\hybrid_sync_usb_owned\.ps1"') 'legacy shared filename not used'
    Write-Host 'PASS: ownership regression tests' -ForegroundColor Green
} finally {
    if (Test-Path -LiteralPath $base) { Remove-Item -LiteralPath $base -Recurse -Force }
}
