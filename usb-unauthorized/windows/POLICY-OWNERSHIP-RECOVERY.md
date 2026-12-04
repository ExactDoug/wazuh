# USB policy ownership: recovery and validation

The engine never claims matching pre-existing policy values as owned. Compatible
borrowed flags, the USB mass-storage deny rule and currently requested external
allow entries do not prevent device reconciliation. A borrowed allow that is
subsequently removed from the whitelist remains an external policy conflict:
the engine cannot revoke someone else's rule, and reports failure rather than
claiming effective enforcement. Other conflicting policies are also preserved.

## Legacy rollout: do not auto-update an unreviewed fleet

The old v3 engine will copy any manager-pushed file with its old shared
filename. It cannot know about the new ownership journal. Do not place this
release at that filename. The canonical distribution file and new shared-update
filename are both hybrid_sync_usb_owned.ps1. The installed engine and Active
Response paths retain their previous names for task/config compatibility.
Migrate a pilot endpoint first. Inventory endpoints with
legacy v3 tasks or files but no valid ownership journal.

For each reviewed v3 endpoint, back up the existing policy and identify its
provenance. Retire any old v1/v2 watcher before proceeding. Stop conflicting
legacy automation; remove only individually verified obsolete legacy values
under administrator control. Preserve third-party policy. If provenance is
uncertain, do not delete or claim those values. Run the distribution copy
from an elevated session outside the installed path and Active Response bin:

    .\hybrid_sync_usb_owned.ps1 -ReviewedLegacyMigration

This explicit migration creates an empty inactive journal before copying the
engine, then activates it during first sync. Existing matching values are
borrowed, not owned, so they will not be removed by uninstall. Unrequested
external allowances or incompatible global flags can still block verified
enforcement; resolve those conflicts before approving the endpoint.
An interrupted installation with a prepared journal can be retried normally.
No v1/v2 watcher migration is automatic.

The Active Response bin and installed engine paths are sync-only. They do not
perform installation or legacy adoption. Use a distribution copy for installs.

### Fleet health

The engine emits stable log tokens USB_POLICY_STATUS=LEGACY_MIGRATION_REQUIRED,
POLICY_NOT_APPLIED, REVOCATION_NOT_VERIFIED, POLICY_NOT_VERIFIED,
RECONCILIATION_FAILED, SYNC_FAILED, REBOOT_REQUIRED or REGISTRY_VERIFIED.
The most recent status, detail and UTC timestamp are also stored as a JSON
string in HKLM:\SOFTWARE\WazuhUsbSync, value Health. Monitor both the
timestamp and status via RMM, or collect usb-sync.log in Wazuh and alert on
failure tokens. A missing or stale health value is not evidence of success.
For a legacy engine that already self-updated without a journal, the next
trigger reports LEGACY_MIGRATION_REQUIRED and exits nonzero; existing policy
is left intact, but whitelist enforcement may be stale. Do not treat this
as compliant. Reconciliation evaluates foreign rules per confirmed USB storage node. Unrelated
USB interface-class denies and other exact-instance allows do not suppress
revocation or grant. Deny-only global rules do not prevent revocation; grants
are deferred when such rules could affect access. Unknown rules and potentially
applicable external allows remain conservative conflicts. Nonconflicting nodes
are reconciled before REVOCATION_NOT_VERIFIED is emitted for affected nodes;
resolve those conflicts and verify real access. Foreign registry entries are
never removed by reconciliation.

PnPUtil 3010 is accepted as reboot-required, not a hard failure. Installation
still registers tasks after a first sync returning 3010. Sync and uninstall
return 3010 and report the pending reboot; no automatic reboot is performed.
REGISTRY_VERIFIED is not proof of physical USB access.

## Interrupted ownership writes and partial cleanup

Run in an elevated PowerShell session. Inspect the journal (read-only):

    (Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\WazuhUsbSync' -Name Ownership).Ownership | ConvertFrom-Json | ConvertTo-Json -Depth 8

Review the live policy value and its provenance (including domain GPO and other
management tools). Back up the policy and journal before manual remediation.
A missing or corrupt journal is not evidence of ownership; do not delete the
policy tree to recover. Legacy installations require manual review.

For a specific journal record, the uninstaller supports metadata-only recovery:

    .\uninstall-usb-control.ps1 -ResolveRecordSection AllowInstanceIDs -ResolveRecordName 1 -ResolveRecordAs ConfirmOwned

Choose ConfirmOwned **only** when you have established the value was created by
this engine. It requires the live type and data to match the record. To preserve
a value as external and relinquish ownership, use KeepForeign instead. Neither
operation writes the shared policy. The command uses the same mutex as sync and
uninstall, and exits without uninstalling. Repeat only for individually verified
records. If provenance is unknown, preserve the value and escalate the policy
conflict. Do not assume that a matching value proves ownership.

After recovery, retry sync if the journal is active, or rerun uninstall if
inactive. An incomplete uninstall deliberately disables sync, retains unresolved
records and returns nonzero. Do not reactivate until cleanup is complete.
Shared flags retained because of newly introduced external rules may be
relinquished as KeepForeign after administrator review. A failed refresh may
leave external policy effective; inspect resultant policy before retrying.

Initial sync precedes registration or replacement of scheduled tasks. Existing
tasks are retained on failure. Engine files are replaced under the synchronization
mutex using a staged file, then first sync runs after mutex release. Ordinary
mutex contention is a skipped trigger; activation contention is an install
failure. Resolve any logged conflict and retry, or use the ownership-aware
uninstaller. No new tasks are registered on initial sync failure. Do not deploy to an endpoint until its
policy state has been verified.

## Validation

The GitHub Actions Windows job is configured to run isolated HKCU registry tests under both
Windows PowerShell and PowerShell 7. It verifies parser syntax, identical helper
blocks, policy ownership, borrowed rules, revocation, recovery and lifecycle
decisions, and exercises production orchestration with injected first-sync,
task-registration and policy-refresh boundaries, plus per-device conflict
planning and wiring checks. It does not change real DeviceInstall policy or
install tasks; these are not end-to-end hardware tests.

Before merging, also use a disposable Windows 10/11 VM (and a domain-joined VM
with representative GPO) to verify:

- Fresh install and repeated install; first sync success/failure and task state.
- Scheduled and Active Response invocation; inactive journal never reactivates.
- Manager self-update rejection of legacy scripts and acceptance of current ones.
- Actual gpupdate and registry readback, including GPO overwriting values.
- Authorized drive mount, unauthorized drive rejection, revocation/regrant and
  exact-instance isolation with two same-model drives.
- Mixed policy preservation and ambiguous pending-write recovery.
- Repeated and partially failed uninstall; unrelated policy and tasks retained.
- Actual PnP removal/rescan outcomes, including unplugged and UASP devices.

No CI-only result proves actual hardware or domain policy enforcement.
