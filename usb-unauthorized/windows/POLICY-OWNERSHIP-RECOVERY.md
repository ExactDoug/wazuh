# USB policy ownership: recovery and validation

The engine never claims matching pre-existing policy values as owned. Compatible
borrowed flags, the USB mass-storage deny rule and currently requested external
allow entries do not prevent device reconciliation. A borrowed allow that is
subsequently removed from the whitelist remains an external policy conflict:
the engine cannot revoke someone else's rule, and reports failure rather than
claiming effective enforcement. Other conflicting policies are also preserved.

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

Initial sync now precedes registration of scheduled tasks. If it fails, the
engine and any journaled policy remain for diagnosis. Resolve the logged conflict
and rerun the installer, or use the ownership-aware uninstaller. No new tasks
are registered on initial sync failure. Do not deploy to an endpoint until its
policy state has been verified.

## Validation

The GitHub Actions Windows matrix runs isolated HKCU registry tests under both
Windows PowerShell and PowerShell 7. It verifies parser syntax, identical helper
blocks, policy ownership, borrowed rules, revocation, recovery and lifecycle
decisions. It does not change the real DeviceInstall policy or install tasks.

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
