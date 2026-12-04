![Architecture Flow](assets/flow.svg)

# Wazuh USB Storage-Only Control — Windows V3

Centralized, manager-pushed USB **mass-storage** control. A single `usb_whitelist.txt` on the Wazuh Manager distributes to every agent; the agent enforces it with Windows **Device Installation Restrictions**, scoped to USB storage ONLY. Keyboards, mice, cameras, Bluetooth, hubs, phones are never touched.

## Files (under windows/)

- **hybrid_sync_usb_owned.ps1** — ownership-aware distribution and shared-update engine. Install from an elevated distribution copy; installed and Active Response copies run sync.
- **uninstall-usb-control.ps1** — removes only journaled policy values and known engine files/tasks. No blanket policy deletion or indiscriminate device re-enablement.
- **get_usb_info.ps1** — list USB devices for whitelisting (use -Storage for drives only).
- **[Policy ownership, migration and validation](POLICY-OWNERSHIP-RECOVERY.md)** — required reading before deploying to existing endpoints.

## How it works

- DENY USB mass-storage interface class with retroactive enforcement.
- ALLOW requested instance IDs using layered device installation policy.
- Reconcile confirmed storage devnodes when external policy does not conflict.
- Preserve external registry policy; report unverified enforcement.

## Install

Obtain the three scripts from the same reviewed revision of this repository.
From an elevated PowerShell session in the distribution directory, run:

    powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\hybrid_sync_usb_owned.ps1

The installer prepares ownership metadata, copies the engine to the existing
installed and Active Response paths, performs first sync, then configures the
periodic and on-plug tasks. Existing tasks remain registered if first sync fails.
For legacy endpoints follow the reviewed migration procedure in the recovery
document. Do not overwrite the old fleet's shared engine filename.

## Uninstall

From an elevated PowerShell session, run the matching distribution uninstaller:

    powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\uninstall-usb-control.ps1

Review any reported ownership conflicts before retrying.

## Whitelist format

On the Manager's `usb_whitelist.txt` (`/var/ossec/etc/shared/default/usb_whitelist.txt`):

```
# VID:PID (any stick of that model)
0781:556b
# or Windows hardware ID
USB\VID_0781&PID_556B
# or full instance path (pin ONE exact physical stick)
USB\VID_0781&PID_556B\070B7C86...
```

## Centralization

The whitelist is pushed by the Wazuh Manager. Publish ownership-aware engine updates under `hybrid_sync_usb_owned.ps1` only; legacy engines poll the old filename and must not receive this release there. The installed and Active Response paths remain unchanged.

## Find a device ID to whitelist

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\get_usb_info.ps1 -Storage
```

## Logs

- App-specific: `C:\ProgramData\WazuhUsbSync\usb-sync.log`
- Wazuh active-response: `C:\Program Files (x86)\ossec-agent\active-response\active-responses.log` (best-effort, may not be writable under SYSTEM)
