# SandboxLab

A fully offline **malware-analysis sandbox** built on VirtualBox 7.x, plus the
scripts that build it, *seal* it, and **prove it's sealed** before you ever run
a sample.

Two VMs on a VirtualBox internal network (`sbxnet`) — a virtual switch with no
host adapter, so there is no path to the host or the internet:

- **SBX-Gateway** (Ubuntu) — fakes the whole internet for the victim: DHCP, DNS
  (every name resolves back to the gateway), and fake HTTP/HTTPS/SMTP, with full
  packet capture. Nothing is ever forwarded anywhere.
- **SBX-Victim** (Windows 10) — where samples run.

## The idea

A sandbox is only safe if it's *verifiably* isolated. The interesting part of
this project isn't creating the VMs — it's that **the seal is audited by a
script, not by trust.** `03-verify-seal.ps1` inspects every setting that could
link a VM to the host or the internet and exits non-zero if any of them is
wrong. The seal step refuses to take its "clean" snapshot unless that audit
passes first.

## Scripts

| Script | Runs where | What it does |
|---|---|---|
| `01-create-sandbox.ps1` | Windows host | Creates both VMs with every host↔guest channel disabled (clipboard, drag-drop, shared folders, USB, audio, serial, VRDE) and NIC1 locked to the internal net. |
| `gateway-setup.sh` | Inside SBX-Gateway | Builds the fake network: dnsmasq DHCP+DNS wildcard, stdlib fake HTTP/HTTPS/SMTP, packet capture. Nothing is forwarded. |
| `02-seal.ps1` | Windows host | Removes the gateway's temporary install-only NAT NIC, ejects ISOs, runs the audit, and **only if it passes** takes a `clean-sealed` snapshot. |
| `03-verify-seal.ps1` | Windows host | Audits both VMs: internal-net-only NICs, promiscuous denied, no bridged/host-only/NAT adapters, host↔guest channels off, no shared folders, no Guest Additions. Non-zero exit on any failure. |

## What "sealed" is checked to mean

`03-verify-seal.ps1` fails the lab if any VM has:

- a NIC that isn't the internal `sbxnet` (bridged / host-only / NAT), or
  promiscuous mode allowed
- clipboard, drag-and-drop, or VRDE enabled
- any USB controller, audio, serial port, teleporter, or shared folder
- Guest Additions running (a host↔guest channel)

## Use

```powershell
# On the host (VirtualBox 7.x installed, ISOs already on disk):
.\01-create-sandbox.ps1          # pass -WinIso / -GwIso to point at your ISOs
# install the gateway OS, run gateway-setup.sh inside it, install Windows in the victim, then:
.\02-seal.ps1                    # audits, then snapshots 'clean-sealed'
# before every sample run:
.\03-verify-seal.ps1             # confirm still sealed
# after every sample run:
VBoxManage snapshot SBX-Victim restore clean-sealed
```

## Notes
- VirtualBox 7.x required (flag names differ in older versions — the script
  checks and refuses).
- Nothing in these scripts downloads anything; ISOs must already be on disk.
- Pass ISO paths with `-WinIso` / `-GwIso` rather than relying on the defaults.
- For analysis of live malware only in this isolated lab, on hardware you own.
