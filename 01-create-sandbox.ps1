<#
Creates the two sealed VMs for the malware-analysis sandbox (VirtualBox 7.x).
  SBX-Gateway : fake network. DHCP + DNS + fake HTTP/HTTPS/SMTP, packet capture. Internal net only.
  SBX-Victim  : Windows 10 where samples run. Internal net only.
Both attach ONLY to the VirtualBox internal network "sbxnet" (a virtual switch with no host adapter).
The gateway gets one temporary NAT NIC (NIC2) for package install; 02-seal.ps1 removes it.
Nothing here downloads anything. ISOs must already be on disk.
#>
[CmdletBinding()]
param(
  [string]$Base  = 'C:\SandboxLab\vms',
  [string]$WinIso = 'C:\Users\lohit\Downloads\ENDPOINT\en-us_windows_10_consumer_editions_version_22h2_x64_dvd_8da72ab3.iso',
  [string]$GwIso  = 'C:\Users\lohit\Downloads\ubuntu-24.04.3-desktop-amd64.iso',
  [string]$Net    = 'sbxnet'
)
$ErrorActionPreference = 'Stop'
$vb = 'C:\Program Files\Oracle\VirtualBox\VBoxManage.exe'
if (-not (Test-Path $vb)) { throw 'VirtualBox is not installed (expected VBoxManage at the default path).' }
foreach ($p in $WinIso, $GwIso) { if (-not (Test-Path $p)) { throw "Missing ISO: $p" } }
function VB { & $vb @args; if ($LASTEXITCODE -ne 0) { throw "VBoxManage $($args -join ' ') failed" } }

$major = [int]((& $vb --version).Split('.')[0])
if ($major -lt 7) { throw "VirtualBox 7.x required (found $major.x); flag names differ in older versions." }
$existing = (& $vb list vms) -join "`n"

function New-SealedVm($name, $os, $mem, $cpus, $vram, $gfx, $diskMB, $iso, [bool]$setupNat) {
  if ($existing -match "`"$name`"") { throw "VM $name already exists; remove it first." }
  VB createvm --name $name --ostype $os --basefolder $Base --register
  $a = @('modifyvm', $name, '--memory', $mem, '--cpus', $cpus, '--vram', $vram, '--graphicscontroller', $gfx,
         '--ioapic', 'on', '--firmware', 'bios', '--nested-hw-virt', 'off',
         # host <-> guest channels: all off
         '--clipboard-mode', 'disabled', '--drag-and-drop', 'disabled', '--vrde', 'off',
         '--usb-ohci', 'off', '--usb-ehci', 'off', '--usb-xhci', 'off', '--audio-enabled', 'off',
         '--uart1', 'off', '--uart2', 'off', '--teleporter', 'off',
         # NIC1: internal switch only, promiscuous denied
         '--nic1', 'intnet', '--intnet1', $Net, '--nicpromisc1', 'deny', '--cableconnected1', 'on')
  if ($setupNat) { $a += @('--nic2', 'nat') } else { $a += @('--nic2', 'none') }
  foreach ($i in 3..8) { $a += @("--nic$i", 'none') }
  VB @a
  $dir = Join-Path $Base $name
  VB storagectl $name --name SATA --add sata --controller IntelAhci
  VB createmedium disk --filename "$dir\$name.vdi" --size $diskMB --format VDI --variant Standard
  VB storageattach $name --storagectl SATA --port 0 --device 0 --type hdd --medium "$dir\$name.vdi"
  VB storageattach $name --storagectl SATA --port 1 --device 0 --type dvddrive --medium $iso
}

New-Item -ItemType Directory -Force $Base | Out-Null
New-SealedVm 'SBX-Gateway' 'Ubuntu_64'    1536 1 64  'vmsvga'    8192  $GwIso  $true
New-SealedVm 'SBX-Victim'  'Windows10_64' 3072 2 128 'vboxsvga' 24576 $WinIso $false

Write-Host @"

Created SBX-Gateway and SBX-Victim under $Base.
Next:
  1. Start SBX-Gateway, install Ubuntu (NIC2/NAT gives it internet for apt), then inside it run:
       sudo bash gateway-setup.sh        (copy the file in through the install ISO session, e.g. paste it)
  2. Shut the gateway down, then run 02-seal.ps1 (removes NAT NIC, ejects ISOs, verifies, snapshots).
  3. Install Windows 10 in SBX-Victim OFFLINE (choose "I don't have internet"). Do NOT install Guest Additions.
  4. Run 02-seal.ps1 again after Windows is installed to snapshot the clean victim.
"@
