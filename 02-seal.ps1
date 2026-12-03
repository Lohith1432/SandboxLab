<#
Seals the lab. Both VMs must be powered off.
Removes the gateway's temporary NAT NIC, ejects install ISOs, audits (03-verify-seal.ps1),
and only if the audit passes takes a snapshot named by -Snapshot.
Run once after the gateway is configured, again after Windows is installed in the victim.
#>
param([string]$Snapshot = 'clean-sealed', [string[]]$Vms = @('SBX-Gateway', 'SBX-Victim'))
$ErrorActionPreference = 'Stop'
$vb = 'C:\Program Files\Oracle\VirtualBox\VBoxManage.exe'
function VB { & $vb @args; if ($LASTEXITCODE -ne 0) { throw "VBoxManage $($args -join ' ') failed" } }

foreach ($vm in $Vms) {
  $st = ((& $vb showvminfo $vm --machinereadable) | Where-Object { $_ -like 'VMState=*' }) -replace '.*="?([a-z ]+)"?.*', '$1'
  if ($st -ne 'poweroff') { throw "$vm is '$st'; shut it down first." }
  VB modifyvm $vm --nic2 none
  & $vb storageattach $vm --storagectl SATA --port 1 --device 0 --type dvddrive --medium emptydrive 2>$null
}
& "$PSScriptRoot\03-verify-seal.ps1"
if ($LASTEXITCODE -ne 0) { throw 'Audit failed; no snapshot taken.' }
foreach ($vm in $Vms) { VB snapshot $vm take $Snapshot --description 'Audited sealed state' }
Write-Host "Snapshot '$Snapshot' taken. After each sample run: VBoxManage snapshot SBX-Victim restore $Snapshot"
