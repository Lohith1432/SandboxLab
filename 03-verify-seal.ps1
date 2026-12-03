<#
Audits both sandbox VMs. Exits non-zero if anything could link a VM to the host or the internet.
Run any time, especially before executing a sample.
#>
param([string]$Net = 'sbxnet', [string[]]$Vms = @('SBX-Gateway', 'SBX-Victim'))
$vb = 'C:\Program Files\Oracle\VirtualBox\VBoxManage.exe'
$fail = 0
function Bad($m)  { Write-Host "  FAIL  $m" -ForegroundColor Red; $script:fail++ }
function Good($m) { Write-Host "  ok    $m" -ForegroundColor Green }

foreach ($vm in $Vms) {
  Write-Host "== $vm"
  $info = @{}
  & $vb showvminfo $vm --machinereadable | ForEach-Object {
    if ($_ -match '^"?([^"=]+)"?=(.*)$') { $info[$Matches[1]] = $Matches[2].Trim('"') }
  }
  if ($info.Count -eq 0) { Bad 'VM not found'; continue }

  # Network: NIC1 must be the internal net, every other NIC none
  if ($info['nic1'] -eq 'intnet' -and $info['intnet1'] -eq $Net) { Good "NIC1 = internal net '$Net'" } else { Bad "NIC1 is not intnet/$Net" }
  if ($info['nicpromisc1'] -eq 'deny') { Good 'promiscuous mode denied' } else { Bad 'promiscuous mode not denied' }
  foreach ($i in 2..8) {
    if ($info["nic$i"] -ne 'none') { Bad "NIC$i = $($info["nic$i"]) (must be none once sealed)" }
  }
  if (-not ($info.Keys | Where-Object { $_ -match '^(bridgeadapter|hostonlyadapter|natnet|nic[2-8])\d*$' -and $info[$_] -notin 'none','' })) { Good 'no bridged/host-only/NAT adapters' }
  foreach ($k in $info.Keys) { if ($k -match '^(bridgeadapter|hostonlyadapter|nattype)\d+$') { Bad "$k present ($($info[$k]))" } }

  # Host<->guest channels
  foreach ($pair in @(@('clipboard','disabled'), @('draganddrop','disabled'), @('vrde','off'))) {
    $v = $info[$pair[0]]
    if ($null -eq $v) { Write-Host "  n/a   $($pair[0]) not reported" }
    elseif ($v -eq $pair[1]) { Good "$($pair[0]) = $v" } else { Bad "$($pair[0]) = $v (want $($pair[1]))" }
  }
  foreach ($k in 'usb','ehci','xhci','ohci') { if ($info[$k] -eq 'on') { Bad "USB controller $k enabled" } }
  if ($info.Keys | Where-Object { $_ -match '^SharedFolder' }) { Bad 'shared folders configured' } else { Good 'no shared folders' }
  if ($info['audio'] -and $info['audio'] -ne 'none') { Bad "audio = $($info['audio'])" }
  if ($info['GuestAdditionsRunLevel'] -and $info['GuestAdditionsRunLevel'] -ne '0') { Bad "Guest Additions running (level $($info['GuestAdditionsRunLevel'])) - remove them" }
  if ($info['teleporterenabled'] -eq 'on') { Bad 'teleporter enabled' }
}

# No host-side DHCP server on our net: DHCP must come only from the gateway VM
$dh = (& $vb list dhcpservers) -join "`n"
if ($dh -match [regex]::Escape($Net)) { Bad "VirtualBox DHCP server exists for $Net (remove: VBoxManage dhcpserver remove --network=$Net)" } else { Good 'no host-side DHCP server on the sandbox net' }

if ($fail) { Write-Host "`n$fail problem(s). NOT sealed." -ForegroundColor Red; exit 1 }
Write-Host "`nSealed: no path from either VM to the host, LAN, or internet." -ForegroundColor Green
