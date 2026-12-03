#!/usr/bin/env bash
# Run INSIDE the SBX-Gateway VM (Ubuntu 24.04) as root, while its temporary NAT NIC (enp0s8) still gives apt internet.
# Builds the fake network for the victim: DHCP + DNS (everything resolves to the gateway), fake HTTP/HTTPS/SMTP,
# redirect of hard-coded IPs to those fakes, and full packet capture. Nothing is ever forwarded anywhere.
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo "run with sudo"; exit 1; }
IF=${IF:-enp0s3}          # NIC1 = internal sandbox net
IP=10.66.0.1

apt-get update && apt-get install -y dnsmasq tcpdump nftables openssl python3

# --- static address on the sandbox NIC (Ubuntu desktop uses NetworkManager)
nmcli con delete sbx 2>/dev/null || true
nmcli con add type ethernet ifname "$IF" con-name sbx ipv4.method manual ipv4.addresses $IP/24 ipv6.method disabled
nmcli con up sbx || true

mkdir -p /var/log/sbx/pcap /opt/sbx

# --- DHCP + DNS, answered only when the victim asks. address=/#/ = wildcard: every name -> gateway.
cat >/etc/dnsmasq.d/sbx.conf <<EOF
interface=$IF
except-interface=lo
bind-interfaces
no-resolv
no-hosts
address=/#/$IP
dhcp-range=10.66.0.50,10.66.0.200,255.255.255.0,12h
dhcp-option=option:router,$IP
dhcp-option=option:dns-server,$IP
log-queries
log-dhcp
log-facility=/var/log/sbx/dnsmasq.log
EOF
mkdir -p /etc/systemd/system/dnsmasq.service.d
printf '[Unit]\nAfter=network-online.target\n[Service]\nRestart=on-failure\nRestartSec=3\n' >/etc/systemd/system/dnsmasq.service.d/sbx.conf

# --- fake HTTP / HTTPS / SMTP (stdlib only; logs everything the sample sends)
openssl req -x509 -newkey rsa:2048 -nodes -days 3650 -subj "/CN=sandbox" -keyout /opt/sbx/key.pem -out /opt/sbx/cert.pem 2>/dev/null
cat >/opt/sbx/fakeservices.py <<'PY'
#!/usr/bin/env python3
import socketserver, ssl, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
BIND = '10.66.0.1'
LOG = '/var/log/sbx/services.log'
lock = threading.Lock()
def log(*a):
    with lock, open(LOG, 'a') as f:
        f.write(time.strftime('%F %T ') + ' '.join(map(str, a)) + '\n')

class H(BaseHTTPRequestHandler):
    server_version = 'Apache'; sys_version = ''
    def _do(self):
        n = min(int(self.headers.get('Content-Length') or 0), 65536)
        body = self.rfile.read(n) if n else b''
        log('HTTP', self.client_address[0], self.command, self.headers.get('Host'), self.path,
            'UA=', self.headers.get('User-Agent'), 'body=', body[:512])
        if self.path.startswith('/connecttest.txt'): out = b'Microsoft Connect Test'   # Windows "internet OK" probe
        elif self.path.startswith('/ncsi.txt'):      out = b'Microsoft NCSI'
        else:                                         out = b'<html><body>OK</body></html>'
        self.send_response(200); self.send_header('Content-Type', 'text/html')
        self.send_header('Content-Length', str(len(out))); self.end_headers()
        if self.command != 'HEAD': self.wfile.write(out)
    do_GET = do_POST = do_PUT = do_HEAD = do_DELETE = do_OPTIONS = _do
    def log_message(self, *a): pass

class Srv(ThreadingHTTPServer):
    daemon_threads = True
    def handle_error(self, request, client_address): log('HTTP-ERR', client_address[0])

class S(socketserver.StreamRequestHandler):
    def handle(self):
        w = lambda s: self.wfile.write((s + '\r\n').encode())
        self.request.settimeout(30); data = False
        try:
            w('220 mail ESMTP')
            for line in self.rfile:
                l = line.decode('latin1').rstrip()
                if data:
                    if l == '.': data = False; w('250 queued')
                    else: log('SMTP-DATA', self.client_address[0], l[:200])
                    continue
                log('SMTP', self.client_address[0], l[:200])
                u = l.upper()
                if u.startswith('DATA'): data = True; w('354 go ahead')
                elif u.startswith('QUIT'): w('221 bye'); break
                else: w('250 OK')
        except OSError: pass

class Smtp(socketserver.ThreadingTCPServer):
    allow_reuse_address = True; daemon_threads = True

http = Srv((BIND, 80), H)
https = Srv((BIND, 443), H)
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); ctx.load_cert_chain('/opt/sbx/cert.pem', '/opt/sbx/key.pem')
https.socket = ctx.wrap_socket(https.socket, server_side=True, do_handshake_on_connect=False)
smtp = Smtp((BIND, 25), S)
for s in (https, smtp): threading.Thread(target=s.serve_forever, daemon=True).start()
http.serve_forever()
PY
cat >/etc/systemd/system/sbx-fake.service <<EOF
[Unit]
Description=Sandbox fake services
After=network-online.target
[Service]
ExecStart=/usr/bin/python3 /opt/sbx/fakeservices.py
Restart=always
RestartSec=3
[Install]
WantedBy=multi-user.target
EOF

# --- full packet capture of everything the victim does
cat >/etc/systemd/system/sbx-pcap.service <<EOF
[Unit]
Description=Sandbox packet capture
After=network-online.target
[Service]
ExecStart=/usr/bin/tcpdump -i $IF -nn -U -G 3600 -w /var/log/sbx/pcap/cap-%%Y%%m%%d-%%H%%M%%S.pcap
Restart=always
RestartSec=3
[Install]
WantedBy=multi-user.target
EOF

# --- firewall: no forwarding ever; victim may only talk to the fake services; hard-coded IPs are redirected to them
sysctl -w net.ipv4.ip_forward=0 net.ipv6.conf.all.forwarding=0 >/dev/null
printf 'net.ipv4.ip_forward=0\nnet.ipv6.conf.all.forwarding=0\n' >/etc/sysctl.d/90-sbx.conf
cat >/etc/nftables.conf <<EOF
#!/usr/sbin/nft -f
flush ruleset
table inet sbx_filter {
  chain input {
    type filter hook input priority 0; policy accept;
    iifname "lo" accept
    ct state established,related accept
    iifname "$IF" meta nfproto ipv6 drop
    iifname "$IF" udp dport { 53, 67 } accept
    iifname "$IF" tcp dport { 53, 80, 443, 25 } accept
    iifname "$IF" icmp type echo-request accept
    iifname "$IF" drop
  }
  chain forward { type filter hook forward priority 0; policy drop; }
}
table ip sbx_nat {
  chain pre {
    type nat hook prerouting priority dstnat; policy accept;
    iifname "$IF" ip daddr != $IP udp dport 53 redirect
    iifname "$IF" ip daddr != $IP tcp dport { 80, 443, 25 } redirect
  }
}
EOF
systemctl enable nftables dnsmasq sbx-fake sbx-pcap
systemctl restart nftables dnsmasq sbx-fake sbx-pcap

echo
echo "Gateway configured. Self-test:"
sleep 2
systemctl is-active nftables dnsmasq sbx-fake sbx-pcap
getent hosts example.com || true
echo "Now: shut down, then run 02-seal.ps1 on the host (removes the NAT NIC). Logs: /var/log/sbx/"
