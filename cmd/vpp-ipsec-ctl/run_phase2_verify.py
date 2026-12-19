#!/usr/bin/env python3
"""
Phase 2 GoVPP verification & 10,000-tunnel scale test runner for m97/m68/m39.
Generates declarative YAML configs for vpp-ipsec-ctl, verifies apply/dump/stats,
and benchmarks 10,000 concurrent bidirectional IPsec tunnels on M88STAR5.
"""
import json
import os
import subprocess
import sys
import yaml

VPP_BIN = "/home/vpp-build/vpp/build-root/install-vpp-native/vpp/bin/vpp"
VPPCTL = "/home/vpp-build/vpp/build-root/install-vpp-native/vpp/bin/vppctl"
CTL_BIN = "/usr/local/bin/vpp-ipsec-ctl"
TREX_HOST = "10.8.98.39"
M97_HOST = "10.8.110.97"
M68_HOST = "10.8.109.68"

TUNNEL_PAIRS = [
    ("192.168.1.1", "192.168.1.97"), ("192.168.1.3", "192.168.1.28"),
    ("192.168.1.2", "192.168.1.45"), ("192.168.1.5", "192.168.1.42"),
    ("192.168.1.4", "192.168.1.43"), ("192.168.1.6", "192.168.1.73"),
    ("192.168.1.7", "192.168.1.103"), ("192.168.1.8", "192.168.1.70"),
    ("192.168.1.9", "192.168.1.75"), ("192.168.1.10", "192.168.1.119"),
    ("192.168.1.11", "192.168.1.132"), ("192.168.1.12", "192.168.1.111"),
    ("192.168.1.13", "192.168.1.153"), ("192.168.1.14", "192.168.1.90"),
    ("192.168.1.15", "192.168.1.80"), ("192.168.1.16", "192.168.1.174"),
    ("192.168.1.17", "192.168.1.109"), ("192.168.1.18", "192.168.1.117"),
    ("192.168.1.19", "192.168.1.135"), ("192.168.1.20", "192.168.1.168"),
    ("192.168.1.21", "192.168.1.162"), ("192.168.1.22", "192.168.1.157"),
    ("192.168.1.23", "192.168.1.126"), ("192.168.1.24", "192.168.1.167"),
    ("192.168.1.25", "192.168.1.164"), ("192.168.1.26", "192.168.1.165"),
    ("192.168.1.27", "192.168.1.176"), ("192.168.1.29", "192.168.1.193"),
    ("192.168.1.30", "192.168.1.171"), ("192.168.1.31", "192.168.1.187"),
    ("192.168.1.32", "192.168.1.198"), ("192.168.1.33", "192.168.1.205"),
]


def ssh_run(host, cmd, input_text=None):
    res = subprocess.run(
        ["ssh", "-o", "BatchMode=yes", f"root@{host}", cmd],
        input=input_text,
        capture_output=True,
        text=True,
    )
    if res.returncode != 0:
        raise RuntimeError(f"SSH {host} failed ({res.returncode}):\nSTDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}")
    return res.stdout


def start_vpp(host, role, qps=4):
    workers = 2 * qps
    if role == "A":
        wan_bdf, lan_bdf = "0000:5c:00.0", "0000:5c:00.1"
        vfs = ["0000:0b:00.1", "0000:0b:00.2"]
    else:
        wan_bdf, lan_bdf = "0000:3e:00.0", "0000:3e:00.1"
        vfs = ["0000:64:00.1", "0000:64:00.2"]

    vf_lines = "\n".join(f"  dev {v}" for v in vfs)
    conf = f"""unix {{
  cli-listen /run/vpp/cli.sock
  log /tmp/vpp_phase2.log
  full-coredump
}}
api-segment {{ gid root }}
socksvr {{ default }}
statseg {{ size 256M }}
memory {{ main-heap-size 2G }}
cpu {{
  main-core 0
  corelist-workers 1-{workers}
}}
buffers {{
  buffers-per-numa 262144
}}
dpdk {{
  dev {wan_bdf} {{ num-rx-queues {qps} num-tx-queues {workers+1} num-rx-desc 2048 num-tx-desc 2048 name wan0 }}
  dev {lan_bdf} {{ num-rx-queues {qps} num-tx-queues {workers+1} num-rx-desc 2048 num-tx-desc 2048 name lan0 }}
{vf_lines}
  no-multi-seg
}}
plugins {{
  plugin dpdk_plugin.so {{ enable }}
  plugin ikev2_plugin.so {{ disable }}
}}
"""
    script = f"""set -e
pkill -9 -x vpp_main 2>/dev/null || true
pkill -9 -x vpp-ipsec-ctl 2>/dev/null || true
sleep 1
rm -f /run/vpp/api.sock /run/vpp/stats.sock /run/vpp/cli.sock
mkdir -p /run/vpp
cat > /tmp/vpp_phase2.conf << 'EOF'
{conf}EOF
{VPP_BIN} -c /tmp/vpp_phase2.conf
for i in $(seq 1 15); do
  [ -S /run/vpp/api.sock ] && [ -S /run/vpp/stats.sock ] && break
  sleep 1
done
ls -la /run/vpp/api.sock /run/vpp/stats.sock
"""
    return ssh_run(host, script)


def build_spd_yaml(role, qps=4):
    is_a = (role == "A")
    key256 = "1112131421222324313233344142434451525354616263647172737481828384"
    peer_mac = "b8:ce:f6:74:5c:d2" if is_a else "10:70:fd:a4:42:96"
    trex_ip = "14.0.0.1" if is_a else "15.0.0.1"
    trex_mac = "10:70:fd:a4:30:96" if is_a else "10:70:fd:a4:30:97"
    local_net = ("14.0.0.0", "14.0.0.255") if is_a else ("15.0.0.0", "15.0.0.255")
    remote_net = ("15.0.0.0", "15.0.0.255") if is_a else ("14.0.0.0", "14.0.0.255")

    cfg = {
        "async_crypto": True,
        "interfaces": [
            {
                "name": "wan0", "admin_up": True, "mtu": 9000,
                "addresses": ["192.168.1.250/24" if is_a else "192.168.1.251/24"],
                "rx_placement": [{"queue": q, "worker": q} for q in range(qps)],
            },
            {
                "name": "lan0", "admin_up": True, "mtu": 9000,
                "addresses": ["14.0.0.254/24" if is_a else "15.0.0.254/24"],
                "rx_placement": [{"queue": q, "worker": qps + q} for q in range(qps)],
            },
        ],
        "neighbors": [{"interface": "lan0", "ip": trex_ip, "mac": trex_mac, "static": True}],
        "routes": [{
            "prefix": "15.0.0.0/24" if is_a else "14.0.0.0/24",
            "next_hop": "192.168.1.97" if is_a else "192.168.1.1",
            "interface": "wan0",
        }],
        "spds": [{"id": 1, "interface": "wan0"}],
        "sas": [],
        "policies": [{
            "spd_id": 1, "priority": 100, "outbound": True, "action": "bypass", "protocol": 50,
            "local_start": "0.0.0.0", "local_stop": "255.255.255.255",
            "remote_start": "0.0.0.0", "remote_stop": "255.255.255.255",
        }],
    }
    seen_peers = set()
    for i, (a_ip, b_ip) in enumerate(TUNNEL_PAIRS):
        my_ip, peer_ip = (a_ip, b_ip) if is_a else (b_ip, a_ip)
        out_spi, in_spi = (17 + 2 * i, 18 + 2 * i) if is_a else (18 + 2 * i, 17 + 2 * i)
        if peer_ip not in seen_peers:
            seen_peers.add(peer_ip)
            cfg["neighbors"].append({"interface": "wan0", "ip": peer_ip, "mac": peer_mac, "static": True})
        cfg["sas"].append({
            "id": out_spi, "spi": out_spi, "crypto_alg": "aes-gcm-256", "crypto_key": key256,
            "salt": 0xdeadbeef, "tunnel_src": my_ip, "tunnel_dst": peer_ip, "inbound": False, "async": True,
        })
        cfg["sas"].append({
            "id": in_spi, "spi": in_spi, "crypto_alg": "aes-gcm-256", "crypto_key": key256,
            "salt": 0xdeadbeef, "tunnel_src": peer_ip, "tunnel_dst": my_ip, "inbound": True, "async": True,
        })
        cfg["policies"].append({
            "spd_id": 1, "priority": 10, "outbound": True, "action": "protect", "sa_id": out_spi, "protocol": 17,
            "local_start": local_net[0], "local_stop": local_net[1],
            "remote_start": remote_net[0], "remote_stop": remote_net[1],
            "local_port_start": 0, "local_port_stop": 65535,
            "remote_port_start": 4000 + i, "remote_port_stop": 4000 + i,
        })
        cfg["policies"].append({
            "spd_id": 1, "priority": 10, "outbound": False, "action": "protect", "sa_id": in_spi, "protocol": 50,
            "local_start": my_ip, "local_stop": my_ip,
            "remote_start": peer_ip, "remote_stop": peer_ip,
        })
    return cfg


def build_base_scale_yaml(role, qps=4):
    is_a = (role == "A")
    trex_mac = "10:70:fd:a4:30:96" if is_a else "10:70:fd:a4:30:97"
    return {
        "async_crypto": True,
        "interfaces": [
            {
                "name": "wan0", "admin_up": True, "mtu": 9000,
                "addresses": ["192.168.1.250/24" if is_a else "192.168.1.251/24"],
                "rx_placement": [{"queue": q, "worker": q} for q in range(qps)],
            },
            {
                "name": "lan0", "admin_up": True, "mtu": 9000,
                "addresses": ["10.255.0.1/24" if is_a else "20.255.0.1/24"],
                "rx_placement": [{"queue": q, "worker": qps + q} for q in range(qps)],
            },
        ],
        "neighbors": [
            {"interface": "lan0", "ip": "10.255.0.2" if is_a else "20.255.0.2", "mac": trex_mac, "static": True},
        ],
        "routes": [
            {
                "prefix": "10.0.0.0/16" if is_a else "20.0.0.0/16",
                "next_hop": "10.255.0.2" if is_a else "20.255.0.2",
                "interface": "lan0",
            },
        ],
    }


def run_trex_scale_traffic(n_tunnels, l2_size, rate_gbps, duration):
    py = f"""import json, sys, time
sys.path.insert(0, '/home/montage/trex/v3.08/automation/trex_control_plane/interactive')
from trex.stl.api import *

def make_stream(src_mac, dst_mac, src_ip, dst_ip_start, n_flows, l2_size):
    base = Ether(src=src_mac, dst=dst_mac)/IP(src=src_ip, dst=dst_ip_start)/UDP(sport=12345, dport=4000)
    pad = max(0, l2_size - 4 - len(base))
    vm = STLVM()
    vm.var(name='dst_ip', min_value=dst_ip_start, max_value=dst_ip_start, size=4, op='inc')
    # compute exact max ip
    import socket, struct
    base_u = struct.unpack('!I', socket.inet_aton(dst_ip_start))[0]
    max_ip = socket.inet_ntoa(struct.pack('!I', base_u + n_flows - 1))
    vm = STLVM()
    vm.var(name='dst', min_value=dst_ip_start, max_value=max_ip, size=4, op='inc')
    vm.write(fv_name='dst', pkt_offset='IP.dst')
    vm.fix_chksum()
    pkt = STLPktBuilder(pkt=base/('x'*pad), vm=vm)
    return [STLStream(packet=pkt, mode=STLTXCont())]

c = STLClient()
c.connect()
c.reset(ports=[0, 1])
c.add_streams(make_stream('10:70:fd:a4:30:96', '10:70:fd:a4:42:97', '10.0.0.1', '20.0.0.1', {n_tunnels}, {l2_size}), ports=[0])
c.add_streams(make_stream('10:70:fd:a4:30:97', 'b8:ce:f6:74:5c:d3', '20.0.0.1', '10.0.0.1', {n_tunnels}, {l2_size}), ports=[1])
c.clear_stats()
c.start(ports=[0, 1], mult='{rate_gbps:.2f}gbps', duration={duration})
c.wait_on_traffic(ports=[0, 1])
time.sleep(0.5)
s = c.get_stats()
c.disconnect()
tx = s[0]['opackets'] + s[1]['opackets']
rx = s[0]['ipackets'] + s[1]['ipackets']
rxb = s[0]['ibytes'] + s[1]['ibytes']
print(json.dumps({{'tx': tx, 'rx': rx, 'lost': tx - rx, 'l2_gbps': rxb*8.0/({duration}*1e9), 'mpps': rx/({duration}*1e6)}}))
"""
    out = ssh_run(TREX_HOST, "python3 -", input_text=py)
    for line in reversed(out.strip().splitlines()):
        if line.startswith("{"):
            return json.loads(line)
    raise RuntimeError(out)


def main():
    os.makedirs("ipsec/govpp/cmd/vpp-ipsec-ctl/configs", exist_ok=True)
    cfg_a = build_spd_yaml("A")
    cfg_b = build_spd_yaml("B")
    with open("ipsec/govpp/cmd/vpp-ipsec-ctl/configs/gw_a_m97.yaml", "w") as f:
        yaml.safe_dump(cfg_a, f, sort_keys=False)
    with open("ipsec/govpp/cmd/vpp-ipsec-ctl/configs/gw_b_m68.yaml", "w") as f:
        yaml.safe_dump(cfg_b, f, sort_keys=False)

    print("=== [Test 1] GoVPP declarative YAML apply + dump + stats ===")
    start_vpp(M97_HOST, "A")
    start_vpp(M68_HOST, "B")
    print("m97 apply:", ssh_run(M97_HOST, f"cat > /tmp/gw_a.yaml && {CTL_BIN} apply -f /tmp/gw_a.yaml", yaml.safe_dump(cfg_a, sort_keys=False)).strip())
    print("m68 apply:", ssh_run(M68_HOST, f"cat > /tmp/gw_b.yaml && {CTL_BIN} apply -f /tmp/gw_b.yaml", yaml.safe_dump(cfg_b, sort_keys=False)).strip())
    dump_a = json.loads(ssh_run(M97_HOST, f"{CTL_BIN} dump --json"))
    print(f"m97 dump verified: interfaces={len(dump_a['interfaces'])}, sa_count={dump_a['sa_count']}")

    # Run 5s 20Gbps bidi via existing bothway.py
    subprocess.run([
        "python3", "ipsec/vpp-demo/phase1/bench_vpp_phase1.py",
        "--mode", "bidi", "--qps", "4", "--sizes", "1428", "--rate", "15", "--duration", "5"
    ], check=True)
    print("m97 GoVPP stats:", ssh_run(M97_HOST, f"{CTL_BIN} stats --count 1"))

    print("=== [Test 2] GoVPP 10,000 Concurrent Tunnels (20,000 SAs) Scale Test ===")
    start_vpp(M97_HOST, "A")
    start_vpp(M68_HOST, "B")
    base_a = build_base_scale_yaml("A")
    base_b = build_base_scale_yaml("B")
    ssh_run(M97_HOST, f"cat > /tmp/base_a.yaml && {CTL_BIN} apply -f /tmp/base_a.yaml", yaml.safe_dump(base_a, sort_keys=False))
    ssh_run(M68_HOST, f"cat > /tmp/base_b.yaml && {CTL_BIN} apply -f /tmp/base_b.yaml", yaml.safe_dump(base_b, sort_keys=False))

    print("m97 10K scale-apply:")
    print(ssh_run(M97_HOST, f"{CTL_BIN} scale-apply --tunnels 10000 --role A --algo aes-gcm-256 --wan wan0 --peer-mac b8:ce:f6:74:5c:d2"))
    print("m68 10K scale-apply:")
    print(ssh_run(M68_HOST, f"{CTL_BIN} scale-apply --tunnels 10000 --role B --algo aes-gcm-256 --wan wan0 --peer-mac 10:70:fd:a4:42:96"))

    # Verify 10,000 tunnels live forwarding across ALL 10,000 tunnels simultaneously!
    for l2, rate in [(1428, 25.0), (1428, 40.0), (64, 3.0)]:
        r = run_trex_scale_traffic(10000, l2, rate, duration=5)
        print(f"10K-Tunnels BIDI L2={l2}B rate={rate}Gbps/port -> tx={r['tx']} rx={r['rx']} lost={r['lost']} total_L2={r['l2_gbps']:.2f} Gbps mpps={r['mpps']:.3f}")

    print("m97 post-10K stats:")
    print(ssh_run(M97_HOST, f"{CTL_BIN} stats --count 1"))
    print("m68 post-10K stats:")
    print(ssh_run(M68_HOST, f"{CTL_BIN} stats --count 1"))


if __name__ == "__main__":
    main()
