# VeilNet VPN 3-Node Lab

Simulated 3-node network (`server`, `client-a`, `client-b`) behind NAT using Linux `netns`.

## 1. Topology
- `server`: `203.0.113.10/24` (gw `203.0.113.1`), UDP `51900`, VPN `10.8.0.0/24`
- `client-a`: `192.168.101.2/24` (gw `192.168.101.1`, behind NAT)
- `client-b`: `192.168.102.2/24` (gw `192.168.102.1`, behind NAT)

## 2. Usage (netns)
1. Install tools: `sudo apt update && sudo apt install -y iproute2 nftables iptables iputils-ping tcpdump`
2. Start lab (idempotent): `sudo ./lab/netns-up.sh`
3. Test ping: `sudo ip netns exec client-a ping -c 2 203.0.113.10` and `sudo ip netns exec client-a ping -c 2 192.168.102.2`
4. Open node shell: `sudo ip netns exec server bash` (or `client-a`, `client-b`)
5. Teardown lab: `sudo ./lab/netns-down.sh`

## 3. VM Demo Setup (VirtualBox / VMware)
1. Create 3 Ubuntu 24.04 VMs: `veilnet-server`, `veilnet-client-a`, `veilnet-client-b`.
2. `veilnet-server`: Adapter 1 = NAT, Adapter 2 = Internal Network `veilnet-wan` (`203.0.113.10/24`).
3. `veilnet-client-a` & `client-b`: Adapter 1 = Internal Network `veilnet-wan` (`203.0.113.21/24` and `203.0.113.22/24`).

## 4. Benchmark (`lab/bench.sh` — TR-10)

1. Cài thêm `iperf3`: `sudo apt install -y iperf3`

2. Bật lab 3 node: `sudo ./lab/netns-up.sh`

3. Chạy thử: `./lab/bench.sh --dry-run`

4. Chạy đo đầy đủ: `sudo ./lab/bench.sh --out lab/bench-results.csv`

5. Đo riêng 1–2 chế độ: `sudo ./lab/bench.sh --modes direct,veilnet --out lab/bench-results.csv`

6. Điền số liệu từ `lab/bench-results.csv` vào `docs/reports/benchmark.md`.

### 4.1. Bật VeilNet (10.8.0.1)
Tạo `/tmp/vn-lab/srv.key` (chmod 600), `/tmp/vn-lab/peers.txt` (`client-a <CA_PUB> 10.8.0.2`), `server.yaml` (`nat.enabled: false`), `client-a.yaml` (`routing.mode: split`, `splitRoutes: [10.8.0.0/24]`), rồi chạy:
- `sudo ip netns exec server nohup veilnet-server -c /tmp/vn-lab/server.yaml -peers /tmp/vn-lab/peers.txt >/tmp/vn-lab/srv.log 2>&1 &`
- `sudo ip netns exec client-a nohup veilnet up -c /tmp/vn-lab/client-a.yaml --foreground >/tmp/vn-lab/ca.log 2>&1 &`
- Kiểm tra: `sudo ip netns exec client-a ping -c 2 10.8.0.1`

### 4.2. Dựng WireGuard (10.9.0.1)
Cài `sudo apt install -y wireguard-tools`, sinh khóa (`wg genkey | tee ... | wg pubkey`), rồi tạo `wg0`:
- `server`: `10.9.0.1/24`, `listen-port 51820`, `peer <CA_PUB> allowed-ips 10.9.0.2/32`
- `client-a`: `10.9.0.2/24`, `peer <SRV_PUB> endpoint 203.0.113.10:51820 allowed-ips 10.9.0.0/24`
- Kiểm tra: `sudo ip netns exec client-a ping -c 2 10.9.0.1`
