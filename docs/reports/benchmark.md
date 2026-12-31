# Báo cáo đo hiệu năng VeilNet VPN (Benchmark)

## 1. Môi trường đo
- Hạ tầng: Linux netns 3 node (`lab/netns-up.sh`: `server` `203.0.113.10`, `client-a` `192.168.101.2`, `client-b` `192.168.102.2`).
- Công cụ: `iperf3` (TCP, `-t 10`), `ping` (`-c 20 -i 0.2`), `tc netem` trên `vn-srv-h`.
- Lệnh chạy: `sudo ./lab/netns-up.sh && sudo ./lab/bench.sh --out lab/bench-results.csv`

## 2. Bảng kết quả tổng hợp

### 2.1. Thông lượng (`iperf3` — Mbps)
| Kịch bản (`netem`) | Không VPN (`direct`) | VeilNet (`10.8.0.1`) | WireGuard (`10.9.0.1`) |
|---|---:|---:|---:|
| Baseline (0% loss, 0ms) | _TODO_ | _TODO_ | _TODO_ |
| Mất gói 1% | _TODO_ | _TODO_ | _TODO_ |
| Mất gói 5% | _TODO_ | _TODO_ | _TODO_ |
| Mất gói 10% | _TODO_ | _TODO_ | _TODO_ |
| Độ trễ 100 ms | _TODO_ | _TODO_ | _TODO_ |

### 2.2. Độ trễ trung bình (`ping` RTT — ms) & mất gói (%)
| Kịch bản (`netem`) | Không VPN (ms / %) | VeilNet (ms / %) | WireGuard (ms / %) |
|---|---:|---:|---:|
| Baseline (0% loss, 0ms) | _TODO_ | _TODO_ | _TODO_ |
| Mất gói 1% | _TODO_ | _TODO_ | _TODO_ |
| Mất gói 5% | _TODO_ | _TODO_ | _TODO_ |
| Mất gói 10% | _TODO_ | _TODO_ | _TODO_ |
| Độ trễ 100 ms | _TODO_ | _TODO_ | _TODO_ |

## 3. Biểu đồ so sánh
> _(Chèn biểu đồ vẽ từ `lab/bench-results.csv` sau khi hoàn tất đo CU-08.)_

## 4. Nhận xét
- **Overhead mã hóa & đường hầm:** _TODO_
- **Ảnh hưởng của mất gói (1% / 5% / 10%):** _TODO_
- **Ảnh hưởng của độ trễ 100 ms:** _TODO_
