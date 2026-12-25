# Chương: Ứng dụng client và giao diện quản trị

> Bản nháp VH-12, người phụ trách: Vĩnh. Phần client đối chiếu với nhánh `main` tại commit `df1b133` (24/12/2026). Phần web đối chiếu với giao diện VH-11 mới ở PR #94. Số hiệu PR thuộc repo `MinhVu309/veilnet-vpn`. Các dòng `[Chèn ảnh: ...]` là chỗ cần bổ sung hình.

## 1. Phạm vi và yêu cầu

Chương này trình bày hai phần mà người dùng và quản trị viên tiếp xúc trực tiếp: client VPN trên máy người dùng và trang web quản trị. Giao thức, mật mã, server và cơ sở dữ liệu thuộc các chương khác.

Client phải đáp ứng các yêu cầu sau (`docs/plans/PLAN_VINH.md`, `CONVENTIONS.md`):

- Tạo card mạng ảo, bắt tay với server, mã hóa và giải mã gói IP qua UDP.
- Tự nhận IP ảo, MTU và DNS do server cấp.
- Định tuyến toàn bộ lưu lượng IPv4 (full-tunnel) hoặc một số dải mạng (split-tunnel).
- Trả lại cấu hình mạng ban đầu khi ngắt, kể cả khi thiết lập lỗi giữa chừng.
- Giữ kết nối, đổi khóa định kỳ và tự nối lại khi máy đổi mạng.
- Chạy trên Linux trước, sau đó là Windows (quyết định D05).

Trang quản trị phải cho phép quản lý người dùng, thiết bị và phiên kết nối, xem thống kê và nhật ký, đồng thời không làm lộ phiên đăng nhập hay khóa riêng của thiết bị.

## 2. Kiến trúc client

### 2.1 Các thành phần

| Thành phần | Vị trí | Nhiệm vụ |
|---|---|---|
| Thiết bị TUN | `internal/tun` | Đọc và ghi từng gói IP |
| Engine | `internal/client` | Bắt tay, vòng đọc ghi, rekey, nối lại, route, DNS |
| CLI | `cmd/veilnet` | Các lệnh `up`, `down`, `status`, `genkey`, `pubkey` |

TUN là card mạng ảo hoạt động ở tầng IP. Hệ điều hành gửi gói tin vào đây như một card thật, còn chương trình đọc gói ra để xử lý. TUN phù hợp hơn TAP trong trường hợp này vì VPN chỉ cần chuyển gói IP, không cần khung Ethernet.

Mọi nền tảng dùng chung interface `tun.Device`, trong đó mỗi lần `Read` hoặc `Write` ứng với đúng một gói IP. Nhờ vậy engine không phụ thuộc hệ điều hành và có thể kiểm thử bằng thiết bị giả. Phần cài đặt dựa trên thư viện `golang.zx2c4.com/wireguard/tun` (D06).

Trên Linux, `internal/tun/device_linux.go` tự mở `/dev/net/tun` với ba cờ: `IFF_TUN`, `IFF_NO_PI` để không kèm header phụ và `IFF_TUN_EXCL` để không chiếm nhầm card đã tồn tại. Chương trình không bật header virtio, nên mỗi lần đọc luôn là một gói IP riêng. Đổi lại, client không tận dụng được cơ chế gộp gói để tăng tốc.

### 2.2 Cấu hình

Tệp `veilnet.yaml` chứa tên card, khóa riêng của thiết bị, địa chỉ và khóa công khai của server, cùng chế độ định tuyến. IP ảo, MTU, DNS và chu kỳ keepalive không lấy từ tệp này mà lấy từ `TunnelConfig` trong gói phản hồi bắt tay. Nhờ vậy, khi server thay đổi các giá trị này thì không phải phát lại tệp cho từng máy. Tệp do server sinh vẫn ghi `mtu`, và `address` nếu thiết bị dùng IP tĩnh, nhưng client bỏ qua hai trường này.

`internal/client/config.go` có ba biện pháp bảo vệ:

- Trên Linux, tệp chứa khóa riêng phải là tệp thường và chỉ chủ sở hữu có quyền truy cập, nếu không client từ chối chạy. Bản Windows chưa kiểm tra quyền tệp, người dùng phải tự giới hạn.
- Lỗi cú pháp YAML chỉ báo số dòng, không in nội dung, vì nội dung có thể chứa khóa.
- Tên card được kiểm tra bằng biểu thức chính quy và không được bắt đầu bằng dấu `-`, tránh bị hiểu thành tùy chọn khi truyền cho lệnh hệ thống.

### 2.3 Vòng đời kết nối

Mã nguồn không khai báo một kiểu liệt kê trạng thái. Sơ đồ dưới đây mô tả các giai đoạn logic theo luồng của `encrypted.go`, `rekey.go` và `recovery.go`.

```mermaid
stateDiagram-v2
    state "Đọc cấu hình và khóa" as CauHinh
    state "Bắt tay" as BatTay
    state "Thiết lập TUN, route, DNS" as ThietLap
    state "Đã kết nối" as DaKetNoi
    state "Hoàn tác mạng, chờ 2 giây" as ChoNoiLai
    state "Kết thúc" as KetThuc
    [*] --> CauHinh
    CauHinh --> BatTay
    CauHinh --> KetThuc : cấu hình sai
    BatTay --> BatTay : 5 giây không có RESP, gửi INIT mới
    BatTay --> ThietLap : RESP hợp lệ
    BatTay --> KetThuc : lần đầu, hết 10 lượt
    BatTay --> ChoNoiLai : đang nối lại, hết lượt hoặc lỗi mạng
    ThietLap --> DaKetNoi
    ThietLap --> KetThuc : lỗi, đã hoàn tác
    DaKetNoi --> DaKetNoi : keepalive, rekey
    DaKetNoi --> ChoNoiLai : mất IP nguồn, khóa hết hạn, cấu hình đổi, lỗi mạng
    ChoNoiLai --> BatTay
    DaKetNoi --> KetThuc : down, Ctrl+C hoặc DISCONNECT
    KetThuc --> [*]
```

Client bắt tay xong mới mở TUN. Có hai lý do: IP và MTU chỉ biết được sau khi nhận phản hồi, và nếu xác thực thất bại thì hệ thống chưa bị thay đổi gì.

Client cũng phân biệt lần kết nối đầu với lúc đang nối lại. Ở lần đầu, hết 10 lượt bắt tay thì báo lỗi để người dùng kiểm tra cấu hình. Khi phiên đã từng hoạt động, hết lượt được xem là mất mạng tạm thời nên client thử tiếp.

### 2.4 Vòng đọc ghi

```mermaid
flowchart LR
    APP["Ứng dụng"] <-->|gói IP| TUN["TUN veilnet0"]
    TUN -->|Read| VONGGUI["Vòng gửi"]
    VONGGUI -->|"Seal, đóng gói DATA"| UDP["Socket UDP"]
    UDP -->|Read| NHAN["Vòng nhận"]
    NHAN -->|"Open, kiểm phát lại"| TUN
    UDP <-->|"UDP 51900"| SRV["Server VeilNet"]
```

Hàm `runPumps` chạy hai goroutine: một vòng đọc TUN, mã hóa rồi gửi UDP; một vòng đọc UDP, kiểm tra, giải mã rồi ghi vào TUN. Hai chiều tách riêng vì cả hai lệnh `Read` đều chặn, dùng chung một luồng thì chiều này sẽ làm nghẽn chiều kia.

Vòng nhận bỏ im lặng gói sai định dạng, sai chỉ số phiên, không giải mã được hoặc bị phát lại. Riêng gói từ TUN vượt MTU chỉ bị bỏ qua, không làm dừng tunnel. Ngoài gói IP, vòng nhận còn xử lý thông điệp điều khiển `0x00 0x01` (DISCONNECT) của server.

Khi dừng, `runPumps` khôi phục mạng trước, sau đó đóng socket và TUN để hai vòng đang chờ đọc thoát ra. Hàm chỉ trả về khi cả hai goroutine đã kết thúc, nên không rò goroutine.

## 3. Kết nối, keepalive, rekey và đổi mạng

**Bắt tay.** Mỗi lượt thử tạo một gói HANDSHAKE_INIT mới, chờ 5 giây, tối đa 10 lượt. Client không gửi lại gói cũ vì server từ chối INIT có dấu thời gian không lớn hơn lần trước (`docs/protocol.md`, mục 4.5 và 4.6). Sau khi nhận phản hồi, client gửi ngay một gói DATA rỗng. Server chỉ kích hoạt khóa mới khi nhận được gói này, nhờ đó nó không mã hóa bằng một khóa mà client có thể chưa có.

**Lỗi UDP tạm thời.** Client dùng socket UDP đã gắn với địa chỉ server. Khi server tắt, máy đích trả thông báo ICMP và lệnh đọc nhận lỗi "connection refused". Bản đầu tiên xem đây là lỗi nghiêm trọng nên client tự thoát (Issue #60). Bản hiện tại coi đó là lỗi tạm thời và tiếp tục chờ.

**Keepalive.** Nếu trong khoảng thời gian server quy định (thường là 15 giây) client không gửi gì, nó gửi một gói DATA rỗng. Gói này giữ ánh xạ NAT ở router và cho server biết client còn hoạt động, vì server hủy phiên sau 60 giây không nhận gói hợp lệ.

**Rekey.** Client đổi khóa khi khóa đủ 120 giây tuổi hoặc đã gửi 2^20 gói, và không dùng khóa quá 180 giây (`internal/crypto/limits.go`). Đổi khóa thường xuyên giới hạn lượng dữ liệu bị ảnh hưởng nếu một khóa phiên bị lộ. Ba điểm nhằm tránh gián đoạn dữ liệu:

- Khóa hiện tại vẫn được dùng trong lúc chờ phản hồi.
- Gói xác nhận và việc chuyển khóa nằm trong cùng một vùng khóa mutex, nên gói đầu tiên dùng khóa mới luôn là gói xác nhận.
- Khóa cũ được giữ để nhận các gói đến muộn, cho tới khi hết hạn.

Mười lượt thử cách nhau 5 giây kéo dài khoảng 50 giây, vừa đủ trong khoảng từ 120 đến 180 giây.

**Đổi mạng.** Khi máy chuyển từ Wi-Fi sang mạng khác, socket cũ vẫn giữ địa chỉ nguồn không còn tồn tại và có thể không báo lỗi. Vì vậy, khoảng mỗi giây client kiểm tra địa chỉ nguồn còn thuộc máy hay không (`sourceAvailable`). Nếu đã mất, client hoàn tác route và DNS, chờ 2 giây rồi bắt tay lại từ đầu. Client dựng lại toàn bộ vì gateway đã đổi, tuyến /32 tới server cũng phải tính lại.

**Khi nào không nối lại.** Nếu server gửi DISCONNECT, tức là quản trị viên ngắt phiên hoặc khóa thiết bị, client dừng hẳn. Nếu tự nối lại, thao tác ngắt phiên của quản trị viên sẽ gần như không có tác dụng. Người dùng có thể chạy `veilnet up` lại nếu thiết bị chưa bị khóa.

## 4. Route và DNS trên Linux

### 4.1 Hai tuyến /1 và tuyến /32

Ở chế độ full-tunnel, client thêm hai tuyến `0.0.0.0/1` và `128.0.0.0/1` đi qua TUN. Hai tuyến này phủ toàn bộ địa chỉ IPv4 và cụ thể hơn tuyến mặc định `/0`, nên được ưu tiên theo quy tắc khớp tiền tố dài nhất. Tuyến mặc định gốc không bị sửa, vì thế khôi phục chỉ là xóa các tuyến đã thêm.

Hai tuyến trên cũng bao trùm chính địa chỉ của server. Nếu không xử lý, xảy ra vòng lặp: gói đã mã hóa gửi tới server lại bị đưa vào TUN, được mã hóa thêm lần nữa và không bao giờ ra khỏi máy. Do đó client thêm tuyến `/32` tới IP server qua gateway cũ. Tuyến này cụ thể nhất nên luôn thắng.

```text
203.0.113.10/32  qua gateway cũ (eth0)   gói UDP đã mã hóa
0.0.0.0/1        qua veilnet0            lưu lượng của ứng dụng
128.0.0.0/1      qua veilnet0            lưu lượng của ứng dụng
```

Thứ tự thực hiện rất quan trọng. Client hỏi đường tới server bằng `ip route get` trước khi mở TUN, sau đó thêm tuyến /32 trước hai tuyến /1. Ở split-tunnel, tuyến /32 chỉ được thêm khi một dải mạng được chọn hoặc dải mạng ảo chứa địa chỉ server (`internal/client/network.go`).

### 4.2 DNS

Ở chế độ full-tunnel, client áp dụng DNS do server cấp theo một trong hai cách:

- Nếu `systemd-resolved` nhận biết được card TUN, client gọi `resolvectl` để đặt DNS và miền `~.` cho card này. Miền `~.` chuyển mọi truy vấn tên miền về DNS của VPN.
- Nếu không, client ghi `/etc/resolv.conf`, với điều kiện đây là tệp thường, không phải liên kết tượng trưng.

Split-tunnel giữ nguyên DNS của máy.

### 4.3 Khôi phục

Mỗi thay đổi thành công được ghi kèm một hàm hoàn tác. Khi ngắt hoặc gặp lỗi, các hàm này chạy theo thứ tự ngược lại. Nếu một tuyến giống hệt đã có sẵn, client không thêm và cũng không xóa nó. Nếu có tuyến trùng đích nhưng khác đường đi, client báo xung đột thay vì ghi đè.

Trường hợp khó nhất là tiến trình bị dừng cưỡng bức, khi đó không hàm nào kịp chạy. Vì vậy, bản gốc của `resolv.conf` được lưu ra `/run/veilnet-client/resolv.conf.bak` với quyền 0600 trước khi ghi đè. Lần `up` hoặc `down` tiếp theo sẽ khôi phục từ bản sao này, sau khi chắc chắn không có client nào đang chạy.

Cơ chế này còn hai giới hạn (`internal/client/README.md`): `/run` mất nội dung khi khởi động lại máy, và tuyến /32 còn sót phải xóa bằng tay nếu gateway đã đổi.

## 5. Client Windows

Bản Windows dùng lại engine, giao thức và phần lập kế hoạch route của Linux. Những phần phụ thuộc hệ điều hành được viết riêng:

| Nội dung | Linux | Windows |
|---|---|---|
| Card ảo | `/dev/net/tun` | Wintun (`wintun.dll`) |
| Tìm đường tới server | `ip -j route get` | IP Helper API |
| Đặt IP, MTU, route | ioctl và lệnh `ip` | `netsh interface ipv4` |
| DNS | `resolvectl` hoặc `resolv.conf` | Đặt trên adapter Wintun |
| Chống chạy hai phiên | `flock` | Mutex toàn cục |
| Chạy nền, `status`, `down` | Có | Chưa có |

Client đọc bảng định tuyến qua API thay vì phân tích kết quả của `netsh`, nhờ đó không phụ thuộc vào định dạng và ngôn ngữ của văn bản mà lệnh này in ra. Các tuyến được thêm với `store=active`, nghĩa là không được lưu lại sau khi khởi động lại máy.

Client phải chạy bằng quyền Administrator và chạy trực tiếp trong terminal, ngắt bằng Ctrl+C. Script `package-windows.ps1` tạo gói ZIP gồm `veilnet.exe` và `wintun.dll`, đồng thời kiểm tra mã băm SHA-256 của bộ Wintun trước khi giải nén để phát hiện tệp bị thay đổi.

Bản này đã được thử trên một máy Windows 11 với server Docker chạy cục bộ: split-tunnel ngày 14/12 (PR #83) và full-tunnel IPv4, DNS, HTTPS ngày 15/12 (nhật ký nghiệm thu VH-09). Vì server nằm trên cùng máy, phép thử full-tunnel phải thêm hai tuyến /32 tạm thời để Docker ra được Internet, và chưa kiểm chứng tuyến /32 tới một server ở xa. Ngày 25/12, full-tunnel được thử lại từ GUI với server nằm trong một máy ảo có IP riêng trên mạng Wi-Fi: client tự thêm tuyến /32 tới server và không cần tuyến tạm nào (bảng ở mục 9). Kết nối tới server trên một máy vật lý khác chưa được xác nhận.

## 6. Socket điều khiển và CLI

Trên Linux, `veilnet up` khởi động lại chính nó dưới dạng tiến trình nền. Tiến trình con báo kết quả về tiến trình cha qua một pipe. Lệnh `up` vì vậy chỉ trả về thành công khi tunnel đã sẵn sàng, còn nếu lỗi thì người dùng thấy nguyên nhân ngay trên terminal.

Tiến trình nền mở Unix socket tại `/run/veilnet-client/client.sock` và nhận hai lệnh dạng văn bản: `status` và `down`. So với cổng TCP cục bộ, Unix socket có ưu điểm là giới hạn được truy cập bằng quyền tệp: thư mục chứa socket có quyền 0700. Khóa `flock` bảo đảm chỉ một client chỉnh route và DNS tại một thời điểm, và hệ điều hành tự nhả khóa khi tiến trình chết.

Lệnh `down` chỉ trả lời sau khi client đã gửi DISCONNECT và khôi phục mạng xong. Bước gửi DISCONNECT có giới hạn thời gian ghi 250 ms, nên client không bị treo khi server đã tắt. Nếu khôi phục gặp lỗi, lỗi được trả về cho người dùng và lưu lại để `status` hiển thị.

![Client Linux kết nối, ping server và ngắt kết nối, chạy trong container ngày 24/12](VH-12/client-linux.png)

## 7. Giao diện quản trị web

### 7.1 Công nghệ

Trang quản trị là ứng dụng một trang viết bằng React, TypeScript và Vite. Giao diện dùng Tailwind CSS và các thành phần shadcn/ui, biểu đồ dùng Recharts, mã QR dùng `qrcode.react`. Bản build là tệp tĩnh do `veilnet-server` phục vụ, nên khi triển khai không cần thêm máy chủ web. Server chỉ mở trang này ở địa chỉ trong VPN và ở localhost (D09).

Các hộp thoại dựa trên Radix UI, thư viện nền của shadcn/ui. Thư viện này giữ tiêu điểm bàn phím trong hộp thoại và xử lý phím Esc, nhờ đó nhóm không phải tự viết phần hỗ trợ tiếp cận dễ sai.

Quyết định D14 còn liệt kê React Router, TanStack Query, React Hook Form và Zod nhưng bản hiện tại chưa dùng. Trang chỉ có sáu mục và các biểu mẫu ngắn, nên điều hướng dựa trên phần `#` của URL, tải dữ liệu dùng hook tự viết `useData`, còn dữ liệu nhập được trình duyệt và server kiểm tra.

### 7.2 Luồng chức năng

Trang gồm sáu mục: Tổng quan, Người dùng, Thiết bị, Phiên online, Thống kê và Nhật ký. Luồng sử dụng chính như sau:

1. Quản trị viên tạo người dùng, sau đó tạo thiết bị cho người dùng đó với IP tĩnh hoặc IP động.
2. Quản trị viên tải `veilnet.yaml` và chuyển cho người dùng.
3. Khi client kết nối, phiên xuất hiện ở trang Phiên online. Trang này tự làm mới sau mỗi 8 giây.
4. Quản trị viên có thể ngắt phiên hoặc khóa thiết bị. Ngắt phiên cho phép kết nối lại, còn khóa thiết bị thì từ chối các lần bắt tay sau đó.

Khi làm mới trang Phiên online, bảng cũ được giữ trên màn hình cho tới khi có dữ liệu mới. Bản trước thay cả bảng bằng dòng "Đang tải" nên mất vị trí con trỏ và nút đang chọn (PR #84). Lần làm mới tiếp theo chỉ được hẹn sau khi lần trước kết thúc, nên các yêu cầu không chồng lên nhau.

Trang Tổng quan có bản đồ đường hầm, mỗi đường ứng với một phiên đang mở. API chỉ trả bộ đếm byte cộng dồn, nên web tính tốc độ bằng cách lấy chênh lệch giữa hai lần tải chia cho thời gian (`web/admin/src/lib/tunnel.ts`). Lần tải đầu chưa có mẫu trước để so sánh nên hiển thị "Đang đo". Gói tin trên hình chạy theo bậc tốc độ và chỉ là minh họa, không phải từng gói thật. Khi hệ điều hành bật chế độ giảm chuyển động, hình đứng yên.

![Trang Tổng quan với bản đồ đường hầm, dữ liệu mẫu](VH-12/web-tong-quan.png)

![Trang Phiên online, dữ liệu mẫu](VH-12/web-phien-online.png)

### 7.3 Xác thực

Sau khi đăng nhập, server đặt token JWT vào cookie `veilnet_session` có thời hạn 8 giờ (`internal/admin/auth.go`). Phía web chỉ gửi yêu cầu với `credentials: "include"` và không bao giờ đọc hay lưu token.

Nhóm không lưu token trong `localStorage` vì mọi đoạn JavaScript chạy trên trang đều đọc được nơi này, và token có thể bị lấy đi khi trang có lỗi XSS. Cookie `HttpOnly` không cho JavaScript đọc. Thuộc tính `SameSite=Strict` ngăn trình duyệt gửi kèm cookie khi yêu cầu xuất phát từ trang khác, qua đó giảm nguy cơ CSRF. `HttpOnly` không chặn được XSS, nên mã nguồn còn tránh dùng `dangerouslySetInnerHTML` và để React tự thoát ký tự.

Cờ `Secure` chỉ được đặt khi có TLS. Hiện trang chạy HTTP, nhưng chỉ truy cập được từ localhost hoặc qua tunnel đã mã hóa. Khi API trả mã 401, web phát sự kiện `veilnet-auth-expired` và đưa người dùng về màn hình đăng nhập.

### 7.4 Cấu hình trả một lần

```mermaid
sequenceDiagram
    participant A as Quản trị viên
    participant W as Web admin
    participant S as Admin API
    A->>W: Tạo thiết bị, bỏ trống khóa công khai
    W->>S: POST /users/{id}/devices
    S->>S: Sinh cặp khóa, chỉ lưu khóa công khai
    S-->>W: Thiết bị và clientConfig (một lần)
    W-->>A: Nút tải veilnet.yaml và mã QR
    A->>W: Tải tệp rồi đóng hộp thoại, hoặc xác nhận bỏ cấu hình
    W->>W: Xóa clientConfig khỏi state
```

Server không lưu khóa riêng của client (D11), nên dù cơ sở dữ liệu bị lộ thì khóa riêng của thiết bị cũng không bị lộ. Đổi lại, cấu hình chỉ hiển thị được một lần và nếu làm mất thì phải tạo thiết bị mới.

Ở phía web, cấu hình chỉ nằm trong state của React, không ghi vào bộ nhớ lâu dài của trình duyệt. Yêu cầu API dùng `cache: "no-store"`. Tệp tải về được tạo ngay trong trình duyệt và URL tạm bị thu hồi sau một giây. Nếu quản trị viên đóng hộp thoại hoặc bấm nút Back khi chưa tải, web hỏi lại trước khi bỏ cấu hình, vì khóa riêng sẽ mất. Quản trị viên cũng có thể nhập sẵn khóa công khai của máy, khi đó server không sinh khóa riêng.

![Hộp thoại cấu hình trả một lần, dữ liệu mẫu](VH-12/web-cau-hinh-mot-lan.png)

## 8. Ứng dụng giao diện đồ họa

Bản đầu của phần này do Vũ thực hiện (VH-10, PR #85) để kịp buổi demo giữa kỳ. Từ ngày 24/12 Vĩnh nhận lại và bổ sung ở PR #94: đọc tốc độ trên Windows, ngắt kết nối an toàn khi đóng cửa sổ và giao diện đồng bộ với web admin. `veilnet-gui` dùng Wails v2, gồm một màn hình: chọn tệp cấu hình, bật hoặc tắt, xem trạng thái, IP ảo và tốc độ. Trên Linux, ứng dụng gọi `veilnet up` và dùng lại socket điều khiển ở mục 6, vì vậy đóng cửa sổ không làm ngắt VPN. Trên Windows, ứng dụng chạy engine trong cùng tiến trình, nên khi đóng cửa sổ, nó chờ client trả lại route và DNS rồi mới thoát. Tốc độ lấy từ bộ đếm của adapter qua `GetIfEntry2Ex`. Ngày 24/12, Vĩnh dùng bản Windows để kết nối VPN thật tới server Docker trên cùng máy, ở chế độ split-tunnel. Ngày 25/12, Vĩnh thử tiếp chế độ full-tunnel với server trong một máy ảo Ubuntu. Kết quả nằm trong bảng ở mục 9.

![Cửa sổ GUI trên Windows khi đã kết nối và đang tải tệp qua VPN](VH-12/gui-windows.png)

## 9. Kết quả kiểm thử

"Lab" là mô hình network namespace gồm server và các client trên một máy Linux, không phải các máy vật lý riêng biệt.

| Nội dung | Kết quả | Môi trường | Nguồn |
|---|---|---|---|
| Tunnel mã hóa, IP và MTU do server cấp | Ping nhận 3/3 | Lab, server là chương trình kiểm thử | PR #39 |
| Khôi phục route và DNS khi `down`, Ctrl+C | `resolv.conf` trùng từng byte, route trở lại như cũ | Lab trong Docker | PR #41 |
| Rekey sau 125 giây | Server ghi nhận 2 lần bắt tay, ping sau đó 3/3 | Lab, server chính thức | PR #57 |
| Đổi mạng Wi-Fi sang 4G giả lập và ngược lại | Ping lại được sau 2,43 giây mỗi chiều (yêu cầu dưới 20 giây) | Lab trên máy ảo Ubuntu, do Vũ chạy | PR #72 |
| Ngắt phiên từ admin API | Client thoát 5 ms sau khi API trả lời (yêu cầu không quá 2 giây) | Lab trên máy ảo, do Vũ chạy | PR #77 |
| Full-tunnel, DNS, tải tệp 20 MB, gói tin đã mã hóa, hai client | 5/5 kịch bản đạt, SHA-256 của tệp trùng khớp | Lab trên WSL2, commit `73feb46`, do Cường nghiệm thu | `docs/reports/kiem-thu-M2.md` |
| `curl ifconfig.me` qua hai client thật | Ra đúng IP công cộng của máy chạy lab | Lab trên máy ảo, do Vũ chạy | PR #72 |
| Client Windows, split-tunnel | Ping 3/3, trung bình 5 ms, adapter được gỡ khi ngắt | Một máy Windows 11, server Docker cục bộ | PR #83 |
| Client Windows, full-tunnel IPv4 | Ping 10.8.0.1 nhận 3/3, trung bình 2 ms; phân giải DNS qua 10.8.0.1; HTTPS trả mã 200 từ địa chỉ nguồn 10.8.0.10; sau khi ngắt, adapter và route được gỡ sạch | Một máy Windows 11, server Docker cục bộ, commit `ebc8167`, ngày 15/12 | Nhật ký nghiệm thu VH-09 (`01-Windows.log`, `02-Server.log`) |
| Trang Phiên và mã QR | Giữ được bảng khi làm mới; mã QR giải ra trùng từng byte với tệp YAML | Chrome cục bộ, API mô phỏng | PR #84 |
| Giao diện web admin mới (VH-11) | Đăng nhập, 6 trang và luồng tạo thiết bị chạy không lỗi; lint, kiểm tra định dạng, build đạt; không tràn ngang ở 375 và 768 px | Chrome cục bộ, API mô phỏng | PR #94 |
| GUI Windows, split-tunnel | Kết nối và nhận IP 10.8.0.2; hiện 5,7 MB/s khi tải tệp qua VPN bằng curl giới hạn 5 MB/s; đổi khóa hai lần trong hơn 4 phút mà phiên không ngắt; tắt rồi bật lại được; sau khi đóng ứng dụng, server nhận DISCONNECT, bảng route IPv4 và DNS giống hệt trước khi thử | Một máy Windows 11, server Docker cục bộ, ngày 24/12 | PR #94 |
| GUI Windows, full-tunnel IPv4 | Hai lần bật đều nhận IP 10.8.0.2; route tới 1.1.1.1 và 8.8.8.8 đi qua `veilnet0`, `tracert` qua 10.8.0.1 trước; DNS của adapter là 1.1.1.1 và phân giải được; ping 1.1.1.1 nhận 5/5; ba trang HTTPS trả mã 200; tải 10 MB mất 3,8 và 1,7 giây; server nhận DISCONNECT cả hai lần, một lần bấm Tắt và một lần đóng cửa sổ; sau khi ngắt, bảng route IPv4 và DNS giống hệt trước khi thử | Một máy Windows 11, server cài bằng `deploy/install.sh` trong máy ảo Ubuntu 24.04 (Hyper-V, nối cầu ra Wi-Fi) trên cùng máy, commit `34fa49f`, ngày 25/12 | Nhật ký đo ngày 25/12 |
| Web admin mới với admin API thật | Đăng nhập, người dùng, thiết bị, phiên, bản đồ, thống kê, nhật ký, khóa và ngắt phiên đều đạt; client bị ngắt phiên dừng hẳn, client bị khóa không nối lại được | Một máy Windows 11, ngày 24/12, server và lõi client thật, hai đầu TUN giả lập trong bộ nhớ | PR #86, phần bình luận |
| Client Linux với server đóng gói bằng Docker | Ping 4/4; full-tunnel, DNS và Internet qua NAT hoạt động; mạng ngoài chỉ thấy UDP 51900 và ARP; `down` trả route, rule và `resolv.conf` giống từng byte; sau khi bị ngắt phiên 150 giây client không tự nối lại | Bốn container trên một máy, ngày 24/12, commit `2b79aa0`; NAT cần nới quyền container (Issue #91) | PR #86, Issue #90 và #91 |

Độ phủ kiểm thử của `internal/client` là 72% theo nhận xét duyệt của Vũ ở PR #57, cao hơn mức 60% mà nhóm quy định. CI của PR #83 và #84 đạt ở tất cả các bước.

Ở mốc M3, Cường đã chạy đợt đầu ngày 16/12: 11 trên 18 kịch bản web và 5 trên 12 kịch bản client (bằng CLI) đạt, số còn lại chưa chạy hoặc chưa chạy đủ. Kết quả này nằm trong PR #86, đang mở tại thời điểm viết, nên chỉ mang tính tạm thời. Riêng kịch bản M3A-09 ghi rằng client tự nối lại sau khi bị ngắt phiên, trái với mã nguồn và kết quả ở PR #77, nên cần chạy lại. Khi thử lại ngày 24/12, client nhận DISCONNECT thì dừng hẳn; phiên chỉ sống lại ở lần rekey kế tiếp nếu gói DISCONNECT bị mất. [Cập nhật khi PR #86 được merge]

Ba nội dung chưa có bằng chứng: client Windows với server trên một máy vật lý khác, đổi mạng trên thiết bị vật lý và chạy lại kịch bản M1-09 (server khởi động lại) sau khi sửa Issue #60.

## 10. Hạn chế và hướng phát triển

**Client**

- **Chỉ hỗ trợ IPv4.** Lưu lượng IPv6 vẫn đi ngoài VPN. Hướng xử lý là cấp IPv6 trong tunnel hoặc chặn IPv6 khi bật full-tunnel.
- **Không có kill switch.** Trong lúc nối lại, route được hoàn tác nên lưu lượng tạm thời đi theo đường thường. Nhóm bỏ tính năng này để giảm khối lượng.
- **Phát hiện server mất kết nối còn chậm.** Client không theo dõi việc thiếu gói phản hồi. Nếu địa chỉ mạng không đổi, sự cố chỉ được nhận ra khi rekey ở mốc 120 giây hoặc khi khóa hết hạn ở mốc 180 giây. Có thể bắt tay lại sớm hơn khi gửi mà không nhận được gì.
- **DISCONNECT chỉ được gửi một lần.** Nếu gói này bị mất, client không biết mình bị ngắt và phiên sống lại ở lần rekey kế tiếp. Muốn chặn chắc chắn, quản trị viên cần khóa thiết bị.
- **Lệnh `status` chưa phản ánh việc nối lại.** Trạng thái vẫn là "Đã kết nối" trong lúc client đang phục hồi.
- **Windows chưa chạy nền** và chưa nghiệm thu với server lab của nhóm. Hướng phát triển là chạy dưới dạng Windows Service và điều khiển qua named pipe.

**Web admin**

- Đổi IP tĩnh khi thiết bị đang online chưa có tác dụng ngay: rekey bị từ chối và tunnel đứt khoảng 8 giây ở mốc 180 giây rồi mới nhận IP mới (Issue #90).
- Trang Người dùng có phân trang (50 người mỗi trang) nhưng chưa có tìm kiếm. Xóa người dùng, xóa thiết bị và xem lịch sử phiên đã có API nhưng chưa có trên giao diện.
- Biểu đồ dùng số byte cộng dồn theo phiên, nên thể hiện lưu lượng tích lũy, không phải tốc độ tức thời. Tốc độ ở bản đồ đường hầm là trung bình giữa hai lần tải.
- Mã QR chứa toàn bộ cấu hình, gồm cả khóa riêng, nên phải được bảo vệ như mật khẩu. Nhóm chưa có ứng dụng di động để quét mã này.
