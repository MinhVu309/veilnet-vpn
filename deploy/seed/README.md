# Seed dữ liệu demo (CU-07)

1. Tạo tài khoản admin (nếu chưa có):
   `./bin/veilnet-server admin create --db ~/demo/veilnet-demo.db --username admin`

2. Chạy seed dữ liệu mẫu (idempotent, chạy lại an toàn từ bất kỳ thư mục nào):
   `bash deploy/seed/seed-demo.sh ~/demo/veilnet-demo.db`

3. Bật server trỏ vào DB demo rồi mở Web Admin kiểm tra users/devices.

## Lưu ý
- Các `public_key` trong script là khóa mẫu cố định 32 bytes, chỉ dùng để hiển thị/demo trên Web Admin, không dùng kết nối client thật.
- Script dùng `INSERT OR IGNORE` để chạy lại không nhân bản dữ liệu; nếu đã chỉnh sửa DB demo và muốn làm sạch lại từ đầu, hãy xóa file DB demo rồi chạy seed lại.
- Nếu chạy trên WSL2 từ repo lưu trên Windows (`/mnt/e/...`), đảm bảo `deploy/seed/seed-demo.sh` dùng line ending **LF** (`sed -i 's/\r$//' deploy/seed/seed-demo.sh`).