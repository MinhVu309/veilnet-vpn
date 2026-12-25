# VeilNet Admin

Trang quản trị VeilNet: React, Vite, TypeScript strict, Tailwind CSS và shadcn/ui.

```sh
npm ci
npm run dev
```

Vite chuyển tiếp yêu cầu `/api` tới `http://127.0.0.1:8080`.
Dùng `npm run lint`, `npm run format:check` và `npm run build` để kiểm tra.
Bản build được tạo trong `dist/`.

## Cấu trúc

- `src/api.ts`: gọi API, kiểu dữ liệu và hàm định dạng.
- `src/App.tsx`: khung trang, thanh bên, điều hướng bằng hash, phiên đăng nhập.
- `src/pages/`: mỗi trang một tệp.
- `src/components/`: phần dùng chung (bảng, hộp thoại, bản đồ đường hầm, biểu đồ).
- `src/components/ui/`: component shadcn/ui, chỉ giữ những cái đang dùng.
- `src/lib/`: hook dùng chung và cách tính tốc độ của bản đồ đường hầm.

## Quy ước giao diện

- Màu khai báo một lần ở `:root` trong `src/index.css`; component chỉ dùng token
  như `bg-primary`, `text-muted-foreground`. `traffic` dành cho lưu lượng, không
  dùng làm màu chữ trên nền sáng.
- Chuyển động phải có ý nghĩa và tắt được khi hệ điều hành bật giảm chuyển động.
- Khi thêm component bằng `npx shadcn@latest add <tên>`, kiểm tra lại
  `package.json` để không kéo theo gói thừa, và lấy `cn` từ `@/lib/utils`.
