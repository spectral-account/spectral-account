# Spectral Account

Cổng tài khoản first-party: người dùng tự đăng ký hoặc Admin tạo tài khoản. Mật khẩu chỉ dùng để xác thực tài khoản của website này; không nhập thông tin đăng nhập của dịch vụ khác.

## Yêu cầu
- Node.js 22+
- Linux VPS (khuyến nghị Ubuntu LTS) hoặc máy phát triển
- Reverse proxy HTTPS (Nginx/Caddy) khi triển khai công khai

## Chạy local
```bash
cp .env.example .env
# Sửa SESSION_SECRET thành chuỗi ngẫu nhiên >= 32 bytes.
# Đổi ADMIN_PASSWORD thành mật khẩu riêng >= 14 ký tự.
set -a; . ./.env; set +a
npm install
npm start
```
Mở `http://127.0.0.1:3000`. Không public trực tiếp khi `HOST=127.0.0.1`.

## Triển khai VPS
1. Cài Node.js 22 LTS và tạo user Linux riêng không có quyền root.
2. Đặt `HOST=127.0.0.1`, `NODE_ENV=production`, `PORT=3000` và các secret trong environment của service manager (không commit `.env`).
3. Chạy sau reverse proxy HTTPS; cấu hình proxy chuyển tiếp tới `127.0.0.1:3000`.
4. Bảo vệ thư mục `data/`, sao lưu SQLite định kỳ và giới hạn quyền đọc file.
5. Dùng systemd để tự khởi động lại service. Không bật public registration nếu chưa muốn nhận đăng ký tự do.

## Tài khoản Admin
Admin đầu tiên được tạo từ `ADMIN_USERNAME` và `ADMIN_PASSWORD` khi khởi động lần đầu. Đổi secret trước khi chạy lần đầu. Nếu tài khoản admin đã tồn tại trong database, biến môi trường không ghi đè mật khẩu cũ.

## API
- `POST /api/register` — đăng ký người dùng.
- `POST /api/login` / `POST /api/logout`
- `GET /api/me`
- `POST /api/password`
- `GET /api/admin/users`
- `POST /api/admin/users`
- `PATCH /api/admin/users/:id/status`

## Giới hạn và lưu ý bảo mật
- Argon2id, session cookie HttpOnly/SameSite=Strict, Helmet, giới hạn tần suất auth.
- Không lưu hoặc hiển thị mật khẩu gốc.
- Bản này dùng SQLite và session MemoryStore mặc định của express-session: phù hợp kiểm thử/triển khai nhỏ, chưa phải cấu hình production quy mô lớn. Khi mở rộng nhiều worker, chuyển session sang Redis/DB store và dùng PostgreSQL.
- Cấu hình HTTPS bắt buộc khi public. Bổ sung giám sát, backup/restore drill và kiểm thử bảo mật trước khi nhận người dùng thật.
