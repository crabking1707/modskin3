# VGVD -> LQM Skin Porter (GitHub Actions)

Pipeline tự động kiểm tra (inspect) và chuyển đổi/ánh xạ tài nguyên Unity AssetBundle & tệp cấu hình từ file nguồn Vương Giả Vinh Diệu (VGVD) sang Liên Quân Mobile (LQM), điều khiển trực tiếp từ iPhone thông qua GitHub Actions.

## Cách chạy từ iPhone

1. Đưa toàn bộ thư mục này (bao gồm `.github/workflows/port_skin.yml`) lên repo GitHub của bạn (ví dụ `crabking1707/modskin3`).
2. Trên iPhone (Safari hoặc ứng dụng GitHub), mở repo -> chọn tab **Actions** -> chọn workflow **VGVD to LQM Skin Porter** -> bấm **Run workflow**.
3. **Bước 1 — Chạy chế độ `inspect` trước:**
   - Chọn `mode = inspect`.
   - Dán link trực tiếp file ZIP nguồn vào `source_zip_url` (ví dụ link GitHub Releases).
   - Có thể dán thêm link ZIP LQM mẫu (như gói Billow đã chạy được) vào `lqm_ref_zip_url` để so sánh phiên bản Unity, header nén/mã hóa và tên shader.
   - Chạy xong (~1 phút), tải Artifact xuống iPhone để đọc file `*_source_inspect.json` và `*_lqm_ref_inspect.json`.
4. **Bước 2 — Điền bảng ánh xạ & chạy chế độ `port`:**
   - Tạo hoặc sửa file JSON trong thư mục `config/` dựa trên kết quả đo ở Bước 1 (điền đúng `filename_replacements`, `container_path_replacements`, `shader_name_map`, `age_bytes_string_replacements`).
   - Bấm **Run workflow** với `mode = port` và trỏ `mapping_file` tới file JSON của bạn.
   - Tải gói `.zip` đầu ra và file báo cáo `*_port_report.json` từ mục **Artifacts**.

## Giới hạn kỹ thuật

- Script không bịa khóa giải mã: nếu file trong gói có header mã hóa riêng của bản build mới, báo cáo `inspect` sẽ ghi rõ `unknown(hex=...)` để bạn đối chiếu thuật toán giải mã trước khi tích hợp thêm.
- Nếu phiên bản Unity hoặc shader giữa VGVD và LQM khác biệt kiến trúc (không thể chỉ đổi tên shader), cần bước biên dịch lại AssetBundle bằng đúng phiên bản Unity Editor trên máy tính.
