# VGVD -> LQM 1.64.1 Skin Porter v2 (GitHub Actions)

Bản v2 tích hợp đầy đủ bộ giải mã/mã hóa thực tế đã xác minh trên LQM `1.64.1`:
- **`22 4A 67 00` / `22 4A 67 EF`** (ResDReader AES-128-CBC theo tên file)
- **`22 4A 00 EF`** (Zstd nén bằng từ điển `config/zstd_dict_0B4355E7.bin`, dict ID `0x0B4355E7`)
- **`*.pkg.bytes`** (đọc & ghi lại file con bên trong container ZIP)
- **`MSES`** (tự kiểm tra và cập nhật lại MD5 tại offset `96..127` khi chỉnh sửa)
- **`UnityFS`** (hỗ trợ truyền khóa `unitycn_key` tùy chọn khi có; nếu chưa có sẽ giữ nguyên binary passthrough an toàn).
