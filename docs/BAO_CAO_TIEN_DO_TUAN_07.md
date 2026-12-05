KHOA CÔNG NGHỆ THÔNG TIN - BỘ MÔN AN TOÀN THÔNG TIN
MÔN HỌC: ĐỒ ÁN CHUYÊN NGÀNH
# BÁO CÁO TIẾN ĐỘ HÀNG TUẦN - TUẦN 07
**Giai đoạn:** CHUẨN HÓA KIẾN TRÚC PURE AGENTIC SKILL, PHÂN LOẠI DỰ ÁN 3 LỚP VÀ KHỬ TRÙNG LẶP ĐA NGUỒN

| Mục thông tin | Nội dung |
| :--- | :--- |
| **Tên đề tài:** | TỰ ĐỘNG HÓA QUY TRÌNH CTI VÀ SINH QUY TẮC PHÒNG THỦ ỨNG DỤNG AI AGENT. |
| **Giảng viên hướng dẫn:** | Th.S Đinh Phương Nam |
| **Nhóm sinh viên thực hiện:** | 1. Nguyễn Phi Phúc - MSSV: 2387701131 ; 2. Trần Minh Khang - MSSV: 2387700027 ; 3. Nguyễn Nhật Lâm - MSSV: 2387700036 |
| **Thời gian thực hiện:** | Từ 23/11/2026 đến 29/11/2026 - Tuần thứ 7 trên 10 tuần |
| **Trạng thái tiến độ:** | ĐÃ HOÀN THÀNH |
| **Nhóm:** | 15 |

## I. MỤC TIÊU TRỌNG TÂM CỦA TUẦN
- Chuyển đổi hoàn toàn đầu ra sang chuẩn Pure Agentic Skill, gỡ bỏ thư mục quy tắc tĩnh cũ và các khung cấu hình rời rạc.
- Xây dựng bộ phân loại dự án mục tiêu 3 lớp phủ khắp 4 phân hệ Web, Mạng, Máy trạm và Phần cứng, ngăn ngừa nhận diện nhầm thư mục rỗng hoặc thư mục kỹ năng của AI.
- Khử trùng lặp chiến dịch xuyên suốt 6 nguồn tình báo quốc tế, trích xuất sạch toàn văn bài báo từ The Hacker News và ổn định hóa hàng đợi suy luận cục bộ.

## II. NỘI DUNG THỰC HIỆN VÀ PHÂN CÔNG CHI TIẾT
- **Nguyễn Phi Phúc**: Xây dựng bộ phân loại mã nguồn 3 lớp theo 4 phân hệ trong `wizard_api_service.py`, triển khai thuật toán khử trùng lặp chiến dịch xuyên nguồn cùng chuẩn hóa toàn văn The Hacker News trong `cti_crawler_service.py` và tối ưu hàng đợi nền còn 1 lượt gọi LLM mỗi bài báo.
- **Trần Minh Khang**: Gỡ bỏ thư mục quy tắc tĩnh `rules/` khỏi quy trình đóng gói tại `agentic_defense_skill_engine.py` và `skill_bundle_packager.py`, bổ sung công cụ kiểm chứng độc lập `scripts/verify_threat.py`, chặn tự quét vào thư mục kỹ năng trong `agent_context_orchestrator.py` và gia cố danh sách trắng Fail-Closed.
- **Nguyễn Nhật Lâm**: Hoàn thiện phân hệ thẩm định độ chính xác trực tiếp trên Dashboard, tải mô hình Ollama một chạm, giữ trạng thái phiên qua F5, bổ sung khung xem chuỗi suy luận AI 4 chặng và tích hợp nút tắt sạch hệ thống giải phóng toàn bộ 4 cổng mạng cùng GPU VRAM.

## III. KẾT QUẢ ĐẠT ĐƯỢC VÀ SẢN PHẨM BÀN GIAO
- Gói kỹ năng xuất ra tuân thủ 100% chuẩn Pure Agentic Skill gồm `SKILL.md`, `manifest.json`, `scripts/verify_threat.py`, `scripts/verify_exploit.py`, `references/` và `examples/` đa ngôn ngữ, hoàn toàn không còn thư mục quy tắc tĩnh.
- Thuật toán khử trùng lặp gộp chuẩn xác các bài viết cùng chiến dịch từ 6 nguồn quốc tế về bản phân tích kỹ thuật chi tiết nhất, đồng thời bộ phân loại 3 lớp xử lý an toàn trường hợp thư mục rỗng và dự án phần cứng IoT.
- Bàn giao hệ thống điều khiển khởi chạy và dừng an toàn giải phóng 100% tài nguyên cổng mạng 8765, 8766, 8780, 11434 cùng GPU VRAM khi tắt hệ thống.

## IV. KHÓ KHĂN PHÁT SINH VÀ HƯỚNG GIẢI QUYẾT
- Các bài báo từ The Hacker News thường lẫn khối điều hướng và quảng cáo bản tin ở đầu và cuối văn bản gốc; nhóm đã bổ sung bộ trích xuất DOM chuyên biệt để giữ nguyên văn báo cáo kỹ thuật kèm toàn bộ chỉ số IOC.
- Thư mục dự án đích đôi khi chứa sẵn kỹ năng AI từ đợt quét trước gây tự nhiễm ngữ cảnh khi quét lại; nhóm đã thêm bộ lọc bỏ qua thư mục `.agent`, `.claude`, `.cursor`, `defense_skills` và `skills` trong `agent_context_orchestrator.py`.

## V. KẾ HOẠCH THỰC HIỆN TRONG TUẦN TIẾP THEO
- Thay thế các chỉ số minh họa bằng công thức chấm điểm tin cậy xAI thực tế 4 tiêu chí và đồng bộ trực tiếp kỹ năng sống xuống các dự án đang bảo vệ.
- Phát triển cơ chế nhận diện phiên bản runtime thực tế và để Local LLM tự tổng hợp luật kiểm toán mã nguồn riêng cho từng bài báo CTI.
