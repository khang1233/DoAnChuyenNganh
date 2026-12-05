# BÁO CÁO TIẾN ĐỘ HÀNG TUẦN - TUẦN 07

- **Môn học**: Đồ án chuyên ngành
- **Tên đề tài**: Tự động hóa quy trình CTI và sinh quy tắc phòng thủ ứng dụng AI Agent
- **Giai đoạn**: Chuyển đổi trọn vẹn sang kiến trúc Pure Agentic Skill, chuẩn hóa phân loại dự án 4 phân hệ và tối ưu hóa bộ thu thập cùng hàng đợi xử lý cục bộ
- **Thời gian thực hiện**: Từ 23/11/2026 đến 29/11/2026
- **Giảng viên hướng dẫn**: Thầy Đinh Phương Nam
- **Nhóm sinh viên thực hiện**:
  - Nguyễn Phi Phúc - MSSV: 2387701131 - Lớp: 23DATA1 - Nhóm trưởng
  - Trần Minh Khang - MSSV: 2387700027 - Lớp: 23DATA1 - Thành viên
  - Nguyễn Nhật Lâm - MSSV: 2387700036 - Lớp: 23DATA1 - Thành viên

---

## 1. Bảng chữ viết tắt và thuật ngữ

| Ký hiệu / Thuật ngữ | Diễn giải đầy đủ |
| :--- | :--- |
| CTI | Cyber Threat Intelligence, thông tin tình báo mối đe dọa an ninh mạng |
| IOC | Indicator of Compromise, chỉ số xâm phạm gồm địa chỉ IP, tên miền, đường dẫn URL, mã băm và mã lỗ hổng CVE |
| LLM | Large Language Model, mô hình ngôn ngữ lớn chạy cục bộ qua Ollama |
| AST | Abstract Syntax Tree, cây cú pháp trừu tượng dùng kiểm tra cấu trúc mã nguồn |
| xAI | Explainable AI, cơ chế giải trình bằng chứng trích dẫn nguyên văn và tiêu chí tin cậy |
| SOP | Standard Operating Procedure, quy trình thao tác chuẩn cho tác tử AI |
| CLI | Command Line Interface, giao diện dòng lệnh điều khiển hệ thống |
| VRAM | Video Random Access Memory, bộ nhớ đồ họa trên card xử lý GPU |
| JSON | JavaScript Object Notation, định dạng dữ liệu cấu trúc dạng khóa và giá trị |
| YAML | YAML Ain't Markup Language, định dạng siêu dữ liệu đầu tệp Markdown |

---

## 2. Mục tiêu trọng tâm của tuần 07

- Chuyển đổi toàn bộ cấu trúc đầu ra của hệ thống sang tiêu chuẩn Pure Agentic Skill, gỡ bỏ thư mục quy tắc tĩnh cũ và các tab quy tắc rời rạc.
- Xây dựng bộ phân loại dự án mục tiêu 3 lớp phủ khắp 4 phân hệ gồm Web, Mạng, Máy trạm và Phần cứng, ngăn ngừa nhận diện nhầm thư mục rỗng hoặc thư mục cấu hình kỹ năng của AI.
- Khử trùng lặp chiến dịch xuyên suốt 6 nguồn tình báo quốc tế, trích xuất sạch toàn văn bài báo từ The Hacker News và ổn định hóa hàng đợi suy luận cục bộ.
- Tích hợp phân hệ thẩm định độ chính xác ngay trên giao diện chính, giữ ổn định trạng thái phiên làm việc sau thao tác tải lại trang và bổ sung nút tắt sạch giải phóng hoàn toàn GPU VRAM.

---

## 3. Phân công nhiệm vụ và tiến độ thực hiện chi tiết

- **Trần Minh Khang**:
  - Thực hiện tái cấu trúc toàn diện hệ thống đóng gói kỹ năng tại `cti_core/agentic_defense_skill_engine.py` và `cti_core/skill_bundle_packager.py`, gỡ bỏ thư mục quy tắc tĩnh `rules/` để tập trung hoàn toàn vào kiến trúc Pure Agentic Skill.
  - Bổ sung công cụ thực thi độc lập `scripts/verify_threat.py` vào từng gói kỹ năng, kèm cơ chế phòng ngừa tác tử tự quét ngược vào thư mục kỹ năng trong `cti_core/agent_context_orchestrator.py`.
  - Gia cố quy tắc Fail-Closed trong `skill_bundle_packager.py`, tự động loại bỏ các địa chỉ hạ tầng công cộng khỏi danh sách chặn và chuyển mẫu kiểm thử PHP dễ bị nhận nhầm sang đuôi `.php.txt` an toàn.

- **Nguyễn Phi Phúc**:
  - Phát triển bộ phân loại mã nguồn 3 lớp theo 4 phân hệ Web, Mạng, Máy trạm và Phần cứng trong `cti_core/wizard_api_service.py`, loại trừ các thư mục `.claude`, `.gemini`, `.cursor` khỏi luồng quét AST và từ chối gán Scope khi thư mục chưa có mã nguồn.
  - Triển khai thuật toán khử trùng lặp sự kiện xuyên nguồn trong `cti_core/cti_crawler_service.py` để giữ lại bản báo cáo chi tiết nhất, đồng thời lọc bỏ thanh bên quảng cáo và ảnh thu nhỏ khỏi văn bản đưa vào LLM.
  - Tối ưu hóa hàng đợi nền tại `cti_core/live_dashboard_app.py`, cưỡng chế chỉ 1 bài báo ở trạng thái đang xử lý tại mỗi thời điểm, tránh mất cờ tự động và giảm số lượt gọi LLM từ 3 xuống 1 lượt cho mỗi bài báo.

- **Nguyễn Nhật Lâm**:
  - Hoàn thiện phân hệ thẩm định độ chính xác trực tiếp trên Dashboard, tính năng tải mô hình Ollama chỉ với 1 lần bấm và cơ chế khôi phục đầy đủ trạng thái Wizard khi tải lại trang.
  - Xây dựng khung xem chuỗi lập luận 4 chặng trong mục Lịch sử và giữ nguyên vị trí cuộn trang khi hàng đợi nền hoàn tất phân tích bài mới.
  - Cập nhật bảng đối chiếu song song Người và AI trên phân hệ Benchmark cổng 8780, đồng thời bổ sung nút tắt toàn hệ thống giúp giải phóng đồng thời cổng mạng 8765, 8766, 8780 và bộ nhớ GPU của Ollama.

---

## 4. Kết quả đạt được trong tuần 07

| STT | Hạng mục kỹ thuật | Mô-đun triển khai | Kết quả xác thực |
| :---: | :--- | :--- | :--- |
| 1 | Kiến trúc Pure Agentic Skill | `skill_bundle_packager.py`, `agentic_defense_skill_engine.py` | Loại bỏ 100% thư mục quy tắc tĩnh, bổ sung `scripts/verify_threat.py` thực thi trực tiếp |
| 2 | Phân loại mã nguồn 3 lớp 4 phân hệ | `wizard_api_service.py` | Tự động định danh chính xác Web, Mạng, Máy trạm, Phần cứng và bỏ qua thư mục rỗng |
| 3 | Thu thập sạch và khử trùng lặp | `cti_crawler_service.py` | Gộp bài trùng chiến dịch xuyên nguồn và loại sạch rác HTML khỏi prompt của LLM |
| 4 | Ổn định hàng đợi và tối ưu suy luận | `live_dashboard_app.py` | Giảm 3 lần lượt gọi LLM mỗi bài báo, xử lý tuần tự 1 bài đang chạy không treo hàng đợi |
| 5 | Giải phóng tài nguyên và kiểm thử | `live_dashboard_app.py`, `test_agentic_pipeline.py` | Đóng sạch 4 cổng dịch vụ từ giao diện và mở rộng kiểm thử tự động xác thực `verify_threat.py` |

---

## 5. Kế hoạch tuần tiếp theo

- Triển khai cơ chế tính điểm xAI theo từng tiêu chí thực tế và đồng bộ kỹ năng trực tiếp sang các dự án đích đang bảo vệ khi có tri thức CTI mới.
- Phát triển bộ nhận diện phiên bản runtime cùng thư viện của dự án để phân cấp cảnh báo 2 mức vàng và đỏ theo đúng phiên bản ảnh hưởng.
- Sắp xếp lại cấu trúc giao diện Dashboard cho gọn gàng, bổ sung tùy chọn cửa sổ lịch sử theo số tháng phục vụ trình diễn nhanh, tổng hợp báo cáo tuần 08 và đồng bộ mã nguồn lên GitHub.
