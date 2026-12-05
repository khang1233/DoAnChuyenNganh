# BÁO CÁO TIẾN ĐỘ HÀNG TUẦN - TUẦN 08

- **Môn học**: Đồ án chuyên ngành
- **Tên đề tài**: Tự động hóa quy trình CTI và sinh quy tắc phòng thủ ứng dụng AI Agent
- **Giai đoạn**: Hoàn thiện kiểm toán xAI định lượng, đồng bộ kỹ năng trực tiếp vào dự án, đối chiếu phiên bản thực tế 2 cấp độ, tái cấu trúc giao diện vận hành và kiểm thử nghiệm thu toàn hệ thống
- **Thời gian thực hiện**: Từ 30/11/2026 đến 06/12/2026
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
| IOC | Indicator of Compromise, chỉ số xâm phạm hệ thống gồm IP, Domain, URL, Hash và CVE |
| LLM | Large Language Model, mô hình ngôn ngữ lớn chạy cục bộ qua Ollama |
| xAI | Explainable AI, cơ chế giải trình bằng chứng trích dẫn và kiểm toán độ tin cậy |
| AST | Abstract Syntax Tree, cây cú pháp trừu tượng để kiểm tra cấu trúc mã nguồn |
| CVE | Common Vulnerabilities and Exposures, mã định danh lỗ hổng bảo mật công khai |
| IDE | Integrated Development Environment, môi trường lập trình tích hợp hỗ trợ AI |
| SQLite | Hệ quản trị cơ sở dữ liệu quan hệ nhúng lưu trữ tại tệp cục bộ |
| API | Application Programming Interface, giao diện lập trình ứng dụng qua giao thức HTTP |
| CLI | Command Line Interface, giao diện dòng lệnh điều khiển hệ thống |

---

## 2. Mục tiêu trọng tâm của tuần 08

- Tính toán điểm tin cậy và kiểm toán xAI bằng số liệu thực tế từ dữ liệu phân tích thay cho giá trị tĩnh cố định.
- Tự động đồng bộ bộ kỹ năng phòng thủ mới nhất vào các dự án đã đăng ký bảo vệ ngay khi có bản tin CTI được học xong.
- Dò tìm chính xác phiên bản runtime và gói phụ thuộc của dự án đích nhằm phân cấp cảnh báo 2 mức vàng và đỏ, tránh báo động nhầm.
- Sắp xếp lại toàn bộ bố cục Web Dashboard theo đúng trình tự sử dụng, bổ sung tùy chọn quét nhanh theo số tháng tùy chỉnh và kiểm thử nghiệm thu trước khi đẩy toàn bộ mã nguồn lên GitHub.

---

## 3. Phân công nhiệm vụ và tiến độ thực hiện chi tiết

- **Trần Minh Khang**:
  - Xây dựng cơ chế tính điểm tin cậy thực tế theo 4 tiêu chí định lượng trong `cti_core/skill_bundle_packager.py`, xuất đồng thời hai tệp kiểm toán `references/xai_audit_trail.json` và `references/trust_score_breakdown.json` cho từng bộ kỹ năng.
  - Phát triển hàm `extract_project_runtime_versions` trong `cti_core/wizard_api_service.py` để trích xuất phiên bản thực tế từ `.venv/pyvenv.cfg`, `.python-version`, `runtime.txt`, `pyproject.toml`, `requirements.txt`, `package.json`, `composer.json` và `Dockerfile`.
  - Xây dựng hàm đối chiếu 2 cấp độ `evaluate_article_stack_match`: tô màu vàng khi bài báo chỉ nhắc tên ngôn ngữ hoặc framework chưa khớp phiên bản, và chỉ tô màu đỏ khi trùng đúng phiên bản hoặc nằm trong dải phiên bản bị ảnh hưởng.

- **Nguyễn Phi Phúc**:
  - Triển khai hàm `sync_skills_to_registered_projects` trong `apply_to_project.py` và điểm cuối API tương ứng để cập nhật `SKILL.md` cùng cấu hình nhận diện IDE sang toàn bộ dự án đã đăng ký mỗi khi học thêm bài mới.
  - Khắc phục lỗi thu thập mốc 1 năm chỉ dừng ở phạm vi 3 tháng bằng thuật toán lấy mẫu cân bằng theo từng tháng trong `cti_core/cti_crawler_service.py` và mở rộng kiểm tra giới hạn ngày sớm nhất trong `wizard_crawl_scope`.
  - Bổ sung tham số `history_months` trong phạm vi 1 đến 60 tháng cho trình thu thập theo Scope, phục vụ kịch bản trình diễn nhanh mà không cần kéo quá nhiều bài báo cũ, đồng thời mở rộng bộ kiểm thử `src/security/test_agentic_pipeline.py` lên 18 ca đạt tỷ lệ đỗ 100%.

- **Nguyễn Nhật Lâm**:
  - Tái cấu trúc giao diện `cti_core/live_dashboard_app.py`: gom thanh điều hướng trên về 6 mục chính theo trình tự vận hành cùng menu Công cụ, gỡ bỏ toàn bộ biểu ngữ trạng thái, nút hàng đợi và khung đọc bài báo trùng lặp.
  - Hiển thị phiên bản môi trường thực tế trên thanh ngữ cảnh dự án, áp dụng nhãn cảnh báo 2 cấp độ vàng và đỏ cho cả mục Nguồn báo lẫn mục Kho bài học, gom các nút thao tác nguy hiểm vào menu Bảo trì CSDL.
  - Dọn sạch các tệp sinh ra lúc chạy khỏi kho Git, cập nhật tài liệu `CLAUDE.md`, `.cursorrules`, `README.md`, hoàn thiện báo cáo tiến độ tuần 07 cùng tuần 08 và đẩy toàn bộ lên GitHub.

---

## 4. Kết quả kiểm thử và đối chuẩn nghiệm thu tuần 08

### 4.1. Kết quả kiểm thử tự động và kiểm tra cú pháp

| Hạng mục kiểm tra | Phạm vi thực hiện | Công cụ sử dụng | Kết quả đạt được |
| :--- | :--- | :--- | :--- |
| Kiểm thử đơn vị và tích hợp | 18 ca kiểm thử cho Skill Packager, Fail-Closed, Sync dự án, Backfill 1 năm, Nhận diện phiên bản và Cửa sổ theo tháng | `pytest` | **18 / 18 ca đạt yêu cầu** |
| Kiểm tra biên dịch Python | Toàn bộ các tệp lõi đã chỉnh sửa trong `cti_core/` và `src/security/` | `python -m py_compile` | **Thoát mã 0, không có lỗi cú pháp** |
| Kiểm tra mã nguồn JavaScript | Toàn bộ khối kịch bản điều khiển trong `live_dashboard_app.py` | `node --check` | **Thoát mã 0, không có lỗi cú pháp** |

### 4.2. Tổng hợp chỉ số chất lượng Agent trên tập đối chuẩn 50 bản tin CTI

Toàn bộ kết quả định lượng trên tập 50 bản tin chuẩn hóa giữ vững chuẩn nghiệm thu theo bảng tiêu chí đánh giá của Khoa Công nghệ thông tin HUTECH.

| Nhóm tiêu chí | Tên chỉ số | Kết quả thực tế | Đánh giá đạt chuẩn |
| :--- | :--- | :---: | :--- |
| Chính xác | Precision trích xuất IOC | **98,44%** | Đạt và vượt mục tiêu 80% |
| | Recall độ phủ chỉ báo | **90,49%** | Đạt và vượt mục tiêu 70% |
| | F1-Score tổng hợp | **94,30%** | Đạt và vượt mục tiêu 75% |
| | Kết luận lành / độc trên 50 mẫu | **50 / 50 mẫu** | Đạt tuyệt đối 100% |
| Tin cậy | Tỉ lệ bịa đặt thông tin | **0,00%** | Không ghi nhận trường hợp bịa đặt |
| | Tỉ lệ dẫn chứng nguyên văn xAI | **100,00%** | Đủ 706 / 706 chỉ báo có bằng chứng |
| Phát hiện và An toàn | Tỉ lệ phát hiện và báo nhầm | TPR **98,00%**, FPR **0,0%** | Bảo đảm an toàn vận hành |
| Hiệu quả | Tài nguyên suy luận cục bộ | 109,2 giây/bài, 5,2 GB VRAM | Chi phí API bên ngoài bằng 0 VNĐ |

---

## 5. Kết luận giai đoạn và hướng hoàn thiện cuối kỳ

Đến hết tuần 08, toàn bộ các phân hệ của hệ thống CTI Defense Agent theo kiến trúc Pure Agentic Skill đã vận hành thông suốt từ bước khảo sát mã nguồn dự án, thu thập báo đa nguồn theo năm hoặc tháng tùy chọn, phân tích bằng AI cục bộ, chấm điểm 5 nguồn OSINT kèm kiểm toán xAI cho đến đồng bộ live bộ kỹ năng phòng thủ vào các dự án được bảo vệ. Toàn bộ 18 ca kiểm thử tự động và quy trình kiểm tra cú pháp đều đạt tỷ lệ thành công 100%, sẵn sàng cho buổi bảo vệ đồ án trước hội đồng.

Các hạn chế kỹ thuật hiện tại được ghi nhận rõ để tiếp tục cải tiến ở giai đoạn sau:
- Hệ thống mới dừng ở bước đồng bộ gói kỹ năng `SKILL.md` và kịch bản kiểm thử tại máy cục bộ, chưa tích hợp cơ chế tự động mở Pull Request để vá mã nguồn từ xa trên kho lưu trữ nhóm.
- Tốc độ phân tích văn bản dài vẫn phụ thuộc trực tiếp vào dung lượng bộ nhớ VRAM của card đồ họa tại máy trạm cài đặt Ollama.
