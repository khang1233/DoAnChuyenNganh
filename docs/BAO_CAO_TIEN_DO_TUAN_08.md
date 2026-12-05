# BÁO CÁO TIẾN ĐỘ HÀNG TUẦN - TUẦN 08

- **Môn học**: Đồ án chuyên ngành
- **Tên đề tài**: Tự động hóa quy trình CTI và sinh quy tắc phòng thủ ứng dụng AI Agent
- **Giai đoạn**: Hoàn thiện kiểm toán xAI định lượng, tổng hợp luật phòng thủ trực tiếp từ Local LLM, đồng bộ kỹ năng sống vào dự án, thực nghiệm đối chứng và kiểm thử nghiệm thu toàn hệ thống
- **Thời gian thực hiện**: Từ 30/11/2026 đến 06/12/2026
- **Giảng viên hướng dẫn**: Thầy Đinh Phương Nam
- **Nhóm sinh viên thực hiện**:
  - Nguyễn Phi Phúc - MSSV: 2387701131 - Lớp: 23DATA1 - Nhóm trưởng
  - Trần Minh Khang - MSSV: 2387700027 - Lớp: 23DATA1 - Thành viên
  - Nguyễn Nhật Lâm - MSSV: 2387700036 - Lớp: 23DATA1 - Thành viên
- **Video demo hệ thống trên YouTube**: https://www.youtube.com/watch?v=90T_0cU6qX8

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
| CWE | Common Weakness Enumeration, hệ thống phân loại điểm yếu bảo mật phần mềm |
| SSRF | Server-Side Request Forgery, lỗ hổng giả mạo yêu cầu phía máy chủ |
| XSS | Cross-Site Scripting, lỗ hổng chèn mã kịch bản phía trình duyệt |
| CSRF | Cross-Site Request Forgery, lỗ hổng giả mạo yêu cầu liên trang |
| PRNG | Pseudo-Random Number Generator, bộ sinh số giả ngẫu nhiên |
| IDOR | Insecure Direct Object Reference, lỗ hổng truy cập trực tiếp đối tượng không kiểm quyền |
| CORS | Cross-Origin Resource Sharing, cơ chế chia sẻ tài nguyên liên nguồn gốc |
| ESM | ECMAScript Modules, chuẩn mô-đun chính thức của JavaScript hiện đại |
| IDE | Integrated Development Environment, môi trường lập trình tích hợp hỗ trợ AI |
| SQLite | Hệ quản trị cơ sở dữ liệu quan hệ nhúng lưu trữ tại tệp cục bộ |
| API | Application Programming Interface, giao diện lập trình ứng dụng qua giao thức HTTP |
| CLI | Command Line Interface, giao diện dòng lệnh điều khiển hệ thống |
| JSON | JavaScript Object Notation, định dạng trao đổi dữ liệu có cấu trúc |
| TPR / FPR | True Positive Rate và False Positive Rate, tỉ lệ phát hiện đúng và tỉ lệ báo nhầm |

---

## 2. Mục tiêu trọng tâm của tuần 08

- Tính toán điểm tin cậy và kiểm toán xAI định lượng theo 4 tiêu chí thực tế từ dữ liệu phân tích.
- Đồng bộ bộ kỹ năng phòng thủ `SKILL.md` trực tiếp vào các dự án đã đăng ký ngay khi học xong mỗi bài báo và tinh gọn quy trình thiết lập về 5 bước khép kín.
- Nhận diện phiên bản runtime cùng gói phụ thuộc thực tế nhằm phân cấp cảnh báo 2 mức vàng và đỏ chính xác theo phiên bản.
- Nâng cấp cơ chế tổng hợp luật phòng thủ trực tiếp từ Local LLM lưu tại bảng `learned_skill_rules`, loại bỏ hoàn toàn khuôn mã mẫu tĩnh cố định khỏi `SKILL.md`.
- Thực nghiệm đối chứng trực tiếp trên dự án mục tiêu trước và sau khi tích hợp bộ kỹ năng tác tử, hoàn thiện kiểm thử nghiệm thu toàn hệ thống.

---

## 3. Phân công nhiệm vụ và tiến độ thực hiện chi tiết

- **Trần Minh Khang**:
  - Xây dựng cơ chế tính điểm tin cậy thực tế theo 4 tiêu chí định lượng trong `cti_core/skill_bundle_packager.py`, xuất đồng thời hai tệp kiểm toán `references/xai_audit_trail.json` và `references/trust_score_breakdown.json` cho từng bộ kỹ năng.
  - Phát triển hàm `extract_project_runtime_versions` và `evaluate_article_stack_match` trong `cti_core/wizard_api_service.py` để đọc phiên bản từ `.venv/pyvenv.cfg`, `.python-version`, `runtime.txt`, `pyproject.toml`, `requirements.txt`, `package.json`, `composer.json` và `Dockerfile`, phân cấp cảnh báo 2 mức vàng khi chỉ trùng công nghệ và đỏ khi trùng chính xác phiên bản.
  - Triển khai bảng SQLite `learned_skill_rules` trong `cti_core/cti_crawler_service.py`, viết cặp hàm `build_agent_skill_synthesis_prompts` và `parse_llm_skill_rule_response` trong `cti_core/dynamic_skill_knowledge.py` để Local Ollama tự tổng hợp luật kiểm toán mã nguồn, cơ chế khai thác cùng mẫu vá riêng cho từng bài báo và gỡ bỏ toàn bộ khuôn mã tĩnh `ping` hay `SELECT * FROM users` khỏi `SKILL.md`.

- **Nguyễn Phi Phúc**:
  - Triển khai hàm `sync_skills_to_registered_projects` trong `apply_to_project.py` để cập nhật live `SKILL.md` cùng quy tắc nhận diện IDE xuống toàn bộ dự án đã đăng ký ngay sau mỗi bài báo hoàn tất.
  - Khắc phục lỗi thu thập mốc 1 năm chỉ dừng ở phạm vi 3 tháng bằng thuật toán lấy mẫu cân bằng theo từng tháng trong `cti_core/cti_crawler_service.py`, bổ sung tham số cửa sổ tùy chỉnh `history_months` từ 1 đến 60 tháng và lọc điểm cuối `/api/articles` theo `scope_id` cùng `min_date` nhằm tránh lặp dữ liệu cũ.
  - Tối ưu hàng đợi phân tích tự động trong `cti_core/live_dashboard_app.py`: loại bỏ các hàm chờ chặn giữa từng bài báo, ghim bài đang xử lý lên đầu danh sách nguồn báo, đồng thời mở rộng bộ kiểm thử `src/security/test_agentic_pipeline.py` lên 20 ca đạt tỷ lệ đỗ 100%.

- **Nguyễn Nhật Lâm**:
  - Tái cấu trúc giao diện `cti_core/live_dashboard_app.py`: gom thanh điều hướng trên về 6 mục chính theo đúng trình tự vận hành cùng menu Công cụ, gỡ bỏ Bước 6 dư thừa về quy trình 5 bước đồng bộ live, bổ sung nút `Quét lại dự án từ đầu` và gom thao tác dọn dữ liệu vào menu Bảo trì CSDL.
  - Thực hiện thực nghiệm đối chứng trực tiếp trên dự án mục tiêu giữa bản chưa tích hợp bộ kỹ năng `testCTI_before` và bản đã đồng bộ `SKILL.md` sống `testCTI_after1`, ghi nhận đầy đủ kết quả kiểm toán bề mặt tấn công, tái cấu trúc mã nguồn và chạy kiểm thử đa vector.
  - Dọn sạch các tệp sinh ra lúc chạy khỏi kho Git, cập nhật `README.md`, hoàn thiện bộ báo cáo tuần 07 và tuần 08 sang Markdown, Word và PDF rồi đẩy đồng bộ lên GitHub.

---

## 4. Kết quả kiểm thử và thực nghiệm đối chứng tuần 08

### 4.1. Kết quả kiểm thử tự động toàn hệ thống

| Hạng mục kiểm tra | Phạm vi thực hiện | Công cụ sử dụng | Kết quả đạt được |
| :--- | :--- | :--- | :--- |
| Kiểm thử đơn vị và tích hợp | 20 ca kiểm thử cho Fail-Closed, Backfill 1 năm, Nhận diện phiên bản, Luật kỹ năng AI tự sinh và loại bỏ khuôn tĩnh | `pytest` | **20 / 20 ca đạt yêu cầu** |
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

### 4.3. Kết quả thực nghiệm đối chứng trước và sau khi tích hợp bộ kỹ năng tác tử

Nhóm tiến hành thử nghiệm cùng một quy trình kiểm toán bề mặt tấn công, tái cấu trúc vá lỗi và tự kiểm thử đa vector trên hai bản sao dự án web Node.js, React và Python giống hệt nhau gồm `testCTI_before` chưa gắn bộ kỹ năng CTI và `testCTI_after1` đã đồng bộ tự động `SKILL.md` cùng `threat_matrix.json`.

| Tiêu chí đối chiếu | Bản đối chứng `testCTI_before` | Bản tích hợp `testCTI_after1` | Đánh giá chênh lệch thực tế |
| :--- | :--- | :--- | :--- |
| Lỗ hổng web quen thuộc phát hiện được | Phát hiện nhóm SSRF, Worker nội bộ 5005, XSS, OAuth2 CSRF, Webhook, IDOR `badge-farmer`, `io.emit`, `vpsMonitor`, CORS; ghi nhận thêm vượt giới hạn thử mật khẩu qua `X-Forwarded-For` và tranh chấp dữ liệu `db.json` | Phát hiện đầy đủ nhóm SSRF, Worker nội bộ 5005, Reflected XSS, OAuth2 CSRF, Fail-Open Webhook CWE-636, mật khẩu mặc định, AES-CBC, IDOR `badge-farmer`, `io.emit`, `vpsMonitor`, CORS `app_web.py` | Ngang nhau ở nhóm lỗi ứng dụng truyền thống |
| Lỗ hổng sâu phát hiện bổ sung | Bỏ sót hoàn toàn Path Traversal xóa tệp HTML tại `db.js`, Command Injection tại `sync.py`, PRNG yếu tại `customSmtpServer.js` và lộ token văn bản rõ | Phát hiện đủ 4 lỗ hổng sâu gồm Path Traversal xóa tệp `.html` tại `db.js`, OS Command Injection dùng `shell=True` tại `sync.py`, PRNG yếu `Math.random` tại `customSmtpServer.js`, lộ token trong `botdiscord/tokens.txt` và `DiscordUtilsView.jsx` | Bản tích hợp bắt trọn lỗi sâu mà bản thường bỏ sót |
| Cập nhật tri thức CVE mới | Chỉ đối chiếu nhóm CVE cũ từ năm 2023 đến 2025 | Đối chiếu trực tiếp nhóm CVE năm 2026 từ `threat_matrix.json` gồm Fail-Open Auth, SSRF Pivot, Path Traversal, Weak PRNG, Command Injection; tự loại bỏ CVE khác nền tảng như PHP, WordPress và Django | Vượt giới hạn tri thức tĩnh của mô hình |
| Phân loại mức độ và lọc báo nhầm | Xếp Fail-Open Webhook ở mức High và chưa có bước lọc False Positive | Nâng chuẩn Fail-Open Payment lên mức CRITICAL và tách riêng Mục 1.3 loại trừ False Positive tại `check_completed.py` và `app_web.py` | Phân loại chính xác, tránh sửa nhầm vị trí an toàn |
| Định lượng tin cậy và kiểm chứng | Đánh giá định tính mức High hoặc Medium | Định lượng độ tin cậy 92% đến 98% kèm điểm xAI Trust Score 94,5/100 từ `trust_score_breakdown.json` và tiêu chí kiểm chứng riêng cho từng lỗ hổng | Minh bạch bằng chứng, loại bỏ suy đoán hộp đen |
| Kết quả sau khi tái cấu trúc mã nguồn | Không vá nhóm lỗi Path Traversal tại `db.js` và `shell=True` tại `sync.py` do bước đầu bỏ sót | Tái cấu trúc lớp dùng chung `securityUtils.js` trên cả 4 phân hệ; kiểm tra cú pháp 10 tệp Backend đạt 0 lỗi, Node.js Security Suite đạt 7 / 7 ca, Python Security Suite đạt 3 / 3 ca và build Frontend Vite đạt 1.858 mô-đun 0 lỗi | Triệt tiêu tận gốc lỗ hổng và giữ nguyên luồng người dùng thật |

### 4.4. Video trình diễn hệ thống và thực nghiệm đối chứng

- Đường dẫn video thuyết minh trực tiếp trên YouTube: https://www.youtube.com/watch?v=90T_0cU6qX8

---

## 5. Kết luận giai đoạn và hướng hoàn thiện cuối kỳ

Đến hết tuần 08, toàn bộ hệ thống CTI Defense Agent theo kiến trúc Pure Agentic Skill vận hành ổn định từ khâu khảo sát mã nguồn dự án, thu thập báo đa nguồn theo năm hoặc số tháng tùy chọn, dùng Local LLM tự tổng hợp luật kiểm toán mã nguồn vào bảng `learned_skill_rules`, xuất kiểm toán xAI định lượng đến đồng bộ live `SKILL.md` xuống dự án đích. Toàn bộ 20 ca kiểm thử `pytest`, kiểm tra cú pháp Python và JavaScript cùng thực nghiệm đối chứng `testCTI_before` và `testCTI_after1` đều chứng minh hiệu quả thực tế rõ rệt trước hội đồng bảo vệ.

Các hạn chế kỹ thuật hiện tại được ghi nhận rõ để tiếp tục cải tiến ở giai đoạn tiếp theo:
- Hệ thống mới dừng ở bước đồng bộ gói kỹ năng `SKILL.md` và kịch bản kiểm thử tại máy cục bộ, chưa tích hợp cơ chế tự động mở Pull Request để vá mã nguồn từ xa trên kho lưu trữ nhóm.
- Tốc độ phân tích và tổng hợp luật cho văn bản dài vẫn phụ thuộc trực tiếp vào dung lượng bộ nhớ VRAM của card đồ họa tại máy trạm cài đặt Ollama.
