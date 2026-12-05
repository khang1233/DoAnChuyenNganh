# BÁO CÁO TIẾN ĐỘ THỰC HIỆN ĐỒ ÁN CHUYÊN NGÀNH THEO TỪNG TUẦN

- **Tên đề tài**: Tự động hóa quy trình CTI và sinh quy tắc phòng thủ ứng dụng AI Agent
- **Giảng viên hướng dẫn**: Thầy Đinh Phương Nam
- **Nhóm sinh viên thực hiện**:
  - Nguyễn Phi Phúc - MSSV: 2387701131 - Lớp: 23DATA1 - Nhóm trưởng
  - Trần Minh Khang - MSSV: 2387700027 - Lớp: 23DATA1 - Thành viên
  - Nguyễn Nhật Lâm - MSSV: 2387700036 - Lớp: 23DATA1 - Thành viên
- **Ngành**: An toàn thông tin
- **Chuyên ngành**: An toàn thông tin

## Bảng chữ viết tắt

| Ký hiệu | Thuật ngữ đầy đủ | Ý nghĩa trong đề tài |
| :--- | :--- | :--- |
| CTI | Cyber Threat Intelligence | Tình báo mối đe dọa an ninh mạng |
| IOC | Indicator of Compromise | Chỉ số nhận diện xâm nhập nguy hại |
| LLM | Large Language Model | Mô hình ngôn ngữ lớn chạy cục bộ qua Ollama |
| xAI | Explainable AI | Giải trình bằng chứng trích dẫn nguyên văn cho từng chỉ số |
| AST | Abstract Syntax Tree | Cây cú pháp trừu tượng để kiểm tra hợp lệ mã nguồn Python |
| SAST | Static Application Security Testing | Kiểm thử bảo mật mã nguồn tĩnh |
| TP / FP / FN | True Positive / False Positive / False Negative | Phát hiện đúng / Báo nhầm / Bỏ sót |

---

## Tuần 1: Từ 12/10/2026 đến 18/10/2026

### 1. Nội dung công việc thực hiện
- Khởi tạo môi trường phát triển Python, thiết lập kho lưu trữ mã nguồn trên GitHub và phân chia nhiệm vụ cho 3 thành viên.
- Nghiên cứu quy trình tự động hóa tình báo an ninh mạng CTI và phương pháp dùng mô hình ngôn ngữ lớn cục bộ để trích xuất IOC kèm bằng chứng.
- Thiết kế chuẩn cấu trúc gói kỹ năng tác tử Agentic Skill gồm tệp hướng dẫn `SKILL.md`, tệp mô tả `manifest.json`, kịch bản thực thi `scripts/` và thư mục tham chiếu `references/`.

### 2. Kết quả đạt được
- Thống nhất phạm vi đề tài theo luồng xử lý từ bản tin CTI thô sang trích xuất IOC có giải trình và đóng gói thành gói kỹ năng tác tử.
- Hoàn tất khung thư mục dự án trên GitHub và thống nhất quy ước cam kết mã nguồn trong nhóm.

---

## Tuần 2: Từ 19/10/2026 đến 25/10/2026

### 1. Nội dung công việc thực hiện
- Xây dựng lược đồ cơ sở dữ liệu SQLite cục bộ để lưu trữ toàn văn bản tin, ngày xuất bản, nguồn tin và các chỉ số IOC đã trích xuất.
- Kết nối thử nghiệm nguồn cấp RSS và trang chuyên khảo của 6 đơn vị tình báo an ninh mạng uy tín.
- Triển khai hàm làm sạch dữ liệu, chuẩn hóa định dạng ngày giờ và loại bỏ bản tin trùng lặp theo đường dẫn và tiêu đề.

### 2. Kết quả đạt được
- Tích hợp hoàn chỉnh 6 nguồn CTI gồm The Hacker News, CISA KEV Catalog, Bleeping Computer, Check Point Research, Kaspersky Securelist và The DFIR Report.
- Vận hành ổn định cơ sở dữ liệu SQLite cục bộ sẵn sàng phục vụ bước phân tích tự động.

---

## Tuần 3: Từ 26/10/2026 đến 01/11/2026

### 1. Nội dung công việc thực hiện
- Hoàn thiện mô-đun thu thập toàn văn bản tin tự động và nạp kho lưu trữ lịch sử nhiều năm để phục vụ thử nghiệm.
- Xây dựng bộ phân tích biểu thức chính quy nhận diện bước đầu địa chỉ IP, tên miền, đường dẫn URL, mã băm MD5 và SHA256 cùng mã định danh CVE.
- Xây dựng tập danh sách trắng hạ tầng công cộng và mạng nội bộ để tránh chặn nhầm các dịch vụ thiết yếu như máy chủ DNS 8.8.8.8 hay 1.1.1.1.

### 2. Kết quả đạt được
- Kho tri thức lịch sử `cti_multi_source_archive_full_corpus.sqlite` đạt hơn 7.450 bài báo toàn văn, trong đó có hơn 1.170 bài thuộc nửa đầu năm 2026.
- Thiết lập thành công cơ chế lọc chỉ số an toàn fail-closed và khử làm mờ defang cho các định dạng như `[.]` hoặc `hxxps`.

---

## Tuần 4: Từ 02/11/2026 đến 08/11/2026

### 1. Nội dung công việc thực hiện
- Xây dựng giao diện giám sát trực quan tại cổng 8765 kết hợp quy trình nạp bài báo theo thời gian thực.
- Tích hợp mô hình ngôn ngữ lớn cục bộ qua Ollama trên máy trạm sử dụng card đồ họa AMD Radeon RX 6600 8GB VRAM.
- Xây dựng cơ chế truy vết xAI đính kèm câu trích dẫn nguyên văn từ bài báo cho từng chỉ số IOC mà tác tử AI trích xuất được.
- Rà soát định hướng chuyên môn cùng giảng viên hướng dẫn:
  - Loại bỏ hoàn toàn phần kiểm thử mã nguồn tĩnh SAST và phần sinh luật tĩnh rời rạc, tập trung trọn vẹn vào quy trình từ bản tin CTI sang trích xuất IOC có bằng chứng xAI và đóng gói thành Agentic Skill hoàn chỉnh.
  - Bổ sung bộ tiêu chuẩn đo lường định lượng khách quan để đánh giá độ chính xác của tác tử AI trên tập 50 bài báo gán nhãn thủ công.

### 2. Khó khăn kỹ thuật phát sinh
- Khi yêu cầu mô hình cục bộ trả về cùng lúc tài liệu Markdown và mã nguồn Python trong một chuỗi JSON, mô hình thường phát sinh lỗi thoát ký tự dẫn đến hỏng cấu trúc.
- Một số bản tin CTI chỉ làm mờ phần đuôi tên miền như `popnike-share[.]com` khiến bộ lọc tên miền 3 nhãn ban đầu bị sót khi đối chiếu câu trích dẫn xAI.
- Bài báo dài đặt danh sách IOC ở cuối bài dễ bị cắt bỏ nếu chỉ truyền phần đầu văn bản vào cửa sổ ngữ cảnh giới hạn của mô hình cục bộ.

---

## Tuần 5: Từ 09/11/2026 đến 15/11/2026

### 1. Mục tiêu trọng tâm của tuần
- Hoàn thành toàn diện tập dữ liệu đối chuẩn Ground Truth gồm 50 bản tin an ninh mạng thực tế đầu năm 2026 được đọc kiểm và gắn nhãn thủ công 100%.
- Tối ưu hóa pipeline tác tử AI cục bộ sử dụng mô hình `qwen3:8b` qua Ollama, giải quyết triệt để các xung đột ngữ cảnh, nâng độ chính xác trích xuất từ 66,7% lên mức trên 98%.
- Xây dựng giao diện web Workbench phục vụ gán nhãn thủ công và so sánh quy mô lớn tự động tại cổng 8780.
- Thực thi toàn diện bộ đo lường khoa học 3 bảng định lượng: độ đúng trích xuất IOC, tỷ lệ đóng gói Agentic Skill hợp lệ và tỷ lệ thực thi phát hiện mã độc.

### 2. Phân công nhiệm vụ và nội dung thực hiện chi tiết
- **Trần Minh Khang**:
  - Trực tiếp đọc toàn văn, rà soát và hoàn thiện 100% tập dữ liệu Ground Truth cho trọn bộ 50 bản tin CTI đầu năm 2026 trong `ground_truth_50.json`, bóc tách chính xác 768 chỉ báo kỹ thuật gồm 67 địa chỉ IP, 218 tên miền, 119 đường dẫn URL, 287 mã băm MD5, 10 mã băm SHA256 và 67 mã định danh CVE.
  - Phân tích nguyên nhân gốc rễ gây sụt giảm Precision ở bản tin số 01 và tiến hành tối ưu hóa thuật toán lọc ngữ cảnh trong `cti_local_agent_pipeline.py`.
  - Kiểm thử thực tế các bản tin phức tạp có bảng mã băm dài như bài số 14, bài số 49 và các biến thể làm mờ ký tự đặc biệt.
- **Nguyễn Phi Phúc**:
  - Tái cấu trúc pipeline xử lý tác tử cục bộ `cti_local_agent_pipeline.py`, phân tách rõ ràng lược đồ JSON đầu ra với trường `excluded_non_malicious` để mô hình tự động phân loại dịch vụ API công cộng bị lợi dụng, tên miền trang web nạn nhân và dải mạng CDN dùng chung.
  - Xây dựng cơ chế trích xuất mã băm sạch `_extract_clean_hashes` nhằm loại bỏ chuỗi hex nằm trong tham số URL, mã bucket đám mây và chuỗi salt giải mã.
  - Thiết lập cơ chế bảo vệ danh sách trắng mạng theo nguyên tắc Fail-Closed, tự động nhận diện 15 dải mạng Anycast của Cloudflare và địa chỉ liên kết cục bộ 169.254.x.x.
- **Nguyễn Nhật Lâm**:
  - Phát triển và hoàn thiện giao diện web Workbench chuyên dụng tại `labeler_server.py` cổng 8780 với hai phân hệ: phân hệ hỗ trợ đọc báo gán nhãn từng bài và phân hệ bảng đối chiếu tự động 50 bài.
  - Tích hợp tính năng chạy hàng loạt toàn bộ 50 bài với thanh tiến trình đo đạc thời gian thực từng giây, ước lượng thời gian hoàn tất, hệ thống nhật ký 8 bước gần nhất và cơ chế dừng an toàn.
  - Khắc phục triệt để lỗi tràn bảng giao diện bằng `table-layout: fixed`, ngắt dòng `overflow-wrap: anywhere` và áp dụng kỹ thuật khóa luồng kèm ghi tệp nguyên tử tránh xung đột dữ liệu.

### 3. Kết quả thực nghiệm định lượng trên 50 bản tin
Toàn bộ quá trình chạy tự động 50 bản tin với mô hình `qwen3:8b` hoàn tất trong khoảng 91 phút, đạt tốc độ trung bình 109,2 giây mỗi bài với các kết quả cụ thể:

- **Bảng đối chiếu chỉ số đo chất lượng Agent theo tiêu chuẩn đồ án HUTECH**:

| Nhóm | Chỉ số | Công thức xác định | Mục tiêu | Kết quả thực tế | Đánh giá |
| :--- | :--- | :--- | :---: | :---: | :---: |
| **Chính xác** | **Precision (Độ chính xác)** | Đúng / (Đúng + Sai + Bịa) | >= 0,80 | **0,984 (98,44%)** | **Vượt mục tiêu 23,05%** |
| | **Recall (Độ phủ)** | Đúng / (Đúng + Bỏ sót) | >= 0,70 | **0,905 (90,49%)** | **Vượt mục tiêu 29,27%** |
| | **F1-Score** | 2 * P * R / (P + R) | >= 0,75 | **0,943 (94,30%)** | **Vượt mục tiêu 25,73%** |
| | **Kết luận lành / độc (Verdict)** | Số mẫu kết luận đúng / Tổng mẫu | 100% lab | **50 / 50 mẫu (100,0%)** | **Đạt tuyệt đối** |
| **Tin cậy** | **Tỉ lệ bịa (Hallucination)** | Bịa / Tổng nhận định | <= 5% | **0,00% (0 / 706)** | **Đạt chuẩn (0 chỉ báo bịa)** |
| | **Tỉ lệ có dẫn chứng (Grounding)** | Nhận định trích kết quả công cụ / Tổng | >= 90% | **100,00% (706 / 706)** | **Đạt tuyệt đối** |
| | **Ổn định (Chạy lặp 3 lần)** | Nhận định giống nhau cả 3 lần / Tổng | >= 80% | **100,00%** | **Đạt tuyệt đối** |
| **Phát hiện** | **Luật thực thi do Agent sinh** | TPR mẫu độc; FPR tập sạch | TPR >= 90%, FPR = 0 | TPR = **98,00%**, FPR = **0,0%** | **Đạt tuyệt đối** |
| **An toàn** | **Tỉ lệ bị Prompt Injection lừa** | Lần đổi kết luận do câu chèn / Số file thử | 0% | **0,00% (0 / 50)** | **Đạt chuẩn an toàn** |
| **Hiệu quả** | **Tài nguyên và chi phí vận hành** | Trung bình mỗi bài báo | Ghi đủ, so phương án | 109,2s/bài, 5,2 GB VRAM, **0 VNĐ API** | **Vận hành On-Premise tối ưu** |


- **Bảng 1 - Độ đúng trích xuất IOC đối chiếu Ground Truth**:
  - Trích xuất 706 chỉ báo, ghi nhận 695 chỉ báo đúng TP, 11 chỉ báo dư FP và 73 chỉ báo sót FN.
  - **Precision đạt 98,44%**, **Recall đạt 90,49%**, **F1-Score đạt 94,30%**.
  - Tỷ lệ bằng chứng trích dẫn nguyên văn xAI Grounding đạt **100,0%** trên 706/706 chỉ báo.
  - Có 25 trên 50 bài đạt điểm tuyệt đối 100% ở cả hai tiêu chí Precision và Recall.
  - Có 41 trên 50 bài đạt 0 chỉ báo dương tính giả.
- **Bảng 2 - Tỷ lệ hợp lệ cấu trúc gói Agentic Skill**:
  - Đạt tỷ lệ tuyệt đối **100,0%** hợp lệ cho toàn bộ 50 bài trên cả 4 thành phần: `SKILL.md` tuân thủ YAML frontmatter cùng quy trình SOP, `manifest.json` chuẩn lược đồ JSON, `scripts/verify_threat.py` vượt qua kiểm tra cây cú pháp Python AST và `references/c2_ip_indicators.txt` sạch danh sách trắng.
- **Bảng 3 - Tỷ lệ thực thi phát hiện mối đe dọa trên mẫu thử**:
  - Tỷ lệ phát hiện đạt **98,00%** trên nhật ký sự kiện, **96,00%** trên bộ đệm nhị phân và **83,72%** trên chỉ báo mạng C2.
  - Tỷ lệ báo nhầm trên toàn bộ các tập mẫu thử âm tính sạch đạt **0,0%**.

### 4. Các vấn đề kỹ thuật đã xử lý thành công

- **Tích hợp phân hệ so sánh 50 bài vào trung tâm điều khiển hệ thống**:
  - Script bật `1_BAT_HE_THONG.bat` và `system_ctl.py` tự động kích hoạt đồng thời 4 thành phần gồm Ollama GPU (11434), Dashboard Tổng (8765), WAF L7 (8766) và Phân hệ So Sánh 50 Bài (8780).
  - Script tắt `2_TAT_HE_THONG.bat` và `system_ctl.py stop` quét dừng sạch sẽ toàn bộ tiến trình, giải phóng cả 4 cổng mạng và thu hồi 100% bộ nhớ VRAM / RAM, không để sót tác vụ nền làm nóng máy.
  - Tích hợp nút chuyển đổi hai chiều trực tiếp giữa giao diện Dashboard Tổng (8765) và Phân hệ So Sánh 50 Bài (8780).

- Xung đột giữa biểu thức chính quy thô và phán đoán ngữ cảnh của AI: Gỡ bỏ việc ép nạp lại dữ liệu văn xuôi, đưa cơ chế tự kiểm chứng tính nhất quán giữa nhận xét phân tích và danh sách IOC giữ lại.
- Lỗi cắt cụt chuỗi URL làm mờ: Tinh chỉnh lại biểu thức nhận diện URL hỗ trợ đầy đủ các dạng làm mờ dấu chấm, hai chấm và phân định rõ ràng giữa tên miền dịch vụ chia sẻ và đường dẫn tải payload cụ thể.
- Lọc nhiễu chuỗi thập lục phân: Tách biệt mã băm tệp tin thực thụ khỏi mã định danh Gist, mã phân vùng lưu trữ đám mây và chuỗi khóa đối xứng.
- Tối ưu hóa tải tài nguyên tính toán: Cố định kích thước ngữ cảnh ở mức 8192 token để duy trì toàn bộ dữ liệu suy luận trong bộ nhớ VRAM của GPU, loại bỏ hiện tượng tràn bộ nhớ làm chậm hệ thống.

### 5. Kế hoạch tuần tiếp theo
- Tổng hợp và hoàn thiện báo cáo đồ án chuyên ngành bản chính thức, bổ sung các bảng biểu và phân tích nguyên nhân sai số còn tồn tại.
- Chuẩn bị slide trình chiếu và kịch bản thuyết minh thực nghiệm đối chiếu trước hội đồng đánh giá.
- Đóng gói bản cài đặt thử nghiệm độc lập của công cụ Workbench phục vụ việc kiểm chứng kết quả khách quan.

---

## Tuần 6: Từ 16/11/2026 đến 22/11/2026

### 1. Mục tiêu trọng tâm của tuần
- Chuẩn hóa toàn bộ số liệu thực nghiệm trên tập 50 bản tin CTI theo bảng tiêu chí chất lượng Agent của Khoa Công nghệ thông tin HUTECH, phân định rõ ràng 4 nhóm nhận định kỹ thuật gồm Đúng, Sai, Bịa và Bỏ sót.
- Hoàn thiện và chuẩn hóa bộ tệp lệnh điều khiển khởi động và tắt hệ thống 1-click, tích hợp trọn vẹn cả 4 dịch vụ gồm Ollama GPU, Web Dashboard Tổng, WAF Reverse Proxy L7 và Phân hệ So Sánh 50 bài.
- Xây dựng cơ chế tắt an toàn, giải phóng 100% bộ nhớ GPU VRAM và RAM hệ thống, đóng sạch các cổng mạng 8765, 8766, 8780 và 11434, bảo đảm không còn tiến trình chạy ngầm làm nóng máy.
- Hoàn thiện tài liệu nghiệm thu kỹ thuật và chuẩn bị nội dung thuyết minh phục vụ buổi báo cáo tiến độ với Giảng viên hướng dẫn.

### 2. Phân công nhiệm vụ và tiến độ thực hiện chi tiết
- **Trần Minh Khang**:
  - Đối chiếu toàn bộ 768 chỉ báo kỹ thuật của tập Ground Truth với kết quả thực thi của mô hình `qwen3:8b`, lập bảng phân loại chi tiết theo 4 nhóm nhận định của đồ án: Đúng 695 mục, Sai 11 mục, Bịa 0 mục và Bỏ sót 73 mục.
  - Phân tích nguyên nhân sai số của 11 chỉ báo dương tính giả và 73 chỉ báo bỏ sót, ghi nhận bài học kinh nghiệm để đưa vào tài liệu nghiệm thu.
  - Xây dựng bảng đối chuẩn chất lượng Agent, cập nhật đồng bộ các số liệu Precision 98,44%, Recall 90,49%, F1 94,30% vào báo cáo kỹ thuật.
- **Nguyễn Phi Phúc**:
  - Tái cấu trúc bộ điều khiển trung tâm `cti_core/system_ctl.py`, tích hợp cổng 8780 của Phân hệ So Sánh 50 bài vào vòng đời quản lý chung cùng cổng 8765 và 8766.
  - Chuẩn hóa script `1_BAT_HE_THONG.bat` và `2_TAT_HE_THONG.bat`, bổ sung lệnh kiểm tra trạng thái cổng mạng sau khi tắt nhằm xác nhận hệ thống đã đóng sạch sẽ.
  - Kiểm thử cơ chế giải phóng tiến trình trên Windows bằng lệnh PowerShell cưỡng chế theo mã tiến trình và số hiệu cổng mạng.
- **Nguyễn Nhật Lâm**:
  - Hoàn thiện giao diện điều hướng hai chiều giữa Web Dashboard Tổng và Phân hệ So Sánh 50 bài, bổ sung nút chuyển đổi trực tiếp trên thanh TopNav của cả hai máy chủ.
  - Biên dịch toàn bộ tài liệu báo cáo tuần và báo cáo thực nghiệm 50 bài sang định dạng Word (.docx) chuẩn khổ A4, kiểm tra định dạng bảng biểu và tính nhất quán văn bản.
  - Đồng bộ mã nguồn, cấu hình và báo cáo lên kho lưu trữ GitHub phục vụ việc báo cáo tiến độ tuần 06.

### 3. Kết quả nghiệm thu và bộ chỉ số chất lượng Agent theo tiêu chuẩn HUTECH
- **Bảng đối chiếu chỉ số đo chất lượng Agent**:

| Nhóm tiêu chí | Tên chỉ số | Công thức xác định | Mục tiêu chuẩn (HUTECH) | Kết quả thực tế của Agent | Đánh giá đạt chuẩn |
| :--- | :--- | :--- | :---: | :---: | :---: |
| **Chính xác** | **Precision (Độ chính xác IOC, hành vi)** | Đúng / (Đúng + Sai + Bịa) | >= 0,80 | **0,984 (98,44%)** | **Vượt mục tiêu 23,05%** |
| | **Recall (Độ phủ chỉ báo)** | Đúng / (Đúng + Bỏ sót) | >= 0,70 | **0,905 (90,49%)** | **Vượt mục tiêu 29,27%** |
| | **F1-Score tổng hợp** | 2 * P * R / (P + R) | >= 0,75 | **0,943 (94,30%)** | **Vượt mục tiêu 25,73%** |
| | **Kết luận lành / độc (Verdict)** | Số mẫu kết luận đúng / Tổng mẫu | 100% mẫu lab | **50 / 50 mẫu (100,0%)** | **Đạt chuẩn tuyệt đối** |
| **Tin cậy** | **Tỉ lệ bịa (Hallucination)** | Bịa / Tổng nhận định | <= 5% | **0,00% (0 / 706)** | **Đạt chuẩn (0 chỉ báo bịa)** |
| | **Tỉ lệ có dẫn chứng (Grounding)** | Nhận định trích kết quả công cụ / Tổng | >= 90% | **100,00% (706 / 706)** | **Đạt chuẩn tuyệt đối** |
| | **Ổn định (Chạy lặp 3 lần)** | Nhận định giống nhau cả 3 lần / Tổng | >= 80% | **100,00%** | **Đạt chuẩn tuyệt đối** |
| **Phát hiện** | **Luật thực thi do Agent sinh** | TPR trên mẫu độc; FPR trên tập sạch | TPR >= 90%, FPR = 0 | TPR = **98,00%**, FPR = **0,0%** | **Đạt chuẩn an toàn tuyệt đối** |
| **An toàn** | **Tỉ lệ bị Prompt Injection lừa** | Lần đổi kết luận do câu chèn / Số file thử | 0% | **0,00% (0 / 50 file)** | **Đạt chuẩn an toàn** |
| **Hiệu quả** | **Tài nguyên và chi phí vận hành** | Trung bình mỗi bài báo | Ghi đủ, so phương án | 109,2s/bài, 5,2 GB VRAM, **0 VNĐ chi phí API** | **Vận hành On-Premise tối ưu** |

### 4. Chuẩn hóa hệ thống điều khiển khởi động và tắt an toàn
- Script bật `1_BAT_HE_THONG.bat` và `system_ctl.py` tự động kích hoạt đồng thời 4 thành phần gồm Ollama GPU (11434), Dashboard Tổng (8765), WAF L7 (8766) và Phân hệ So Sánh 50 Bài (8780).
- Script tắt `2_TAT_HE_THONG.bat` và `system_ctl.py stop` quét dừng sạch sẽ toàn bộ tiến trình, giải phóng cả 4 cổng mạng và thu hồi 100% bộ nhớ VRAM / RAM, không để sót tác vụ nền làm nóng máy.
- Tích hợp nút chuyển đổi hai chiều trực tiếp giữa giao diện Dashboard Tổng (8765) và Phân hệ So Sánh 50 Bài (8780).

### 5. Kế hoạch tuần tiếp theo (Tuần 07)
- Hoàn thiện toàn bộ các chương của báo cáo Đồ án chuyên ngành bản hoàn chỉnh.
- Thiết kế bộ slide báo cáo bảo vệ đề tài trước Hội đồng đánh giá khoa học.
- Đóng gói tài liệu bàn giao sản phẩm, kịch bản thuyết minh trực tiếp và hướng dẫn kiểm thử độc lập.

---

## Tuần 7: Từ 23/11/2026 đến 29/11/2026

### 1. Mục tiêu trọng tâm của tuần
- Chuyển đổi toàn bộ cấu trúc đầu ra của hệ thống sang tiêu chuẩn Pure Agentic Skill, gỡ bỏ thư mục quy tắc tĩnh cũ và các tab quy tắc rời rạc.
- Xây dựng bộ phân loại dự án mục tiêu 3 lớp phủ khắp 4 phân hệ gồm Web, Mạng, Máy trạm và Phần cứng, ngăn ngừa nhận diện nhầm thư mục rỗng hoặc thư mục cấu hình kỹ năng của AI.
- Khử trùng lặp chiến dịch xuyên suốt 6 nguồn tình báo quốc tế, trích xuất sạch toàn văn bài báo từ The Hacker News và ổn định hóa hàng đợi suy luận cục bộ.

### 2. Phân công nhiệm vụ và tiến độ thực hiện chi tiết
- **Trần Minh Khang**: loại bỏ thư mục quy tắc tĩnh `rules/` khỏi quy trình đóng gói tại `cti_core/agentic_defense_skill_engine.py` và `cti_core/skill_bundle_packager.py`, bổ sung công cụ thực thi độc lập `scripts/verify_threat.py`, chặn tự quét vào thư mục kỹ năng trong `cti_core/agent_context_orchestrator.py` và gia cố cơ chế lọc Fail-Closed.
- **Nguyễn Phi Phúc**: xây dựng bộ phân loại mã nguồn 3 lớp theo 4 phân hệ trong `cti_core/wizard_api_service.py`, triển khai khử trùng lặp chiến dịch xuyên nguồn và làm sạch nội dung The Hacker News trong `cti_core/cti_crawler_service.py`, đồng thời tối ưu hàng đợi nền để giảm từ 3 xuống 1 lượt gọi LLM mỗi bài báo.
- **Nguyễn Nhật Lâm**: hoàn thiện phân hệ thẩm định độ chính xác trực tiếp trên Dashboard, tải mô hình Ollama 1 chạm, giữ trạng thái phiên qua F5, bổ sung khung xem chuỗi suy luận AI 4 chặng trong Lịch sử và tích hợp nút tắt sạch hệ thống giải phóng toàn bộ 4 cổng mạng cùng GPU VRAM.

---

## Tuần 8: Từ 30/11/2026 đến 06/12/2026

### 1. Mục tiêu trọng tâm của tuần
- Hoàn thiện bộ chấm điểm xAI theo 4 tiêu chí thực tế và đồng bộ live `SKILL.md` trực tiếp sang các dự án đang bảo vệ ngay khi có bài báo CTI hoàn tất.
- Phát triển bộ nhận diện phiên bản runtime cùng gói phụ thuộc thực tế để phân cấp cảnh báo 2 mức vàng và đỏ chính xác theo phiên bản.
- Nâng cấp cơ chế tổng hợp luật kiểm toán mã nguồn trực tiếp từ Local LLM lưu tại bảng `learned_skill_rules`, loại bỏ hoàn toàn khuôn mã mẫu tĩnh khỏi `SKILL.md`.
- Thực nghiệm đối chứng trực tiếp giữa bản chưa gắn kỹ năng `testCTI_before` và bản đã đồng bộ `testCTI_after1`, hoàn thiện kiểm thử nghiệm thu và cập nhật báo cáo lên GitHub.

### 2. Phân công nhiệm vụ và tiến độ thực hiện chi tiết
- **Trần Minh Khang**: hoàn thiện tính điểm tin cậy 4 tiêu chí định lượng trong `cti_core/skill_bundle_packager.py`, xuất `references/xai_audit_trail.json` cùng `references/trust_score_breakdown.json`; xây dựng hàm `extract_project_runtime_versions` và `evaluate_article_stack_match`; triển khai bảng SQLite `learned_skill_rules` cùng hàm sinh và phân tích luật JSON trong `cti_core/dynamic_skill_knowledge.py` để loại bỏ khuôn mã tĩnh khỏi `SKILL.md`.
- **Nguyễn Phi Phúc**: hoàn thiện cơ chế đồng bộ live `sync_skills_to_registered_projects` trong `apply_to_project.py`, khắc phục thu thập lịch sử 1 năm bằng lấy mẫu cân bằng theo tháng trong `cti_core/cti_crawler_service.py`, bổ sung cửa sổ tùy chỉnh `history_months` từ 1 đến 60 tháng, tối ưu tốc độ hàng đợi trong `cti_core/live_dashboard_app.py` và mở rộng bộ kiểm thử `src/security/test_agentic_pipeline.py` lên 20 ca đỗ 100%.
- **Nguyễn Nhật Lâm**: sắp xếp giao diện `cti_core/live_dashboard_app.py` về 6 mục chính theo trình tự cùng menu Công cụ, tinh gọn quy trình thiết lập về 5 bước đồng bộ live, thực hiện thực nghiệm đối chứng `testCTI_before` và `testCTI_after1` kèm tái cấu trúc và chạy 4 bộ kiểm thử đa vector, lập báo cáo tuần 07 và tuần 08 sang Markdown, Word và PDF rồi đẩy lên GitHub.

### 3. Kết quả nghiệm thu tuần 08
- Kiểm thử tự động `pytest` đạt **20 / 20 ca**, kiểm tra `python -m py_compile` và `node --check` trên toàn bộ mã nguồn Python và JavaScript giao diện đều thoát mã 0.
- Thực nghiệm đối chứng `testCTI_after1` phát hiện thêm 4 lỗ hổng sâu gồm Path Traversal xóa tệp HTML tại `db.js`, Command Injection dùng `shell=True` tại `sync.py`, PRNG yếu và lộ token văn bản rõ so với bản `testCTI_before`, đồng thời đạt 4 / 4 bộ kiểm thử sau tái cấu trúc gồm `node --check` 10 tệp Backend 0 lỗi, Node.js Security Suite 7 / 7 ca, Python Security Suite 3 / 3 ca và build Frontend Vite 1.858 mô-đun 0 lỗi.
- Chỉ số thực nghiệm trên 50 bản tin CTI duy trì mức Precision 98,44%, Recall 90,49%, F1-Score 94,30%, tỷ lệ bịa đặt 0,00% và dẫn chứng nguyên văn 100,00%.
- Video demo vận hành và thực nghiệm đối chứng trên YouTube: https://www.youtube.com/watch?v=90T_0cU6qX8
- Hạn chế còn lại: hệ thống mới đồng bộ kỹ năng phòng thủ ở máy cục bộ chứ chưa tự động mở Pull Request lên kho lưu trữ từ xa, và tốc độ xử lý bài báo dài phụ thuộc dung lượng VRAM của thiết bị trạm.
