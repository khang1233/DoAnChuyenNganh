KHOA CÔNG NGHỆ THÔNG TIN - BỘ MÔN AN TOÀN THÔNG TIN
MÔN HỌC: ĐỒ ÁN CHUYÊN NGÀNH
# BÁO CÁO TIẾN ĐỘ HÀNG TUẦN - TUẦN 08
**Giai đoạn:** HOÀN THIỆN TỔNG HỢP LUẬT PHÒNG THỦ TỪ LOCAL LLM, ĐỒNG BỘ KỸ NĂNG SỐNG VÀ THỰC NGHIỆM ĐỐI CHỨNG TRƯỚC SAU

| Mục thông tin | Nội dung |
| :--- | :--- |
| **Tên đề tài:** | TỰ ĐỘNG HÓA QUY TRÌNH CTI VÀ SINH QUY TẮC PHÒNG THỦ ỨNG DỤNG AI AGENT. |
| **Giảng viên hướng dẫn:** | Th.S Đinh Phương Nam |
| **Nhóm sinh viên thực hiện:** | 1. Nguyễn Phi Phúc - MSSV: 2387701131 ; 2. Trần Minh Khang - MSSV: 2387700027 ; 3. Nguyễn Nhật Lâm - MSSV: 2387700036 |
| **Thời gian thực hiện:** | Từ 30/11/2026 đến 06/12/2026 - Tuần thứ 8 trên 10 tuần |
| **Trạng thái tiến độ:** | ĐÃ HOÀN THÀNH - TUẦN BÁO CÁO HIỆN TẠI |
| **Nhóm:** | 15 |

## I. MỤC TIÊU TRỌNG TÂM CỦA TUẦN
- Hoàn thiện chấm điểm tin cậy xAI định lượng 4 tiêu chí thực tế và nhận diện phiên bản runtime cùng gói phụ thuộc của dự án đích để phân cấp cảnh báo 2 mức vàng và đỏ.
- Xây dựng cơ chế Local LLM tự tổng hợp luật kiểm toán mã nguồn và mẫu vá riêng cho từng bài báo CTI lưu tại bảng `learned_skill_rules`, gỡ bỏ toàn bộ khuôn mã mẫu tĩnh khỏi `SKILL.md` và đồng bộ live vào dự án ở quy trình 5 bước.
- Thực nghiệm đối chứng trực tiếp trước và sau khi tích hợp bộ kỹ năng tác tử, hoàn thiện kiểm thử nghiệm thu 100% và quay video demo báo cáo trên GitHub.

## II. NỘI DUNG THỰC HIỆN VÀ PHÂN CÔNG CHI TIẾT
- **Nguyễn Phi Phúc**: Triển khai đồng bộ live `sync_skills_to_registered_projects` trong `apply_to_project.py` xuống toàn bộ dự án đang bảo vệ; khắc phục thu thập lịch sử 1 năm bằng lấy mẫu cân bằng theo tháng trong `cti_crawler_service.py` và bổ sung cửa sổ tùy chỉnh từ 1 đến 60 tháng; tối ưu hàng đợi phân tích trong `live_dashboard_app.py` và mở rộng `src/security/test_agentic_pipeline.py` lên 20 ca đạt 100%.
- **Trần Minh Khang**: Hoàn thiện chấm điểm tin cậy xAI 4 tiêu chí xuất `references/xai_audit_trail.json` cùng `references/trust_score_breakdown.json` trong `skill_bundle_packager.py`; phát triển bộ đọc phiên bản thực tế `extract_project_runtime_versions` và đối chiếu 2 cấp vàng đỏ `evaluate_article_stack_match` trong `wizard_api_service.py`; xây dựng bảng SQLite `learned_skill_rules` cùng hàm sinh và phân tích luật JSON trong `dynamic_skill_knowledge.py` giúp Local Ollama tự viết luật riêng cho từng bài báo, gỡ bỏ khuôn mã tĩnh `ping` hay `SELECT * FROM users` khỏi `SKILL.md`.
- **Nguyễn Nhật Lâm**: Tái cấu trúc giao diện Dashboard `live_dashboard_app.py` gọn về 6 mục chính theo trình tự vận hành cùng menu Công cụ, gỡ bỏ Bước 6 dư thừa về luồng 5 bước đồng bộ live, bổ sung nút quét lại dự án và menu Bảo trì CSDL; thực hiện thực nghiệm đối chứng trực tiếp giữa bản `testCTI_before` và `testCTI_after1`, ghi hình video demo thuyết minh và đồng bộ báo cáo lên GitHub.

## III. KẾT QUẢ ĐẠT ĐƯỢC VÀ SẢN PHẨM BÀN GIAO
- Toàn bộ 20 ca kiểm thử `pytest`, kiểm tra biên dịch Python `py_compile` và kiểm tra cú pháp JavaScript `node --check` đều đạt 100% không lỗi; duy trì bộ chỉ số đối chuẩn 50 bản tin CTI với Precision 98,44%, Recall 90,49%, F1-Score 94,30%, tỉ lệ bịa đặt 0,00% và dẫn chứng nguyên văn xAI 100,00%.
- Thực nghiệm đối chứng trực tiếp trên dự án mục tiêu cho thấy bản có `SKILL.md` sống `testCTI_after1` phát hiện thêm 4 lỗ hổng sâu mà bản `testCTI_before` bỏ sót gồm Path Traversal xóa tệp HTML tại `db.js`, Command Injection dùng `shell=True` tại `sync.py`, PRNG yếu `Math.random` tại `customSmtpServer.js` và rò rỉ token tại `botdiscord/tokens.txt`; đối chiếu trực tiếp nhóm CVE năm 2026 kèm điểm xAI Trust Score 94,5/100; sau tái cấu trúc vượt qua 4 trên 4 bộ kiểm thử tự động gồm 10 tệp Backend ESM 0 lỗi, 7 trên 7 ca bảo mật HTTP thực tế Node.js, 3 trên 3 ca Python và build Frontend Vite 1.858 mô-đun 0 lỗi.
- Bàn giao mã nguồn và báo cáo tuần tại https://github.com/khang1233/DoAnChuyenNganh cùng video demo vận hành và đối chứng thực tế trên YouTube tại https://www.youtube.com/watch?v=90T_0cU6qX8.

## IV. KHÓ KHĂN PHÁT SINH VÀ HƯỚNG GIẢI QUYẾT
- Khuôn mẫu `SKILL.md` ban đầu còn chèn đoạn mã sách giáo khoa cố định cho nhiều ngôn ngữ không dùng tới; nhóm đã chuyển sang bảng `learned_skill_rules` yêu cầu Local LLM xuất JSON luật kiểm toán cùng mẫu vá riêng cho từng bài báo và chỉ giữ bảng trỏ `examples/` theo đúng ngôn ngữ dự án.
- Quá trình quét lại theo mốc thời gian từng gặp hiện tượng trộn bài cũ từ bộ thăm dò nền và trễ khi chuyển bài tiếp theo; nhóm đã bổ sung bộ lọc `scope_id` cùng `min_date` cho `/api/articles`, ghim bài đang xử lý lên đầu danh sách và tách bước biên dịch bộ phòng thủ sang luồng nền bất đồng bộ.
- Card đồ họa 8GB VRAM có thể chậm khi gặp văn bản rất dài; nhóm cấu hình cửa sổ ngữ cảnh `num_ctx=4096` với `num_predict=768` để mô hình sinh JSON đầy đủ và ổn định.

## V. KẾ HOẠCH THỰC HIỆN TRONG TUẦN TIẾP THEO
- Hoàn thiện quyển báo cáo tổng hợp Đồ án chuyên ngành bản chính thức, bổ sung hình ảnh giao diện, biểu đồ định lượng và bảng đối chứng thực nghiệm.
- Thiết kế bộ slide bảo vệ trước hội đồng, chuẩn bị kịch bản hỏi đáp kỹ thuật về cơ chế sinh kỹ năng sống, kiểm toán xAI và lọc Fail-Closed.
- Mở rộng kiểm thử thực nghiệm trên thêm nhiều dự án mẫu đa ngôn ngữ để củng cố số liệu nghiệm thu cuối kỳ.
