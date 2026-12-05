KHOA CÔNG NGHỆ THÔNG TIN - BỘ MÔN AN TOÀN THÔNG TIN
MÔN HỌC: ĐỒ ÁN CHUYÊN NGÀNH
# BÁO CÁO TIẾN ĐỘ HÀNG TUẦN - TUẦN 08
**Giai đoạn:** TỔNG HỢP LUẬT PHÒNG THỦ TỪ MÔ HÌNH CỤC BỘ, ĐỒNG BỘ KỸ NĂNG SỐNG VÀ THỰC NGHIỆM ĐỐI CHỨNG

| Mục thông tin | Nội dung |
| :--- | :--- |
| **Tên đề tài:** | TỰ ĐỘNG HÓA QUY TRÌNH CTI VÀ SINH QUY TẮC PHÒNG THỦ ỨNG DỤNG AI AGENT. |
| **Giảng viên hướng dẫn:** | Th.S Đinh Phương Nam |
| **Nhóm sinh viên thực hiện:** | 1. Nguyễn Phi Phúc - MSSV: 2387701131 ; 2. Trần Minh Khang - MSSV: 2387700027 ; 3. Nguyễn Nhật Lâm - MSSV: 2387700036 |
| **Thời gian thực hiện:** | Từ 30/11/2026 đến 06/12/2026 - Tuần thứ 8 trên 10 tuần |
| **Trạng thái tiến độ:** | ĐÃ HOÀN THÀNH - TUẦN BÁO CÁO HIỆN TẠI |
| **Nhóm:** | 15 |

## I. MỤC TIÊU TRỌNG TÂM CỦA TUẦN
- Chấm điểm tin cậy giải trình theo 4 tiêu chí thực tế và nhận diện chính xác phiên bản công nghệ của dự án mục tiêu nhằm phân cấp cảnh báo 2 mức vàng và đỏ.
- Xây dựng cơ chế để mô hình AI cục bộ tự tổng hợp luật kiểm toán mã nguồn cùng hướng dẫn vá lỗi riêng cho từng bài báo, gỡ bỏ khuôn mẫu tĩnh và đồng bộ trực tiếp vào dự án theo quy trình 5 bước.
- Thực nghiệm đối chứng trước và sau khi áp dụng bộ kỹ năng tác tử, hoàn thiện kiểm thử tự động và quay video demo báo cáo.

## II. NỘI DUNG THỰC HIỆN VÀ PHÂN CÔNG CHI TIẾT
- **Nguyễn Phi Phúc**: Xây dựng cơ chế đồng bộ trực tiếp bộ kỹ năng phòng thủ sang toàn bộ dự án đang bảo vệ ngay sau mỗi bài học. Khắc phục việc thu thập dữ liệu lịch sử 1 năm bằng lấy mẫu cân bằng theo từng tháng, bổ sung tùy chọn quét từ 1 đến 60 tháng, tối ưu tốc độ hàng đợi phân tích và mở rộng bộ kiểm thử tự động lên 20 ca đạt 100%.
- **Trần Minh Khang**: Hoàn thiện cơ chế tính điểm tin cậy thực tế theo 4 tiêu chí kèm tệp kiểm toán giải trình cho từng bộ kỹ năng. Xây dựng bộ đọc phiên bản môi trường cùng thư viện phụ thuộc thực tế để cảnh báo đúng phiên bản bị ảnh hưởng, đồng thời phát triển bảng lưu trữ luật kỹ năng giúp mô hình cục bộ tự viết quy tắc kiểm toán riêng cho từng bài báo thay cho khuôn mẫu mã nguồn tĩnh.
- **Nguyễn Nhật Lâm**: Sắp xếp lại giao diện bảng điều khiển gọn về 6 mục chính theo đúng trình tự sử dụng, rút gọn quy trình thiết lập về 5 bước đồng bộ trực tiếp và bổ sung cụm quản trị cơ sở dữ liệu. Thực hiện thực nghiệm đối chứng trên dự án mẫu trước và sau khi tích hợp bộ kỹ năng, quay video thuyết minh demo và đồng bộ tài liệu lên GitHub.

## III. KẾT QUẢ ĐẠT ĐƯỢC VÀ SẢN PHẨM BÀN GIAO
- Toàn bộ 20 ca kiểm thử tự động và quy trình kiểm tra cú pháp mã nguồn Python cùng JavaScript đều đạt 100% không lỗi; chỉ số thực nghiệm trên 50 bản tin CTI duy trì độ chính xác 98,44%, độ phủ 90,49%, F1-Score 94,30% và 0% thông tin bịa đặt.
- Thực nghiệm đối chứng cho thấy dự án có đồng bộ bộ kỹ năng tác tử phát hiện thêm 4 lỗ hổng sâu gồm leo thư mục xóa tệp HTML, chèn lệnh hệ điều hành, bộ sinh số ngẫu nhiên yếu và rò rỉ khóa xác thực dạng văn bản rõ; đối chiếu trực tiếp được các nhóm CVE năm 2026 với điểm tin cậy 94,5 trên 100; sau khi tái cấu trúc vượt qua toàn bộ 4 bộ kiểm thử tự động mà không làm gián đoạn luồng người dùng thật.
- Bàn giao mã nguồn hoàn chỉnh tại https://github.com/khang1233/DoAnChuyenNganh và video thuyết minh demo trên YouTube tại https://www.youtube.com/watch?v=90T_0cU6qX8.

## IV. KHÓ KHĂN PHÁT SINH VÀ HƯỚNG GIẢI QUYẾT
- Bộ kỹ năng ban đầu còn chứa các đoạn mã minh họa cố định không khớp với công nghệ dự án; nhóm đã chuyển sang yêu cầu mô hình cục bộ sinh cấu trúc luật riêng theo từng bài báo và chỉ giữ tệp đối chiếu đúng với ngôn ngữ của dự án.
- Hàng đợi quét lại từng gặp tình trạng trộn bài cũ và độ trễ khi chuyển sang bài kế tiếp; nhóm đã bổ sung bộ lọc theo phân hệ cùng mốc thời gian, ghim bài đang xử lý lên đầu danh sách và tách bước biên dịch chạy nền.

## V. KẾ HOẠCH THỰC HIỆN TRONG TUẦN TIẾP THEO
- Hoàn thiện quyển báo cáo tổng hợp Đồ án chuyên ngành bản chính thức, bổ sung hình ảnh giao diện và bảng số liệu đối chứng thực nghiệm.
- Chuẩn bị slide thuyết trình bảo vệ trước hội đồng và mở rộng kiểm thử trên thêm nhiều dự án mẫu đa ngôn ngữ.
