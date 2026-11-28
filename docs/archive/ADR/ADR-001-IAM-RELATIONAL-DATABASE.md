# ADR-001: Lựa chọn Cơ sở dữ liệu Quan hệ làm Nguồn Chân lý (Source of Truth) cho IAM

## Trạng thái: ĐÃ PHÊ DUYỆT (ACCEPTED)
**Ngày quyết định**: 2026-11-07  
**Bối cảnh**: Nền tảng SOC-AIsoar-HybridRAG cần quản lý định danh người dùng (Users), phân quyền vai trò (Roles), danh mục quyền hạn (Permissions), phiên đăng nhập (Sessions) và nhật ký kiểm toán quản trị (IAM Audit Logs). Hiện tại hệ thống sử dụng Neo4j cho đồ thị tri thức mạng và ChromaDB cho vector embeddings. Cần quyết định kho lưu trữ thích hợp cho IAM.

## Quyết định
1. **Không lưu trữ dữ liệu IAM trong Neo4j hay ChromaDB**:
   - Neo4j chỉ phục vụ đồ thị thực thể mạng (Host, Process, IP, Connection, MITRE Technique).
   - ChromaDB chỉ phục vụ tìm kiếm ngữ nghĩa embeddings.
2. **Sử dụng Cơ sở dữ liệu Quan hệ (Relational Database) làm Source of Truth**:
   - Triển khai lớp trừu tượng cơ sở dữ liệu qua **SQLAlchemy 2.x**.
   - Mặc định lưu trữ cục bộ tại `data/iam.db` (SQLite 3 kích hoạt chế độ WAL - Write-Ahead Logging và ràng buộc khóa ngoại Foreign Keys).
   - Thiết kế schema và connection string trừu tượng qua biến môi trường `IAM_DATABASE_URL`, cho phép chuyển đổi sang **PostgreSQL** độc lập khi triển khai môi trường Production/Enterprise mà không cần sửa đổi mã nguồn.
3. **Cơ chế Migration**:
   - Thiết lập schema tự động khởi tạo (DDL tự động tạo bảng có chỉ mục và khóa ngoại nếu chưa tồn tại) kết hợp seed dữ liệu quyền và vai trò mặc định.

## Hệ quả
* **Tích cực**:
  - Đảm bảo tính toàn vẹn tham chiếu (ACID, Foreign Keys, Unique Constraints trên username/email).
  - Tách biệt rành mạch giữa dữ liệu bảo mật (Graph/Vector) và dữ liệu quản trị danh tính (Relational).
  - Hoạt động ngay lập tức tại môi trường Lab/Dev không cần cài đặt thêm server ngoài, sẵn sàng chuyển đổi PostgreSQL cho Production.
* **Tiêu cực / Rủi ro**: Cần quản lý đồng bộ session và bảo vệ tệp `data/iam.db` khỏi việc bị đọc trái phép bằng quyền hệ điều hành.
