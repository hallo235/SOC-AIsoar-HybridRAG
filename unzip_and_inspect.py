import zipfile
import json
import os

# Tự động lấy đường dẫn tuyệt đối của thư mục chứa file script này
# (Kết quả sẽ là: D:\quang_nguyen_ptit\PythonProject)
BASE_DIR = os.path.dirname(os.path.abspath(__file__))

# Dựng đường dẫn tuyệt đối chính xác 100% đi qua 'datasets' và 'atomic'
ZIP_PATH = os.path.join(
    BASE_DIR,
    "data",
    "Security-Datasets",
    "datasets",            # <-- Thêm thư mục datasets
    "atomic",              # <-- Thêm thư mục atomic
    "windows",
    "credential_access",
    "host",
    "cmd_lsass_memory_dumpert_syscalls.zip"
)

# Thư mục đầu ra để giải nén log
EXTRACT_DIR = os.path.join(BASE_DIR, "data", "extracted_logs")


def main():
    print(f"[*] Thư mục gốc dự án: {BASE_DIR}")
    print(f"[*] Đường dẫn tìm kiếm file zip:\n    {ZIP_PATH}\n")

    # Kiểm tra sự tồn tại của file zip bằng đường dẫn tuyệt đối
    if not os.path.exists(ZIP_PATH):
        print(f"[LỖI] Vẫn không tìm thấy file zip tại vị trí trên!")
        print("-> Vui lòng kiểm tra xem tên thư mục 'Security-Datasets' có viết hoa đúng từng chữ cái không nhé.")
        return

    # Tạo thư mục giải nén nếu chưa tồn tại
    os.makedirs(EXTRACT_DIR, exist_ok=True)

    # Tiến hành giải nén
    print("[1/2] Đang giải nén file log...")
    with zipfile.ZipFile(ZIP_PATH, 'r') as zip_ref:
        zip_ref.extractall(EXTRACT_DIR)

    # Tìm file JSON vừa được giải nén
    extracted_files = os.listdir(EXTRACT_DIR)
    json_files = [f for f in extracted_files if f.endswith('.json')]

    if not json_files:
        print("[LỖI] Giải nén thành công nhưng không tìm thấy file log .json nào bên trong!")
        return

    json_path = os.path.join(EXTRACT_DIR, json_files[0])
    print(f"-> Đã giải nén thành công file: {json_files[0]}")

    # [2/2] Đọc thử 2 dòng log đầu tiên để phân tích cấu trúc Schema
    print("\n[2/2] Đọc thử 2 dòng log đầu tiên để phân tích cấu trúc:")
    print("--------------------------------------------------------------------------------")
    with open(json_path, 'r', encoding='utf-8') as f:
        for i in range(2):
            line = f.readline()
            if not line:
                break
            log_data = json.loads(line.strip())
            # Chỉ in ra 1000 ký tự đầu của JSON được định dạng đẹp để dễ nhìn các trường (keys)
            pretty_json = json.dumps(log_data, indent=2, ensure_ascii=False)
            print(f"\n[DÒNG LOG {i + 1}]:\n{pretty_json[:1200]}\n...[Đã ẩn bớt dữ liệu phía sau]...")
            print("-" * 80)


if __name__ == "__main__":
    main()