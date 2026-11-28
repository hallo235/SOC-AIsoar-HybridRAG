# scripts/evaluate.py
import sys
from pathlib import Path
_ROOT = Path(__file__).resolve().parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))
import os
import time
from dotenv import load_dotenv
from langchain_google_genai import ChatGoogleGenerativeAI
from langchain_core.prompts import ChatPromptTemplate
from langchain_core.output_parsers import StrOutputParser

# Import trực tiếp hàm xử lý từ 2 file pipeline
from base_rag import query_base_rag
from graph_rag import hybrid_graph_rag_chatbot

load_dotenv()

# Khởi tạo LLM làm Giám khảo
from soar.gemini_models import Workload, resolve as _resolve_model  # noqa: E402
judge_llm = ChatGoogleGenerativeAI(model=_resolve_model(Workload.INVESTIGATION), temperature=0.0)

BENCHMARK_QUESTIONS = [
    # 1. Truy vấn đa bước (Multi-hop)
    "Hãy liệt kê chính xác toàn bộ địa chỉ IP đích (Destination IP) và cổng mạng (Port) mà tiến trình 'powershell.exe' đang chạy trên máy tính 'WORKSTATION5' đã kết nối tới.",
    
    # 2. Tương quan chuỗi và lọc theo điều kiện phức tạp (Anomaly Detection)
    "Có tiến trình (Process) nào đang thực hiện hành vi mở cổng lắng nghe (PortBind) trên các cổng nguy hiểm (như 4444, 8080, 1337) không? Liệt kê rõ tên tiến trình, PID và máy (Host) đang chạy nó.",
    
    # 3. Phân tích chuỗi hành vi bất thường qua nhiều Node
    "Dựa trên các sự kiện kết nối mạng (NetworkConnection), tiến trình nào có đường dẫn (path) thực thi nằm trong thư mục tạm (temp, appdata) đang cố gắng kết nối ra ngoài? Trả về tên tiến trình và IP đích.",
    
    # 4. Bắt buộc liên kết chéo giữa nhiều loại thực thể (Cross-Entity Linkage)
    "Hãy tìm tất cả các tiến trình đã sinh ra sự kiện mã 5156 (NetworkConnection) hướng tới các địa chỉ IP bên ngoài trên các cổng phi tiêu chuẩn. Các tiến trình này thuộc về Host nào?",
    
    # 5. Truy xuất danh sách độc nhất (Distinct/Aggregation)
    "Liệt kê danh sách tất cả các địa chỉ IP đích (Destination IP) độc nhất mà hệ thống đã ghi nhận kết nối tới, và cho biết tiến trình nào đã thực hiện từng kết nối đó."
]

JUDGE_PROMPT_TEMPLATE = """Bạn là một Trọng tài AI khách quan chấm điểm hiệu năng hệ thống Chatbot Hỏi-Đáp An toàn thông tin.
Nhiệm vụ của bạn là đánh giá và so sánh hai câu trả lời dưới đây dựa trên Câu hỏi của người dùng và chấm điểm trên thang điểm 10 cho mỗi bên.

Câu hỏi của người dùng: {question}

---
CÂU TRẢ LỜI CỦA CHẾ ĐỘ RAG TRUYỀN THỐNG (Chỉ dùng tài liệu lý thuyết):
{base_answer}

---
CÂU TRẢ LỜI CỦA CHẾ ĐỘ HYBRID GRAPH RAG (Dùng tài liệu lý thuyết + Log thực tế trên Neo4j):
{graph_answer}

---
Hãy đánh giá chi tiết theo 3 tiêu chí sau:
1. Tính chính xác thực tế (Accuracy): Có trả ra đúng số liệu log thực tế dưới máy nạn nhân không?
2. Tính đầy đủ (Completeness): Có cung cấp cả phân tích lý thuyết lẫn bằng chứng thực tế không?
3. Tính rõ ràng & Khuyến nghị (Clarity): Báo cáo có rõ ràng và đưa ra hướng xử lý phù hợp không?

Hãy xuất kết quả đánh giá theo cấu trúc Markdown chính xác như sau:

### Câu hỏi: [Nhập lại câu hỏi]

| Tiêu chí | Điểm RAG Truyền Thống | Điểm Hybrid Graph RAG |
| :--- | :---: | :---: |
| 1. Tính chính xác thực tế (/10) | [Điểm]/10 | [Điểm]/10 |
| 2. Tính đầy đủ (/10) | [Điểm]/10 | [Điểm]/10 |
| 3. Tính rõ ràng & Khuyến nghị (/10) | [Điểm]/10 | [Điểm]/10 |
| **ĐIỂM TRUNG BÌNH** | **[ĐTB RAG]** | **[ĐTB Graph]** |

**Nhận xét lý do chấm điểm:**
- *Đối với RAG Truyền Thống:* [Giải thích lý do ngắn gọn]
- *Đối với Hybrid Graph RAG:* [Giải thích lý do ngắn gọn]

---
"""


def main():
    print("=====================================================================")
    st_time = time.time()
    print("[*] KHỞI CHẠY TIẾN TRÌNH ĐÁNH GIÁ TỰ ĐỘNG (LLM-AS-A-JUDGE)...")
    print("=====================================================================\n")

    report_file_path = "evaluation_report.md"

    # Tạo trước tiêu đề báo cáo và khởi tạo file ngay lập tức
    initial_header = "# BÁO CÁO ĐÁNH GIÁ & ĐỐI CHỨNG CHẤT LƯỢNG RAG VS HYBRID GRAPH RAG\n"
    initial_header += f"Thời gian thực hiện: {time.strftime('%Y-%m-%d %H:%M:%S')}\n"
    initial_header += "Mô hình chấm điểm khách quan: Gemini 3.5 Flash (Temperature: 0.0)\n\n"

    with open(report_file_path, "w", encoding="utf-8") as f:
        f.write(initial_header)

    judge_prompt = ChatPromptTemplate.from_template(JUDGE_PROMPT_TEMPLATE)
    judge_chain = judge_prompt | judge_llm | StrOutputParser()

    for idx, question in enumerate(BENCHMARK_QUESTIONS):
        print(f"[{idx + 1}/{len(BENCHMARK_QUESTIONS)}] Đang xử lý câu hỏi: '{question}'...")

        # 1. Gọi Base RAG
        print("   -> Đang chạy RAG truyền thống...")
        base_ans, _ = query_base_rag(question)

        # 2. Gọi Graph RAG
        print("   -> Đang chạy Hybrid Graph RAG...")
        graph_ans = hybrid_graph_rag_chatbot(question)

        # 3. Chấm điểm qua LLM-as-a-Judge
        print("   -> Trọng tài AI đang tiến hành chấm điểm...")
        evaluation = judge_chain.invoke({
            "question": question,
            "base_answer": base_ans,
            "graph_answer": graph_ans
        })

        # Ghi nối tiếp ngay lập tức vào file báo cáo (Append mode)
        section_content = f"## Đánh giá Kịch bản số {idx + 1}\n"
        section_content += evaluation + "\n\n"

        with open(report_file_path, "a", encoding="utf-8") as f:
            f.write(section_content)

        print(f"   -> Đã lưu kết quả kịch bản {idx + 1} vào file '{report_file_path}'.\n")

        if idx < len(BENCHMARK_QUESTIONS) - 1:
            print("   -> Đang nghỉ 15 giây để làm mới hạn mức Rate Limit...")
            time.sleep(15)

    print("=====================================================================")
    print(f"[ THÀNH CÔNG ] Quá trình đánh giá hoàn tất trong {round(time.time() - st_time, 2)} giây!")
    print(f"-> Toàn bộ báo cáo đã được lưu tại: '{report_file_path}'")
    print("=====================================================================")


if __name__ == "__main__":
    main()