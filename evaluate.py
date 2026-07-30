# evaluate.py
import os
import time
from dotenv import load_dotenv
from langchain_google_genai import ChatGoogleGenerativeAI
from langchain_core.prompts import ChatPromptTemplate
from langchain_core.output_parsers import StrOutputParser

# Import trực tiếp hàm xử lý từ 2 file pipeline của bạn
from base_rag import query_base_rag
from graph_rag import hybrid_graph_rag_chatbot

load_dotenv()

# Khởi tạo LLM làm Giám khảo (Sử dụng nhiệt độ bằng 0 để đảm bảo tính khách quan và nhất quán)
judge_llm = ChatGoogleGenerativeAI(model="gemini-3.5-flash", temperature=0.0)

# Bộ câu hỏi Benchmark kiểm tra năng lực của hệ thống
BENCHMARK_QUESTIONS = [
    "WFP Event ID 5156 có ý nghĩa bảo mật như thế nào?",
    "Tiến trình nào đang kết nối mạng (Network Connection) trên máy WORKSTATION5?",
    "Tiến trình windowsazureguestagent.exe đã thực hiện kết nối tới địa chỉ IP nào?",
    "Có hành vi kết nối mạng nào đáng ngờ xảy ra trên hệ thống WORKSTATION5 không?"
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

    report_content = "# BÁO CÁO ĐÁNH GIÁ & ĐỐI CHỨNG CHẤT LƯỢNG RAG VS HYBRID GRAPH RAG\n"
    report_content += f"Thời gian thực hiện: {time.strftime('%Y-%m-%d %H:%M:%S')}\n"
    report_content += "Mô hình chấm điểm khách quan: Gemini 3.5 Flash (Temperature: 0.0)\n\n"

    judge_prompt = ChatPromptTemplate.from_template(JUDGE_PROMPT_TEMPLATE)
    judge_chain = judge_prompt | judge_llm | StrOutputParser()

    for idx, question in enumerate(BENCHMARK_QUESTIONS):
        print(f"[{idx + 1}/{len(BENCHMARK_QUESTIONS)}] Đang xử lý câu hỏi: '{question}'...")

        # 1. Gọi Base RAG
        print("   -> Đang chạy RAG truyền thống...")
        base_ans = query_base_rag(question)

        # 2. Gọi Graph RAG
        print("   -> Đang chạy Hybrid Graph RAG...")
        graph_ans = hybrid_graph_rag_chatbot(question)

        # 3. Chấm điểm
        print("   -> Trọng tài AI đang tiến hành chấm điểm...")
        evaluation = judge_chain.invoke({
            "question": question,
            "base_answer": base_ans,
            "graph_answer": graph_ans
        })

        report_content += f"## Đánh giá Kịch bản số {idx + 1}\n"
        report_content += evaluation + "\n\n"
        print("   -> Đã hoàn thành đánh giá kịch bản này.\n")
        time.sleep(2)  # Tránh bị Rate Limit API

    # Ghi file Markdown báo cáo đầu ra
    report_file_path = "evaluation_report.md"
    with open(report_file_path, "w", encoding="utf-8") as f:
        f.write(report_content)

    print("=====================================================================")
    print(f"[ THÀNH CÔNG ] Quá trình đánh giá hoàn tất trong {round(time.time() - st_time, 2)} giây!")
    print(f"-> File báo cáo chi tiết đã được xuất ra tại: '{report_file_path}'")
    print("=====================================================================")


if __name__ == "__main__":
    main()