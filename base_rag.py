# base_rag.py
import os
from dotenv import load_dotenv
from langchain_chroma import Chroma
from langchain_google_genai import GoogleGenerativeAIEmbeddings, ChatGoogleGenerativeAI
from langchain_core.prompts import ChatPromptTemplate
from langchain_core.output_parsers import StrOutputParser

# Tải cấu hình từ file .env
load_dotenv()
GOOGLE_API_KEY = os.getenv("GOOGLE_API_KEY")
DB_DIR = "./chroma_db"

# 1. Định nghĩa mô hình chính
primary_llm = ChatGoogleGenerativeAI(model="gemini-3.5-flash", temperature=0.1)

# 2. Định nghĩa các mô hình dự phòng (sử dụng quota độc lập)
fallback_llm_1 = ChatGoogleGenerativeAI(model="gemini-2.5-flash", temperature=0.1)
fallback_llm_2 = ChatGoogleGenerativeAI(model="gemini-1.5-flash", temperature=0.1)

# 3. Gom tất cả lại thành một thực thể LLM duy nhất có khả năng tự phục hồi
llm = primary_llm.with_fallbacks([fallback_llm_1, fallback_llm_2])


def get_embeddings():
    """Khởi tạo Embedding với cơ chế dự phòng an toàn"""
    try:
        return GoogleGenerativeAIEmbeddings(model="text-embedding-004", google_api_key=GOOGLE_API_KEY)
    except Exception:
        return GoogleGenerativeAIEmbeddings(model="text-multilingual-embedding-002", google_api_key=GOOGLE_API_KEY)


def query_base_rag(question):
    """Hàm thực thi truy vấn RAG truyền thống dựa trên tài liệu lý thuyết trong ChromaDB"""
    if not os.path.exists(DB_DIR):
        return "Chưa cấu hình cơ sở dữ liệu Vector (ChromaDB)."

    try:
        embeddings = get_embeddings()
        vectorstore = Chroma(persist_directory=DB_DIR, embedding_function=embeddings)
        retriever = vectorstore.as_retriever(search_kwargs={"k": 2})

        # Lấy tài liệu liên quan
        docs = retriever.invoke(question)
        context = "\n\n".join(doc.page_content for doc in docs)

        # Prompt mẫu
        template = """Bạn là một trợ lý AI chuyên nghiệp về an toàn thông tin. 
        Hãy trả lời câu hỏi của người dùng CHỈ dựa trên phần ngữ cảnh lý thuyết được cung cấp dưới đây. 
        Nếu thông tin không có hoặc không đủ để trả lời, hãy nói thẳng là "Tôi không tìm thấy thông tin này trong tài liệu", tuyệt đối không tự bịa ra câu trả lời.

        Ngữ cảnh tài liệu:
        {context}

        Câu hỏi từ người dùng: {question}

        Trả lời chi tiết:"""

        prompt = ChatPromptTemplate.from_template(template)
        chain = prompt | llm | StrOutputParser()

        return chain.invoke({"context": context, "question": question})
    except Exception as e:
        return f"[LỖI BASE RAG]: {e}"


if __name__ == "__main__":
    print("--- CHƯƠNG TRÌNH THỬ NGHIỆM STANDALONE BASE RAG ---")
    test_q = "WFP Event ID 5156 là gì?"
    print(f"\n[+] Câu hỏi: {test_q}")
    print(f"Gemini đáp:\n{query_base_rag(test_q)}")