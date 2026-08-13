# soc_ui.py  –  SOC RAG UI (clean version)
import streamlit as st
from pathlib import Path

from ingest_log_chroma import ingest_json_to_chroma
from base_rag import query_base_rag
from graph_rag import query_graph_rag

# ── Page config ────────────────────────────────────────────────────────────────
st.set_page_config(page_title="SOC RAG UI", layout="wide", page_icon="🛡️")
st.title("🛡️ SOC RAG – Upload & Query")

# ── Upload & Ingest section ────────────────────────────────────────────────────
st.header("📥 Upload Log File")

uploaded = st.file_uploader(
    "Chọn file log JSON / JSONL (WFP Network log)",
    type=["json", "jsonl"],
    accept_multiple_files=False,
)

if uploaded:
    tmp_dir = Path(".streamlit_uploads")
    tmp_dir.mkdir(exist_ok=True)
    out = tmp_dir / uploaded.name

    with open(out, "wb") as f:
        f.write(uploaded.getbuffer())

    st.success(f"✅ Đã lưu tạm: `{out}`")

    source = st.text_input("Tên nguồn (source metadata)", value=uploaded.name)

    if st.button("🚀 Ingest vào ChromaDB"):
        with st.spinner("Đang nạp dữ liệu log vào ChromaDB..."):
            try:
                count = ingest_json_to_chroma(str(out), source_name=source)
                st.success(f"✅ Đã nạp **{count}** documents (source=`{source}`)")
            except Exception as e:
                st.error(f"❌ Lỗi ingest: {e}")

st.markdown("---")

# ── Query section ──────────────────────────────────────────────────────────────
st.header("💬 Hỏi hệ thống")

q = st.text_input("Nhập câu hỏi phân tích bảo mật...", placeholder="Ví dụ: Có bao nhiêu địa chỉ IP trong file log mới?")

if st.button("🔍 Ask") and q:
    col1, col2 = st.columns(2)

    # ── Base RAG ──────────────────────────────────────────────
    with col1:
        st.subheader("📚 Base RAG (Vector Only)")
        with st.spinner("Đang tìm kiếm tài liệu lý thuyết..."):
            base_ans, base_docs = query_base_rag(q)

        st.write(base_ans)

        if base_docs:
            with st.expander("📋 Top Documents – Metadata"):
                for i, doc in enumerate(base_docs, 1):
                    st.markdown(f"**Doc {i}:** `{doc.metadata}`")
                    st.caption(doc.page_content[:300])

    # ── Graph RAG ─────────────────────────────────────────────
    with col2:
        st.subheader("🕸️ Hybrid Graph RAG (Vector + Neo4j)")
        with st.spinner("Đang phân tích đồ thị + tài liệu..."):
            graph_ans, cypher, graph_data = query_graph_rag(q)

        st.write(graph_ans)

        with st.expander("💻 Câu lệnh Cypher được sinh tự động"):
            st.code(cypher or "(không có Cypher)", language="cypher")

        with st.expander("📊 Dữ liệu thô từ Neo4j"):
            if graph_data:
                for row in graph_data:
                    st.text(row)
            else:
                st.info("Không có dữ liệu trả về.")
