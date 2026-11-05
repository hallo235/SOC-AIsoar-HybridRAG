# soc_ui.py - AI-SOAR SOC Level 1 Incident Response & Graph RAG Console
"""
Streamlit SOC Level 1 Analyst Dashboard
Provides:
1. Alert Overview & KPI Metrics
2. Alert Management (Filtering, Search, Table)
3. Alert Detail & AI Analyst Console (17-field analysis, Graph RAG context, Playbook DAG, Actions, Audit)
4. WAF Playbook Center (10 WAF Incident Response Playbooks with YAML Inspector)
5. Hybrid Graph RAG Investigation & Log Ingestion
"""

from __future__ import annotations

import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

import pandas as pd
import streamlit as st

# Root and backend imports
BASE_DIR = Path(__file__).resolve().parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

from base_rag import query_base_rag
from graph_rag import query_graph_rag
from ingest_log_chroma import ingest_json_to_chroma
from soar.orchestrator import SOAROrchestrator
from soar.playbook_engine import (
    get_waf_manifest,
    get_waf_playbook_yaml,
    list_all_waf_playbooks,
    playbook_engine,
)
from soar.recommendation.store import RecommendationStore, recommendation_store

# ── Streamlit Page Configuration ──────────────────────────────────────────────
st.set_page_config(
    page_title="SOC Level 1 Console | SOC-AIsoar-HybridRAG",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

# ── Custom CSS for High-Tech SOC UI ───────────────────────────────────────────
st.markdown("""
<style>
    .soc-header {
        background: linear-gradient(135deg, #0d1b1e 0%, #173730 100%);
        padding: 1.2rem 1.8rem;
        border-radius: 8px;
        color: #ffffff;
        margin-bottom: 1.2rem;
        border-left: 6px solid #147d62;
    }
    .soc-header h1 {
        margin: 0;
        font-size: 1.7rem;
        font-weight: 700;
        color: #e6f4ea;
    }
    .soc-header p {
        margin: 0.3rem 0 0 0;
        font-size: 0.92rem;
        color: #a8d5c4;
    }
    .metric-card {
        background-color: #ffffff;
        border: 1px solid #e0e0e0;
        border-radius: 6px;
        padding: 12px 16px;
        box-shadow: 0 2px 4px rgba(0,0,0,0.04);
        text-align: center;
    }
    .metric-val {
        font-size: 1.8rem;
        font-weight: 800;
        font-family: Consolas, monospace;
    }
    .metric-lbl {
        font-size: 0.8rem;
        color: #666;
        text-transform: uppercase;
        font-weight: 600;
    }
    .badge-critical { background-color: #fee2e2; color: #991b1b; padding: 2px 8px; border-radius: 4px; font-weight: bold; font-family: monospace; }
    .badge-high     { background-color: #ffedd5; color: #9a3412; padding: 2px 8px; border-radius: 4px; font-weight: bold; font-family: monospace; }
    .badge-medium   { background-color: #fef3c7; color: #92400e; padding: 2px 8px; border-radius: 4px; font-weight: bold; font-family: monospace; }
    .badge-low      { background-color: #dcfce7; color: #166534; padding: 2px 8px; border-radius: 4px; font-weight: bold; font-family: monospace; }
    .badge-status   { background-color: #e0e7ff; color: #3730a3; padding: 2px 8px; border-radius: 4px; font-weight: 600; font-family: monospace; }
</style>
""", unsafe_allow_html=True)


# ── Helper Functions ──────────────────────────────────────────────────────────
@st.cache_resource
def get_orchestrator() -> SOAROrchestrator:
    return SOAROrchestrator()


def check_neo4j_status() -> bool:
    try:
        from neo4j import GraphDatabase
        uri = os.getenv("NEO4J_URI", "bolt://localhost:7687")
        user = os.getenv("NEO4J_USER", "neo4j")
        pwd = os.getenv("NEO4J_PASSWORD", "password")
        driver = GraphDatabase.driver(uri, auth=(user, pwd))
        driver.verify_connectivity()
        driver.close()
        return True
    except Exception:
        return False


def simulate_alert(attack_key: str) -> Dict[str, Any]:
    from soar.simulator.wazuh_simulator import SCENARIOS
    sc = SCENARIOS.get(attack_key)
    if not sc:
        return {}

    now = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    raw_alert = {
        "timestamp": now,
        "rule": {
            "id": sc["rule_id"],
            "level": sc["level"],
            "description": sc["description"],
            "groups": sc["groups"],
        },
        "agent": {"id": "001", "name": "dmz-waf-proxy-01", "ip": "10.0.10.5"},
        "data": {
            "srcip": sc["src_ip"],
            "dstip": "10.0.10.80",
            "dstport": "443",
            "protocol": "TCP",
            "http_method": sc.get("method", "GET"),
            "url": sc.get("url", "/"),
            "status_code": sc.get("status", "200"),
            "process_name": sc.get("process", "nginx"),
        },
        "location": "/var/ossec/logs/active-responses.log",
        "full_log": f"ModSecurity: Access denied with code {sc.get('status','200')}. Pattern match '{sc.get('url','')}'",
    }

    orch = get_orchestrator()
    res = orch.orchestrate(raw_alert, source="wazuh_simulator", source_mode="simulation")
    return res.to_dict()


# ── Top Banner ────────────────────────────────────────────────────────────────
st.markdown("""
<div class="soc-header">
    <h1>🛡️ SOC-AIsoar-HybridRAG | SOC Level 1 Incident Response & Hybrid RAG Console</h1>
    <p>Hệ thống tự động hóa phản ứng sự cố WAF & Giám sát An ninh mạng tích hợp Graph RAG (Neo4j + ChromaDB)</p>
</div>
""", unsafe_allow_html=True)


# ── Sidebar ───────────────────────────────────────────────────────────────────
with st.sidebar:
    st.markdown("### ⚙️ System Status")
    neo_ok = check_neo4j_status()
    st.markdown(f"- **Neo4j Graph**: {'🟢 Connected' if neo_ok else '🟡 Offline (Mock/Safe mode)'}")
    st.markdown("- **ChromaDB Vector**: 🟢 Ready (`./chroma_db`)")
    st.markdown("- **SOAR Engine**: 🟢 Advisory Only (`executed: false`)")
    st.markdown("- **Case Manager**: 🟢 Native SOC L1 (`soar/case_management`)")
    st.markdown("- **WAF Playbooks**: 🟢 10 Loaded (`playbooks/waf`)")

    st.markdown("---")
    st.markdown("### 🧪 Quick Alert Simulator")
    st.caption("Sinh cảnh báo Wazuh thực tế và chạy qua toàn bộ Pipeline SOAR:")

    attack_options = {
        "sqli": "💉 SQL Injection (Rule 31103)",
        "xss": "⚡ Cross-Site Scripting (Rule 31102)",
        "rce": "💥 Remote Code Execution (Rule 100203)",
        "lfi": "📂 Path Traversal / LFI (Rule 31101)",
        "command_injection": "💻 Command Injection (Rule 31104)",
        "brute_force": "🔑 Web Login Brute-force (Rule 30101)",
    }
    sel_attack = st.selectbox("Chọn kịch bản tấn công:", list(attack_options.keys()), format_func=lambda x: attack_options[x])

    if st.button("🚀 Kích hoạt Alert & Run SOAR", use_container_width=True):
        with st.spinner("Đang đưa alert qua Normalizer -> Deduplication -> Graph RAG -> AI Analyst -> Playbook Engine..."):
            res_dict = simulate_alert(sel_attack)
            if res_dict:
                st.success(f"✅ Đã xử lý Alert `{res_dict.get('alert_id')}` thành công!")
                st.rerun()

    st.markdown("---")
    if st.button("🔄 Tải lại dữ liệu (Refresh)", use_container_width=True):
        st.rerun()


# ── Fetch Data from Store ─────────────────────────────────────────────────────
store: RecommendationStore = recommendation_store
all_recs = store.list_recommendations(limit=200)

# Build a unified DataFrame for analysis and display
records_list = []
for r in all_recs:
    rec_id = r.get("recommendation_id")
    alert_id = r.get("alert_id")
    sev = (r.get("severity") or "LOW").upper()
    status = (r.get("status") or "NEW").upper()
    atk = r.get("attack_type") or "generic"
    conf = float(r.get("confidence") or 0.0)
    summary = r.get("summary") or ""
    pb = r.get("recommended_playbook") or {}
    pb_id = pb.get("playbook_id") or pb.get("waf_playbook_id") or "N/A"
    src = r.get("source") or "wazuh"
    created = r.get("created_at") or ""
    src_alert = r.get("source_alert") or {}
    data = src_alert.get("data") or {}
    src_ip = data.get("srcip") or data.get("src_ip") or "N/A"
    dst_ip = data.get("dstip") or data.get("dst_ip") or "N/A"

    records_list.append({
        "Recommendation ID": rec_id,
        "Alert ID": alert_id,
        "Timestamp": created,
        "Source": src,
        "Attack Type": atk,
        "Severity": sev,
        "Confidence": conf,
        "Playbook": pb_id,
        "Source IP": src_ip,
        "Destination IP": dst_ip,
        "Status": status,
        "Summary": summary,
        "_raw": r,
    })

df = pd.DataFrame(records_list)


# ── 5 Main Console Tabs ───────────────────────────────────────────────────────
tab_overview, tab_management, tab_detail, tab_waf_playbooks, tab_graph_rag = st.tabs([
    "📊 Alert Overview",
    "🚨 Alert Management",
    "🔍 Alert Deep-Dive & AI Analyst",
    "🛡️ WAF Playbook Center",
    "💬 Hybrid Graph RAG Investigation",
])


# ==============================================================================
# TAB 1: ALERT OVERVIEW & KPI METRICS
# ==============================================================================
with tab_overview:
    st.subheader("📈 SOC Level 1 High-Level KPI & Pipeline Metrics")

    total_alerts = len(df)
    crit_count = len(df[df["Severity"] == "CRITICAL"]) if not df.empty else 0
    high_count = len(df[df["Severity"] == "HIGH"]) if not df.empty else 0
    med_count = len(df[df["Severity"] == "MEDIUM"]) if not df.empty else 0
    low_count = len(df[df["Severity"] == "LOW"]) if not df.empty else 0
    unresolved_count = len(df[~df["Status"].isin(["RESOLVED", "DISMISSED"])]) if not df.empty else 0

    col_m1, col_m2, col_m3, col_m4, col_m5, col_m6 = st.columns(6)
    with col_m1:
        st.metric("Total Alerts", total_alerts)
    with col_m2:
        st.metric("Critical", crit_count)
    with col_m3:
        st.metric("High", high_count)
    with col_m4:
        st.metric("Medium", med_count)
    with col_m5:
        st.metric("Low", low_count)
    with col_m6:
        st.metric("Pending / Open", unresolved_count)

    st.markdown("---")

    # Visual Charts
    col_c1, col_c2 = st.columns(2)
    with col_c1:
        st.markdown("##### 🎯 Phân bố Alert theo Mức độ Nghiêm trọng (Severity)")
        if not df.empty:
            sev_counts = df["Severity"].value_counts().reindex(["CRITICAL", "HIGH", "MEDIUM", "LOW"], fill_value=0)
            st.bar_chart(sev_counts)
        else:
            st.info("Chưa có dữ liệu cảnh báo.")

    with col_c2:
        st.markdown("##### 🌐 Phân bố theo Loại Tấn công (Attack Type)")
        if not df.empty:
            atk_counts = df["Attack Type"].value_counts().head(8)
            st.bar_chart(atk_counts)
        else:
            st.info("Chưa có dữ liệu loại tấn công.")

    col_c3, col_c4 = st.columns(2)
    with col_c3:
        st.markdown("##### 📡 Phân bố theo Nguồn Phát sinh (Source)")
        if not df.empty:
            src_counts = df["Source"].value_counts()
            st.bar_chart(src_counts)
        else:
            st.info("Chưa có dữ liệu nguồn.")

    with col_c4:
        st.markdown("##### 🛡️ Trạng thái Xử lý Sự cố (Lifecycle Status)")
        if not df.empty:
            status_counts = df["Status"].value_counts()
            st.bar_chart(status_counts)
        else:
            st.info("Chưa có dữ liệu trạng thái.")

    st.markdown("---")
    st.markdown("##### 🔄 Quy trình Xử lý Sự cố Tự động hóa (AI-SOAR Pipeline Lifecycle)")
    st.code("""
[ Wazuh Alert / Log Ingest ] ──> [ Normalizer ] ──> [ Deduplication (Fingerprint) ]
       │
       ▼
[ Knowledge Graph & Vector Context (Neo4j + ChromaDB) ]
       │
       ▼
[ AI Analyst (17-Field Stable Assessment & Evidence Citations) ]
       │
       ▼
[ Modular DAG Playbook Engine (WAF-001 ~ WAF-010) ]
       │
       ▼
[ Native SOC Level 1 Case Management (6 Standard Tasks & Observables) ]
       │
       ▼
[ Human-in-the-Loop Analyst Console & Advisory Response (executed: false) ]
""", language="text")


# ==============================================================================
# TAB 2: ALERT MANAGEMENT
# ==============================================================================
with tab_management:
    st.subheader("🚨 Quản lý Danh sách Cảnh báo (Alert Triage & Queue)")

    if df.empty:
        st.warning("Hiện tại chưa có cảnh báo nào trong hệ thống. Hãy dùng Quick Simulator ở thanh bên trái để phát sinh cảnh báo thử nghiệm!")
    else:
        # Filter controls
        f_col1, f_col2, f_col3, f_col4 = st.columns(4)
        with f_col1:
            sev_filter = st.selectbox("Lọc Severity:", ["ALL", "CRITICAL", "HIGH", "MEDIUM", "LOW"])
        with f_col2:
            status_filter = st.selectbox("Lọc Trạng thái:", ["ALL"] + sorted(list(df["Status"].unique())))
        with f_col3:
            atk_filter = st.selectbox("Lọc Loại tấn công:", ["ALL"] + sorted(list(df["Attack Type"].unique())))
        with f_col4:
            search_query = st.text_input("🔍 Tìm kiếm (IP, Rule ID, Text):", "")

        # Apply filters
        filtered_df = df.copy()
        if sev_filter != "ALL":
            filtered_df = filtered_df[filtered_df["Severity"] == sev_filter]
        if status_filter != "ALL":
            filtered_df = filtered_df[filtered_df["Status"] == status_filter]
        if atk_filter != "ALL":
            filtered_df = filtered_df[filtered_df["Attack Type"] == atk_filter]
        if search_query:
            q = search_query.lower()
            mask = (
                filtered_df["Alert ID"].astype(str).str.lower().str.contains(q)
                | filtered_df["Source IP"].astype(str).str.lower().str.contains(q)
                | filtered_df["Destination IP"].astype(str).str.lower().str.contains(q)
                | filtered_df["Summary"].astype(str).str.lower().str.contains(q)
                | filtered_df["Attack Type"].astype(str).str.lower().str.contains(q)
            )
            filtered_df = filtered_df[mask]

        st.caption(f"Hiển thị **{len(filtered_df)}** / {len(df)} cảnh báo:")

        # Render display table
        display_cols = ["Alert ID", "Timestamp", "Attack Type", "Severity", "Confidence", "Playbook", "Source IP", "Status", "Summary"]
        st.dataframe(
            filtered_df[display_cols],
            use_container_width=True,
            hide_index=True,
        )

        st.info("💡 Chọn một Alert ID trong tab **'🔍 Alert Deep-Dive & AI Analyst'** để thực hiện phân tích chi tiết và hành động điều tra.")


# ==============================================================================
# TAB 3: ALERT DEEP-DIVE & AI ANALYST CONSOLE
# ==============================================================================
with tab_detail:
    st.subheader("🔍 Điều tra Chi tiết Cảnh báo & Bàn làm việc AI Analyst (SOC L1 Console)")

    if df.empty:
        st.info("Không có cảnh báo để hiển thị.")
    else:
        # Selector for alert
        alert_choice_map = {
            f"[{row['Severity']}] {row['Alert ID']} - {row['Attack Type']} ({row['Source IP']})": row["_raw"]
            for _, row in df.iterrows()
        }
        selected_label = st.selectbox("Chọn cảnh báo cần điều tra:", list(alert_choice_map.keys()))
        selected_rec = alert_choice_map[selected_label]

        rec_id = selected_rec.get("recommendation_id")
        alert_id = selected_rec.get("alert_id")
        sev = (selected_rec.get("severity") or "LOW").upper()
        status = (selected_rec.get("status") or "NEW").upper()
        conf = float(selected_rec.get("confidence") or 0.0)
        risk = int(selected_rec.get("risk_score") or 50)
        summary = selected_rec.get("summary") or ""
        evidence_list = selected_rec.get("evidence") or []
        knowledge_refs = selected_rec.get("knowledge_references") or []
        pb_info = selected_rec.get("recommended_playbook") or {}
        proposed_actions = selected_rec.get("proposed_actions") or []
        source_alert = selected_rec.get("source_alert") or {}
        analyst_review = selected_rec.get("analyst_review") or {}
        case_file = analyst_review.get("case_file") or {}

        # Alert Banner
        b_col1, b_col2, b_col3, b_col4, b_col5 = st.columns([2, 1, 1, 1, 1])
        with b_col1:
            st.markdown(f"### Alert ID: `{alert_id}`")
            st.caption(f"Recommendation ID: `{rec_id}` | Domain: `{selected_rec.get('domain', 'web_waf')}`")
        with b_col2:
            st.markdown(f"**Severity:**")
            sev_class = f"badge-{sev.lower()}" if sev.lower() in ("critical", "high", "medium", "low") else "badge-low"
            st.markdown(f"<span class='{sev_class}'>{sev}</span>", unsafe_allow_html=True)
        with b_col3:
            st.markdown(f"**Trạng thái:**")
            st.markdown(f"<span class='badge-status'>{status}</span>", unsafe_allow_html=True)
        with b_col4:
            st.metric("Confidence", f"{conf:.2f}")
        with b_col5:
            st.metric("Risk Score", f"{risk}/100")

        st.markdown("---")

        # Sub-tabs for Deep Dive
        sub_tab_ai, sub_tab_context, sub_tab_pb, sub_tab_actions, sub_tab_raw = st.tabs([
            "🤖 AI Analyst Phân tích (17 Fields)",
            "🌐 Ngữ cảnh & MITRE ATT&CK",
            "📋 Playbook DAG & Khuyến nghị",
            "⚡ Thao tác Trực ban (Analyst Actions)",
            "📄 Raw / Normalized Payload",
        ])

        # SUB-TAB: AI ANALYST
        with sub_tab_ai:
            st.markdown("#### 🤖 Kết quả Phân tích từ AI Analyst (SOC Level 1 Schema)")

            st.markdown("##### 1. Tóm tắt Sự cố (Incident Summary)")
            st.info(summary if summary else "Không có tóm tắt tự động.")

            st.markdown("##### 2. Lập luận Phân tích & Đánh giá (Reasoning & Justification)")
            # Extract reasoning or fallback
            reasoning_text = selected_rec.get("reasoning")
            if not reasoning_text and isinstance(analyst_review, dict):
                reasoning_text = analyst_review.get("decision_note")
            if not reasoning_text:
                reasoning_text = f"Cảnh báo được phân loại là {selected_rec.get('attack_type')} dựa trên dấu hiệu rule {source_alert.get('rule', {}).get('id')} và payload được ghi nhận."
            st.write(reasoning_text)

            st.markdown("##### 3. Đánh giá Khả năng Cảnh báo Giả (False Positive Assessment)")
            fp_assessment = selected_rec.get("false_positive_assessment") or "Low. Pattern phù hợp với kỹ thuật tấn công đã biết, cần giám sát và thẩm định ngữ cảnh."
            st.write(f"- **Đánh giá FP:** {fp_assessment}")

            st.markdown("##### 4. Trích dẫn Bằng chứng Xác thực (Evidence Citations)")
            if evidence_list:
                for idx, ev in enumerate(evidence_list, 1):
                    if isinstance(ev, dict):
                        ev_name = ev.get("type") or ev.get("name") or f"Evidence #{idx}"
                        ev_val = ev.get("value") or ev.get("detail") or str(ev)
                        st.markdown(f"- **{ev_name}**: `{ev_val}`")
                    else:
                        st.markdown(f"- `{ev}`")
            else:
                st.caption("Không có bằng chứng bổ sung.")

        # SUB-TAB: CONTEXT & MITRE
        with sub_tab_context:
            st.markdown("#### 🌐 Ngữ cảnh Mở rộng & Bản đồ MITRE ATT&CK")

            col_ct1, col_ct2 = st.columns(2)
            with col_ct1:
                st.markdown("##### 🖥️ Thông tin Đối tượng / Network Context")
                src_data = source_alert.get("data") or {}
                st.markdown(f"- **Source IP:** `{src_data.get('srcip', src_data.get('src_ip', 'N/A'))}`")
                st.markdown(f"- **Destination IP:** `{src_data.get('dstip', src_data.get('dst_ip', 'N/A'))}`")
                st.markdown(f"- **Destination Port:** `{src_data.get('dstport', '443')}`")
                st.markdown(f"- **HTTP Method:** `{src_data.get('http_method', 'N/A')}`")
                st.markdown(f"- **Requested URL / Path:** `{src_data.get('url', 'N/A')}`")
                st.markdown(f"- **Agent Name / Host:** `{source_alert.get('agent', {}).get('name', 'localhost')}`")

            with col_ct2:
                st.markdown("##### 🎯 Kỹ thuật MITRE ATT&CK Liên kết")
                mitre_list = selected_rec.get("mitre_techniques") or pb_info.get("mitre_techniques") or []
                if mitre_list:
                    for t in mitre_list:
                        st.markdown(f"- 🏷️ **MITRE Technique:** `{t}`")
                else:
                    st.caption("Chưa ánh xạ kỹ thuật MITRE cụ thể.")

            st.markdown("##### 📚 Tri thức Truy xuất từ Graph RAG (Knowledge References)")
            if knowledge_refs:
                for k in knowledge_refs:
                    st.markdown(f"- 🔗 `{k}`")
            else:
                st.caption("Dữ liệu tri thức được truy xuất từ Vector Store & Neo4j KB.")

        # SUB-TAB: PLAYBOOK DAG
        with sub_tab_pb:
            st.markdown("#### 📋 Playbook Đáp ứng Sự cố Tự động hóa")

            pb_name = pb_info.get("name") or "Web Incident Response Playbook"
            pb_id_val = pb_info.get("playbook_id") or pb_info.get("waf_playbook_id") or "WAF-001"
            st.markdown(f"**Playbook Được Gán:** `{pb_id_val}` - **{pb_name}**")
            st.markdown(f"**Chế độ Thực thi:** `RECOMMENDED_ONLY` *(Advisory Mode - Yêu cầu phê duyệt)*")

            steps = pb_info.get("steps") or []
            if steps:
                st.markdown("##### 🪜 Các Bước Thực thi trong Playbook DAG:")
                for step in steps:
                    step_id = step.get("step_id") or step.get("name") or "step"
                    step_title = step.get("title") or step.get("description") or step_id
                    step_status = step.get("status") or "PENDING"
                    st.markdown(f"- [{ '✅' if step_status == 'COMPLETED' else '⏳' }] **{step_id}**: {step_title} *(Status: `{step_status}`)*")
            else:
                st.info("Playbook mặc định cung cấp bộ quy trình xử lý chuẩn L1.")

            st.markdown("##### 🛡️ Các Hành động Khắc phục Đề xuất (Proposed Containment Actions):")
            if proposed_actions:
                for act in proposed_actions:
                    act_type = act.get("action_type") or act.get("type") or "ACTION"
                    act_target = act.get("target") or "TARGET"
                    act_exec = act.get("executed", False)
                    st.markdown(f"- ⚡ **{act_type}** trên đối tượng `{act_target}` *(Đã thực thi: `{act_exec}`)*")
            else:
                st.caption("Không có hành động can thiệp đặc biệt.")

        # SUB-TAB: ANALYST ACTIONS
        with sub_tab_actions:
            st.markdown("#### ⚡ Thao tác Trực ban & Phê duyệt Xử lý (Analyst Response Center)")
            st.caption("Mọi hành động đều được lưu trữ bền vững vào SQLite và đồng bộ với Native Case Management.")

            act_col1, act_col2, act_col3 = st.columns(3)

            with act_col1:
                st.markdown("##### 1. Quản lý Vòng đời (Lifecycle)")
                if st.button("🟢 Tiếp nhận (Acknowledge)", use_container_width=True):
                    store.update_status(rec_id, status="ACKNOWLEDGED", reviewed_by="SOC1 Analyst", decision_note="Analyst acknowledged incident.")
                    st.success("Đã chuyển trạng thái sang ACKNOWLEDGED")
                    st.rerun()

                if st.button("🚀 Chuyển Cấp Level 2 (Escalate)", use_container_width=True):
                    store.update_status(rec_id, status="ESCALATED", reviewed_by="SOC1 Analyst", decision_note="Escalated to Tier 2 SOC.")
                    st.success("Đã chuyển trạng thái sang ESCALATED")
                    st.rerun()

                if st.button("⚠️ Đánh dấu False Positive", use_container_width=True):
                    store.update_status(rec_id, status="DISMISSED", reviewed_by="SOC1 Analyst", verdict="FALSE_POSITIVE", decision_note="Marked as False Positive by analyst.")
                    st.warning("Đã đóng cảnh báo (DISMISSED / False Positive)")
                    st.rerun()

            with act_col2:
                st.markdown("##### 2. Phê duyệt Can thiệp (Simulated Action)")
                st.caption("Mô phỏng thực thi các hành động ngăn chặn (Block IP, Cô lập Endpoint) an toàn:")

                if st.button("🛡️ Phê duyệt Chặn IP (Simulate Block)", use_container_width=True):
                    note_msg = f"Simulated containment approved by analyst. IP {source_alert.get('data', {}).get('srcip', 'unknown')} blocked in WAF advisory table."
                    store.update_status(rec_id, status="IN_REVIEW", reviewed_by="SOC1 Analyst", decision_note=note_msg)
                    st.success(f"✅ Đã chạy mô phỏng chặn IP an toàn (executed: false)!")
                    st.rerun()

                if st.button("✅ Hoàn tất & Đóng Sự cố (Resolve)", use_container_width=True):
                    store.update_status(rec_id, status="RESOLVED", reviewed_by="SOC1 Analyst", verdict="TRUE_POSITIVE_RESOLVED", decision_note="Incident mitigated and closed.")
                    st.success("Sự cố đã được giải quyết thành công (RESOLVED)")
                    st.rerun()

            with act_col3:
                st.markdown("##### 3. Ghi chú Hồ sơ Sự cố (Add Note)")
                note_input = st.text_area("Nội dung ghi chú điều tra:", height=100)
                if st.button("📝 Lưu Ghi chú", use_container_width=True):
                    if note_input.strip():
                        store.update_status(rec_id, status=status, reviewed_by="SOC1 Analyst", case_note=note_input.strip())
                        st.success("Đã lưu ghi chú vào hồ sơ Case!")
                        st.rerun()

            st.markdown("---")
            st.markdown("##### 📋 Hồ sơ Sự cố Native SOC L1 (Case File & Tasks)")
            if case_file:
                c_head1, c_head2, c_head3, c_head4 = st.columns(4)
                c_head1.markdown(f"**Case ID:** `{case_file.get('case_id', 'N/A')}`")
                c_head2.markdown(f"**Owner:** `{case_file.get('owner', 'SOC1 Analyst')}`")
                c_head3.markdown(f"**TLP/PAP:** `{case_file.get('tlp', 'TLP:AMBER')}` | `{case_file.get('pap', 'PAP:GREEN')}`")
                c_head4.markdown(f"**Priority:** `{case_file.get('priority', 'P2')}`")

                tasks = case_file.get("tasks") or []
                if tasks:
                    st.markdown("###### Nhiệm vụ Điều tra Tiêu chuẩn (L1 Standard Tasks):")
                    for t in tasks:
                        t_id = t.get("task_id", "")
                        t_title = t.get("title", "")
                        t_status = t.get("status", "OPEN")
                        st.markdown(f"- [{ '✅' if t_status == 'COMPLETED' else '⏳' }] **{t_id}**: {t_title} *(Status: `{t_status}`)*")

                notes = case_file.get("notes") or []
                if notes:
                    st.markdown("###### Lịch sử Ghi chú (Analyst Notes):")
                    for n in notes:
                        st.caption(f"🕒 **{n.get('timestamp')}** by `{n.get('author')}`: {n.get('text')}")
            else:
                st.caption("Chưa có hồ sơ Case chi tiết.")

        # SUB-TAB: RAW / NORMALIZED PAYLOAD
        with sub_tab_raw:
            st.markdown("#### 📄 Dữ liệu Cảnh báo Thô & Chuẩn hóa")
            col_r1, col_r2 = st.columns(2)
            with col_r1:
                st.markdown("##### Normalized Alert (SOAR Schema)")
                st.json(selected_rec)
            with col_r2:
                st.markdown("##### Raw Wazuh Event (JSON)")
                st.json(source_alert)


# ==============================================================================
# TAB 4: WAF PLAYBOOK CENTER
# ==============================================================================
with tab_waf_playbooks:
    st.subheader("🛡️ WAF Incident Response Playbook Center (10 Playbooks)")
    st.caption("Danh mục 10 Playbook tiêu chuẩn xử lý sự cố ứng dụng web và WAF.")

    waf_playbooks = list_all_waf_playbooks()
    manifest = get_waf_manifest()

    pb_select_options = {
        f"[{pb.get('id', 'WAF-???')}] {pb.get('title', 'Unknown')} ({pb.get('severity', 'HIGH')})": pb.get("id")
        for pb in waf_playbooks
    }
    sel_pb_label = st.selectbox("Chọn Playbook để kiểm tra chi tiết cấu hình YAML:", list(pb_select_options.keys()))
    sel_pb_id = pb_select_options[sel_pb_label]

    # Get YAML definition
    pb_yaml = get_waf_playbook_yaml(sel_pb_id)
    pb_meta = next((pb for pb in waf_playbooks if pb.get("id") == sel_pb_id), {})

    col_pb1, col_pb2 = st.columns([1, 2])
    with col_pb1:
        st.markdown(f"### Playbook: `{sel_pb_id}`")
        st.markdown(f"**Tên:** {pb_meta.get('title')}")
        st.markdown(f"**Severity:** `{pb_meta.get('severity')}`")
        st.markdown(f"**Tài sản áp dụng:** `{pb_meta.get('target_assets')}`")
        st.markdown(f"**File:** `{pb_meta.get('file')}`")
        st.markdown("---")
        st.markdown("##### 📌 Quy trình Xử lý Chuẩn:")
        st.markdown("1. **Trigger Condition:** So khớp rule Wazuh / CRS pattern.")
        st.markdown("2. **Pre-checks:** Kiểm tra tính toàn vẹn và mức độ ảnh hưởng.")
        st.markdown("3. **Containment (Ngăn chặn):** Áp dụng rule WAF chặn IP/URL (Advisory Mode).")
        st.markdown("4. **Eradication (Triệt tiêu):** Vá lỗ hổng, xóa backdoor / webshell.")
        st.markdown("5. **Recovery (Khôi phục):** Xác minh traffic hợp lệ và theo dõi log.")
        st.markdown("6. **Rollback Plan:** Khôi phục cấu hình WAF nếu xảy ra false positive.")

    with col_pb2:
        st.markdown("##### 📜 Định nghĩa Cấu hình YAML Toàn diện (16 Mục Tiêu Chuẩn)")
        st.code(pb_yaml, language="yaml")


# ==============================================================================
# TAB 5: HYBRID GRAPH RAG INVESTIGATION & INGESTION
# ==============================================================================
with tab_graph_rag:
    st.subheader("💬 Điều tra Tương tác & Nạp Dữ liệu Tri thức (Hybrid Graph RAG)")

    # Log Ingest Section
    with st.expander("📥 Nạp File Log vào Vector Store (ChromaDB)", expanded=False):
        uploaded = st.file_uploader(
            "Chọn file log JSON / JSONL để nạp vào ChromaDB:",
            type=["json", "jsonl"],
            accept_multiple_files=False,
            key="chroma_upload",
        )
        if uploaded:
            tmp_dir = BASE_DIR / ".streamlit_uploads"
            tmp_dir.mkdir(exist_ok=True)
            out_path = tmp_dir / uploaded.name
            with open(out_path, "wb") as f:
                f.write(uploaded.getbuffer())
            st.success(f"Đã lưu tạm file: `{out_path}`")
            source_tag = st.text_input("Tên nguồn (source metadata):", value=uploaded.name)
            if st.button("🚀 Thực hiện Ingest vào ChromaDB"):
                with st.spinner("Đang xử lý và nhúng vector vào ChromaDB..."):
                    try:
                        cnt = ingest_json_to_chroma(str(out_path), source_name=source_tag)
                        st.success(f"✅ Đã nạp thành công **{cnt}** documents vào ChromaDB!")
                    except Exception as e:
                        st.error(f"Lỗi khi nạp dữ liệu: {e}")

    st.markdown("---")

    # Natural Language Query Console
    st.markdown("#### 🔍 Hỏi đáp & Điều tra Bảo mật Bằng Ngôn ngữ Tự nhiên")
    q_input = st.text_input(
        "Nhập câu hỏi điều tra an ninh mạng:",
        placeholder="Ví dụ: Có bao nhiêu địa chỉ IP đang thực hiện tấn công SQL injection hoặc kết nối tới port đáng ngờ?",
    )

    if st.button("🔍 Tiến hành Phân tích Điều tra", use_container_width=True) and q_input:
        col_r1, col_r2 = st.columns(2)

        with col_r1:
            st.markdown("##### 📚 Base RAG (ChromaDB Vector Retrieval)")
            with st.spinner("Đang tìm kiếm trong tài liệu tri thức..."):
                try:
                    b_ans, b_docs = query_base_rag(q_input)
                    st.write(b_ans)
                    if b_docs:
                        with st.expander(f"📋 Tham chiếu ({len(b_docs)} docs)"):
                            for i, doc in enumerate(b_docs, 1):
                                st.caption(f"**Doc {i}** - `{doc.metadata}`: {doc.page_content[:200]}...")
                except Exception as e:
                    st.error(f"Lỗi Base RAG: {e}")

        with col_r2:
            st.markdown("##### 🕸️ Hybrid Graph RAG (Vector + Neo4j Cypher)")
            with st.spinner("Đang sinh Cypher và truy vấn đồ thị quan hệ..."):
                try:
                    g_ans, cypher_gen, g_data = query_graph_rag(q_input)
                    st.write(g_ans)

                    with st.expander("💻 Câu lệnh Cypher Tự động Sinh"):
                        st.code(cypher_gen or "(Không sinh câu Cypher)", language="cypher")

                    with st.expander("📊 Dữ liệu Đồ thị Thô từ Neo4j"):
                        if g_data:
                            for row in g_data:
                                st.text(row)
                        else:
                            st.info("Không có quan hệ phù hợp trả về từ đồ thị.")
                except Exception as e:
                    st.error(f"Lỗi Hybrid Graph RAG: {e}")
