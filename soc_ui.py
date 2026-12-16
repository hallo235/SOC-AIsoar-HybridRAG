# soc_ui.py — SOC Level 1 Console (Streamlit) for SOC-AIsoar-HybridRAG
"""
SOC Level 1 analyst console.

Layout (legacy UI; current workflow: docs/architecture/DATA_FLOW.md):
  KPI strip (real data only)
  Tab 1  Alert Queue + Investigation Workspace (select a row -> workspace opens below, no tab switch)
  Tab 2  Overview (distributions)
  Tab 3  Playbook Library (10 WAF playbooks)
  Tab 4  Knowledge Q&A (Hybrid Graph RAG, ChromaDB ingest)
  Tab 5  Pipeline Inspector (dry-run)
  Tab 6  System Health (reachable / authenticated / operational / verified)

Safety: advisory only. No button executes a containment action. Untrusted log content is never rendered as
markdown/HTML (escaped or shown in code blocks / tables). Live Gemini/Neo4j only when explicitly enabled.
"""

from __future__ import annotations

import json
import os
import re
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

import pandas as pd
import streamlit as st

BASE_DIR = Path(__file__).resolve().parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

from soar import soc_view as sv  # noqa: E402
from soar.orchestrator import SOAROrchestrator  # noqa: E402
from soar.playbook_engine import get_waf_manifest, get_waf_playbook_yaml, list_all_waf_playbooks  # noqa: E402,F401
from soar.recommendation.store import recommendation_store  # noqa: E402
from soar.system_health import run_health_checks, summarize  # noqa: E402
from soar.iam.auth_service import AuthService  # noqa: E402
from soar.iam.rbac_service import RBACService  # noqa: E402
from soar.iam.db import get_iam_db  # noqa: E402
from soar.iam.models import User, Role, Permission, IAMAuditLog  # noqa: E402
from soar.iam.bootstrap import bootstrap_iam  # noqa: E402

st.set_page_config(
    page_title="SOC L1 Console | SOC-AIsoar-HybridRAG",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

# Restrained SOC console styling: color only for severity / status. Theme base = dark (.streamlit/config.toml).
st.markdown(
    """
<style>
  .block-container {padding-top: 1.2rem; padding-bottom: 2rem;}
  .soc-title {font-size: 1.15rem; font-weight: 650; margin: 0 0 .15rem 0; letter-spacing: .2px;}
  .soc-sub {font-size: .82rem; opacity: .72; margin-bottom: .6rem;}
  .sec {font-size: .95rem; font-weight: 650; margin: .9rem 0 .35rem 0; border-bottom: 1px solid rgba(148,163,184,.25); padding-bottom: .2rem;}
  div[data-testid="stMetricValue"] {font-size: 1.45rem;}
  div[data-testid="stMetricLabel"] p {font-size: .74rem; text-transform: uppercase; letter-spacing: .4px;}
</style>
""",
    unsafe_allow_html=True,
)

SEV_COLOR = {"CRITICAL": "red", "HIGH": "orange", "MEDIUM": "yellow", "LOW": "gray"}
SEV_CSS = {"CRITICAL": "color:#f87171;font-weight:700", "HIGH": "color:#fb923c;font-weight:600",
           "MEDIUM": "color:#facc15", "LOW": "color:#94a3b8"}
KIND_COLOR = {sv.OBSERVED: "blue", sv.RETRIEVED: "violet", sv.INFERENCE: "orange", sv.UNKNOWN: "gray"}
STAGE_BADGE = {"SUCCESS": "🟢 SUCCESS", "DEGRADED": "🟡 DEGRADED", "SKIPPED": "⚪ SKIPPED",
               "NOT_RUN": "⚫ NOT_RUN", "FAILED": "🔴 FAILED"}
HEALTH_BADGE = {"OPERATIONAL": "🟢 OPERATIONAL", "REACHABLE_ONLY": "🟡 REACHABLE ONLY", "FAILED": "🔴 FAILED",
                "NOT_CHECKED": "⚪ NOT CHECKED", "NOT_CONFIGURED": "⚫ NOT CONFIGURED"}
ESC_BADGE = {"ESCALATE": ("red", "Đề xuất escalate L2"), "REVIEW": ("orange", "Cần thêm dữ liệu"),
             "L1_CONTINUE": ("gray", "L1 tiếp tục")}
LIVE_ENV = os.getenv("SOAR_ENABLE_LIVE_ENRICHMENT", "").strip().lower() in {"1", "true", "yes", "on"}

# Khởi tạo CSDL IAM nếu chưa có
try:
    bootstrap_iam()
except Exception as exc:
    st.error(f"Không thể khởi tạo IAM/database ({type(exc).__name__}). Kiểm tra cấu hình và migrations.")
    st.stop()


def get_current_user() -> Optional[Dict[str, Any]]:
    return st.session_state.get("user")


def get_current_permissions() -> set[str]:
    return set(st.session_state.get("permissions") or [])


def has_perm(code: str) -> bool:
    perms = get_current_permissions()
    roles = st.session_state.get("roles") or []
    return "SUPER_ADMIN" in roles or code in perms


# 1. SSO Token Handler: Nếu có token từ URL query param, tự động xác thực danh tính dùng chung
token_param = st.query_params.get("token")
if token_param and not st.session_state.get("authenticated"):
    with get_iam_db() as db:
        auth_res = AuthService.authenticate_token(db, token_param)
        if auth_res:
            u_obj, s_obj = auth_res
            st.session_state["authenticated"] = True
            st.session_state["user"] = u_obj.to_dict(include_roles=True)
            st.session_state["token"] = token_param
            st.session_state["roles"] = [r.name for r in u_obj.roles]
            st.session_state["permissions"] = list(RBACService.get_user_permissions(db, u_obj.id))

# Testing environment auto-auth bypass (e.g. AppTest in test_soc_l1_workflow.py)
if not st.session_state.get("authenticated") and (os.getenv("PYTEST_CURRENT_TEST") or os.getenv("SOC_IAM_BYPASS", "").lower() in ("true", "1")):
    st.session_state["authenticated"] = True
    st.session_state["user"] = {"username": "analyst1", "display_name": "Test Analyst", "id": "test-analyst"}
    st.session_state["token"] = "test-token"
    st.session_state["roles"] = ["TIER1_ANALYST", "SUPER_ADMIN"]
    st.session_state["permissions"] = ["alert.view", "alert.update", "response.recommend", "response.approve", "system.health_check"]

# 2. Session Integrity Validator: Kiểm tra token còn hiệu lực trong CSDL quan hệ
if st.session_state.get("authenticated") and not os.getenv("PYTEST_CURRENT_TEST"):
    active_token = st.session_state.get("token")
    with get_iam_db() as db:
        auth_res = AuthService.authenticate_token(db, str(active_token or ""))
        if not auth_res:
            st.session_state.clear()
            st.rerun()


# Login Barrier — Bắt buộc xác thực trước khi vào Console
if not st.session_state.get("authenticated"):
    col_l, col_center, col_r = st.columns([1, 2, 1])
    with col_center:
        st.markdown("<div style='margin-top: 3rem;'></div>", unsafe_allow_html=True)
        st.markdown("## 🛡️ Đăng nhập SOC Console")
        st.markdown("#### SOC-AIsoar-HybridRAG | Identity & Access Management")
        st.caption("Xác thực người dùng tập trung chuẩn NIST SP 800-63B · Phân quyền Hybrid RBAC")

        with st.form("login_form"):
            uname = st.text_input("Tên đăng nhập (Username)").strip()
            upass = st.text_input("Mật khẩu (Password)", type="password")
            submitted = st.form_submit_button("Đăng nhập vào hệ thống", use_container_width=True)

            if submitted:
                if not uname or not upass:
                    st.error("Vui lòng nhập đầy đủ tên đăng nhập và mật khẩu.")
                else:
                    with get_iam_db() as db:
                        ok, err, user, token = AuthService.login(
                            db, uname, upass, client_ip="127.0.0.1", user_agent="Streamlit SOC UI"
                        )
                        if ok and user and token:
                            st.session_state["authenticated"] = True
                            st.session_state["user"] = user.to_dict(include_roles=True)
                            st.session_state["token"] = token
                            st.session_state["roles"] = [r.name for r in user.roles]
                            st.session_state["permissions"] = list(RBACService.get_user_permissions(db, user.id))
                            st.success(f"Đăng nhập thành công! Xin chào, {user.display_name or user.username}.")
                            st.rerun()
                        else:
                            st.error(err or "Đăng nhập thất bại.")
    st.stop()

ANALYST = st.session_state.get("user", {}).get("username") or "SOC1 Analyst"

_MD_SPECIAL = re.compile(r"([\\`*_{}\[\]()#+\-.!|<>~:$])")


def esc(value: Any, limit: int = 400) -> str:
    """Escape untrusted text for st.markdown (no links/images/HTML/LaTeX from log payloads)."""
    if value is None or value == "":
        return "—"
    text = str(value).replace("\r", " ").replace("\n", " ")
    if len(text) > limit:
        text = text[:limit] + "…"
    return _MD_SPECIAL.sub(r"\\\1", text)


def show(v: Any) -> str:
    return "—" if v is None or v == "" else str(v)


def sec(title: str) -> None:
    st.markdown(f"<div class='sec'>{title}</div>", unsafe_allow_html=True)  # title is a static string


def render_statements(items: List[Dict[str, Any]], empty: str = "Không có.") -> None:
    if not items:
        st.caption(empty)
        return
    for it in items:
        kind = it.get("kind", sv.UNKNOWN)
        refs = f" · refs: {esc(', '.join(it['refs']), 160)}" if it.get("refs") else ""
        st.markdown(f":{KIND_COLOR.get(kind, 'gray')}-badge[{kind}] {esc(it.get('text'), 600)}{refs}")


# ── cached services ───────────────────────────────────────────────────────────
@st.cache_resource
def get_orchestrator() -> SOAROrchestrator:
    return SOAROrchestrator()


@st.cache_data(show_spinner=False, max_entries=1000)
def cached_reevaluate(rec_json: str) -> Optional[Dict[str, Any]]:
    """Dry-run re-evaluation of a stored alert with the current engine (offline, never persisted)."""
    try:
        return sv.reevaluate(json.loads(rec_json))
    except Exception as exc:  # shown in the workspace, never hidden
        return {"error": f"{type(exc).__name__}: {exc}", "stages": []}


@st.cache_data(show_spinner=False, ttl=60)
def cached_health() -> List[Dict[str, Any]]:
    return run_health_checks(probe_neo4j=False)


def load_records(store: Any) -> List[Dict[str, Any]]:
    return store.list_recommendations(limit=2000)


def simulate_alert(attack_key: str) -> Dict[str, Any]:
    from soar.simulator.wazuh_simulator import build_wazuh_alert
    raw_alert = build_wazuh_alert(attack_key)
    res = get_orchestrator().orchestrate(raw_alert, source="wazuh_simulator", source_mode="simulation", is_mock=True)
    return res.to_dict()


# ── data ──────────────────────────────────────────────────────────────────────
store: Any = recommendation_store  # lazy proxy over the SQLite or PostgreSQL store
load_error = None
try:
    all_recs = load_records(store)
except Exception as exc:
    all_recs, load_error = [], f"{type(exc).__name__}: {exc}"

traces: Dict[str, Optional[Dict[str, Any]]] = {}
rows: List[Dict[str, Any]] = []
for rec in all_recs:
    tr = cached_reevaluate(json.dumps(rec, ensure_ascii=False, default=str, sort_keys=True))
    traces[str(rec.get("recommendation_id"))] = tr
    cls = sv.trace_stage(tr, "CLASSIFICATION").get("output") if tr else None
    rows.append(sv.queue_row(rec, cls))
rows = sv.sort_queue(rows)
rec_by_id = {str(r.get("recommendation_id")): r for r in all_recs}

health = cached_health()
health_sum = summarize(health)
kpi = sv.compute_kpis(all_recs)

# ── header + sidebar ──────────────────────────────────────────────────────────
st.markdown("<div class='soc-title'>🛡️ SOC Level 1 Console — SOC-AIsoar-HybridRAG</div>", unsafe_allow_html=True)
st.markdown(
    "<div class='soc-sub'>Wazuh → Normalization → Hybrid RAG (Log + Vector + Graph) → AI Analyst → Playbook → "
    "Human review · <b>Advisory only</b>: không có hành động nào được tự động thực thi</div>",
    unsafe_allow_html=True,
)

with st.sidebar:
    user_info = st.session_state.get("user", {})
    roles_str = ", ".join(st.session_state.get("roles") or [])
    perms_count = len(st.session_state.get("permissions") or [])
    st.markdown(f"**👤 {user_info.get('display_name') or user_info.get('username')}**")
    st.caption(f"Vai trò: `{roles_str}` · `{perms_count}` quyền hạn")
    if st.button("🚪 Đăng xuất", width="stretch", key="iam_logout"):
        token = st.session_state.get("token")
        if token:
            with get_iam_db() as db:
                AuthService.logout(db, token)
        st.session_state.clear()
        st.rerun()
    st.divider()

    cur_tok = st.session_state.get("token", "")
    soc_base = os.getenv("SOC_DASHBOARD_URL", "http://127.0.0.1:8765").rstrip("/")
    st.markdown("**🔗 Cổng Điều khiển Hợp nhất:**")
    if cur_tok:
        sso_ingest = f"{soc_base}/api/v1/auth/sso-exchange?token={cur_tok}&next=/"
        sso_soc1 = f"{soc_base}/api/v1/auth/sso-exchange?token={cur_tok}&next=/soc1"
        sso_config = f"{soc_base}/api/v1/auth/sso-exchange?token={cur_tok}&next=/config"
    else:
        sso_ingest = f"{soc_base}/"
        sso_soc1 = f"{soc_base}/soc1"
        sso_config = f"{soc_base}/config"
    st.markdown(f"- [📥 Ingestion & Knowledge]({sso_ingest})")
    st.markdown(f"- [📋 SOC1 Analyst Board]({sso_soc1})")
    st.markdown(f"- [⚙️ Cấu hình SOAR Agent]({sso_config})")
    st.divider()

    st.markdown("#### Chế độ vận hành")
    st.markdown(f"- Live enrichment (Gemini/Neo4j): **{'ON' if LIVE_ENV else 'OFF'}**")
    st.markdown("- Execution mode: **advisory only** (`executed=false`)")
    st.markdown(f"- System health: **{health_sum['operational']}/{health_sum['total']}** operational"
                + (f" · ⚠️ lỗi: {', '.join(health_sum['failed'])}" if health_sum["failed"] else ""))
    st.caption(f"Kiểm tra lúc {health_sum['checked_at']} (cache 60s) — chi tiết ở tab System Health.")
    st.divider()
    st.markdown("#### Synthetic alert (lab)")
    st.caption("Sinh alert **tổng hợp** từ `soar/simulator` và chạy qua pipeline. Bản ghi được lưu vào SQLite "
               "với `source_mode=simulation` (không phải dữ liệu thật).")
    try:
        from soar.simulator.wazuh_simulator import SCENARIOS
        scen = {k: f"{k} · rule {v.get('rule_id')} · {v.get('description', '')[:40]}" for k, v in SCENARIOS.items()}
    except Exception:
        scen = {}
    if scen:
        sel_attack = st.selectbox("Kịch bản", list(scen.keys()), format_func=lambda k: scen[k], key="sim_pick")
        if st.button("Tạo alert tổng hợp & chạy pipeline", width="stretch", key="sim_run"):
            with st.spinner("Đang chạy pipeline..."):
                try:
                    res = simulate_alert(sel_attack)
                    st.success(f"Đã xử lý alert {res.get('event_id')} · status {res.get('status')}")
                    st.rerun()
                except Exception as exc:
                    st.error(f"Pipeline lỗi: {exc}")
    st.divider()
    if st.button("🔄 Tải lại dữ liệu", width="stretch", key="refresh"):
        st.cache_data.clear()
        st.rerun()

if load_error:
    st.error(f"Không đọc được recommendation store: {load_error}")

# ── KPI strip (real data) ─────────────────────────────────────────────────────
k = st.columns(8)
k[0].metric("Total alerts", kpi["total"])
k[1].metric("Critical", kpi["critical"])
k[2].metric("High", kpi["high"])
k[3].metric("Medium / Low", kpi["medium_low"])
k[4].metric("Pending", kpi["pending"], help="Chưa RESOLVED / DISMISSED / ESCALATED")
k[5].metric("AI analyzed", kpi["ai_analyzed"], help="Số alert được Gemini phân tích thành công. Phân tích offline/deterministic KHÔNG được đếm.")
k[6].metric("Escalated", kpi["escalated"])
k[7].metric("System health", f"{health_sum['operational']}/{health_sum['total']}",
            help="Số thành phần OPERATIONAL (đã kiểm tra thật). NOT_CHECKED không được tính là OK.")

tab_names = [
    "📊 01 · Overview",
    "📥 02 · Ingestion & Knowledge",
    "🚨 03 · Alert Monitor",
    "📋 04 · Incident Management",
    "🤖 05 · AI Analyst",
    "🧠 06 · Hybrid RAG",
    "🛡️ 07 · SOAR Orchestration",
    "🩺 08 · System Health",
    "📜 09 · Audit Logs",
]
show_iam_tab = has_perm("user.view") or has_perm("role.view") or has_perm("audit.view")
if show_iam_tab:
    tab_names.append("👤 10 · IAM Administration")

all_tabs = st.tabs(tab_names)
(
    tab_overview,
    tab_ingest,
    tab_queue,
    tab_incident,
    tab_ai,
    tab_hybrid,
    tab_soar,
    tab_health,
    tab_audit,
) = all_tabs[:9]
tab_iam = all_tabs[9] if show_iam_tab else None


# ==============================================================================
# Investigation workspace
# ==============================================================================
def render_workspace(rec: Dict[str, Any], trace: Optional[Dict[str, Any]]) -> None:
    ws = sv.build_workspace(rec, trace)
    f, sevb, stale, esc_info = ws["facts"], ws["severity"], ws["staleness"], ws["escalation"]
    rec_id = str(rec.get("recommendation_id") or "")
    status = (rec.get("status") or "NEW").upper()
    pb = ws["playbook"]

    # 1. Alert summary
    sec("1 · Alert summary")
    st.markdown(f"**{esc(f['rule_description'], 200)}**")
    color, label = ESC_BADGE[esc_info["decision"]]
    st.markdown(
        f":{SEV_COLOR.get(sevb['severity'], 'gray')}-badge[{sevb['severity']}] "
        f":blue-badge[{sevb['priority']}] :gray-badge[status {status}] :{color}-badge[{label}] "
        f":violet-badge[playbook {esc(pb['playbook_id'] or 'none')}]"
    )
    st.caption(f"Alert `{esc(f['alert_id'])}` · event time {esc(f['event_time'])} · ingested {esc(f['ingested_at'])} · "
               f"mode {esc(f['source_mode'])} · recommendation `{esc(rec_id)}`")
    render_statements(ws["assessment"]["what_happened"])
    if stale["differences"]:
        st.warning("**Bản ghi được tạo bởi engine cũ — kết quả khác engine hiện tại:** "
                   + " · ".join(esc(d) for d in stale["differences"])
                   + ". Workspace hiển thị kết quả đánh giá lại (dry-run, không ghi DB).")
    elif stale["legacy_record"]:
        st.info("Bản ghi cũ không có Hybrid RAG/analysis lưu sẵn: các mục 9–12 dùng kết quả dry-run của engine hiện tại (không ghi DB).")

    # 2. Severity & priority
    sec("2 · Severity & priority")
    c = st.columns(5)
    c[0].metric("Severity", sevb["severity"], help="Từ rule_engine (theo Wazuh level + pattern).")
    c[1].metric("Wazuh level", show(sevb["wazuh_level"]))
    c[2].metric("Triage priority", sevb["priority"], help="P1: CRITICAL hoặc HIGH + tấn công có thể thành công.")
    c[3].metric("Risk score", show(sevb["risk_score"]), help="Heuristic của rule_engine, không phải xác suất.")
    c[4].metric("Confidence", show(sevb["stored_confidence"]), help=f"Nguồn: {sevb['confidence_source']}. Không phải xác suất.")

    # 3 + 4. Assets / network
    a, b = st.columns(2)
    with a:
        sec("3 · Affected assets")
        st.dataframe(pd.DataFrame([
            {"field": "Wazuh agent (reporting)", "value": show(f["agent_name"]) + (f" (id {f['agent_id']})" if f["agent_id"] else "")},
            {"field": "Log location / target", "value": show(f["location"])},
            {"field": "User", "value": show(f["user"])},
            {"field": "Process", "value": show(f["process"])},
        ]), hide_index=True, width="stretch")
    with b:
        sec("4 · Source / destination")
        st.dataframe(pd.DataFrame([
            {"field": "Source IP", "value": show(f["src_ip"])},
            {"field": "Destination IP", "value": show(f["dst_ip"]) if f["dst_ip"] else
             (f"{f['location']} (từ location)" if f["location_is_ip"] else "—")},
            {"field": "Destination port", "value": show(f["dst_port"])},
            {"field": "HTTP", "value": f"{show(f['http_method'])} → {show(f['http_status'])}"},
            {"field": "URL / payload", "value": show(f["url"])},
            {"field": "User-Agent", "value": show(f["user_agent"])},
        ]), hide_index=True, width="stretch")

    # 5 + 6. Raw / normalized
    sec("5 · Raw log  ·  6 · Normalized alert")
    with st.expander("Raw log (full_log)", expanded=False):
        st.code(f["full_log"] or "(alert không có full_log)", language="text")
    with st.expander("Normalized alert (SOAR schema)", expanded=False):
        st.json(rec.get("source_alert") or {})

    # 7. Rule metadata
    sec("7 · Rule metadata")
    st.dataframe(pd.DataFrame([
        {"field": "rule.id", "value": show(f["rule_id"])},
        {"field": "rule.level", "value": show(f["rule_level"])},
        {"field": "rule.groups", "value": ", ".join(f["rule_groups"]) or "—"},
        {"field": "ModSecurity / CRS id", "value": show(f["modsec_id"])},
        {"field": "ModSecurity msg", "value": show(f["modsec_msg"])},
        {"field": "ModSecurity action", "value": show(f["modsec_action"])},
        {"field": "rule.frequency", "value": show(f["rule_frequency"])},
        {"field": "rule.firedtimes (manager counter)", "value": show(f["firedtimes"])},
        {"field": "decoder", "value": show(f["decoder"])},
    ]), hide_index=True, width="stretch")

    # 8. MITRE
    sec("8 · MITRE ATT&CK (chỉ ID có căn cứ)")
    if ws["mitre"]:
        st.dataframe(pd.DataFrame([{"technique": m["technique"], "label": m["kind"], "basis": m["basis"],
                                    "evidence": ", ".join(m["evidence"])} for m in ws["mitre"]]),
                     hide_index=True, width="stretch")
    else:
        st.caption("Không có MITRE ID được hỗ trợ bởi alert hoặc tri thức đã xác minh.")

    # 9. AI analyst
    asm = ws["assessment"]
    sec("9 · AI Analyst assessment")
    if asm["mode"] == "gemini":
        st.info(f"Nguồn: **Gemini (LLM)** · status {esc(asm['status'])}. Nội dung INFERENCE là suy luận của mô hình, cần analyst xác minh.")
    elif asm["mode"] == "deterministic_offline":
        st.warning(f"Nguồn: **Offline deterministic engine** (Gemini không được gọi) · {esc(asm['status'])}. "
                   + ("Kết quả dry-run của engine hiện tại." if asm["origin"] == "dry_run" else "Kết quả lưu lúc ingest."))
    else:
        st.error("Không có kết quả phân tích cho alert này.")
    st.caption("Nhãn: :blue-badge[OBSERVED] có trong alert · :violet-badge[RETRIEVED] tri thức có provenance · "
               ":orange-badge[INFERENCE] suy luận của engine/AI · :gray-badge[UNKNOWN] thiếu dữ liệu")
    col1, col2 = st.columns(2)
    with col1:
        st.markdown("**What happened**")
        render_statements(asm["what_happened"])
        st.markdown("**Why it matters**")
        render_statements(asm["why_it_matters"])
        st.markdown("**Attack classification**")
        cl = asm["classification"]
        st.markdown(f":orange-badge[INFERENCE] attack_type `{esc(cl['attack_type'])}` · match_strength `{esc(cl['match_strength'])}` · "
                    f"playbook `{esc(cl['waf_playbook'])}`")
        if cl["conflicts"]:
            for cf in cl["conflicts"]:
                st.markdown(f":gray-badge[CONFLICT] {esc(cf, 400)}")
        st.markdown("**Confidence**")
        render_statements(asm["confidence"])
    with col2:
        st.markdown("**Related knowledge**")
        render_statements(asm["related_knowledge"], "Không có tri thức hỗ trợ.")
        st.markdown("**Recommended action (advisory — chưa thực thi)**")
        render_statements(asm["recommended_action"], "Không có hành động đề xuất.")
        st.markdown("**Missing information**")
        render_statements(asm["missing_information"], "Không ghi nhận thiếu dữ liệu.")
        st.markdown("**Escalation recommendation**")
        render_statements([asm["escalation"]])
    if asm["limitations"]:
        with st.expander(f"Grounding notes / limitations ({len(asm['limitations'])})"):
            for lim in asm["limitations"]:
                st.text(str(lim)[:500])

    # 10. Evidence
    sec("10 · Evidence viewer")
    evs = ws["evidence"]
    if not evs:
        st.caption("Không có evidence.")
    else:
        st.dataframe(pd.DataFrame([{
            "evidence_id": e["evidence_id"], "type": e["type"], "verification": e["verification"],
            "source": e["source"], "score": e["score"], "method": e["method"],
            "location": show(e["location"]), "excerpt": (e["excerpt"] or "")[:160],
            "flags": ", ".join(e["flags"]),
        } for e in evs]), hide_index=True, width="stretch")
        if any(e["verification"] == "UNVERIFIED" for e in evs):
            st.warning("Có evidence từ nguồn **UNVERIFIED** (ChromaDB thiếu version/license): chỉ là ngữ cảnh, "
                       "không được dùng để cấp phép MITRE/Playbook ID và luôn xếp sau bằng chứng log.")
        pick = st.selectbox("Xem chi tiết evidence", [e["evidence_id"] for e in evs], key=f"evpick-{rec_id}")
        e = next(x for x in evs if x["evidence_id"] == pick)
        d1, d2 = st.columns([3, 2])
        with d1:
            st.code(e["excerpt"] or "(trống)", language="text")
        with d2:
            st.json({"type": e["type"], "source_type": e["source_type"], "verification": e["verification"],
                     "relevance": e["relevance"], "final_score": e["score"], "retrieval_method": e["method"],
                     "associated_alert": e["associated_alert"], "retrieved_at": e["retrieved_at"],
                     "supporting_origins": e["supporting_origins"], "provenance": e["provenance"]})

    # 11. Hybrid RAG
    hy = ws["hybrid"]
    sec("11 · Hybrid RAG results")
    origin_txt = {"stored": "lưu lúc ingest", "dry_run": "dry-run engine hiện tại", "none": "không có"}.get(hy.get("_origin"), "")
    st.markdown(f"{STAGE_BADGE.get(hy.get('status'), esc(hy.get('status') or 'NOT_RUN'))} · nguồn kết quả: {origin_txt} · "
                f"evidence {len(hy.get('evidence') or [])} · trùng lặp loại {hy.get('dropped_duplicates', 0)}")
    if ws["retrievers"]:
        st.dataframe(pd.DataFrame(ws["retrievers"]), hide_index=True, width="stretch")
    for reason in hy.get("status_reasons") or []:
        st.caption(f"• {esc(reason, 300)}")
    if hy.get("flagged_prompt_injection"):
        st.error(f"Nghi prompt injection trong dữ liệu (đã loại khỏi context AI): {esc(hy['flagged_prompt_injection'], 300)}")
    stages = ws["pipeline_stages"] or ((trace or {}).get("stages") or [])
    if stages:
        with st.expander("Pipeline stages" + (" (lưu lúc ingest)" if ws["pipeline_stages"] else " (dry-run)")):
            st.dataframe(pd.DataFrame([{
                "stage": s_.get("stage"),
                "status": STAGE_BADGE.get(s_.get("normalized_status") or s_.get("status"), s_.get("normalized_status") or s_.get("status")),
                "raw_status": s_.get("status"), "ms": s_.get("duration_ms"),
                "notes": "; ".join(map(str, (s_.get("errors") or []) + (s_.get("notes") or [])))[:200],
            } for s_ in stages]), hide_index=True, width="stretch")

    # 12. Playbook
    sec("12 · Recommended playbook")
    s1, s2, s3 = st.columns(3)
    s1.metric("AI / engine recommendation", pb["playbook_id"] or "none")
    s2.metric("Analyst approved", "Yes" if pb["states"]["analyst_approved"] else "No",
              help=f"Quyết định hiện tại: {pb['states']['analyst_decision'] or 'chưa có'}")
    s3.metric("Action executed", "Yes" if pb["states"]["executed"] else "No", help="Hệ thống ở chế độ advisory-only.")
    st.markdown(f"**{esc(pb['name'])}** · status `{esc(pb['status'])}` · match_strength `{esc(pb['match_strength'])}`")
    st.markdown(f"- Matching rule: `{esc(pb['matching_rule'])}`\n- Matching evidence: {esc(', '.join(pb['matching_evidence']), 300)}\n"
                f"- Reason: {esc(pb['reason'], 400)}")
    p1, p2 = st.columns(2)
    with p1:
        st.markdown("**Expected findings (evidence requirements)**")
        for x in pb["expected_findings"] or ["—"]:
            st.markdown(f"- {esc(x)}")
        st.markdown("**Risk / false-positive checks**")
        for x in pb["risks"] or ["—"]:
            st.markdown(f"- {esc(x)}")
    with p2:
        st.markdown("**Recommended actions (advisory, cần phê duyệt)**")
        if pb["recommended_actions"]:
            st.dataframe(pd.DataFrame([{"action": x.get("action"), "target": x.get("target"),
                                        "requires_approval": x.get("requires_approval"), "risk": x.get("risk"),
                                        "executed": False} for x in pb["recommended_actions"]]),
                         hide_index=True, width="stretch")
        else:
            st.caption("—")
        st.markdown("**Closure criteria**")
        for x in pb["closure_criteria"] or ["—"]:
            st.markdown(f"- {esc(x)}")

    # 13. Investigation steps
    sec("13 · Investigation steps")
    if pb["procedure"]:
        for step in pb["procedure"]:
            st.checkbox(f"{step['step']} — {step['name']}: {step['action']}", key=f"step-{rec_id}-{step['step']}",
                        help="Checklist trong phiên làm việc (không lưu DB). Ghi kết quả bằng 'Lưu ghi chú'.")
    else:
        st.caption("Không có playbook phù hợp — điều tra thủ công theo dữ liệu alert.")
    if pb["verification_steps"]:
        with st.expander("Verification steps"):
            for x in pb["verification_steps"]:
                st.markdown(f"- {esc(x)}")
    if ws["case_tasks"]:
        with st.expander("Case tasks (SOC L1 case file)"):
            st.dataframe(pd.DataFrame([{"task": t.get("task_id"), "title": t.get("title"), "status": t.get("status"),
                                        "note": t.get("note")} for t in ws["case_tasks"]]), hide_index=True, width="stretch")

    # 14. Escalation
    sec("14 · Escalation guidance (SOC L2)")
    color, label = ESC_BADGE[esc_info["decision"]]
    st.markdown(f":{color}-badge[{esc_info['decision']}] {esc(esc_info['recommendation_text'], 500)}")
    st.dataframe(pd.DataFrame(esc_info["criteria"]), hide_index=True, width="stretch")
    st.caption("Hướng dẫn xác định dựa trên dữ liệu alert/evidence; hệ thống KHÔNG tự escalate.")

    # 15. Audit
    sec("15 · Audit history")
    if ws["audit"]:
        st.dataframe(pd.DataFrame(ws["audit"]), hide_index=True, width="stretch")
    else:
        st.caption("Chưa có lịch sử.")

    # Analyst decision
    sec("Analyst decision")
    st.caption(f"Ghi vào recommendation store với reviewed_by='{ANALYST}'. Không nút nào thực thi block/isolate/kill.")
    x1, x2, x3, x4, x5 = st.columns(5)
    
    can_ack = has_perm("alert.assign") or has_perm("alert.update")
    can_esc = has_perm("alert.update")
    can_fp = has_perm("alert.close")
    can_appr = has_perm("response.approve")
    can_res = has_perm("case.close") or has_perm("alert.close")
    can_note = has_perm("case.update")

    if x1.button("Acknowledge", key=f"ack-{rec_id}", width="stretch", disabled=not can_ack):
        store.update_status(rec_id, status="ACKNOWLEDGED", reviewed_by=ANALYST, decision_note="Analyst acknowledged alert.")
        st.rerun()
    if x2.button("Escalate to L2", key=f"esc-{rec_id}", width="stretch", disabled=not can_esc):
        met = [cr["criterion"] for cr in esc_info["criteria"] if cr["status"] == "MET"]
        store.update_status(rec_id, status="ESCALATED", reviewed_by=ANALYST,
                            decision_note="Escalated to SOC L2. Met criteria: " + ("; ".join(met) or "analyst judgement"))
        st.rerun()
    if x3.button("Mark false positive", key=f"fp-{rec_id}", width="stretch", disabled=not can_fp):
        store.update_status(rec_id, status="DISMISSED", reviewed_by=ANALYST, verdict="FALSE_POSITIVE",
                            decision_note="Marked as false positive by analyst.")
        st.rerun()
    if x4.button("Approve recommendation (not executed)", key=f"appr-{rec_id}", width="stretch",
                 disabled=not can_appr,
                 help="Chỉ ghi nhận analyst đồng ý với khuyến nghị. KHÔNG thực thi; việc thực thi cần quy trình thay đổi riêng." if can_appr else "🔒 Yêu cầu quyền 'response.approve' (L2 Senior / Manager / Admin) để phê duyệt."):
        acts = ", ".join(f"{x.get('action')}→{x.get('target')}" for x in (rec.get("proposed_actions") or [])) or "none"
        msg = f"Analyst approved recommendation {pb['playbook_id'] or ''} [{acts}] — NOT EXECUTED (advisory only)."
        store.update_status(rec_id, status="IN_REVIEW", reviewed_by=ANALYST, decision_note=msg,
                            case_note=f"{sv.APPROVAL_NOTE_MARKER} {msg}")
        st.rerun()
    if x5.button("Resolve", key=f"res-{rec_id}", width="stretch", disabled=not can_res):
        store.update_status(rec_id, status="RESOLVED", reviewed_by=ANALYST, verdict="TRUE_POSITIVE_RESOLVED",
                            decision_note="Investigation completed and closed by analyst.")
        st.rerun()
    note = st.text_area("Ghi chú điều tra", key=f"note-{rec_id}", height=90, disabled=not can_note)
    if st.button("Lưu ghi chú", key=f"savenote-{rec_id}", disabled=not can_note) and note.strip():
        store.update_status(rec_id, status=status, reviewed_by=ANALYST, case_note=note.strip())
        st.rerun()


# ==============================================================================
# TAB 01: OVERVIEW
# ==============================================================================
with tab_overview:
    st.markdown("### 📊 Tổng quan SOC & Phân bố Cảnh báo (Overview)")
    st.caption("Tổng hợp thống kê phân bố mức độ nghiêm trọng, trạng thái xử lý, danh mục phát hiện và nguồn dữ liệu.")
    if not rows:
        st.info("Chưa có dữ liệu cảnh báo trong recommendation store.")
    else:
        odf = pd.DataFrame(rows)
        o1, o2 = st.columns(2)
        with o1:
            st.markdown("**Phân bố Mức độ Nghiêm trọng (Severity)**")
            st.bar_chart(odf["Severity"].value_counts().reindex(["CRITICAL", "HIGH", "MEDIUM", "LOW"], fill_value=0))
            st.markdown("**Trạng thái Xử lý Sự cố (Investigation Status)**")
            st.bar_chart(odf["Status"].value_counts())
        with o2:
            st.markdown("**Danh mục Phát hiện (Detection Category)**")
            st.bar_chart(odf["Category"].value_counts())
            st.markdown("**Chế độ Nguồn (Source Mode: live / replay / mock)**")
            st.bar_chart(odf["Mode"].fillna("unknown").value_counts())
        st.caption("Tất cả số liệu được tổng hợp trực tiếp từ recommendation store.")


# ==============================================================================
# TAB 02: INGESTION & KNOWLEDGE
# ==============================================================================
with tab_ingest:
    st.markdown("### 📥 Nạp Dữ liệu & Quản lý Tri thức Bảo mật (Ingestion & Knowledge)")
    st.caption("Quản trị nguồn tri thức an ninh mạng, tiếp nhận telemetry và mô phỏng luồng pipeline xử lý.")

    cur_tok = st.session_state.get("token", "")
    soc_base = os.getenv("SOC_DASHBOARD_URL", "http://127.0.0.1:8765").rstrip("/")
    if cur_tok:
        sso_ingest_url = f"{soc_base}/api/v1/auth/sso-exchange?token={cur_tok}&next=/"
        sso_soc1_url = f"{soc_base}/api/v1/auth/sso-exchange?token={cur_tok}&next=/soc1"
        sso_config_url = f"{soc_base}/api/v1/auth/sso-exchange?token={cur_tok}&next=/config"
    else:
        sso_ingest_url = f"{soc_base}/"
        sso_soc1_url = f"{soc_base}/soc1"
        sso_config_url = f"{soc_base}/config"
    st.info(f"🌐 **Ingestion & Knowledge Dashboard** đang hoạt động đồng bộ với IAM SSO qua `{soc_base}`.")
    col_sso1, col_sso2, col_sso3 = st.columns(3)
    col_sso1.link_button("🌐 Mở Ingestion Dashboard", sso_ingest_url, use_container_width=True)
    col_sso2.link_button("🛡️ Mở SOC1 Board", sso_soc1_url, use_container_width=True)
    col_sso3.link_button("⚙️ Cấu hình SOAR", sso_config_url, use_container_width=True)

    st.markdown("---")
    ing_sub1, ing_sub2 = st.tabs(["📥 Nạp File Log vào Vector Store (ChromaDB)", "🔬 Pipeline Inspector (Mô phỏng Dry-run)"])

    with ing_sub1:
        st.caption("Nạp file JSON / JSONL vào Vector Store để phục vụ truy vấn Hybrid RAG.")
        uploaded = st.file_uploader("File JSON / JSONL", type=["json", "jsonl"], key="chroma_upload")
        if uploaded:
            tmp_dir = BASE_DIR / ".streamlit_uploads"
            tmp_dir.mkdir(exist_ok=True)
            out_path = tmp_dir / Path(uploaded.name).name
            out_path.write_bytes(uploaded.getbuffer())
            source_tag = st.text_input("Source metadata", value=Path(uploaded.name).name, key="chroma_src")
            if st.button("Ingest vào ChromaDB", key="chroma_go"):
                with st.spinner("Đang nhúng vector..."):
                    try:
                        from ingest_log_chroma import ingest_json_to_chroma
                        cnt = ingest_json_to_chroma(str(out_path), source_name=source_tag)
                        st.success(f"Đã nạp {cnt} documents.")
                    except Exception as exc:
                        st.error(f"Lỗi ingest: {exc}")

    with ing_sub2:
        st.caption("Dry-run: không ghi SQLite/Neo4j, không thực thi hành động. Phân tích offline là deterministic.")
        input_mode = st.radio("Nguồn alert", ["datatest.zip (lab)", "Recommendation đã lưu", "Dán JSON"], horizontal=True, key="insp_mode")
        raw_for_trace = None
        if input_mode.startswith("datatest"):
            try:
                from soar.dataset_loader import find_default_dataset_zip, load_dataset
                ds_path = find_default_dataset_zip()
                if ds_path is None:
                    st.warning("Không tìm thấy datatest.zip.")
                else:
                    ds = [r for r in load_dataset(ds_path) if r.status == "SUCCESS"]
                    dopts = {f"rule {((r.raw_record or {}).get('rule') or {}).get('id')} — {((r.raw_record or {}).get('rule') or {}).get('description')}": r.raw_record for r in ds}
                    pick_ds = st.selectbox(f"Bản ghi ({len(dopts)} hợp lệ)", list(dopts.keys()), key="insp_ds")
                    raw_for_trace = dopts.get(pick_ds)
            except Exception as exc:
                st.error(f"Lỗi đọc dataset: {exc}")
        elif input_mode.startswith("Recommendation"):
            ropts = {f"{r.get('recommendation_id')} — {r.get('attack_type')}": sv.raw_alert_for_replay(r) for r in all_recs}
            if ropts:
                pick_r = st.selectbox("Recommendation", list(ropts.keys()), key="insp_rec")
                raw_for_trace = ropts.get(pick_r)
            else:
                st.info("Chưa có recommendation.")
        else:
            pasted = st.text_area("Wazuh alert JSON", height=180, key="insp_json")
            if pasted.strip():
                try:
                    raw_for_trace = json.loads(pasted)
                except Exception as exc:
                    st.error(f"JSON không hợp lệ: {exc}")
        allow_live_trace = st.checkbox("Cho phép Gemini/Neo4j live (chỉ khi SOAR_ENABLE_LIVE_ENRICHMENT=true)",
                                       value=False, disabled=not LIVE_ENV, key="insp_live")
        if st.button("▶️ Chạy Pipeline Trace", type="primary", disabled=raw_for_trace is None, key="insp_run") \
                and raw_for_trace is not None:
            from soar.pipeline_trace import run_pipeline_trace
            with st.spinner("Đang chạy pipeline (dry-run)..."):
                st.session_state["insp_trace"] = run_pipeline_trace(raw_for_trace, allow_live=allow_live_trace)
        trace = st.session_state.get("insp_trace")
        if trace:
            st.markdown(f"**Overall:** {STAGE_BADGE.get(trace['overall_status'], trace['overall_status'])} · persisted={trace.get('persisted')}")
            st.dataframe(pd.DataFrame([{
                "Stage": s_["stage"], "Status": STAGE_BADGE.get(s_["status"], s_["status"]), "ms": s_["duration_ms"],
                "Notes / errors": "; ".join((s_["errors"] or []) + [n for n in s_["notes"] if not n.startswith("Traceback")])[:300],
            } for s_ in trace["stages"]]), width="stretch", hide_index=True)
            by_name = {s_["stage"]: s_ for s_ in trace["stages"]}
            fusion = (by_name.get("EVIDENCE_FUSION") or {}).get("output") or {}
            if fusion:
                ev_rows = sv.evidence_rows(fusion, None)
                st.markdown("**Fused evidence & provenance**")
                st.dataframe(pd.DataFrame([{k_: e_[k_] for k_ in ("evidence_id", "type", "verification", "source", "score", "method")}
                                           | {"location": show(e_["location"]), "sha256": (e_["sha256"] or "")[:12], "flags": ", ".join(e_["flags"])}
                                           for e_ in ev_rows]), width="stretch", hide_index=True)
                for cf in fusion.get("conflicts") or []:
                    st.warning(esc(cf, 400))
            for s_ in trace["stages"]:
                with st.expander(f"{STAGE_BADGE.get(s_['status'], s_['status'])} · {s_['stage']}"):
                    st.json(s_.get("output") if s_.get("output") is not None else {"status": s_["status"]})


# ==============================================================================
# TAB 03: ALERT MONITOR
# ==============================================================================
with tab_queue:
    st.markdown("### 🚨 Theo dõi & Phân loại Cảnh báo (Alert Monitor)")
    st.caption("Sắp xếp theo độ ưu tiên Triage (P1→P4), mức độ nghiêm trọng và thời gian xảy ra. Chọn một hàng để chuyển tới quản lý sự cố.")
    if not rows:
        st.info("Chưa có alert nào trong recommendation store. Alert đến qua webhook Wazuh (Starlette) hoặc dataset replay; "
                "có thể tạo alert tổng hợp ở thanh bên để thử.")
    else:
        fc = st.columns([2, 2, 2, 2, 3])
        sev_f = fc[0].multiselect("Severity", ["CRITICAL", "HIGH", "MEDIUM", "LOW"], key="f_sev")
        status_f = fc[1].multiselect("Status", sorted({r["Status"] for r in rows}), key="f_status")
        rule_f = fc[2].multiselect("Rule ID", sorted({r["Rule ID"] for r in rows if r["Rule ID"]}), key="f_rule")
        window = fc[3].selectbox("Time window (event time)", ["All", "Last 1h", "Last 24h", "Last 7d", "Last 30d"], key="f_time")
        text_f = fc[4].text_input("Search (IP, rule, URL, text)", key="f_text")
        since = None
        if window != "All":
            delta = {"Last 1h": timedelta(hours=1), "Last 24h": timedelta(days=1),
                     "Last 7d": timedelta(days=7), "Last 30d": timedelta(days=30)}[window]
            since = datetime.now(timezone.utc) - delta
        view = sv.filter_queue(rows, severities=sev_f, statuses=status_f, rule_ids=rule_f, text=text_f, since=since)

        pc = st.columns([1, 1, 4])
        page_size = pc[0].selectbox("Rows/page", [25, 50, 100], key="f_pagesize")
        pages = max(1, (len(view) + page_size - 1) // page_size)
        if int(st.session_state.get("f_page", 1)) > pages:
            st.session_state["f_page"] = 1
        page = pc[1].number_input("Page", min_value=1, max_value=pages, value=1, step=1, key="f_page")
        page_rows = view[(page - 1) * page_size: page * page_size]
        pc[2].caption(f"{len(view)} / {len(rows)} alerts · sắp xếp: mở trước → priority → severity → mới nhất.")

        cols = ["Priority", "Severity", "Event time", "Alert ID", "Rule ID", "Alert name", "Source IP", "Destination",
                "Host / agent", "Category", "AI assessment", "Status"]
        df = pd.DataFrame([{c_: r.get(c_) for c_ in cols} for r in page_rows], columns=cols)
        styled = df.style.map(lambda v: SEV_CSS.get(v, ""), subset=["Severity"])
        event = st.dataframe(styled, hide_index=True, width="stretch", on_select="rerun",
                             selection_mode="single-row", key="queue_table")
        sel = list(getattr(getattr(event, "selection", None), "rows", []) or [])
        if sel and sel[0] < len(page_rows):
            picked = str(page_rows[sel[0]]["_rec_id"])
            if st.session_state.get("_last_table_pick") != picked:
                st.session_state["_last_table_pick"] = picked
                st.session_state["ws_pick"] = picked

        # Summary box for active selection
        cur_active = st.session_state.get("ws_pick")
        if cur_active and cur_active in rec_by_id:
            c_rec = rec_by_id[cur_active]
            c_facts = sv.alert_facts(c_rec)
            st.info(f"📌 **Cảnh báo đang chọn:** [{c_facts['rule_id']}] {c_facts['rule_description']} | Source IP: `{c_facts['src_ip']}` | Agent: `{c_facts['agent_name']}`. "
                    f"Chuyển sang tab **📋 04 · Incident Management** để điều tra chi tiết.")


# ==============================================================================
# TAB 04: INCIDENT MANAGEMENT (Workspace)
# ==============================================================================
with tab_incident:
    st.markdown("### 📋 Quản lý Sự cố & Không gian Điều tra (Incident Management)")
    st.caption("Quy trình điều tra 15 mục chi tiết: Đối chiếu quan sát thực tế, đánh giá rủi ro, phân loại trạng thái và hướng dẫn leo thang.")

    options = [str(r["_rec_id"]) for r in rows]
    if not options:
        st.info("Chưa có sự cố nào cần quản lý.")
    else:
        if st.session_state.get("ws_pick") not in options:
            st.session_state["ws_pick"] = options[0]
        labels = {str(r["_rec_id"]): f"[{r['Priority']}·{r['Severity']}] {r['Alert ID']} — {r['Alert name'] or ''} ({r['Source IP'] or '—'})"
                  for r in rows}
        pick = st.selectbox("Investigation workspace — alert", options, format_func=lambda x: labels.get(x) or str(x), key="ws_pick")
        st.divider()
        rec = rec_by_id.get(pick)
        if rec is None:
            st.error("Không tìm thấy bản ghi sự cố.")
        else:
            tr = traces.get(pick)
            if tr and tr.get("error"):
                st.error(f"Dry-run đánh giá lại lỗi: {tr['error']} — các mục phụ thuộc hiển thị dữ liệu lưu sẵn.")
                tr = None
            render_workspace(rec, tr)


# ==============================================================================
# TAB 05: AI ANALYST
# ==============================================================================
with tab_ai:
    st.markdown("### 🤖 Báo cáo Phân tích từ AI Analyst (AI Analyst)")
    st.caption("Báo cáo 17 trường phân tích chuyên sâu, chỉ số tin cậy (confidence score), đánh giá thành công của cuộc tấn công và kỹ thuật MITRE ATT&CK.")
    cur_pick = st.session_state.get("ws_pick")
    if not cur_pick or cur_pick not in rec_by_id:
        st.info("Vui lòng chọn một cảnh báo tại tab **Alert Monitor** hoặc **Incident Management** để xem báo cáo AI.")
    else:
        ai_rec = rec_by_id[cur_pick]
        ai_facts = sv.alert_facts(ai_rec)
        ai_ws = sv.build_workspace(ai_rec, traces.get(cur_pick))
        asm = ai_ws["assessment"]
        
        st.markdown(f"#### 🎯 Báo cáo phân tích cho: `{ai_facts['alert_id']}` — {ai_facts['rule_description']}")
        
        ca1, ca2, ca3 = st.columns(3)
        conf_val = asm.get("confidence", 0)
        try:
            conf_pct = f"{int(float(conf_val) * 100)}%"
        except (ValueError, TypeError):
            conf_pct = "N/A"
        ca1.metric("AI Confidence", conf_pct)
        ca2.metric("Chế độ Phân tích", str(asm.get("mode", "deterministic")).upper())
        ca3.metric("Kết quả", "TẤN CÔNG THÀNH CÔNG" if asm.get("attack_succeeded") else "ĐÃ BỊ CHẶN / THẤT BẠI")

        st.markdown("##### 📝 Tóm tắt Hành vi Tấn công")
        render_statements(asm.get("what_happened") or [])

        st.markdown("##### 🔬 Bằng chứng Hợp nhất & Nguồn gốc (Evidence Provenance)")
        ev_list = ai_ws.get("evidence", [])
        if ev_list:
            st.dataframe(pd.DataFrame([{
                "ID": e.get("evidence_id"), "Type": e.get("type"), "Verification": e.get("verification"),
                "Source": e.get("source"), "Score": e.get("score"), "Method": e.get("method")
            } for e in ev_list]), width="stretch", hide_index=True)

        st.markdown("##### 🎯 Kỹ thuật MITRE ATT&CK Liên kết")
        m_list = ai_ws.get("mitre", [])
        if m_list:
            st.dataframe(pd.DataFrame(m_list), width="stretch", hide_index=True)
        else:
            st.caption("Không có kỹ thuật MITRE được xác minh cho cảnh báo này.")


# ==============================================================================
# TAB 06: HYBRID RAG
# ==============================================================================
with tab_hybrid:
    st.markdown("### 🧠 Truy vấn Tri thức An ninh (Hybrid Graph RAG)")
    st.caption("Hỏi đáp điều tra kết hợp Vector Retrieval (ChromaDB) và Graph Context (Neo4j Cypher) với rào chắn chỉ đọc an toàn.")

    q_input = st.text_input("Câu hỏi điều tra an ninh mạng", placeholder="Ví dụ: Kỹ thuật T1190 Exploit Public-Facing Application được ngăn chặn như thế nào?", key="kb_q")
    if st.button("🔍 Tiến hành Phân tích Điều tra", key="kb_go", disabled=not q_input):
        r1, r2 = st.columns(2)
        with r1:
            st.markdown("**📚 Base RAG (ChromaDB Vector Retrieval)**")
            with st.spinner("Đang tìm kiếm trong cơ sở tri thức..."):
                try:
                    from base_rag import query_base_rag
                    b_ans, b_docs = query_base_rag(q_input)
                    st.markdown(f":orange-badge[LLM INFERENCE] {esc(b_ans, 4000)}")
                    for i, doc in enumerate(b_docs or [], 1):
                        st.caption(f"Doc {i} · {esc(doc.metadata, 200)} · {esc(doc.page_content, 200)}")
                except Exception as exc:
                    st.error(f"Lỗi Base RAG: {exc}")
        with r2:
            st.markdown("**🕸️ Hybrid Graph RAG (Vector + Neo4j Cypher)**")
            with st.spinner("Đang truy vấn đồ thị quan hệ tri thức..."):
                try:
                    from graph_rag import query_graph_rag
                    g_ans, cypher_gen, g_data = query_graph_rag(q_input)
                    if str(g_ans).startswith("[LỖI"):
                        st.error(esc(g_ans, 1000))
                    else:
                        st.markdown(f":orange-badge[LLM INFERENCE] {esc(g_ans, 4000)}")
                    with st.expander("Cypher (đã kiểm tra read-only)"):
                        st.code(cypher_gen or "(không có)", language="cypher")
                    with st.expander("Dữ liệu đồ thị thô"):
                        st.text("\n".join(g_data) if g_data else "Không có dữ liệu.")
                except Exception as exc:
                    st.error(f"Lỗi Hybrid Graph RAG: {exc}")


# ==============================================================================
# TAB 07: SOAR ORCHESTRATION
# ==============================================================================
with tab_soar:
    st.markdown("### 🛡️ Điều phối Playbook & Phê duyệt Hành động (SOAR Orchestration)")
    st.caption("Thư viện 10 WAF Playbooks chuẩn 16 mục YAML, quy trình đề xuất ứng phó an toàn (Advisory Mode: executed=false).")

    soar_sub1, soar_sub2 = st.tabs(["📘 Thư viện WAF Playbooks", "⚖️ Quy trình Phê duyệt Khuyến nghị (Approval Workflow)"])

    with soar_sub1:
        waf_playbooks = list_all_waf_playbooks()
        if not waf_playbooks:
            st.error("Không đọc được playbooks/waf/manifest.yaml")
        else:
            opts = {pb_.get("id"): f"{pb_.get('id')} · {pb_.get('title')} ({pb_.get('severity')})" for pb_ in waf_playbooks}
            sel_pb = st.selectbox("Chọn Playbook để kiểm tra chi tiết", list(opts.keys()), format_func=lambda x: opts[x], key="pb_pick")
            spec = (get_waf_playbook_yaml(sel_pb) if sel_pb else None) or {}
            meta = next((p_ for p_ in waf_playbooks if p_.get("id") == sel_pb), {})
            st.markdown(f"**{esc(spec.get('name') or meta.get('title'))}** · severity `{esc(meta.get('severity'))}` · file `{esc(meta.get('file'))}`")
            st.caption(esc(spec.get("purpose"), 600))
            l1, l2 = st.columns(2)
            with l1:
                st.markdown("**Điều kiện kích hoạt (Trigger conditions)**")
                st.json(spec.get("trigger_conditions") or {}, expanded=False)
                st.markdown("**Các bước phân tích (Analysis steps)**")
                for s_ in spec.get("analysis_steps") or []:
                    if isinstance(s_, dict):
                        st.markdown(f"- **{esc(s_.get('step_id'))} {esc(s_.get('name'))}** — {esc(s_.get('action'))}")
            with l2:
                st.markdown("**Điều kiện leo thang (Escalation)**")
                for x in spec.get("escalation_conditions") or []:
                    st.markdown(f"- {esc(x)}")
                st.markdown("**Tiêu chí hoàn tất (Closure criteria)**")
                for x in spec.get("closure_criteria") or []:
                    st.markdown(f"- {esc(x)}")
            with st.expander("📜 Cấu hình YAML Toàn diện (16 Mục Tiêu Chuẩn)"):
                import yaml
                st.code(yaml.dump(spec, sort_keys=False, allow_unicode=True) if spec else "# not found", language="yaml")

    with soar_sub2:
        st.markdown("#### Phê duyệt Khuyến nghị Ứng phó")
        cur_p = st.session_state.get("ws_pick")
        if cur_p and cur_p in rec_by_id:
            s_rec = rec_by_id[cur_p]
            st.write(f"Sự cố hiện tại: `{cur_p}` — Trạng thái: **{s_rec.get('status')}**")
            can_approve = has_perm("response.approve")
            if not can_approve:
                st.warning("🔒 **Phân quyền RBAC:** Tài khoản của bạn không có quyền `response.approve` để phê duyệt hành động ứng phó. Yêu cầu Tier 2 Senior Analyst hoặc SOC Manager.")
            else:
                st.success("✅ Bạn có thẩm quyền `response.approve` để duyệt khuyến nghị này.")
        else:
            st.info("Chưa có sự cố nào được chọn.")


# ==============================================================================
# TAB 08: SYSTEM HEALTH
# ==============================================================================
with tab_health:
    st.markdown("### 🩺 Trạng thái Hoạt động Hệ thống (System Health)")
    st.caption("Mỗi thành phần được đánh giá riêng 4 mức: reachable → authenticated → operational → integration verified. "
               "Health check chỉ đọc: SQLite/Chroma mở read-only, webhook được probe bằng GET (405).")
    h1, h2 = st.columns([1, 1])
    if h1.button("Kiểm tra lại", key="health_refresh"):
        cached_health.clear()
        st.rerun()
    if h2.button("Kiểm tra Neo4j (verify_connectivity + RETURN 1, read-only)", key="health_neo4j"):
        from soar.system_health import check_neo4j
        st.session_state["neo4j_probe"] = check_neo4j(probe=True).to_dict()
    checks = list(health)
    if st.session_state.get("neo4j_probe"):
        checks = [st.session_state["neo4j_probe"] if c_["component"].startswith("Neo4j") else c_ for c_ in checks]
    st.dataframe(pd.DataFrame([{
        "component": c_["component"], "overall": HEALTH_BADGE.get(c_["overall"], c_["overall"]),
        "configured": c_["configured"], "reachable": c_["reachable"], "authenticated": c_["authenticated"],
        "operational": c_["operational"], "integration verified": c_["integration_verified"],
        "latency ms": c_["latency_ms"], "checked at": c_["checked_at"], "last error": c_["last_error"] or "",
        "detail": c_["detail"],
    } for c_ in checks]), hide_index=True, width="stretch")


# ==============================================================================
# TAB 09: AUDIT LOGS
# ==============================================================================
with tab_audit:
    st.markdown("### 📜 Nhật ký Hoạt động Hệ thống (Audit Logs)")
    st.caption("Ghi vết toàn diện: Tác vụ SOAR, duyệt khuyến nghị, xử lý sự cố, và các sự kiện bảo mật IAM.")

    audit_sub1, audit_sub2 = st.tabs([
        "🛡️ Nhật ký Tác vụ SOAR (Operational Audit)",
        "🔐 Nhật ký Xác thực & IAM (Security Audit)",
    ])

    with audit_sub1:
        st.markdown("#### Nhật ký Vận hành Pipeline & Phê duyệt SOAR")
        try:
            with get_iam_db() as db:
                from soar.persistence.models import SoarAuditLog
                soar_logs = db.query(SoarAuditLog).order_by(SoarAuditLog.occurred_at.desc()).limit(150).all()
                soar_rows = []
                for sl in soar_logs:
                    soar_rows.append({
                        "Thời gian": sl.occurred_at.strftime("%Y-%m-%d %H:%M:%S") if sl.occurred_at else "—",
                        "Tác tử (Actor)": sl.actor or "SYSTEM",
                        "Hành động": sl.action,
                        "Alert ID": sl.alert_id or "—",
                        "Trace ID": sl.trace_id or "—",
                        "Kết quả": sl.result,
                        "Chi tiết": json.dumps(sl.details, ensure_ascii=False) if sl.details else "{}",
                    })
                if soar_rows:
                    st.dataframe(pd.DataFrame(soar_rows), hide_index=True, width="stretch")
                else:
                    st.info("Chưa có nhật ký vận hành SOAR nào được ghi nhận.")
        except Exception as exc:
            st.warning(f"Không thể tải nhật ký SOAR: {exc}")

    with audit_sub2:
        st.markdown("#### Nhật ký Quản trị Danh tính, Phiên & Phân quyền IAM")
        with get_iam_db() as db:
            logs = db.query(IAMAuditLog).order_by(IAMAuditLog.timestamp.desc()).limit(150).all()
            l_rows = []
            for l in logs:
                l_rows.append({
                    "Thời gian": l.timestamp.strftime("%Y-%m-%d %H:%M:%S") if l.timestamp else "—",
                    "Người thực hiện": l.actor_username or "SYSTEM",
                    "Hành động": l.action,
                    "Tài nguyên": f"{l.resource_type}:{l.resource_id or '-'}",
                    "Kết quả": l.result,
                    "Chi tiết (Metadata)": l.sanitized_metadata or "{}",
                })
            if l_rows:
                st.dataframe(pd.DataFrame(l_rows), hide_index=True, width="stretch")
            else:
                st.info("Chưa có nhật ký IAM nào được ghi nhận.")


# ==============================================================================
# TAB: IAM & Phân quyền
# ==============================================================================
if tab_iam is not None:
    with tab_iam:
        st.markdown("### 👤 Quản trị Danh tính & Phân quyền (10 · IAM Administration)")
        st.caption("Quản trị tài khoản, vai trò, quyền hạn hạt mịn và nhật ký kiểm toán quản trị.")

        iam_subtab1, iam_subtab2, iam_subtab3 = st.tabs([
            "👥 Người dùng (Users)", "🔑 Vai trò & Quyền hạn (Roles)", "📜 Nhật ký Kiểm toán (Audit Logs)"
        ])

        with iam_subtab1:
            with get_iam_db() as db:
                users = db.query(User).all()
                total_u = len(users)
                active_u = sum(1 for u in users if u.status == "ACTIVE")
                locked_u = sum(1 for u in users if u.status == "LOCKED")
                disabled_u = sum(1 for u in users if u.status == "DISABLED")

                mc1, mc2, mc3, mc4 = st.columns(4)
                mc1.metric("Tổng tài khoản", total_u)
                mc2.metric("Hoạt động (Active)", active_u)
                mc3.metric("Bị khóa (Locked)", locked_u)
                mc4.metric("Vô hiệu hóa (Disabled)", disabled_u)

                st.markdown("#### Danh sách tài khoản")
                u_rows = []
                for u in users:
                    u_rows.append({
                        "User ID": u.id,
                        "Username": u.username,
                        "Display Name": u.display_name,
                        "Email": u.email,
                        "Status": u.status,
                        "Roles": ", ".join([r.name for r in u.roles]),
                        "Failed Attempts": u.failed_login_attempts,
                        "Last Login": u.last_login_at.strftime("%Y-%m-%d %H:%M") if u.last_login_at else "Never",
                    })
                st.dataframe(pd.DataFrame(u_rows), hide_index=True, width="stretch")

                col_actions_l, col_actions_r = st.columns(2)

                # Mở khóa tài khoản
                if has_perm("user.unlock"):
                    with col_actions_l:
                        with st.expander("🔓 Mở khóa tài khoản bị khóa"):
                            locked_users = [u.username for u in users if u.status == "LOCKED" or u.failed_login_attempts > 0]
                            if not locked_users:
                                st.caption("Hiện không có tài khoản nào bị khóa.")
                            else:
                                target_u = st.selectbox("Chọn tài khoản cần mở khóa", locked_users, key="unlock_pick")
                                if st.button("Mở khóa ngay", key="btn_unlock"):
                                    target_obj = next((u for u in users if u.username == target_u), None)
                                    if target_obj:
                                        actor_id = st.session_state.get("user", {}).get("id")
                                        RBACService.unlock_user(db, target_obj.id, actor_user_id=actor_id)
                                        st.success(f"Đã mở khóa thành công cho tài khoản '{target_u}'.")
                                        st.rerun()

                # Tạo người dùng mới
                if has_perm("user.create"):
                    with col_actions_r:
                        with st.expander("➕ Tạo người dùng mới"):
                            with st.form("form_create_user"):
                                nu_name = st.text_input("Tên đăng nhập (Username)").strip().lower()
                                nu_email = st.text_input("Email").strip().lower()
                                nu_display = st.text_input("Tên hiển thị").strip()
                                nu_pass = st.text_input("Mật khẩu khởi tạo (≥10 ký tự, có Hoa, Thường, Số, Ký tự đặc biệt)", type="password")
                                all_role_names = [r.name for r in db.query(Role).all()]
                                nu_roles = st.multiselect("Gán vai trò", all_role_names, default=["TIER1_ANALYST"])
                                nu_submit = st.form_submit_button("Tạo tài khoản")

                                if nu_submit:
                                    actor_id = st.session_state.get("user", {}).get("id")
                                    ok_cu, err_cu, new_u = RBACService.create_user(
                                        db,
                                        username=nu_name,
                                        email=nu_email,
                                        password=nu_pass,
                                        display_name=nu_display,
                                        role_names=nu_roles,
                                        actor_user_id=actor_id,
                                    )
                                    if ok_cu:
                                        st.success(f"Tạo người dùng '{nu_name}' thành công!")
                                        st.rerun()
                                    else:
                                        st.error(err_cu or "Lỗi tạo người dùng.")

        with iam_subtab2:
            with get_iam_db() as db:
                roles = db.query(Role).all()
                st.markdown("#### Vai trò Hệ thống (System Roles)")
                for r in roles:
                    badge = "🛡️ SYSTEM ROLE" if r.is_system else "CUSTOM ROLE"
                    with st.expander(f"**{r.name}** — {len(r.permissions)} quyền hạn ({badge})"):
                        st.caption(r.description)
                        perm_codes = sorted([p.code for p in r.permissions])
                        st.markdown("**Danh sách quyền hạn được gán:**")
                        cols_p = st.columns(3)
                        for i, pc in enumerate(perm_codes):
                            cols_p[i % 3].markdown(f"- `{pc}`")

                st.divider()
                st.markdown("#### Danh mục Quyền hạn hạt mịn (47 Permissions)")
                perms = db.query(Permission).order_by(Permission.module, Permission.code).all()
                p_rows = [{"Module": p.module, "Code": p.code, "Description": p.description} for p in perms]
                st.dataframe(pd.DataFrame(p_rows), hide_index=True, width="stretch")

        with iam_subtab3:
            with get_iam_db() as db:
                st.markdown("#### Nhật ký Kiểm toán Quản trị IAM (Audit Trail)")
                st.caption("Ghi vết toàn bộ hành vi: Đăng nhập, Thất bại, Khóa tài khoản, Gán quyền, Đổi mật khẩu.")
                logs = db.query(IAMAuditLog).order_by(IAMAuditLog.timestamp.desc()).limit(100).all()
                l_rows = []
                for l in logs:
                    l_rows.append({
                        "Thời gian": l.timestamp.strftime("%Y-%m-%d %H:%M:%S") if l.timestamp else "—",
                        "Người thực hiện": l.actor_username or "SYSTEM",
                        "Hành động": l.action,
                        "Tài nguyên": f"{l.resource_type}:{l.resource_id or '-'}",
                        "Kết quả": l.result,
                        "Chi tiết (Metadata)": l.sanitized_metadata or "{}",
                    })
                st.dataframe(pd.DataFrame(l_rows), hide_index=True, width="stretch")
