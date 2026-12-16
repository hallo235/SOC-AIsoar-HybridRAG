"""
soar/iam/permission_catalog.py
Danh mục quyền hạn hạt mịn (Permissions Catalog), Ánh xạ bí danh (Permission Aliases)
và Định nghĩa 5 vai trò hệ thống doanh nghiệp (Enterprise Roles) theo Mission 4N.6.
Cung cấp hàm seed_permissions_and_roles() idempotent để khởi tạo cấu trúc IAM ban đầu.
"""

from __future__ import annotations

import logging
from typing import Dict, List, Set

from sqlalchemy.orm import Session

from soar.iam.models import Permission, Role, RolePermission

logger = logging.getLogger(__name__)

# =====================================================================
# 1. PERMISSIONS CATALOG (OFFICIAL MISSION 4N.6 + LEGACY COMPATIBILITY)
# =====================================================================

OFFICIAL_PERMISSIONS_CATALOG: List[Dict[str, str]] = [
    # Platform
    {"code": "platform.dashboard.read", "module": "platform", "description": "Xem tổng quan dashboard giám sát bảo mật"},
    {"code": "platform.config.read", "module": "platform", "description": "Xem cấu hình tham số hệ thống SOAR"},
    {"code": "platform.config.update", "module": "platform", "description": "Cập nhật tham số hệ thống SOAR"},
    {"code": "platform.health.read", "module": "platform", "description": "Xem trạng thái sức khỏe dịch vụ và tích hợp"},
    {"code": "platform.environment.read", "module": "platform", "description": "Xem thông tin môi trường thực thi SOAR"},
    {"code": "system.health_check", "module": "platform", "description": "Kiểm tra chẩn đoán sức khỏe hệ thống tích hợp"},
    {"code": "system.configure", "module": "platform", "description": "Cấu hình tham số hệ thống và AI pipeline"},
    {"code": "ingest.dlq.replay", "module": "ingest", "description": "Quyền phát lại sự kiện từ hàng đợi lỗi (DLQ)"},

    # Workflow Engineering
    {"code": "workflow.read", "module": "workflow", "description": "Xem định nghĩa luồng xử lý tự động SOAR"},
    {"code": "workflow.create", "module": "workflow", "description": "Tạo mới định nghĩa luồng xử lý tự động"},
    {"code": "workflow.update", "module": "workflow", "description": "Chỉnh sửa logic luồng xử lý tự động"},
    {"code": "workflow.validate", "module": "workflow", "description": "Kiểm định cú pháp và an toàn luồng xử lý"},
    {"code": "workflow.test", "module": "workflow", "description": "Chạy thử nghiệm luồng xử lý trong môi trường cô lập"},
    {"code": "workflow.publish", "module": "workflow", "description": "Phát hành phiên bản luồng xử lý đã kiểm định"},
    {"code": "workflow.rollback", "module": "workflow", "description": "Thu hồi hoặc rollback phiên bản luồng xử lý"},

    # Knowledge Engineering
    {"code": "knowledge.read", "module": "knowledge", "description": "Xem cơ sở tri thức an ninh và trạng thái nguồn"},
    {"code": "knowledge.source.read", "module": "knowledge", "description": "Xem danh mục nguồn tri thức (MITRE, Sigma, NVD, KEV)"},
    {"code": "knowledge.source.import", "module": "knowledge", "description": "Nạp dữ liệu từ nguồn tri thức an ninh"},
    {"code": "knowledge.validate", "module": "knowledge", "description": "Xác thực tính toàn vẹn và SHA-256 manifest tri thức"},
    {"code": "knowledge.index", "module": "knowledge", "description": "Lập chỉ mục tri thức vào Graph Neo4j / Vector ChromaDB"},
    {"code": "knowledge.reindex", "module": "knowledge", "description": "Tái lập chỉ mục có kiểm soát bộ nhớ tri thức"},
    {"code": "knowledge.release", "module": "knowledge", "description": "Phát hành bản phát hành tri thức mới"},
    {"code": "knowledge.rollback", "module": "knowledge", "description": "Rollback bản phát hành tri thức về phiên bản trước"},

    # Playbook Governance & Engineering
    {"code": "playbook.read", "module": "playbook", "description": "Xem danh mục, phiên bản và nội dung Playbook"},
    {"code": "playbook.create", "module": "playbook", "description": "Soạn thảo và tạo mới Playbook"},
    {"code": "playbook.update", "module": "playbook", "description": "Chỉnh sửa logic và tham số Playbook"},
    {"code": "playbook.test", "module": "playbook", "description": "Chạy kiểm thử Playbook trong sandbox"},
    {"code": "playbook.publish", "module": "playbook", "description": "Phát hành phiên bản Playbook bất biến (Immutable)"},
    {"code": "playbook.enable", "module": "playbook", "description": "Kích hoạt Playbook đã được phát hành và kiểm định"},
    {"code": "playbook.disable", "module": "playbook", "description": "Vô hiệu hóa hoặc chuyển Playbook sang bảo trì"},
    {"code": "playbook.scope.update", "module": "playbook", "description": "Cấu hình phạm vi áp dụng (Scope) của Playbook"},
    {"code": "playbook.parameter.update", "module": "playbook", "description": "Cập nhật tham số runtime nằm trong allowlist của Playbook"},
    {"code": "playbook.version.select", "module": "playbook", "description": "Chọn phiên bản phát hành hợp lệ để kích hoạt"},
    {"code": "playbook.rollback.request", "module": "playbook", "description": "Yêu cầu rollback Playbook về bản phát hành cũ hợp lệ"},

    # SOC Operations
    {"code": "alert.read", "module": "alert", "description": "Xem danh sách và chi tiết cảnh báo an ninh"},
    {"code": "alert.assign", "module": "alert", "description": "Phân công cảnh báo cho phân tích viên"},
    {"code": "alert.classify", "module": "alert", "description": "Phân loại, gán nhãn và cập nhật trạng thái cảnh báo"},
    {"code": "investigation.read", "module": "investigation", "description": "Xem kết quả điều tra và phân tích AI"},
    {"code": "investigation.execute", "module": "investigation", "description": "Kích hoạt truy vấn điều tra AI và Hybrid RAG"},
    {"code": "case.create", "module": "case", "description": "Tạo mới ca điều tra sự cố bảo mật"},
    {"code": "case.read", "module": "case", "description": "Xem chi tiết ca điều tra, tác vụ và timeline sự cố"},
    {"code": "case.update", "module": "case", "description": "Cập nhật tiến độ, ghi chú và tác vụ ca điều tra"},
    {"code": "case.assign", "module": "case", "description": "Gán người phụ trách ca điều tra"},
    {"code": "case.escalate", "module": "case", "description": "Leo thang sự cố lên cấp điều tra cao hơn (L1 -> L2)"},

    # Approval & Response Governance
    {"code": "approval.read", "module": "approval", "description": "Xem danh sách và lịch sử yêu cầu phê duyệt phản ứng"},
    {"code": "approval.request", "module": "approval", "description": "Gửi yêu cầu phê duyệt hành động ứng phó"},
    {"code": "approval.approve", "module": "approval", "description": "Phê duyệt hành động ứng phó hạn chế"},
    {"code": "approval.reject", "module": "approval", "description": "Từ chối yêu cầu phê duyệt hành động ứng phó"},
    {"code": "approval.execute", "module": "approval", "description": "Kích hoạt thực thi sau khi đã được phê duyệt riêng biệt"},

    # IAM Governance
    {"code": "iam.user.read", "module": "iam", "description": "Xem danh sách tài khoản người dùng và vai trò"},
    {"code": "iam.user.create", "module": "iam", "description": "Tạo tài khoản người dùng mới"},
    {"code": "iam.user.disable", "module": "iam", "description": "Vô hiệu hóa hoặc khóa tài khoản người dùng"},
    {"code": "iam.role.assign", "module": "iam", "description": "Gán vai trò người dùng trong phạm vi quản trị"},
    {"code": "iam.permission.manage", "module": "iam", "description": "Quản lý danh mục quyền hạn và chính sách"},
    {"code": "iam.policy.manage", "module": "iam", "description": "Cấu hình chính sách kiểm soát truy cập ABAC"},

    # Audit & Security Events
    {"code": "audit.read", "module": "audit", "description": "Xem nhật ký kiểm toán hệ thống và bảo mật"},
    {"code": "audit.export", "module": "audit", "description": "Xuất nhật ký kiểm toán phục vụ tuân thủ"},

    # Response Recommendations
    {"code": "response.recommend", "module": "response", "description": "Đề xuất khuyến nghị phản ứng sự cố"},
    {"code": "response.request", "module": "response", "description": "Gửi yêu cầu phản ứng hạn chế"},
    {"code": "response.approve", "module": "response", "description": "Phê duyệt hành động ứng phó hạn chế"},
    {"code": "response.reject", "module": "response", "description": "Từ chối hành động ứng phó đề xuất"},
    {"code": "response.execute", "module": "response", "description": "Thực thi phản ứng nếu được ủy quyền độc lập"},

    # Agent Core (ADR-48): use the agent of one's own role; every agent tool still checks its own permission
    {"code": "agent.chat", "module": "agent", "description": "Dùng trợ lý AI theo vai trò (chỉ đọc, chỉ khuyến nghị)"},
]

# Legacy codes for full backward compatibility
LEGACY_PERMISSIONS_CATALOG: List[Dict[str, str]] = [
    {"code": "alert.view", "module": "alert", "description": "Xem danh sách và chi tiết cảnh báo bảo mật"},
    {"code": "alert.update", "module": "alert", "description": "Cập nhật trạng thái, ghi chú cảnh báo"},
    {"code": "alert.close", "module": "alert", "description": "Đóng hoặc đánh dấu False Positive cảnh báo"},
    {"code": "alert.export", "module": "alert", "description": "Xuất dữ liệu cảnh báo ra file"},
    {"code": "case.view", "module": "case", "description": "Xem chi tiết ca điều tra và timeline"},
    {"code": "case.close", "module": "case", "description": "Đóng ca điều tra sự cố"},
    {"code": "case.delete", "module": "case", "description": "Xóa ca điều tra (chỉ Quản trị viên)"},
    {"code": "case.export", "module": "case", "description": "Xuất báo cáo chi tiết ca điều tra"},
    {"code": "investigation.view", "module": "investigation", "description": "Xem kết quả phân tích AI và Hypothesis"},
    {"code": "investigation.query", "module": "investigation", "description": "Truy vấn tương tác với AI Analyst"},
    {"code": "investigation.trigger", "module": "investigation", "description": "Kích hoạt điều tra sâu tự động với Hybrid RAG"},
    {"code": "investigation.export", "module": "investigation", "description": "Xuất biên bản điều tra AI"},
    {"code": "response.view", "module": "response", "description": "Xem các khuyến nghị hành động ứng phó"},
    {"code": "response.override", "module": "response", "description": "Ghi đè hoặc can thiệp khẩn cấp kế hoạch ứng phó"},
    {"code": "playbook.view", "module": "playbook", "description": "Xem danh mục và nội dung quy trình Playbook"},
    {"code": "playbook.run", "module": "playbook", "description": "Kích hoạt thực thi Playbook"},
    {"code": "playbook.manage", "module": "playbook", "description": "Bật/Tắt và phân phối Playbook"},
    {"code": "playbook.author", "module": "playbook", "description": "Soạn thảo, tạo mới và chỉnh sửa quy trình Playbook"},
    {"code": "telemetry.view", "module": "telemetry", "description": "Xem trạng thái Ingestion Pipeline và Health Check"},
    {"code": "telemetry.ingest", "module": "telemetry", "description": "Gửi dữ liệu qua Webhook Ingestion API"},
    {"code": "telemetry.replay", "module": "telemetry", "description": "Replay dữ liệu mẫu từ kho datatest"},
    {"code": "telemetry.config", "module": "telemetry", "description": "Cấu hình nguồn tiếp nhận telemetry"},
    {"code": "graph.view", "module": "graph", "description": "Xem topology thực thể trên Security Knowledge Graph"},
    {"code": "graph.query", "module": "graph", "description": "Truy vấn Cypher trên đồ thị bảo mật Neo4j"},
    {"code": "graph.manage", "module": "graph", "description": "Thêm xóa thực thể hoặc sync schema đồ thị"},
    {"code": "rag.view", "module": "rag", "description": "Xem tài liệu tri thức bảo mật trong kho Vector"},
    {"code": "rag.query", "module": "rag", "description": "Tìm kiếm ngữ nghĩa với ChromaDB"},
    {"code": "rag.ingest", "module": "rag", "description": "Tải tài liệu mới vào cơ sở tri thức Hybrid RAG"},
    {"code": "rag.manage", "module": "rag", "description": "Quản lý và reindex bộ nhớ Vector / Graph"},
    {"code": "user.view", "module": "user", "description": "Xem danh sách người dùng và trạng thái tài khoản"},
    {"code": "user.create", "module": "user", "description": "Tạo mới tài khoản người dùng"},
    {"code": "user.update", "module": "user", "description": "Cập nhật thông tin người dùng và phân quyền"},
    {"code": "user.delete", "module": "user", "description": "Vô hiệu hóa hoặc xóa tài khoản người dùng"},
    {"code": "user.unlock", "module": "user", "description": "Mở khóa tài khoản bị khóa do đăng nhập sai"},
    {"code": "role.view", "module": "role", "description": "Xem danh sách các vai trò và quyền hạn tương ứng"},
    {"code": "role.create", "module": "role", "description": "Tạo mới vai trò tùy chỉnh"},
    {"code": "role.update", "module": "role", "description": "Chỉnh sửa quyền hạn của vai trò"},
    {"code": "role.delete", "module": "role", "description": "Xóa vai trò tùy chỉnh"},
    {"code": "role.assign", "module": "role", "description": "Gán vai trò cho người dùng"},
    {"code": "audit.view", "module": "audit", "description": "Xem nhật ký kiểm toán hệ thống và bảo mật"},
]

# Kết hợp danh mục đầy đủ
PERMISSIONS_CATALOG: List[Dict[str, str]] = OFFICIAL_PERMISSIONS_CATALOG + [
    p for p in LEGACY_PERMISSIONS_CATALOG
    if p["code"] not in {op["code"] for op in OFFICIAL_PERMISSIONS_CATALOG}
]

ALL_PERMISSION_CODES: Set[str] = {p["code"] for p in PERMISSIONS_CATALOG}

# Ánh xạ bí danh hai chiều (Bidirectional Permission Aliases)
PERMISSION_ALIASES: Dict[str, Set[str]] = {
    # Alerts
    "alert.read": {"alert.view"},
    "alert.view": {"alert.read"},
    "alert.classify": {"alert.update", "alert.close"},
    "alert.update": {"alert.classify"},
    "alert.close": {"alert.classify"},
    # Cases
    "case.read": {"case.view"},
    "case.view": {"case.read"},
    "case.update": {"case.close"},
    "case.close": {"case.update"},
    # Investigations
    "investigation.read": {"investigation.view"},
    "investigation.view": {"investigation.read"},
    "investigation.execute": {"investigation.query", "investigation.trigger"},
    "investigation.query": {"investigation.execute"},
    "investigation.trigger": {"investigation.execute"},
    # Approvals & Responses
    "approval.read": {"response.view"},
    "response.view": {"approval.read"},
    "approval.approve": {"response.approve"},
    "response.approve": {"approval.approve"},
    "approval.reject": {"response.reject"},
    "response.reject": {"approval.reject"},
    # Playbooks
    "playbook.read": {"playbook.view"},
    "playbook.view": {"playbook.read"},
    "playbook.create": {"playbook.author"},
    "playbook.author": {"playbook.create"},
    "playbook.update": {"playbook.author"},
    "playbook.enable": {"playbook.manage"},
    "playbook.manage": {"playbook.enable", "playbook.disable"},
    # Knowledge
    # RBAC-LP-01: aliases are synonyms only; reading knowledge no longer implies the live Neo4j probe
    # (graph.query), the knowledge configuration/dry-run (rag.view) or graph access — roles declare those explicitly.
    "knowledge.source.read": {"rag.view", "graph.view"},
    "knowledge.source.import": {"rag.ingest"},
    "rag.ingest": {"knowledge.source.import"},
    "knowledge.index": {"graph.manage", "rag.manage"},
    "knowledge.reindex": {"rag.manage"},
    "rag.view": {"knowledge.read"},
    "graph.view": {"knowledge.read"},
    "rag.query": {"knowledge.read"},
    "graph.query": {"knowledge.read"},
    # Platform / Telemetry
    # RBAC-LP-01: reading health no longer implies the dataset catalog / dry-run (telemetry.view).
    "platform.config.read": {"telemetry.config"},
    "platform.dashboard.read": {"telemetry.view"},
    "telemetry.view": {"platform.health.read", "platform.dashboard.read"},
    # IAM
    "iam.user.read": {"user.view", "role.view"},
    "iam.user.create": {"user.create"},
    "iam.user.disable": {"user.delete", "user.update", "user.unlock"},
    "iam.role.assign": {"role.assign"},
    "user.view": {"iam.user.read"},
    "role.view": {"iam.user.read"},
    "user.create": {"iam.user.create"},
    "role.assign": {"iam.role.assign"},
    # Audit
    "audit.read": {"audit.view"},
    "audit.view": {"audit.read"},
}


def expand_permissions(perms: Set[str]) -> Set[str]:
    """Mở rộng tập quyền hiệu lực dựa trên danh mục bí danh tương thích."""
    expanded = set(perms)
    for p in perms:
        if p in PERMISSION_ALIASES:
            expanded.update(PERMISSION_ALIASES[p])
    return expanded


# =====================================================================
# 2. TARGET SYSTEM ROLES DEFINITIONS (5 ENTERPRISE ROLES + LEGACY)
# =====================================================================

DEFAULT_ROLES_DEFINITIONS: Dict[str, Dict] = {
    # -------------------------------------------------------------
    # ROLE 1: SOAR_DEVELOPER (Platform & Knowledge Engineering)
    # -------------------------------------------------------------
    "SOAR_DEVELOPER": {
        "description": "Kỹ sư nền tảng SOAR: Làm chủ luồng logic, AI architecture, tri thức SKG và soạn thảo Playbook",
        "is_system": True,
        "permissions": {
            # Platform
            "platform.dashboard.read", "platform.health.read", "platform.environment.read",
            # Workflow Engineering
            "workflow.read", "workflow.create", "workflow.update", "workflow.validate",
            "workflow.test", "workflow.publish", "workflow.rollback",
            # Knowledge Engineering
            "knowledge.read", "knowledge.source.read", "knowledge.source.import",
            "knowledge.validate", "knowledge.index", "knowledge.reindex",
            "knowledge.release", "knowledge.rollback",
            # Playbook Engineering
            "playbook.read", "playbook.create", "playbook.update", "playbook.test", "playbook.publish",
            # AI & Investigation
            "investigation.read", "investigation.execute",
            "agent.chat",  # ADR-48: role agent (tools keep their own permission checks)
            # Audit
            "audit.read",
            # Legacy compatibility aliases
            "playbook.view", "playbook.author", "rag.view", "rag.query", "rag.ingest",
            "rag.manage", "graph.view", "graph.query", "graph.manage",
            "telemetry.view", "telemetry.replay", "telemetry.config", "audit.view",
        },
    },

    # -------------------------------------------------------------
    # ROLE 2: SOAR_ADMINISTRATOR (Operational Governance & Activation)
    # -------------------------------------------------------------
    "SOAR_ADMINISTRATOR": {
        "description": "Quản trị viên vận hành SOAR: Quản trị nền tảng, kích hoạt Playbook đã duyệt và quản trị người dùng IAM",
        "is_system": True,
        "permissions": {
            # RBAC-LP-01: formerly granted implicitly through the knowledge.read alias; kept explicitly.
            "graph.query", "rag.query",
            # Platform
            "platform.dashboard.read", "platform.config.read", "platform.health.read", "platform.environment.read",
            "system.health_check", "system.configure", "ingest.dlq.replay",
            # Read-only inspections
            "workflow.read",
            "knowledge.read", "knowledge.source.read",
            # Playbook Governance
            "playbook.read", "playbook.enable", "playbook.disable",
            "playbook.scope.update", "playbook.parameter.update",
            "playbook.version.select", "playbook.rollback.request",
            # IAM Governance
            "iam.user.read", "iam.user.create", "iam.user.disable", "iam.role.assign",
            "agent.chat",  # ADR-48: role agent (tools keep their own permission checks)
            # Audit
            "audit.read", "audit.export",
            # Legacy compatibility aliases
            "playbook.view", "playbook.manage", "user.view", "user.create",
            "user.update", "user.unlock", "role.view", "role.assign",
            "telemetry.view", "audit.view", "audit.export", "graph.view", "rag.view",
        },
    },

    # -------------------------------------------------------------
    # ROLE 3: SENIOR_SOC_ANALYST (SOC L2 Senior Investigation & Approval)
    # -------------------------------------------------------------
    "SENIOR_SOC_ANALYST": {
        "description": "Chuyên viên điều tra cấp cao SOC L2: Phân tích chuyên sâu, quản lý ca sự cố và phê duyệt phản ứng hạn chế",
        "is_system": True,
        "permissions": {
            # RBAC-LP-01 (2026-11-29, least privilege): exactly what the L2 screens call — queue, investigation, cases,
            # incidents, OSG, RAG lookup, approvals (Four-Eyes still applies) and the audit view. No telemetry
            # ingestion, no synthetic-alert creation (case.create = /alerts/simulate), no live Neo4j probe, no AI cost
            # data, no playbook/knowledge administration.
            "alert.view", "alert.read",          # queue, detail, approvals list, incidents
            "alert.update",                      # acknowledge / status / escalate
            "case.view", "case.update",          # case file, notes, tasks (case.view: AI analyst tools)
            "graph.view",                        # Operational Security Graph
            "rag.query", "knowledge.read",       # Hybrid RAG lookup and knowledge search
            "platform.health.read",              # integration health pill
            "response.approve",                  # decide approvals (never your own: Four-Eyes in API + store)
            "agent.chat",  # ADR-48: role agent (tools keep their own permission checks)
            "audit.view",                        # Audit & Activity view
            # Job permissions of a senior analyst. No endpoint uses them to open an engineering/admin function.
            "investigation.read", "investigation.view", "investigation.query", "investigation.execute",
            "investigation.trigger", "case.read", "case.create", "case.escalate", "case.assign", "case.close",
            "alert.assign", "alert.classify", "alert.close", "response.view", "response.recommend", "response.request",
            "response.reject", "approval.read", "approval.request", "approval.approve", "approval.reject", "audit.read",
        },
    },

    # -------------------------------------------------------------
    # ROLE 4: SOC_ANALYST_L1 (SOC L1 Triage & Operational Investigation)
    # -------------------------------------------------------------
    "SOC_ANALYST_L1": {
        "description": "Phân tích viên ca trực SOC L1: Triage cảnh báo ban đầu, ghi nhận bằng chứng và đề xuất phản ứng",
        "is_system": True,
        "permissions": {
            # RBAC-LP-01 (2026-11-29, least privilege): triage only — read alerts, acknowledge/escalate, notes/tasks,
            # incidents, OSG, RAG lookup. No approval decisions, no audit, no synthetic alerts, no ingestion.
            "alert.view", "alert.read",          # queue, detail, incidents
            "alert.update",                      # acknowledge / status / escalate (request approval)
            "case.view", "case.update",          # case file, notes, tasks
            "graph.view",                        # Operational Security Graph
            "rag.query", "knowledge.read",       # Hybrid RAG lookup and knowledge search
            "agent.chat",  # ADR-48: role agent (tools keep their own permission checks)
            "platform.health.read",              # integration health pill
            # Job permissions of a triage analyst (investigate, open/escalate a case, request a response).
            # No endpoint uses them to open an engineering/admin function.
            "investigation.read", "investigation.view", "investigation.query", "investigation.execute",
            "investigation.trigger", "case.read", "case.create", "case.escalate", "alert.assign", "alert.classify",
            "response.view", "response.recommend", "response.request", "approval.read", "approval.request",
        },
    },

    # -------------------------------------------------------------
    # ROLE 5: BREAK_GLASS_SUPERUSER (Emergency Recovery Superuser)
    # -------------------------------------------------------------
    "BREAK_GLASS_SUPERUSER": {
        "description": "Tài khoản cứu hộ khẩn cấp Break-Glass: Chỉ kích hoạt trong tình huống khẩn cấp, có phiên ngắn hạn và audit nghiêm ngặt",
        "is_system": True,
        "permissions": {
            # RBAC-LP-01: formerly granted implicitly through the knowledge.read alias; kept explicitly.
            "graph.query", "graph.view", "rag.query", "rag.view",
            "platform.dashboard.read", "platform.config.read", "platform.health.read", "platform.environment.read",
            "system.health_check", "system.configure", "ingest.dlq.replay",
            "workflow.read", "knowledge.read", "playbook.read",
            "alert.read", "case.read", "investigation.read", "approval.read",
            "iam.user.read", "iam.user.disable",
            "audit.read", "audit.export",
            # Legacy aliases
            "telemetry.view", "alert.view", "case.view", "investigation.view", "response.view",
            "playbook.view", "user.view", "role.view", "audit.view", "audit.export",
        },
    },

    # -------------------------------------------------------------
    # LEGACY SYSTEM ROLES (PRESERVED FOR BACKWARD COMPATIBILITY)
    # -------------------------------------------------------------
    "SUPER_ADMIN": {
        "description": "Quản trị viên kế thừa: Tương thích ngược có kiểm soát, tuân thủ nguyên tắc ABAC",
        "is_system": True,
        "permissions": {
            "platform.dashboard.read", "platform.config.read", "platform.health.read", "platform.environment.read",
            "system.health_check", "system.configure", "ingest.dlq.replay",
            "workflow.read", "knowledge.read", "knowledge.source.read",
            "playbook.read", "playbook.enable", "playbook.disable",
            "playbook.scope.update", "playbook.parameter.update", "playbook.version.select",
            "iam.user.read", "iam.user.create", "iam.user.disable", "iam.role.assign",
            "agent.chat",  # ADR-48: role agent (tools keep their own permission checks)
            "audit.read", "audit.export", "alert.read", "case.read", "investigation.read", "approval.read",
            # Legacy
            "user.view", "user.create", "user.update", "user.delete", "user.unlock",
            "role.view", "role.create", "role.update", "role.assign",
            "alert.view", "alert.assign", "alert.update", "alert.close", "alert.export",
            "case.view", "case.create", "case.update", "case.close", "case.delete", "case.export",
            "investigation.view", "investigation.query", "investigation.trigger", "investigation.export",
            "response.view", "response.recommend", "response.override",
            "playbook.view", "playbook.run", "playbook.manage",
            "telemetry.view", "telemetry.ingest", "telemetry.replay", "telemetry.config",
            "graph.view", "graph.query", "rag.view", "rag.query",
            "audit.view", "audit.export",
        },
    },
    "SOC_MANAGER": {
        "description": "Trưởng ca SOC kế thừa: Quản lý vận hành toàn diện và giám sát ca trực",
        "is_system": True,
        "permissions": {
            "platform.dashboard.read", "platform.health.read",
            "alert.read", "alert.assign", "alert.classify",
            "case.read", "case.create", "case.update", "case.assign", "case.escalate",
            "investigation.read", "investigation.execute",
            "approval.read", "approval.approve", "approval.reject",
            "response.recommend", "response.request", "response.approve", "response.reject",
            "playbook.read", "playbook.enable", "playbook.disable",
            "knowledge.read", "iam.user.read", "audit.read", "audit.export",
            # Legacy
            "alert.view", "alert.assign", "alert.update", "alert.close", "alert.export",
            "case.view", "case.create", "case.update", "case.close", "case.export",
            "investigation.view", "investigation.query", "investigation.trigger", "investigation.export",
            "response.view", "response.recommend", "response.approve", "response.reject", "response.override",
            "playbook.view", "playbook.run", "playbook.manage", "playbook.author",
            "telemetry.view", "telemetry.ingest", "telemetry.replay",
            "graph.view", "graph.query", "rag.view", "rag.query", "rag.ingest",
            "user.view", "user.create", "user.update", "user.unlock",
            "role.view", "role.assign", "audit.view", "audit.export",
        },
    },
    "TIER2_SENIOR_ANALYST": {
        "description": "Chuyên viên điều tra L2 kế thừa (Ánh xạ sang SENIOR_SOC_ANALYST)",
        "is_system": True,
        "permissions": {
            "platform.dashboard.read", "platform.health.read",
            "alert.read", "alert.assign", "alert.classify",
            "case.read", "case.create", "case.update", "case.assign", "case.escalate",
            "investigation.read", "investigation.execute",
            "approval.read", "approval.approve", "approval.reject",
            "response.recommend", "response.request", "response.approve", "response.reject",
            "knowledge.read", "playbook.read", "audit.read",
            # Legacy
            "alert.view", "alert.assign", "alert.update", "alert.close", "alert.export",
            "case.view", "case.create", "case.update", "case.close", "case.export",
            "investigation.view", "investigation.query", "investigation.trigger", "investigation.export",
            "response.view", "response.recommend", "response.approve", "response.reject",
            "playbook.view", "playbook.run", "telemetry.view", "telemetry.ingest",
            "graph.view", "graph.query", "rag.view", "rag.query", "rag.ingest", "audit.view",
        },
    },
    "TIER1_ANALYST": {
        "description": "Phân tích viên ca trực L1 kế thừa (Ánh xạ sang SOC_ANALYST_L1)",
        "is_system": True,
        "permissions": {
            "platform.dashboard.read", "platform.health.read",
            "alert.read", "alert.assign", "alert.classify",
            "case.read", "case.create", "case.update", "case.escalate",
            "investigation.read", "investigation.execute",
            "approval.read", "approval.request",
            "response.recommend", "response.request",
            "knowledge.read", "playbook.read",
            # Legacy
            "alert.view", "alert.assign", "alert.update",
            "case.view", "case.update",
            "investigation.view", "investigation.query", "investigation.trigger",
            "response.view", "response.recommend",
            "playbook.view", "playbook.run", "telemetry.view",
            "graph.view", "graph.query", "rag.view", "rag.query",
        },
    },
    "SOAR_OPERATOR": {
        "description": "Điều phối viên SOAR kế thừa",
        "is_system": True,
        "permissions": {
            "alert.read", "alert.classify", "case.read", "case.update",
            "playbook.read", "platform.dashboard.read",
            # Legacy
            "alert.view", "alert.update", "case.view", "case.update",
            "response.view", "playbook.view", "playbook.run", "telemetry.view",
        },
    },
    "AUDITOR_READONLY": {
        "description": "Kiểm toán viên độc lập kế thừa: Chỉ đọc dữ liệu và nhật ký kiểm toán",
        "is_system": True,
        "permissions": {
            # RBAC-LP-01: formerly granted implicitly through the knowledge.read alias; kept explicitly.
            "graph.query", "rag.query",
            "platform.dashboard.read", "alert.read", "case.read", "investigation.read",
            "approval.read", "playbook.read", "knowledge.read", "iam.user.read",
            "audit.read", "audit.export",
            # Legacy
            "alert.view", "alert.export", "case.view", "case.export",
            "investigation.view", "investigation.export", "response.view",
            "playbook.view", "telemetry.view", "graph.view", "rag.view",
            "user.view", "role.view", "audit.view", "audit.export",
        },
    },
}

# Ánh xạ vai trò kế thừa sang vai trò mục tiêu (Role Migration Mapping)
ROLE_MIGRATION_MAPPING: Dict[str, str] = {
    "SUPER_ADMIN": "SOAR_ADMINISTRATOR", # Đánh dấu xem xét / hoặc gán SOAR_ADMINISTRATOR
    "SOC_MANAGER": "SOAR_ADMINISTRATOR",
    "TIER2_SENIOR_ANALYST": "SENIOR_SOC_ANALYST",
    "TIER1_ANALYST": "SOC_ANALYST_L1",
    "SOAR_OPERATOR": "SOC_ANALYST_L1",
    "AUDITOR_READONLY": "AUDITOR_READONLY",
}


def seed_permissions_and_roles(session: Session) -> None:
    """
    Khởi tạo idempotent toàn bộ quyền hạn (hạt mịn + bí danh) và 5 vai trò hệ thống doanh nghiệp.
    Được gọi tự động trong bootstrap hoặc khởi động server.
    """
    logger.info("Đang kiểm tra và đồng bộ danh mục Permissions và Enterprise Roles...")

    # 1. Đồng bộ Quyền hạn (Permissions)
    existing_perms = {p.code: p for p in session.query(Permission).all()}
    for perm_def in PERMISSIONS_CATALOG:
        code = perm_def["code"]
        if code not in existing_perms:
            p = Permission(
                code=code,
                module=perm_def["module"],
                description=perm_def["description"],
            )
            session.add(p)
            existing_perms[code] = p
        else:
            existing_perms[code].description = perm_def["description"]
            existing_perms[code].module = perm_def["module"]

    session.flush()

    # 2. Đồng bộ Vai trò mặc định (Default & Enterprise Roles)
    existing_roles = {r.name: r for r in session.query(Role).all()}
    for role_name, role_def in DEFAULT_ROLES_DEFINITIONS.items():
        if role_name not in existing_roles:
            role = Role(
                name=role_name,
                description=role_def["description"],
                is_system=role_def["is_system"],
                is_active=True,
            )
            session.add(role)
            session.flush()
            existing_roles[role_name] = role
        else:
            role = existing_roles[role_name]
            role.description = role_def["description"]
            role.is_system = role_def["is_system"]

        # Cập nhật các quyền hạn gán cho vai trò
        target_perm_codes = role_def["permissions"]
        current_perm_ids = {rp.permission_id for rp in role.permission_associations}

        for pcode in target_perm_codes:
            perm_obj = existing_perms.get(pcode)
            if perm_obj and perm_obj.id not in current_perm_ids:
                rp = RolePermission(role_id=role.id, permission_id=perm_obj.id)
                session.add(rp)

        # RBAC-LP-01: the catalog is authoritative for SYSTEM roles. A permission removed from the catalog is revoked
        # from the database on the next start; seeding used to only add, so a narrowed role kept every old grant.
        # Custom roles (is_system=False) are never touched.
        if role_def["is_system"]:
            target_ids = {existing_perms[c].id for c in target_perm_codes if c in existing_perms}
            stale = [rp for rp in role.permission_associations if rp.permission_id not in target_ids]
            if stale:
                id_to_code = {p.id: code for code, p in existing_perms.items()}
                logger.warning("RBAC-LP-01: revoking %d permission(s) from system role %s: %s", len(stale), role_name,
                               ", ".join(sorted(id_to_code.get(rp.permission_id, "?") for rp in stale)))
                for rp in stale:
                    session.delete(rp)

    session.flush()
    logger.info("Hoàn tất đồng bộ Permissions và 5 Enterprise System Roles thành công.")
