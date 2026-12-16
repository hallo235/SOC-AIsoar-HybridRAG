"""
AGENT-03 (owner 2026-12-07): standardised deep-investigation procedures per attack class.

Before, the L1/L2 agents ended with generic advice ("kiểm tra trên Wazuh các sự kiện khác của IP", "xác minh các giả
thuyết bằng truy vấn trên Wazuh"). Each procedure here is a fixed sequence of steps an L2 analyst runs for that attack
class: what to check and why, the Wazuh query pre-filled with THIS alert's entities and time window, the evidence to
collect, and the decision rule (what result means what). Steps are advisory (read-only queries; any containment stays
behind Four-Eyes). Nothing is invented: a step whose entity is unknown says so instead of guessing.

Classes follow the partner's detection contract (S1, S2, S4–S8, ADR-42) and the web/endpoint classifier.
"""

from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

PLAN_VERSION = "inv-std-1"

CLASS_TITLE: Dict[str, str] = {
    "sqli": "SQL injection vào ứng dụng web",
    "web_attack": "Tấn công ứng dụng web (XSS / chèn lệnh / đọc file / webshell)",
    "web_scan": "Dò quét lỗ hổng web / trinh sát",
    "web_bruteforce": "Brute force đăng nhập web",
    "ad_bruteforce": "Brute force / đăng nhập bất thường vào Windows / Active Directory",
    "host_bruteforce": "Brute force / đăng nhập bất thường vào máy chủ (SSH)",
    "account_created": "Tạo tài khoản domain mới",
    "priv_group_change": "Thay đổi thành viên nhóm đặc quyền",
    "port_scan": "Quét cổng / trinh sát mạng",
    "zone_violation": "Vi phạm chính sách phân vùng mạng",
    "waf_block": "WAF chặn request (sự kiện đi kèm)",
    "generic": "Cảnh báo chưa phân loại",
}


def _txt(alert: Dict[str, Any]) -> str:
    det = alert.get("detection") or {}
    contract = det.get("contract") or {}
    return " ".join(str(x or "") for x in (
        alert.get("attack_type"), alert.get("rule_description"), contract.get("attack_type"),
        contract.get("category"), " ".join(det.get("groups") or []))).lower()


def investigation_class(alert: Dict[str, Any]) -> str:
    """Attack class of the alert for the procedure library (contract first, then classifier label and rule groups)."""
    t = _txt(alert)
    groups = set((alert.get("detection") or {}).get("groups") or [])
    if "waf block" in t or "companion" in t:
        return "waf_block"
    if groups & {"group_changed"} or "privileged group" in t or "group membership" in t:
        return "priv_group_change"
    if groups & {"adduser", "account_created"} or "user created" in t or "account created" in t:
        return "account_created"
    if "sql" in t:
        return "sqli"
    if any(k in t for k in ("cross-site", "xss", "command injection", "file inclusion", "traversal", "webshell",
                            "file upload", "script execution")):
        return "web_attack"
    if "brute" in t or "authentication_" in t or "logon failure" in t or "authentication success" in t:
        windows = bool(groups & {"windows", "windows_security", "win_authentication_failed"}) or any(
            k in t for k in ("active directory", "smb", "kerberos", "domain", "windows", "logon")) or str(
            (alert.get("detection") or {}).get("event_id") or "").startswith("46")
        web = any(k in t for k in ("web", "http", "url", "login page")) and not windows
        if web or alert.get("rule_id") == "100120":
            return "web_bruteforce"
        return "ad_bruteforce" if windows else "host_bruteforce"
    if "port scan" in t or ("recon" in t and "web" not in t and "scan" in t):
        return "port_scan"
    if "policy violation" in t or "zone" in t:
        return "zone_violation"
    if "scan" in t or "recon" in t:
        det = alert.get("detection") or {}
        if "login" in str(det.get("url") or "").lower() or "hydra" in str(det.get("user_agent") or "").lower():
            return "web_bruteforce"  # 31151 "multiple 400 errors" on a login page is password guessing, not scanning
        return "web_scan"
    return "generic"


def _window(ts: Any, before_h: int, after_h: int) -> str:
    try:
        if isinstance(ts, (int, float)) and not isinstance(ts, bool):
            t = datetime.fromtimestamp(float(ts), timezone.utc)  # the alert entities keep epoch seconds
        else:
            raw = str(ts).replace("Z", "+00:00")
            raw = re.sub(r"([+-]\d{2})(\d{2})$", r"\1:\2", raw)  # Wazuh "+0000"
            t = datetime.fromisoformat(raw)
        t = t.astimezone(timezone.utc) if t.tzinfo else t
    except (TypeError, ValueError, OverflowError, OSError):
        return f"{before_h} giờ trước đến {after_h} giờ sau thời điểm alert"
    fmt = "%Y-%m-%d %H:%M"
    return f"{(t - timedelta(hours=before_h)).strftime(fmt)} → {(t + timedelta(hours=after_h)).strftime(fmt)} UTC"


def _q(*parts: Optional[str]) -> str:
    return " AND ".join(p for p in parts if p)


def _ctx(alert: Dict[str, Any]) -> Dict[str, Any]:
    det = alert.get("detection") or {}
    ip, host = alert.get("src_ip"), alert.get("host")
    return {
        "ip": ip, "host": host, "rule": alert.get("rule_id"), "ts": alert.get("timestamp"),
        "actor": det.get("actor") or alert.get("user"), "object": det.get("object"), "member": det.get("member"),
        "url": det.get("url"), "status": det.get("http_status"), "ua": det.get("user_agent"),
        "ipq": f'data.srcip:"{ip}"' if ip else None, "hostq": f'agent.name:"{host}"' if host else None,
        "ip_t": ip or "(IP nguồn chưa biết)", "host_t": host or "(host chưa biết)",
    }


def _step(title: str, purpose: str, query: str, evidence: str, decide: str, window: str) -> Dict[str, Any]:
    return {"title": title, "purpose": purpose, "query": query, "window": window, "evidence": evidence, "decide": decide}


def _web_common(c: Dict[str, Any], w2: str, w24: str) -> List[Dict[str, str]]:
    return [
        _step("Xác định request có tới được ứng dụng không",
              "Phân biệt bị WAF chặn (403) với lọt qua WAF (2xx/3xx/5xx)",
              _q('rule.groups:"web"', c["ipq"], c["hostq"]), "mã HTTP từng request, rule ModSecurity/CRS kèm theo",
              "Có request cùng payload trả 200/302/500 → coi như đã lọt WAF, nâng mức và chuyển ứng phó; "
              "chỉ toàn 403 → tấn công bị chặn, tiếp tục theo dõi nguồn", w2),
        _step("Đo phạm vi hoạt động của nguồn",
              "Biết nguồn còn nhắm endpoint, host nào khác",
              _q(c["ipq"]), "số request, số URL khác nhau, các host đích, khung giờ hoạt động",
              "Nhiều endpoint/host hoặc kéo dài nhiều giờ → chiến dịch có chủ đích; một endpoint trong vài phút → "
              "dò lỗi tự động đơn lẻ", w24),
        _step("Tìm dấu hiệu sau khai thác trên máy chủ web",
              "Xác nhận có xâm nhập thật hay không",
              _q(c["hostq"], '(rule.groups:"syscheck" OR rule.groups:"audit" OR data.win.system.eventID:4688)'),
              "file mới/sửa trong thư mục web, tiến trình con lạ của web server, kết nối ra ngoài mới",
              "Có file/tiến trình lạ sau thời điểm tấn công → sự cố xâm nhập, chuyển ứng phó cô lập (Four-Eyes); "
              "không có → chưa thấy khai thác thành công", w24),
    ]


def _plan_sqli(c, w2, w24):
    steps = [_step("Đọc payload SQL injection trong request",
                   "Xác định kỹ thuật SQLi (boolean, UNION, time-based, error-based) và tham số bị tấn công",
                   _q(c["ipq"], c["hostq"], 'data.url:*sqli* OR rule.groups:"sql_injection"'),
                   f"URL/tham số{(' ' + c['url'][:120]) if c['url'] else ''}, user-agent{(' ' + c['ua'][:60]) if c['ua'] else ''}",
                   "User-agent sqlmap/havij hoặc payload có hệ thống → công cụ tự động; payload thủ công → kẻ tấn công "
                   "đang thử tay, ưu tiên cao hơn", w2)]
    steps += _web_common(c, w2, w24)
    steps.append(_step("Kiểm tra truy vấn bất thường phía cơ sở dữ liệu",
                       "SQLi thành công để lại dấu vết ở DB",
                       _q(c["hostq"], '(rule.groups:"mysql" OR rule.groups:"database" OR data.url:*information_schema*)'),
                       "lỗi SQL, truy vấn information_schema, thời gian phản hồi kéo dài (time-based)",
                       "Có truy vấn schema/dump dữ liệu → nghi rò rỉ dữ liệu, báo chủ hệ thống và chuyển ứng phó", w24))
    return steps


def _plan_web_attack(c, w2, w24):
    return [_step("Đọc payload trong request",
                  "Xác định kỹ thuật (XSS, chèn lệnh, đọc file, upload webshell) và tham số bị nhắm",
                  _q(c["ipq"], c["hostq"], 'rule.groups:"attack"'),
                  f"URL/tham số{(' ' + c['url'][:120]) if c['url'] else ''}, phương thức, user-agent",
                  "Payload nhắm thực thi lệnh/đọc file hệ thống → ưu tiên cao; payload phản xạ (XSS) → ưu tiên trung bình",
                  w2)] + _web_common(c, w2, w24)


def _plan_web_scan(c, w2, w24):
    steps = [_step("Nhận diện công cụ và mục tiêu quét",
                   "Phân biệt dò quét tự động (nikto, sqlmap, dirb) với truy cập lỗi thông thường",
                   _q(c["ipq"], c["hostq"], 'rule.groups:"web"'),
                   f"user-agent{(' ' + c['ua'][:60]) if c['ua'] else ''}, danh sách URL, tỷ lệ 404/400",
                   "User-agent công cụ hoặc hàng trăm URL khác nhau → dò quét tự động; vài lỗi lẻ → nhiễu", w2)]
    steps += _web_common(c, w2, w24)
    steps.append(_step("Tìm tấn công khai thác sau giai đoạn dò quét",
                       "Dò quét thường dẫn tới khai thác lỗ hổng tìm được",
                       _q(c["ipq"], '(rule.groups:"attack" OR rule.groups:"sql_injection")'),
                       "alert SQLi/XSS/chèn lệnh cùng nguồn", "Có → gộp sự cố và điều tra theo quy trình khai thác", w24))
    return steps


def _plan_web_bruteforce(c, w2, w24):
    return [
        _step("Đếm lần đăng nhập thất bại từ nguồn",
              "Xác nhận brute force và tốc độ thử", _q(c["ipq"], c["hostq"], 'data.url:*login*'),
              "số request POST tới trang đăng nhập, mã HTTP, user-agent (Hydra/Medusa)",
              "Hàng chục lần/phút từ một IP → brute force tự động", w2),
        _step("Tìm lần đăng nhập THÀNH CÔNG sau chuỗi thất bại",
              "Câu hỏi quyết định: kẻ tấn công đã vào được chưa",
              _q(c["ipq"], c["hostq"], '(data.id:200 OR data.id:302)', 'data.url:*login*'),
              "request đăng nhập trả 302/200 sau loạt 401/403, phiên mới của tài khoản",
              "Có thành công → tài khoản bị chiếm: khoá/đổi mật khẩu (Four-Eyes) và điều tra phiên; không có → "
              "chỉ là thử mật khẩu, cân nhắc chặn nguồn", w24),
        _step("Kiểm tra các tài khoản bị nhắm",
              "Phân biệt password spraying (nhiều user) với nhắm một user", _q(c["ipq"]),
              "danh sách tên đăng nhập được thử", "Nhiều user mỗi user ít lần → spraying; một user → nhắm mục tiêu", w24),
        _step("Đo phạm vi nguồn trên các hệ thống khác",
              "Nguồn có thử SSH/RDP/SMB hay host khác không", _q(c["ipq"]),
              "host đích khác, dịch vụ khác", "Có → chiến dịch rộng, chặn ở biên (Four-Eyes)", w24),
    ]


def _plan_ad_bruteforce(c, w2, w24):
    return [
        _step("Đếm sự kiện 4625 theo tài khoản và logon type",
              "Xác nhận brute force/spraying vào AD", _q(c["hostq"], "data.win.system.eventID:4625", c["ipq"]),
              "targetUserName, logonType (3 = mạng/SMB), failureReason/subStatus (0xC000006A sai mật khẩu, "
              "0xC0000064 user không tồn tại)",
              "Nhiều user × ít lần → password spraying; một user × nhiều lần → brute force nhắm mục tiêu", w2),
        _step("Tìm đăng nhập thành công 4624 từ cùng nguồn",
              "Câu hỏi quyết định: tài khoản đã bị chiếm chưa",
              _q(c["hostq"], "data.win.system.eventID:4624", c["ipq"]),
              "tài khoản, logonType, thời điểm so với chuỗi 4625",
              "Có 4624 ngay sau chuỗi 4625 → tài khoản bị chiếm: reset mật khẩu + vô hiệu phiên (Four-Eyes)", w24),
        _step("Kiểm tra khoá tài khoản và xác thực Kerberos/NTLM",
              "Đánh giá tác động và kênh xác thực",
              _q(c["hostq"], "(data.win.system.eventID:4740 OR data.win.system.eventID:4771 OR "
                             "data.win.system.eventID:4776)"),
              "4740 tài khoản bị khoá, 4771 pre-auth Kerberos lỗi, 4776 NTLM",
              "Nhiều 4740 → ảnh hưởng người dùng thật; 4771 từ cùng nguồn → brute force Kerberos", w24),
        _step("Tìm hoạt động đặc quyền sau đó",
              "Nếu đã vào được: có leo thang hay di chuyển ngang không",
              _q(c["hostq"], "(data.win.system.eventID:4672 OR data.win.system.eventID:4728 OR "
                             "data.win.system.eventID:4720)"),
              "4672 đăng nhập đặc quyền, 4720 tạo user, 4728 thêm vào nhóm",
              "Có → chuỗi tấn công đa giai đoạn, mở sự cố mức CRITICAL", w24),
    ]


def _plan_host_bruteforce(c, w2, w24):
    return [
        _step("Đếm lần xác thực thất bại từ nguồn", "Xác nhận brute force và tài khoản bị nhắm",
              _q(c["hostq"], c["ipq"], 'rule.groups:"authentication_failed"'),
              "số lần thất bại, tên user (tồn tại hay không — rule 5710), tốc độ thử",
              "Nhiều user không tồn tại → dò tài khoản tự động; một user thật nhiều lần → nhắm mục tiêu", w2),
        _step("Tìm đăng nhập THÀNH CÔNG từ cùng nguồn",
              "Câu hỏi quyết định: kẻ tấn công đã vào được máy chưa",
              _q(c["hostq"], c["ipq"], 'rule.groups:"authentication_success"'),
              "tài khoản, thời điểm so với chuỗi thất bại, phương thức (password/publickey)",
              "Có thành công sau chuỗi thất bại → nghi tài khoản bị chiếm, chuyển ứng phó; nguồn mới nhưng không có "
              "thất bại trước đó → xác minh với chủ tài khoản", w24),
        _step("Kiểm tra hoạt động sau đăng nhập trên máy",
              "Có leo thang (sudo) hay cài đặt cửa hậu không",
              _q(c["hostq"], '(rule.groups:"sudo" OR rule.groups:"syscheck" OR rule.groups:"adduser")'),
              "lệnh sudo, file thay đổi (authorized_keys, crontab), user mới",
              "Có thay đổi lạ → sự cố xâm nhập, mở sự cố CRITICAL", w24),
        _step("Đo phạm vi nguồn trên các máy khác", "Nguồn có thử máy khác không", _q(c["ipq"]),
              "host đích khác, dịch vụ khác", "Có → chiến dịch rộng, gộp sự cố", w24),
    ]


def _plan_account_created(c, w2, w24):
    who, new = c["actor"] or "(người tạo chưa rõ)", c["object"] or "(tài khoản mới chưa rõ)"
    return [
        _step("Xác minh yêu cầu tạo tài khoản",
              "Phân biệt quản trị hợp lệ với tạo cửa hậu", f'Phiếu thay đổi/ticket cho tài khoản "{new}"',
              f"người tạo {who}, thời điểm, có phê duyệt không",
              "Không có phiếu hợp lệ hoặc tạo ngoài giờ → coi là cửa hậu (persistence), chuyển ứng phó", w2),
        _step("Kiểm tra phiên đăng nhập của người tạo",
              "Tài khoản quản trị có đang bị chiếm không",
              _q(c["hostq"], "data.win.system.eventID:4624", f'data.win.eventdata.targetUserName:"{who}"'),
              "IP nguồn, logonType, máy trạm của phiên đã tạo tài khoản",
              "Phiên từ IP/máy lạ hoặc sau chuỗi 4625 → tài khoản quản trị bị chiếm", w24),
        _step("Theo dõi thay đổi tiếp theo trên tài khoản mới",
              "Cửa hậu thường được bật, đặt mật khẩu và thêm quyền ngay",
              _q(c["hostq"], "(data.win.system.eventID:4722 OR data.win.system.eventID:4738 OR "
                             "data.win.system.eventID:4728 OR data.win.system.eventID:4732)",
                 f'data.win.eventdata.targetUserName:"{new}"'),
              "4722 bật tài khoản, 4738 sửa thuộc tính, 4728/4732 thêm vào nhóm",
              "Được thêm vào nhóm đặc quyền → nâng CRITICAL (xem quy trình nhóm đặc quyền)", w24),
        _step("Tìm lần đăng nhập đầu tiên của tài khoản mới",
              "Cửa hậu có đang được dùng không",
              _q("data.win.system.eventID:4624", f'data.win.eventdata.targetUserName:"{new}"'),
              "host, IP, logonType của lần đăng nhập đầu", "Đã dùng từ máy lạ → sự cố đang diễn ra", w24),
    ]


def _plan_priv_group(c, w2, w24):
    who = c["actor"] or "(người thực hiện chưa rõ)"
    grp = c["object"] or "(nhóm chưa rõ)"
    mem = c["member"] or "(thành viên được thêm chưa rõ trong alert)"
    return [
        _step("Đối chiếu thay đổi với phiếu được phê duyệt",
              "Thêm vào nhóm đặc quyền ngoài quy trình là leo thang đặc quyền",
              f'Phiếu thay đổi cho nhóm "{grp}" và thành viên {mem}',
              f"người thực hiện {who}, thành viên {mem}, thời điểm",
              "Không có phiếu → leo thang đặc quyền/persistence: gỡ thành viên qua Four-Eyes và mở sự cố CRITICAL", w2),
        _step("Kiểm tra nguồn gốc phiên của người thực hiện",
              "Tài khoản quản trị bị chiếm hay người trong nội bộ",
              _q(c["hostq"], "(data.win.system.eventID:4624 OR data.win.system.eventID:4672)",
                 f'data.win.eventdata.targetUserName:"{who}"'),
              "IP nguồn, máy trạm, logonType, đặc quyền đặc biệt (4672)",
              "Phiên từ IP/máy lạ hoặc sau brute force (4625) → tài khoản quản trị bị chiếm", w24),
        _step("Tìm thay đổi đặc quyền khác cùng thời gian",
              "Kẻ tấn công thường tạo user và thêm nhiều nhóm liên tiếp",
              _q(c["hostq"], "(data.win.system.eventID:4720 OR data.win.system.eventID:4728 OR "
                             "data.win.system.eventID:4732 OR data.win.system.eventID:4756)"),
              "các tài khoản/nhóm bị thay đổi khác", "Có nhiều thay đổi liên tiếp → chuỗi leo thang, mở rộng phạm vi", w24),
        _step("Kiểm tra hoạt động của thành viên vừa được thêm",
              "Đặc quyền mới có đang được dùng không",
              _q("(data.win.system.eventID:4624 OR data.win.system.eventID:4672)",
                 f'data.win.eventdata.targetUserName:"{c["member"]}"' if c["member"] else None),
              "đăng nhập đặc quyền, truy cập DC, tạo dịch vụ/tác vụ (4697/4698)",
              "Đã dùng quyền mới → sự cố đang diễn ra, ưu tiên cô lập tài khoản (Four-Eyes)", w24),
    ]


def _plan_port_scan(c, w2, w24):
    return [
        _step("Đo phạm vi quét", "Biết dải cổng/host bị quét", _q(c["ipq"]),
              "số cổng, số host đích, tốc độ", "Quét rộng nhiều host → trinh sát chuẩn bị tấn công", w2),
        _step("Tìm kết nối thành công tới dịch vụ mở",
              "Quét có dẫn tới truy cập dịch vụ không", _q(c["ipq"], "(data.action:accept OR data.action:pass)"),
              "cổng được chấp nhận, dịch vụ (SSH/RDP/SMB/HTTP)", "Có kết nối được chấp nhận → theo dõi bước khai thác kế tiếp", w24),
        _step("Tìm cảnh báo khai thác/brute force tiếp theo từ cùng nguồn",
              "Trinh sát thường đi trước khai thác", _q(c["ipq"], 'NOT rule.groups:"recon"'),
              "alert web/AD/brute force cùng IP", "Có → gộp thành một sự cố đa giai đoạn", w24),
    ]


def _plan_zone(c, w2, w24):
    return [
        _step("Xác định luồng vi phạm", "Vùng nguồn → vùng đích, cổng, giao thức", _q(c["ipq"], f'rule.id:{c["rule"]}' if c["rule"] else None),
              "IP/cổng đích, số lần, bị chặn hay cho qua", "Bị chặn → chính sách hoạt động; cho qua → lỗ hổng tường lửa", w2),
        _step("Kiểm tra máy nguồn trong vùng nội bộ", "Máy nội bộ vi phạm thường do bị nhiễm hoặc cấu hình sai",
              _q(c["hostq"] or c["ipq"]), "tiến trình tạo kết nối, người dùng đăng nhập",
              "Tiến trình lạ → nghi nhiễm mã độc, cô lập máy (Four-Eyes); dịch vụ hợp lệ → điều chỉnh chính sách", w24),
        _step("Tìm hoạt động tiếp theo ở vùng đích", "Vi phạm có dẫn tới truy cập dịch vụ ở vùng đích không",
              _q(c["ipq"], 'NOT rule.groups:"policy_violation"'), "đăng nhập/alert trên máy đích",
              "Có → di chuyển ngang, mở sự cố", w24),
    ]


def _plan_waf_block(c, w2, w24):
    return [
        _step("Tìm alert tấn công chính đi kèm", "Sự kiện WAF chặn là hệ quả của một alert tấn công",
              _q(c["ipq"], c["hostq"], 'rule.groups:"attack" OR rule.groups:"web"'),
              "rule tấn công cùng IP trong vài giây", "Xử lý theo alert chính; alert này chỉ để đối chiếu", w2),
        _step("Xác nhận mọi request đều bị chặn", "Không có request nào lọt qua",
              _q(c["ipq"], c["hostq"], "NOT data.id:403"), "request trả 2xx/3xx/5xx",
              "Có request không bị chặn → điều tra theo quy trình tấn công web", w2),
    ]


def _plan_generic(c, w2, w24):
    return [
        _step("Đọc log gốc của alert", "Hiểu sự kiện trước khi phân loại", _q(f'rule.id:{c["rule"]}' if c["rule"] else None, c["hostq"]),
              "full_log, trường dữ liệu chính", "Xác định được loại hoạt động → áp dụng quy trình tương ứng", w2),
        _step("Tương quan theo nguồn và host", "Tìm hoạt động liên quan", _q(c["ipq"] or c["hostq"]),
              "alert khác cùng IP/host", "Có chuỗi alert → gộp sự cố; đơn lẻ mức thấp → theo dõi", w24),
        _step("Đối chiếu với hoạt động quản trị đã biết", "Loại trừ dương tính giả", "Lịch bảo trì/phiếu thay đổi",
              "người phụ trách xác nhận", "Hoạt động hợp lệ → đóng kèm lý do, đề xuất tinh chỉnh rule", w24),
    ]


_PLANS = {"sqli": _plan_sqli, "web_attack": _plan_web_attack, "web_scan": _plan_web_scan,
          "web_bruteforce": _plan_web_bruteforce, "ad_bruteforce": _plan_ad_bruteforce, "host_bruteforce": _plan_host_bruteforce,
          "account_created": _plan_account_created, "priv_group_change": _plan_priv_group, "port_scan": _plan_port_scan,
          "zone_violation": _plan_zone, "waf_block": _plan_waf_block, "generic": _plan_generic}

CONTAINMENT_HINT = {
    "sqli": "Chặn IP nguồn ở WAF/biên và vá tham số bị tấn công", "web_attack": "Chặn IP nguồn và vá điểm vào",
    "web_bruteforce": "Chặn IP nguồn; khoá/đổi mật khẩu tài khoản nếu đã đăng nhập thành công",
    "ad_bruteforce": "Chặn IP nguồn trên DC (netsh); reset mật khẩu tài khoản bị chiếm",
    "host_bruteforce": "Chặn IP nguồn; khoá tài khoản bị chiếm nếu có đăng nhập thành công",
    "account_created": "Vô hiệu hoá tài khoản mới nếu không có phiếu hợp lệ",
    "priv_group_change": "Gỡ thành viên khỏi nhóm đặc quyền và reset mật khẩu người thực hiện nếu bị chiếm",
    "port_scan": "Chặn IP quét ở biên nếu tiếp tục", "zone_violation": "Cô lập máy nguồn nếu nghi nhiễm",
    "web_scan": "Chặn IP quét ở biên nếu tiếp tục",
}


def deep_investigation(alert: Dict[str, Any], *, depth: str = "l2") -> Dict[str, Any]:
    """Standard plan for the alert: {"class", "title", "version", "steps": [...], "containment", "closure"}.
    depth "l1" keeps the first two checks (what L1 verifies before escalating); "l2" returns the whole procedure."""
    cls = investigation_class(alert)
    c = _ctx(alert)
    w2, w24 = _window(c["ts"], 2, 1), _window(c["ts"], 24, 24)
    steps = _PLANS[cls](c, w2, w24)
    if depth == "l1":
        steps = steps[:2]
    for i, s in enumerate(steps, 1):
        s["step"] = i
    missing = [k for k, v in (("IP nguồn", c["ip"]), ("host", c["host"]), ("thời điểm", c["ts"])) if not v]
    return {
        "class": cls, "title": CLASS_TITLE[cls], "version": PLAN_VERSION, "steps": steps,
        "containment": ({"action": CONTAINMENT_HINT[cls], "requires_approval": True, "executed": False}
                        if cls in CONTAINMENT_HINT else None),
        "closure": "Đóng khi mọi câu hỏi quyết định đã có câu trả lời từ log; ghi kết luận TRUE/FALSE POSITIVE kèm bằng chứng.",
        "missing_inputs": missing,
    }


def plan_recommendations(plan: Dict[str, Any], limit: int = 4) -> List[Dict[str, Any]]:
    """Top steps of a plan as agent recommendations (read-only checks, never executed)."""
    return [{"action": f"Kiểm tra (bước {s['step']}): {s['title'][:1].lower() + s['title'][1:]} — {s['purpose'][:1].lower() + s['purpose'][1:]}",
             "query": s["query"], "window": s["window"], "decide": s["decide"],
             "requires_approval": False, "executed": False} for s in plan["steps"][:limit]]


def plan_text(plan: Dict[str, Any], limit: int = 6) -> List[str]:
    """Text form for the chat answer: each step with its decisive question; the queries and time windows are in the
    structured plan (the console shows them as copyable code), so the text stays readable."""
    out = [f"**Điều tra sâu — {plan['title']}**"]
    for s in plan["steps"][:limit]:
        out.append(f"{s['step']}. {s['title']} — kết luận: {s['decide']}")
    if plan.get("containment"):
        out.append(f"Ứng phó nếu xác nhận: {plan['containment']['action']} (cần Four-Eyes, executed: false).")
    return out
