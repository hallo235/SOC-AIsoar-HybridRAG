# KIẾN TRÚC MẠNG — SOAR ↔ hạ tầng SOC đối tác qua Tailscale (Mission 4N.39)

**Trạng thái:** THIẾT KẾ ĐỀ XUẤT. Chưa có thiết bị nào được enroll, chưa có policy nào được áp dụng.
Mọi bước triển khai thật cần chấp thuận của **cả hai** chủ hạ tầng (xem `FRIEND_INFRASTRUCTURE_ONBOARDING.md`).

## 1. Hiện trạng đã kiểm chứng (2026-11-25)

| Hạng mục | Thực tế | Nguồn |
|---|---|---|
| Tailscale trên máy dev Windows | **chưa cài** | `which tailscale`, `C:\Program Files\Tailscale` không tồn tại |
| VM SOAR `<lab-lan-ip-131>` | không phản hồi 80/443 (VM tắt hoặc mạng VMware khác) | `curl` HTTP 000 |
| Hạ tầng đối tác (Wazuh/WAF/Windows) | **chưa biết**: không có IP, phiên bản, chế độ mạng VMware | chưa được cung cấp |
| Cách SOAR nhận sự kiện | **push**: Wazuh integratord → `POST /api/webhook/wazuh` | `integrations/wazuh/custom-soar-integration.py`, `soc_dashboard/server.py` |
| API SOAR | uvicorn chỉ nghe `127.0.0.1:8765`, Nginx 80/443 phía trước | `deploy/ubuntu/soar-api.service`, `deploy/ubuntu/nginx-soar.conf` |
| Adapter WAF/EDR/Linux | **không có client mạng**; `fetch_events` chỉ đọc fixture; mạng chỉ dùng cho probe sức khỏe (4N.39) | `soar/adapters/*.py` |
| PostgreSQL / ChromaDB | cục bộ trên VM SOAR | `deploy/`, `chroma_db/` |
| Neo4j Aura, Gemini | dịch vụ cloud, SOAR gọi ra Internet (không qua tailnet) | `.env.example` |

## 2. Hệ quả cho thiết kế mạng

Ứng dụng hiện tại chỉ cần **một** luồng máy-tới-máy xuyên tổ chức:

```
Wazuh manager (đối tác) ──HTTPS 443──► Nginx trên VM SOAR ──127.0.0.1:8765──► webhook → kiểm token+HMAC+timestamp
                                                                          → chuẩn hóa → dedup → hàng đợi bền PostgreSQL
                                                                          → worker → Hybrid RAG → Gemini/rules → case + audit
```

WAF (ModSecurity) và Windows (Sysmon/EDR) **không cần Tailscale**: log của chúng đi qua Wazuh agent → Wazuh manager
trong LAN của đối tác, rồi theo luồng trên. Càng ít máy trong tailnet, bề mặt tấn công càng nhỏ.

## 3. So sánh mô hình

| Tiêu chí | Model A — Tailscale trên từng máy | Model B — Subnet router |
|---|---|---|
| Danh tính | theo thiết bị (tag), policy theo tag | mọi máy sau router dùng chung danh tính của router |
| Phạm vi lộ | chỉ máy được enroll | cả dải mạng được quảng bá (dù policy có thể lọc theo IP) |
| Cần đổi mạng VMware/LAN đối tác | không | cần IP forwarding, route quảng bá, phê duyệt route, có thể cần SNAT/return route |
| Số máy cần cho luồng hiện tại | **2** (SOAR, Wazuh manager) | 1 router + SOAR |
| Truy vết nguồn | IP tailnet 100.x ↔ thiết bị cụ thể | thường thấy IP của router (SNAT mặc định bật) |
| Khi nào hợp lý | số máy nhỏ, máy chạy được Tailscale | thiết bị không cài được Tailscale (appliance) **và** cần truy cập trực tiếp |

**Lựa chọn: Model A, chỉ 2 node** (`tag:soar`, `tag:wazuh`). Model B **không được chọn**. Điều kiện để xét lại
nằm trong `SUBNET_ROUTER_DESIGN.md`.

## 4. Ai sở hữu tailnet — ràng buộc quan trọng từ tài liệu Tailscale

Tài liệu Sharing của Tailscale: *"Sharing strips tags, groups, and subnet information from the recipient tailnet"*,
*"A machine cannot be shared with a tag or accessed by tagged machines on another tailnet"*, và máy được chia sẻ bị
quarantine: *nhận* kết nối được nhưng *không khởi tạo* được (trừ khi chia sẻ hai chiều).

Do đó phương án "mỗi bên giữ tailnet riêng + chia sẻ node" **không** cho phép policy theo tag (Wazuh có tag không truy
cập được SOAR của tailnet kia). Hai phương án khả thi:

| Phương án | Mô tả | Ưu | Nhược |
|---|---|---|---|
| **L1 (khuyến nghị)** | Một **tailnet lab riêng** (mới, không phải tailnet cá nhân của ai). Hai bên thống nhất bằng văn bản ai là admin. Mỗi bên chỉ được tag máy của mình (`tagOwners`). | Policy theo tag đầy đủ, `tests` kiểm chứng, một nơi audit | Cần thỏa thuận quản trị; đối tác phải tin admin tailnet (giảm thiểu: policy nằm trong repo, mọi thay đổi review hai bên; đối tác luôn có "kill switch" `tailscale down/logout` trên máy mình) |
| L2 (dự phòng) | Mỗi bên giữ tailnet; SOAR (node **không tag**, thuộc user) được chia sẻ sang tailnet đối tác; Wazuh trong tailnet đối tác là node **không tag**; policy phía đối tác cho Wazuh → SOAR:443. | Không ai vào tailnet của ai | Không dùng được tag; quy tắc theo user/email; SOAR không khởi tạo được kết nối về đối tác (với push-only thì chấp nhận được); hành vi cụ thể **REQUIRES_VERIFICATION** trên tài khoản thật |

Policy trong gói này (`TAILSCALE_ACCESS_POLICY.hujson`) viết cho **L1**.

## 5. Zero Trust: Tailscale cho gì và không cho gì

* Cho: mã hóa WireGuard giữa 2 thiết bị đã xác thực; không mở cổng ra Internet; policy mặc định từ chối; chỉ `tcp:443` từ `tag:wazuh` tới `tag:soar`.
* **Không** cho: quyền ứng dụng. SOAR vẫn bắt buộc token + HMAC-SHA256 + timestamp chống replay ở webhook,
  IAM/RBAC, Four-Eyes, audit append-only. Sự kiện **không** được tin chỉ vì đến từ IP tailnet; IP tailnet chỉ được
  ghi nhận làm bằng chứng nguồn (`last_peer_is_tailnet` trong `/api/v1/integrations/health`).
* TLS vẫn bật trên đường tailnet (Nginx). Wazuh xác minh chứng chỉ SOAR bằng `/var/ossec/etc/soar-ca.pem`; sender
  **từ chối** `http://` tới host không phải loopback (4N.39).

## 6. Ranh giới tích hợp trong SOAR (giữ nguyên kiến trúc)

| Bước | Thành phần | Bảo vệ |
|---|---|---|
| Nhận | Nginx 443 → `receive_alert` (`soc_dashboard/server.py`) | ingress bật/tắt, token, timestamp ±300 s, rate limit, giới hạn kích thước, HMAC, schema |
| Ghi nhận sức khỏe | `soar/integration_health.py` (4N.39) | chỉ lưu kết quả + loại lỗi, không lưu header/token/payload |
| Chuẩn hóa + dedup | `soar/normalizer.py`, fingerprint | gửi lại cùng alert → cùng `ingress_id` (đã test E2E) |
| Hàng đợi | `soar_ingest_queue` (SKIP LOCKED, fencing, DLQ) | không mất sự kiện khi worker khởi động lại |
| Điều tra | worker → Hybrid RAG → Gemini hoặc rule (AI_DEGRADED) | không bịa kết quả AI |
| Phía Wazuh | sender: retry có giới hạn (3), không retry lỗi 4xx schema, spool 0600 có giới hạn + `--replay-spool` | không mất alert khi SOAR/tailnet gián đoạn |

## 7. Giả định (phải xác nhận khi onboarding)

A1 Wazuh manager là VM Linux chạy được Tailscale. A2 Wazuh agent trên WAF/Windows gửi về manager trong LAN đối tác.
A3 Không có dải IP trùng `100.64.0.0/10` trong LAN hai bên. A4 Hai bên đồng ý phương án L1. A5 Không cần SOAR truy
cập Wazuh API (luồng O1 tắt). A6 Đồng hồ hai VM đồng bộ (NTP) — timestamp chống replay ±300 s.
