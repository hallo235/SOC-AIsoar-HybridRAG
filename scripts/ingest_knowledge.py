# ingest_knowledge.py
# Script nạp tài liệu tri thức An toàn thông tin vào ChromaDB (Base RAG)
# Nguồn tri thức: Tổng hợp WFP Event IDs, MITRE ATT&CK techniques, log analysis

import os
import shutil
from dotenv import load_dotenv
from pydantic import SecretStr
from langchain_text_splitters import RecursiveCharacterTextSplitter
from langchain_chroma import Chroma
from langchain_google_genai import GoogleGenerativeAIEmbeddings
from langchain_core.documents import Document

load_dotenv()
GOOGLE_API_KEY = os.getenv("GOOGLE_API_KEY")
base_proj = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DB_DIR = os.path.join(base_proj, "chroma_db")

# ==========================================
# THƯ VIỆN TRI THỨC ATTT (Knowledge Base)
# Bao gồm: WFP Events, MITRE ATT&CK, Windows Security Events
# ==========================================

KNOWLEDGE_DOCUMENTS = [
    # ---- WFP EVENT IDs ----
    {
        "source": "wfp_events_guide",
        "content": """
Windows Filtering Platform (WFP) - Event ID 5156: Network Connection Allowed
============================================================================
Event ID 5156 được ghi lại bởi Windows Filtering Platform (WFP) khi một kết nối mạng được chấp thuận (permitted).

Ý nghĩa bảo mật:
- Ghi lại mọi kết nối TCP/UDP được firewall cho phép đi vào hoặc ra khỏi hệ thống.
- Cung cấp thông tin chi tiết về tiến trình (Process), địa chỉ IP nguồn/đích, cổng, giao thức.
- Là nguồn dữ liệu chính để phát hiện lateral movement, C2 communication, và exfiltration.

Các trường dữ liệu quan trọng:
- ProcessID: ID của tiến trình thực hiện kết nối
- Application: Đường dẫn đầy đủ của file thực thi
- Direction: %%14592 = Inbound (kết nối vào), %%14593 = Outbound (kết nối ra)
- SourceAddress / SourcePort: IP và cổng nguồn
- DestAddress / DestPort: IP và cổng đích
- Protocol: 6=TCP, 17=UDP, 1=ICMP

Dấu hiệu nghi ngờ với Event 5156:
- Tiến trình lạ (powershell.exe, cmd.exe, wscript.exe) kết nối Outbound
- Kết nối tới IP bên ngoài trên các cổng phi tiêu chuẩn (4444, 8080, 1337, 9001)
- Tần suất kết nối cao bất thường tới một địa chỉ IP duy nhất (C2 beaconing)
- Tiến trình hệ thống (svchost.exe, lsass.exe) kết nối IP bên ngoài bất thường

Ứng dụng trong điều tra sự cố:
Khi phân tích Event 5156, cần chú ý đặc biệt tới các kết nối Outbound từ các tiến trình không phải hệ thống,
đặc biệt là các công cụ scripting như PowerShell, WScript, CScript - thường được dùng để thực thi payload C2.
"""
    },
    {
        "source": "wfp_events_guide",
        "content": """
Windows Filtering Platform (WFP) - Event ID 5158: Port Bind Allowed
====================================================================
Event ID 5158 được ghi lại khi một tiến trình được phép bind (gắn) vào một cổng mạng cụ thể.

Ý nghĩa bảo mật:
- Chỉ ra tiến trình đang mở một cổng để lắng nghe kết nối đến (listening port).
- Dùng để phát hiện backdoor, reverse shell listener, hoặc dịch vụ trái phép.
- Tiến trình bind vào cổng phi tiêu chuẩn là dấu hiệu đáng ngờ cao.

Các trường dữ liệu quan trọng:
- ProcessID: ID của tiến trình đang bind
- Application: Đường dẫn đầy đủ của file thực thi
- SourceAddress: Địa chỉ IP đang bind (0.0.0.0 = lắng nghe trên mọi interface)
- SourcePort: Cổng đang được bind
- Protocol: 6=TCP, 17=UDP

Dấu hiệu nghi ngờ với Event 5158:
- cmd.exe, powershell.exe, python.exe, nc.exe bind vào cổng bất kỳ
- Tiến trình bind vào cổng đã biết của C2 frameworks: 4444 (Metasploit), 8080, 9001
- Bind trên địa chỉ 0.0.0.0 (lắng nghe toàn bộ interface) - rủi ro cao hơn
- Tiến trình không phải dịch vụ hợp lệ mà bind vào cổng dưới 1024 (well-known ports)

Phân biệt với hoạt động bình thường:
- IIS worker process (w3wp.exe) bind vào cổng 80/443: Bình thường
- SQL Server (sqlservr.exe) bind vào cổng 1433: Bình thường
- PowerShell bind vào cổng 4444: RẤT ĐÁNG NGỜ
"""
    },
    # ---- MITRE ATT&CK TECHNIQUES ----
    {
        "source": "mitre_attack_techniques",
        "content": """
MITRE ATT&CK - T1071: Application Layer Protocol (C2 Communication)
=====================================================================
Kẻ tấn công sử dụng giao thức tầng ứng dụng (HTTP, HTTPS, DNS, SMTP) để thực hiện
giao tiếp Command and Control (C2), nhằm ẩn lưu lượng độc hại trong traffic hợp pháp.

Các sub-technique phổ biến:
- T1071.001: Web Protocols (HTTP/HTTPS) - Phổ biến nhất, khó phân biệt với traffic bình thường
- T1071.004: DNS - Dùng DNS query/response để truyền dữ liệu (DNS tunneling)

Dấu hiệu phát hiện qua WFP Logs:
- Kết nối HTTP/HTTPS định kỳ (beaconing) với interval cố định: mỗi 30s, 60s, 300s...
- DNS query tới domain lạ với TTL rất thấp (Fast-Flux DNS)
- User-Agent bất thường trong HTTP request
- Kết nối tới IP thay vì domain (C2 server dùng thẳng IP)

Công cụ tấn công thường dùng: Cobalt Strike, Metasploit, Empire, Covenant
Processes thường bị lạm dụng: powershell.exe, regsvr32.exe, mshta.exe, certutil.exe
"""
    },
    {
        "source": "mitre_attack_techniques",
        "content": """
MITRE ATT&CK - T1021: Remote Services (Lateral Movement)
=========================================================
Kẻ tấn công di chuyển ngang (lateral movement) trong mạng bằng cách sử dụng các dịch vụ
remote hợp pháp để xâm nhập vào các máy tính khác trong cùng mạng nội bộ.

Các sub-technique phổ biến:
- T1021.001: Remote Desktop Protocol (RDP) - Cổng 3389
- T1021.002: SMB/Windows Admin Shares - Cổng 445
- T1021.004: SSH - Cổng 22
- T1021.006: Windows Remote Management (WinRM) - Cổng 5985/5986

Phát hiện qua WFP Event 5156:
- Kết nối outbound từ workstation tới cổng 3389, 445, 22, 5985 của máy khác trong mạng nội bộ
- Nguồn kết nối là tiến trình lạ (không phải explorer.exe hay dịch vụ hệ thống)
- Nhiều máy đích khác nhau trong thời gian ngắn (port scanning / lateral movement nhanh)
- Kết nối RDP (3389) ngoài giờ hành chính

Kịch bản tấn công điển hình:
1. Kẻ tấn công xâm nhập workstation ban đầu
2. Dùng mimikatz dump credentials từ lsass.exe
3. Dùng credentials đó để kết nối RDP/SMB sang máy khác
4. Lặp lại cho đến khi đạt được Domain Controller
"""
    },
    {
        "source": "mitre_attack_techniques",
        "content": """
MITRE ATT&CK - T1003: OS Credential Dumping
============================================
Kẻ tấn công tìm cách thu thập thông tin xác thực (credentials) từ hệ điều hành và phần mềm
để chiếm quyền truy cập vào tài nguyên khác trong mạng.

Sub-technique quan trọng:
- T1003.001: LSASS Memory Dump - Đọc trực tiếp memory của tiến trình lsass.exe
- T1003.002: Security Account Manager (SAM) - Đọc database SAM
- T1003.003: NTDS.dit - Dump toàn bộ cơ sở dữ liệu Active Directory
- T1003.004: LSA Secrets - Đọc registry HKLM\\SECURITY

Phát hiện qua Network Log:
- Process lsass.exe có kết nối mạng bất thường (lsass không nên có kết nối outbound)
- Tiến trình dumpert, mimikatz, procdump.exe xuất hiện trong log
- Kết nối outbound từ máy DC tới IP bên ngoài sau sự kiện credential dump

Công cụ tấn công: Mimikatz, ProcDump, CrackMapExec, Impacket secretsdump
Tiến trình mục tiêu: lsass.exe (PID thường cao, chạy dưới SYSTEM)

Lưu ý điều tra: Nếu thấy tiến trình lạ (cmd_lsass_dumpert, rundll32.exe) có
kết nối mạng ngay sau khi tương tác với lsass.exe - ĐÂY LÀ DẤU HIỆU RÕ RÀNG của credential theft.
"""
    },
    {
        "source": "mitre_attack_techniques",
        "content": """
MITRE ATT&CK - T1059: Command and Scripting Interpreter
========================================================
Kẻ tấn công sử dụng các trình thông dịch lệnh và script để thực thi các lệnh độc hại,
thường là để bypass các cơ chế kiểm soát bảo mật truyền thống.

Sub-technique phổ biến trên Windows:
- T1059.001: PowerShell - Mạnh, linh hoạt, ít bị phát hiện nếu dùng encoded commands
- T1059.003: Windows Command Shell (cmd.exe) - Phổ biến nhất, dễ dùng
- T1059.005: Visual Basic Script (VBScript/WScript/CScript)
- T1059.007: JavaScript (JScript qua cscript.exe)

Dấu hiệu trong WFP Logs:
- powershell.exe có kết nối outbound tới Internet (C2 communication)
- cmd.exe hoặc wscript.exe bind vào cổng mạng (reverse shell)
- PowerShell kết nối HTTPS tới domain mới đăng ký hoặc IP lạ
- Nhiều kết nối ngắn từ scripting interpreter (beaconing pattern)

Lệnh PowerShell đáng ngờ thường đi kèm:
- IEX (Invoke-Expression) với encoded payload
- Invoke-WebRequest / DownloadString để tải payload
- Start-Process tạo child process có kết nối mạng
- -EncodedCommand flag để ẩn nội dung lệnh thực sự
"""
    },
    # ---- SECURITY ANALYSIS METHODOLOGY ----
    {
        "source": "soc_analysis_guide",
        "content": """
Phương pháp phân tích log mạng trong điều tra sự cố (Incident Response)
========================================================================

Quy trình phân tích Network Log chuẩn SOC:

Bước 1 - Thu thập và phân loại (Triage):
- Xác định khung thời gian sự cố
- Lọc các sự kiện quan trọng: Event 5156 (connection), 5158 (port bind)
- Phân nhóm theo hostname, process name, destination IP

Bước 2 - Xây dựng Timeline:
- Sắp xếp các sự kiện theo thứ tự thời gian
- Xác định "patient zero" - máy tính đầu tiên bị xâm nhập
- Theo dõi chuỗi sự kiện: initial access → execution → persistence → lateral movement

Bước 3 - Phân tích hành vi tiến trình:
- Các tiến trình bình thường KHÔNG nên có kết nối mạng:
  lsass.exe, csrss.exe, smss.exe, winlogon.exe
- Tiến trình hệ thống kết nối IP bên ngoài = DẤU HIỆU RÕ RÀNG bị xâm phạm
- Kiểm tra parent-child process relationship

Bước 4 - Phân tích kết nối mạng:
- Kiểm tra Threat Intelligence: VirusTotal, Shodan cho các IP đích lạ
- Beaconing detection: kết nối định kỳ cùng interval tới cùng IP
- GeoIP: kết nối tới quốc gia bất thường so với profile doanh nghiệp
- Volume analysis: lượng data transfer bất thường (exfiltration)

Bước 5 - Xác định phạm vi (Scope):
- Tất cả máy tính có liên lạc với C2 IP
- Các tài khoản có thể bị compromise
- Dữ liệu có thể đã bị đánh cắp (data exfiltration timeline)

Bước 6 - Containment:
- Block C2 IP/domain trên firewall
- Isolate các máy bị xâm phạm
- Reset credentials bị đánh cắp
"""
    },
    {
        "source": "soc_analysis_guide",
        "content": """
Các Indicators of Compromise (IoC) phổ biến trong Network Log
==============================================================

IoC theo loại tiến trình:

1. PowerShell (powershell.exe):
   - Kết nối outbound TCP 80/443 tới IP lạ
   - Kết nối tới domain mới đăng ký (< 30 ngày tuổi)
   - Download payload: kết nối tới pastebin.com, githubusercontent.com, transfer.sh
   - Encoded command: -enc hoặc -EncodedCommand trong process arguments

2. Living-off-the-Land Binaries (LOLBins):
   - certutil.exe: kết nối HTTP để download file
   - mshta.exe: kết nối tới URL lạ để thực thi HTA payload
   - regsvr32.exe (Squiblydoo): kết nối HTTP download DLL
   - wmic.exe: kết nối tới remote host cho lateral movement
   - bitsadmin.exe: download file qua BITS protocol

3. Reverse Shell indicators:
   - cmd.exe hoặc powershell.exe bind vào cổng: 4444, 1234, 9001, 8888
   - netcat (nc.exe, ncat.exe) trong bất kỳ vai trò nào
   - Tiến trình lạ bind vào cổng 0.0.0.0 (tất cả interface)

4. C2 Framework fingerprints:
   - Cobalt Strike: beacon interval cố định (mặc định 60s), kết nối port 443/80
   - Metasploit Meterpreter: kết nối port 4444, 443
   - Empire: PowerShell kết nối HTTPS với URI pattern lặp lại

Ngưỡng cảnh báo tần suất:
- > 10 kết nối/phút từ 1 tiến trình tới 1 IP: Có thể là beaconing
- > 100 kết nối/giờ tới nhiều IP khác nhau: Có thể là scanning/worm
- Data transfer > 100MB không rõ nguồn gốc: Có thể là exfiltration
"""
    },
    {
        "source": "windows_security_events",
        "content": """
Windows Security Event Log - Các Event ID quan trọng trong điều tra sự cố
=========================================================================

Nhóm Logon Events:
- 4624: Successful logon - đăng nhập thành công (quan tâm Logon Type 3=Network, 10=RemoteInteractive)
- 4625: Failed logon - đăng nhập thất bại (brute force nếu nhiều lần liên tiếp)
- 4648: Logon with explicit credentials (pass-the-hash indicator)
- 4672: Special privileges assigned (admin logon)
- 4776: NTLM authentication attempt

Nhóm Process Events (cần Sysmon hoặc Windows Advanced Audit):
- 4688: Process creation (cần để theo dõi child processes)
- 4689: Process termination

Nhóm Object Access:
- 4663: Attempt to access object (file/registry)
- 4656: Handle requested for object

Nhóm Network:
- 5156: WFP connection allowed (kết nối mạng được phép)
- 5157: WFP connection blocked (kết nối bị chặn)
- 5158: WFP port bind allowed (mở cổng lắng nghe)
- 5159: WFP port bind blocked

Kết hợp phân tích:
Trong điều tra, cần correlate các event khác nhau:
- 4624 (network logon) + 5156 (network connection) → lateral movement
- 4688 (process create: mimikatz) + 5156 (outbound connection) → exfiltration sau dump
- 5158 (port bind: cmd.exe) + 5156 (inbound connection) → active backdoor

WORKSTATION vs SERVER:
- Workstation: kết nối outbound tới Internet thường là browser, updater
- Server: kết nối outbound tới Internet thường là BẤT THƯỜNG, cần điều tra ngay
"""
    },
    {
        "source": "windows_security_events",
        "content": """
Phân tích Tiến trình Hệ thống Windows - Baseline bình thường vs Đáng ngờ
=========================================================================

Tiến trình hệ thống Windows và hành vi mạng bình thường:

svchost.exe (Service Host):
- BÌNH THƯỜNG: Kết nối tới Windows Update (windowsupdate.microsoft.com), NTP (time.windows.com)
- ĐÁNG NGỜ: Kết nối tới IP lạ không phải Microsoft, nhiều kết nối outbound không rõ đích

lsass.exe (Local Security Authority):
- BÌNH THƯỜNG: KHÔNG có kết nối mạng outbound tới Internet
- ĐÁNG NGỜ: BẤT KỲ kết nối outbound nào = dấu hiệu bị inject/dump

explorer.exe (Windows Explorer):
- BÌNH THƯỜNG: Kết nối tới OneDrive, Microsoft servers
- ĐÁNG NGỜ: Kết nối tới IP lạ, nhiều kết nối HTTPS ngắn (có thể bị inject)

services.exe / wininit.exe / csrss.exe:
- BÌNH THƯỜNG: Không có kết nối mạng outbound
- ĐÁNG NGỜ: Bất kỳ kết nối outbound nào = chắc chắn bị xâm phạm

Tiến trình Azure/Cloud bình thường:
- WindowsAzureGuestAgent.exe: Kết nối tới Azure metadata (168.63.129.16, 169.254.169.254)
- WaAppAgent.exe: Kết nối tới Azure management endpoints
- MonAgentCore.exe: Azure monitoring agent, kết nối tới Azure monitor

Tiến trình nghi ngờ thường gặp trong tấn công:
- cmd_lsass_dumpert: Tool dump LSASS sử dụng direct syscalls
- procdump.exe: Dump process memory (hợp lệ nhưng thường bị lạm dụng)
- mimikatz.exe / mimi.exe: Credential theft tool
- nc.exe / ncat.exe: Netcat - backdoor listener/connector
- psexec.exe: Legitimate admin tool, thường dùng để lateral movement
- wce.exe: Windows Credential Editor
"""
    },
    {
        "source": "network_forensics",
        "content": """
Phân tích mạng pháp chứng (Network Forensics) - Kỹ thuật phát hiện tấn công
==============================================================================

1. Phát hiện C2 Beaconing:
Beaconing là hành vi malware kết nối về C2 server theo chu kỳ đều đặn để nhận lệnh.
Đặc điểm:
- Interval cố định hoặc với jitter nhỏ (±10-20% của interval cơ bản)
- Cùng destination IP/domain
- Packet size tương tự nhau
- Thường xảy ra 24/7 kể cả ngoài giờ làm việc

Công thức phát hiện: Nếu stddev(interval) < 10% × mean(interval) → beaconing

2. Phát hiện DNS Tunneling:
- DNS query với payload lớn bất thường (>50 bytes trong subdomain)
- Nhiều query tới cùng domain trong thời gian ngắn
- Các subdomain dài, ngẫu nhiên (base64/hex encoded data)
- TTL rất thấp (<60 giây)

3. Phát hiện Data Exfiltration:
- Sudden spike in outbound traffic từ máy chứa sensitive data
- Transfer to unusual IP/country
- Sử dụng protocol bất thường để transfer (DNS, ICMP)
- Sau giờ làm việc hoặc cuối tuần (khi ít người chú ý)

4. Phát hiện Port Scanning / Lateral Movement:
- Một IP kết nối tới nhiều IP khác trong mạng nội bộ
- Kết nối tới các cổng quản trị (22, 23, 3389, 445, 5985) từ workstation
- Scan theo thứ tự IP (10.0.0.1, 10.0.0.2, 10.0.0.3...)
- Thời gian giữa các kết nối rất ngắn (< 1 giây)

5. Phân tích IP Reputation:
Các IP cần ưu tiên điều tra:
- TOR exit nodes
- VPN provider exit IPs
- Hosting providers lạ (không phải AWS/Azure/GCP)
- IP thuộc ASN của nước có căng thẳng địa chính trị
- IP có lịch sử trong threat intelligence feeds
"""
    },
]


def build_chroma_knowledge_base():
    print("=" * 60)
    print("[*] BẮT ĐẦU XÂY DỰNG KNOWLEDGE BASE CHO BASE RAG")
    print("=" * 60)

    # Xóa ChromaDB cũ nếu có (để tránh conflict embedding dimension)
    if os.path.exists(DB_DIR):
        print(f"[!] Xóa ChromaDB cũ tại '{DB_DIR}' để tránh xung đột...")
        shutil.rmtree(DB_DIR)
        print("[OK] Đã xóa xong.")

    print(f"\n[*] Đang khởi tạo Embedding model: gemini-embedding-2...")
    try:
        embeddings = GoogleGenerativeAIEmbeddings(
            model="models/gemini-embedding-2",
            api_key=SecretStr(GOOGLE_API_KEY) if GOOGLE_API_KEY else None
        )
        # Test nhanh
        test = embeddings.embed_query("test")
        print(f"[OK] Embedding model hoạt động! Dimension = {len(test)}")
    except Exception as e:
        print(f"[!] gemini-embedding-2 lỗi: {e}")
        print("[*] Thử fallback với gemini-embedding-001...")
        embeddings = GoogleGenerativeAIEmbeddings(
            model="models/gemini-embedding-001",
            api_key=SecretStr(GOOGLE_API_KEY) if GOOGLE_API_KEY else None
        )

    # Tạo Document objects từ knowledge base
    print(f"\n[*] Đang chuẩn bị {len(KNOWLEDGE_DOCUMENTS)} tài liệu tri thức...")
    documents = []
    for item in KNOWLEDGE_DOCUMENTS:
        doc = Document(
            page_content=item["content"].strip(),
            metadata={"source": item["source"]}
        )
        documents.append(doc)

    # Chia nhỏ tài liệu (chunking)
    text_splitter = RecursiveCharacterTextSplitter(
        chunk_size=800,
        chunk_overlap=100,
        separators=["\n\n", "\n", ".", " "]
    )
    chunks = text_splitter.split_documents(documents)
    print(f"[*] Đã chia thành {len(chunks)} chunks (từ {len(documents)} tài liệu)")

    # Nạp vào ChromaDB
    print(f"\n[*] Đang nạp {len(chunks)} chunks vào ChromaDB...")
    print("    (Quá trình này gọi Embedding API, có thể mất 30-60 giây...)")

    vectorstore = Chroma.from_documents(
        documents=chunks,
        embedding=embeddings,
        persist_directory=DB_DIR
    )

    final_count = vectorstore._collection.count()
    print(f"\n[OK] HOÀN THÀNH! ChromaDB đã có {final_count} chunks.")

    # Kiểm tra retrieval
    print("\n[*] Kiểm tra retrieval thử nghiệm:")
    test_questions = [
        "WFP Event ID 5156 là gì?",
        "PowerShell kết nối mạng đáng ngờ như thế nào?",
        "Lateral movement qua RDP phát hiện bằng cách nào?"
    ]
    retriever = vectorstore.as_retriever(search_kwargs={"k": 2})
    for q in test_questions:
        docs = retriever.invoke(q)
        print(f"\n  Hỏi: '{q}'")
        print(f"  -> Tìm thấy {len(docs)} tài liệu liên quan:")
        for d in docs:
            print(f"     [source={d.metadata.get('source')}] {d.page_content[:80]}...")

    print("\n" + "=" * 60)
    print("[THÀNH CÔNG] Knowledge Base sẵn sàng cho Base RAG!")
    print("=" * 60)


if __name__ == "__main__":
    build_chroma_knowledge_base()