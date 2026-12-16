"""Nạp MITRE ATT&CK Enterprise (bundle STIX 2.1 chính thức) vào Neo4j SKG.

Bổ sung cho ``scripts/ingest_cyber_knowledge.py`` (chỉ nạp các kỹ thuật mà kịch bản Security-Datasets dùng tới,
tiêu đề placeholder "ATT&CK Technique Txxxx", không có mô tả). Script này giữ NGUYÊN lược đồ mà
``soar/knowledge_retriever.py`` đang đọc (``Technique{id}``, ``AttackTactic{id}``, ``HAS_TACTIC``) và thêm:

  (:Technique)-[:SUBTECHNIQUE_OF]->(:Technique)
  (:Mitigation)-[:MITIGATES]->(:Technique)
  (:ThreatGroup)-[:USES_TECHNIQUE]->(:Technique)      (:ThreatGroup)-[:USES_SOFTWARE]->(:Software)
  (:Software)-[:USES_TECHNIQUE]->(:Technique)
  (:Technique)-[:REVOKED_BY]->(:Technique)             chỉ cho node ID cũ đã có sẵn trong graph
và XOÁ cạnh HAS_TACTIC của kỹ thuật đang hiệu lực mà ATT&CK không có (nhãn tactic tự gán của kịch bản cũ).

Nguồn: https://github.com/mitre-attack/attack-stix-data (enterprise-attack-<version>.json). Mọi node mang
``source``/``attack_version``/``stix_id`` để truy vết. Idempotent (MERGE theo ID ATT&CK).

Mặc định là DRY-RUN (chỉ đọc file, in thống kê). Ghi vào Neo4j thật cần ``--apply --confirm-live-neo4j`` và
luôn sao lưu toàn bộ graph hiện tại ra JSON trước khi ghi. TLS của Aura luôn được xác minh (không có nhánh ssc).

    python scripts/ingest_attack_stix.py D:/soar-tools/attack-stix/enterprise-attack-20.1.json
    python scripts/ingest_attack_stix.py <bundle> --apply --confirm-live-neo4j --backup-dir D:/soar-backups/neo4j
"""
from __future__ import annotations

import io
import argparse
import datetime as _dt
import hashlib
import json
import os
import re
import sys
from typing import Any, Dict, Iterable, List, Optional

# Tên tiếng Việt cho tactic (giữ cùng bảng với ingest_cyber_knowledge.py, bổ sung các tactic còn thiếu).
TACTIC_NAME_VI = {
    "TA0043": "Trinh sát",
    "TA0042": "Chuẩn bị tài nguyên",
    "TA0001": "Truy cập ban đầu",
    "TA0002": "Thực thi",
    "TA0003": "Duy trì truy cập",
    "TA0004": "Leo thang đặc quyền",
    "TA0005": "Né tránh phòng thủ",
    "TA0006": "Đánh cắp định danh",
    "TA0007": "Thám sát hệ thống",
    "TA0008": "Di chuyển ngang",
    "TA0009": "Thu thập dữ liệu",
    "TA0011": "Điều khiển & Ra lệnh C2",
    "TA0010": "Rò rỉ dữ liệu",
    "TA0040": "Phá hoại & Tác động",
    "TA0112": "Vô hiệu hóa phòng thủ",  # Defense Impairment (mới trong ATT&CK v20)
}

DESC_LIMIT_TECHNIQUE = 1200
DESC_LIMIT_OTHER = 600

_CITATION_RE = re.compile(r"\s*\(Citation:[^)]*\)")
_MD_LINK_RE = re.compile(r"\[([^\]]+)\]\((?:https?://[^)]*)\)")
_HTML_TAG_RE = re.compile(r"</?code>")
_WS_RE = re.compile(r"[ \t]+")


def clean_description(text: Optional[str], limit: int) -> str:
    """Bỏ '(Citation: …)', link markdown, thẻ <code>; cắt theo ranh giới từ."""
    if not text:
        return ""
    out = _CITATION_RE.sub("", text)
    out = _MD_LINK_RE.sub(r"\1", out)
    out = _HTML_TAG_RE.sub("", out)
    out = _WS_RE.sub(" ", out).strip()
    if len(out) > limit:
        cut = out[:limit].rsplit(" ", 1)[0]
        out = cut.rstrip(" ,;:") + " …"
    return out


def _attack_ref(obj: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    for ref in obj.get("external_references") or []:
        if ref.get("source_name") == "mitre-attack" and ref.get("external_id"):
            return ref
    return None


def _is_dead(obj: Dict[str, Any]) -> bool:
    return bool(obj.get("revoked") or obj.get("x_mitre_deprecated"))


def parse_attack_stix(bundle: Dict[str, Any]) -> Dict[str, Any]:
    """Chuyển bundle STIX Enterprise ATT&CK thành các batch node/quan hệ (thuần dữ liệu, không I/O)."""
    objects = bundle.get("objects") or []
    collection = next((o for o in objects if o.get("type") == "x-mitre-collection"), {})
    version = str(collection.get("x_mitre_version") or "unknown")
    source = f"MITRE ATT&CK Enterprise v{version} (STIX)"

    by_stix: Dict[str, Dict[str, Any]] = {}
    for o in objects:
        if o.get("id"):
            by_stix[o["id"]] = o

    def ext_id(stix_id: str) -> Optional[str]:
        o = by_stix.get(stix_id)
        ref = _attack_ref(o) if o else None
        return ref["external_id"] if ref else None

    tactics: List[Dict[str, Any]] = []
    shortname_to_tactic: Dict[str, str] = {}
    techniques: List[Dict[str, Any]] = []
    mitigations: List[Dict[str, Any]] = []
    groups: List[Dict[str, Any]] = []
    software: List[Dict[str, Any]] = []
    has_tactic: List[Dict[str, str]] = []
    dead_techniques: List[Dict[str, Any]] = []
    live_ids = set()

    for o in objects:
        t = o.get("type")
        ref = _attack_ref(o)
        if not ref:
            continue
        aid = ref["external_id"]
        if t == "x-mitre-tactic" and not _is_dead(o):
            shortname_to_tactic[o.get("x_mitre_shortname", "")] = aid
            tactics.append({"id": aid, "name": o.get("name"), "shortname": o.get("x_mitre_shortname"),
                            "name_vi": TACTIC_NAME_VI.get(aid), "url": ref.get("url"), "source": source,
                            "attack_version": version, "stix_id": o["id"]})

    for o in objects:
        t = o.get("type")
        ref = _attack_ref(o)
        if not ref:
            continue
        aid = ref["external_id"]
        if t == "attack-pattern":
            if _is_dead(o):
                dead_techniques.append({"id": aid, "status": "revoked" if o.get("revoked") else "deprecated",
                                        "name": o.get("name"), "stix_id": o["id"]})
                continue
            live_ids.add(o["id"])
            techniques.append({
                "id": aid,
                "title": o.get("name"),
                "description": clean_description(o.get("description"), DESC_LIMIT_TECHNIQUE),
                "is_subtechnique": bool(o.get("x_mitre_is_subtechnique")),
                "platforms": list(o.get("x_mitre_platforms") or []),
                "url": ref.get("url"),
                "source": source,
                "attack_version": version,
                "stix_id": o["id"],
            })
            for phase in o.get("kill_chain_phases") or []:
                if phase.get("kill_chain_name") != "mitre-attack":
                    continue
                tac = shortname_to_tactic.get(phase.get("phase_name", ""))
                if tac:
                    has_tactic.append({"technique": aid, "tactic": tac})
        elif t == "course-of-action" and not _is_dead(o):
            live_ids.add(o["id"])
            mitigations.append({"id": aid, "name": o.get("name"),
                                "description": clean_description(o.get("description"), DESC_LIMIT_OTHER),
                                "url": ref.get("url"), "source": source, "attack_version": version,
                                "stix_id": o["id"]})
        elif t == "intrusion-set" and not _is_dead(o):
            live_ids.add(o["id"])
            groups.append({"id": aid, "name": o.get("name"), "aliases": list(o.get("aliases") or []),
                           "description": clean_description(o.get("description"), DESC_LIMIT_OTHER),
                           "url": ref.get("url"), "source": source, "attack_version": version,
                           "stix_id": o["id"]})
        elif t in ("malware", "tool") and not _is_dead(o):
            live_ids.add(o["id"])
            software.append({"id": aid, "name": o.get("name"), "type": t,
                             "platforms": list(o.get("x_mitre_platforms") or []),
                             "description": clean_description(o.get("description"), DESC_LIMIT_OTHER),
                             "url": ref.get("url"), "source": source, "attack_version": version,
                             "stix_id": o["id"]})

    subtechnique_of: List[Dict[str, str]] = []
    mitigates: List[Dict[str, str]] = []
    group_uses_tech: List[Dict[str, str]] = []
    group_uses_sw: List[Dict[str, str]] = []
    sw_uses_tech: List[Dict[str, str]] = []
    revoked_by: Dict[str, str] = {}

    for r in objects:
        if r.get("type") != "relationship" or _is_dead(r):
            continue
        rt, src, tgt = r.get("relationship_type"), r.get("source_ref", ""), r.get("target_ref", "")
        if rt == "revoked-by" and src.startswith("attack-pattern--"):
            s, d = ext_id(src), ext_id(tgt)
            if s and d and s != d:
                revoked_by[s] = d
            continue
        if src not in live_ids or tgt not in live_ids:
            continue  # bỏ quan hệ trỏ tới đối tượng đã revoked/deprecated
        s, d = ext_id(src), ext_id(tgt)
        if not s or not d:
            continue
        pair = {"src": s, "dst": d}
        if rt == "subtechnique-of":
            subtechnique_of.append(pair)
        elif rt == "mitigates" and src.startswith("course-of-action--"):
            mitigates.append(pair)
        elif rt == "uses" and src.startswith("intrusion-set--"):
            if tgt.startswith("attack-pattern--"):
                group_uses_tech.append(pair)
            elif tgt.startswith(("malware--", "tool--")):
                group_uses_sw.append(pair)
        elif rt == "uses" and src.startswith(("malware--", "tool--")) and tgt.startswith("attack-pattern--"):
            sw_uses_tech.append(pair)

    for dead in dead_techniques:
        dead["revoked_by"] = revoked_by.get(dead["id"])
        note = (f"ATT&CK đã thu hồi, thay bằng {dead['revoked_by']}" if dead["revoked_by"]
                else f"ATT&CK: {dead['status']}")
        dead["title"] = f"{dead.get('name') or dead['id']} ({note})"

    def _dedupe(rows: Iterable[Dict[str, str]]) -> List[Dict[str, str]]:
        seen, out = set(), []
        for row in rows:
            key = tuple(sorted(row.items()))
            if key not in seen:
                seen.add(key)
                out.append(row)
        return out

    return {
        "version": version,
        "source": source,
        "tactics": tactics,
        "techniques": techniques,
        "mitigations": mitigations,
        "groups": groups,
        "software": software,
        "has_tactic": _dedupe(has_tactic),
        "subtechnique_of": _dedupe(subtechnique_of),
        "mitigates": _dedupe(mitigates),
        "group_uses_tech": _dedupe(group_uses_tech),
        "group_uses_sw": _dedupe(group_uses_sw),
        "sw_uses_tech": _dedupe(sw_uses_tech),
        "dead_techniques": dead_techniques,
    }


REFERENCE_DESC_LIMIT = 700


def build_reference_corpus(data: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Bản ATT&CK gọn cho BM25 offline (``soar/knowledge_data/``) — VM không tới được Aura/Internet (RAG-OPT-01)."""
    tactic_name = {t["id"]: t["name"] for t in data["tactics"]}
    tech_name = {t["id"]: t["title"] for t in data["techniques"]}
    parent = {r["src"]: r["dst"] for r in data["subtechnique_of"]}
    mit_name = {m["id"]: m["name"] for m in data["mitigations"]}
    tactics: Dict[str, List[str]] = {}
    for h in data["has_tactic"]:
        tactics.setdefault(h["technique"], []).append(tactic_name.get(h["tactic"], h["tactic"]))
    mitig: Dict[str, List[str]] = {}
    for r in data["mitigates"]:
        mitig.setdefault(r["dst"], []).append(f"{r['src']} {mit_name.get(r['src'], '')}".strip())
    previous: Dict[str, List[str]] = {}
    for d in data["dead_techniques"]:
        if d.get("revoked_by"):
            previous.setdefault(d["revoked_by"], []).append(d["id"])
    out = []
    for t in sorted(data["techniques"], key=lambda x: x["id"]):
        tid = t["id"]
        out.append({
            "id": tid,
            "name": t["title"],
            "parent": parent.get(tid),
            "parent_name": tech_name.get(parent.get(tid) or ""),
            "tactics": sorted(set(tactics.get(tid, []))),
            "platforms": t["platforms"],
            "description": clean_description(t["description"], REFERENCE_DESC_LIMIT),
            "mitigations": sorted(set(mitig.get(tid, [])))[:6],
            "previous_ids": sorted(previous.get(tid, [])),
            "url": t["url"],
            "attack_version": data["version"],
        })
    return out


def summarize(data: Dict[str, Any]) -> Dict[str, int]:
    keys = ("tactics", "techniques", "mitigations", "groups", "software", "has_tactic", "subtechnique_of",
            "mitigates", "group_uses_tech", "group_uses_sw", "sw_uses_tech", "dead_techniques")
    return {k: len(data[k]) for k in keys}


# ----------------------------------------------------------------------------------------------- Neo4j (ghi)
CONSTRAINTS = [
    "CREATE CONSTRAINT c_technique_id IF NOT EXISTS FOR (t:Technique) REQUIRE t.id IS UNIQUE",
    "CREATE CONSTRAINT c_tactic_id IF NOT EXISTS FOR (tac:AttackTactic) REQUIRE tac.id IS UNIQUE",
    "CREATE CONSTRAINT c_mitigation_id IF NOT EXISTS FOR (m:Mitigation) REQUIRE m.id IS UNIQUE",
    "CREATE CONSTRAINT c_threat_group_id IF NOT EXISTS FOR (g:ThreatGroup) REQUIRE g.id IS UNIQUE",
    "CREATE CONSTRAINT c_software_id IF NOT EXISTS FOR (s:Software) REQUIRE s.id IS UNIQUE",
]

WRITES = [
    ("tactics", """
        UNWIND $batch AS row
        MERGE (tac:AttackTactic {id: row.id})
        SET tac.name = row.name, tac.shortname = row.shortname, tac.url = row.url,
            tac.name_vi = coalesce(row.name_vi, tac.name_vi),
            tac.source = row.source, tac.attack_version = row.attack_version, tac.stix_id = row.stix_id"""),
    ("techniques", """
        UNWIND $batch AS row
        MERGE (t:Technique {id: row.id})
        SET t.title = row.title, t.name = row.title, t.description = row.description,
            t.is_subtechnique = row.is_subtechnique, t.platforms = row.platforms, t.url = row.url,
            t.source = row.source, t.attack_version = row.attack_version, t.stix_id = row.stix_id,
            t.attack_status = 'active'"""),
    ("mitigations", """
        UNWIND $batch AS row
        MERGE (m:Mitigation {id: row.id})
        SET m.name = row.name, m.description = row.description, m.url = row.url,
            m.source = row.source, m.attack_version = row.attack_version, m.stix_id = row.stix_id"""),
    ("groups", """
        UNWIND $batch AS row
        MERGE (g:ThreatGroup {id: row.id})
        SET g.name = row.name, g.aliases = row.aliases, g.description = row.description, g.url = row.url,
            g.source = row.source, g.attack_version = row.attack_version, g.stix_id = row.stix_id"""),
    ("software", """
        UNWIND $batch AS row
        MERGE (s:Software {id: row.id})
        SET s.name = row.name, s.type = row.type, s.platforms = row.platforms, s.description = row.description,
            s.url = row.url, s.source = row.source, s.attack_version = row.attack_version, s.stix_id = row.stix_id"""),
    ("has_tactic", """
        UNWIND $batch AS row
        MATCH (t:Technique {id: row.technique}) MATCH (tac:AttackTactic {id: row.tactic})
        MERGE (t)-[:HAS_TACTIC]->(tac)"""),
    ("subtechnique_of", """
        UNWIND $batch AS row
        MATCH (a:Technique {id: row.src}) MATCH (b:Technique {id: row.dst})
        MERGE (a)-[:SUBTECHNIQUE_OF]->(b)"""),
    ("mitigates", """
        UNWIND $batch AS row
        MATCH (m:Mitigation {id: row.src}) MATCH (t:Technique {id: row.dst})
        MERGE (m)-[:MITIGATES]->(t)"""),
    ("group_uses_tech", """
        UNWIND $batch AS row
        MATCH (g:ThreatGroup {id: row.src}) MATCH (t:Technique {id: row.dst})
        MERGE (g)-[:USES_TECHNIQUE]->(t)"""),
    ("group_uses_sw", """
        UNWIND $batch AS row
        MATCH (g:ThreatGroup {id: row.src}) MATCH (s:Software {id: row.dst})
        MERGE (g)-[:USES_SOFTWARE]->(s)"""),
    ("sw_uses_tech", """
        UNWIND $batch AS row
        MATCH (s:Software {id: row.src}) MATCH (t:Technique {id: row.dst})
        MERGE (s)-[:USES_TECHNIQUE]->(t)"""),
    # Cạnh tactic của kỹ thuật đang hiệu lực mà ATT&CK (phiên bản đang nạp) KHÔNG có — vd. do kịch bản Security-Datasets
    # tự gán theo ngữ cảnh — bị xoá, vì retriever diễn đạt HAS_TACTIC là "thuộc chiến thuật … trong MITRE ATT&CK".
    ("prune_stale_tactics", """
        MATCH (t:Technique {attack_status: 'active'})-[r:HAS_TACTIC]->(tac:AttackTactic)
        WHERE NOT {technique: t.id, tactic: tac.id} IN $batch
        DELETE r"""),
    # Chỉ đánh dấu node ID cũ ĐÃ có trong graph (từ Security-Datasets); không tạo node mới cho ID đã chết.
    ("dead_techniques", """
        UNWIND $batch AS row
        MATCH (t:Technique {id: row.id})
        SET t.attack_status = row.status, t.revoked_by = row.revoked_by, t.title = row.title, t.name = row.name
        WITH t, row WHERE row.revoked_by IS NOT NULL
        MATCH (n:Technique {id: row.revoked_by})
        MERGE (t)-[:REVOKED_BY]->(n)"""),
]


def _chunks(rows: List[Any], size: int) -> Iterable[List[Any]]:
    for i in range(0, len(rows), size):
        yield rows[i:i + size]


def backup_graph(driver, database: Optional[str], path: str) -> Dict[str, int]:
    """Xuất toàn bộ node + quan hệ hiện có ra JSON (đọc, không ghi) trước khi nạp."""
    with driver.session(database=database, default_access_mode="READ") as session:
        nodes = [{"element_id": r["eid"], "labels": r["labels"], "props": r["props"]} for r in session.run(
            "MATCH (n) RETURN elementId(n) AS eid, labels(n) AS labels, properties(n) AS props")]
        rels = [{"start": r["s"], "type": r["t"], "end": r["e"], "props": r["props"]} for r in session.run(
            "MATCH (a)-[r]->(b) RETURN elementId(a) AS s, type(r) AS t, elementId(b) AS e, properties(r) AS props")]
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    with open(path, "w", encoding="utf-8") as fp:
        json.dump({"exported_at": _dt.datetime.now(_dt.timezone.utc).isoformat(), "nodes": nodes,
                   "relationships": rels}, fp, ensure_ascii=False, default=str, indent=1)
    return {"nodes": len(nodes), "relationships": len(rels)}


def ingest(driver, database: Optional[str], data: Dict[str, Any], batch_size: int = 500) -> Dict[str, int]:
    written: Dict[str, int] = {}
    with driver.session(database=database) as session:
        for c in CONSTRAINTS:
            session.run(c).consume()
        for key, cypher in WRITES:
            if key == "prune_stale_tactics":
                # Một lần, với TOÀN BỘ tập cạnh hợp lệ (không chia lô, nếu không sẽ xoá nhầm cạnh của lô khác).
                summary = session.execute_write(
                    lambda tx, q=cypher: tx.run(q, batch=data["has_tactic"]).consume())
                written[key] = summary.counters.relationships_deleted
                print(f"  -> {key}: {written[key]} deleted")
                continue
            rows = data[key]
            for chunk in _chunks(rows, batch_size):
                session.execute_write(lambda tx, q=cypher, b=chunk: tx.run(q, batch=b).consume())
            written[key] = len(rows)
            print(f"  -> {key}: {len(rows)}")
    return written


def graph_counts(driver, database: Optional[str]) -> Dict[str, Any]:
    with driver.session(database=database, default_access_mode="READ") as session:
        labels = {r["label"]: r["n"] for r in session.run(
            "MATCH (n) UNWIND labels(n) AS label RETURN label, count(*) AS n ORDER BY n DESC")}
        rels = {r["t"]: r["n"] for r in session.run(
            "MATCH ()-[r]->() RETURN type(r) AS t, count(*) AS n ORDER BY n DESC")}
        totals = session.run("MATCH (n) WITH count(n) AS nodes MATCH ()-[r]->() RETURN nodes, count(r) AS rels").single()
    return {"labels": labels, "relationships": rels, "nodes_total": totals["nodes"], "rels_total": totals["rels"]}


def open_verified_driver(uri: str, user: str, password: str):
    """Driver Neo4j với TLS XÁC MINH đầy đủ (chuỗi CA + hostname) dựa trên bộ CA Mozilla của certifi.

    Trên máy Windows của dự án, kho CA mặc định của Python không xác minh được chứng chỉ Aura (SSL.com) trong khi
    certifi xác minh được; vì vậy với ``neo4j+s://`` ta đổi sang ``neo4j://`` + ``encrypted=True`` +
    ``TrustCustomCAs(certifi)`` — vẫn bắt buộc mã hoá và xác minh, KHÔNG bao giờ dùng ``+ssc``/TrustAll.
    """
    from neo4j import GraphDatabase, TrustCustomCAs

    if uri.startswith(("neo4j+s://", "bolt+s://")):
        import certifi

        plain = uri.replace("+s://", "://", 1)
        return GraphDatabase.driver(plain, auth=(user, password), encrypted=True,
                                    trusted_certificates=TrustCustomCAs(certifi.where()))
    return GraphDatabase.driver(uri, auth=(user, password))


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("bundle", help="enterprise-attack-<version>.json")
    ap.add_argument("--expect-sha256", help="dừng nếu sha256 của bundle khác giá trị này")
    ap.add_argument("--apply", action="store_true", help="ghi vào Neo4j (mặc định chỉ dry-run)")
    ap.add_argument("--confirm-live-neo4j", action="store_true", help="xác nhận ghi vào Neo4j thật trong .env")
    ap.add_argument("--backup-dir", default="D:/soar-backups/neo4j")
    ap.add_argument("--batch-size", type=int, default=500)
    ap.add_argument("--export-reference", help="ghi bản ATT&CK gọn (JSONL) cho BM25 offline rồi thoát; không chạm Neo4j")
    args = ap.parse_args(argv)
    for stream in (sys.stdout, sys.stderr):
        if isinstance(stream, io.TextIOWrapper):
            stream.reconfigure(encoding="utf-8", errors="replace")  # console Windows cp1258

    with open(args.bundle, "rb") as fp:
        raw = fp.read()
    digest = hashlib.sha256(raw).hexdigest()
    print(f"[*] Bundle: {args.bundle}  sha256={digest}")
    if args.expect_sha256 and digest.lower() != args.expect_sha256.lower():
        print("[!] sha256 không khớp — dừng.")
        return 2
    data = parse_attack_stix(json.loads(raw.decode("utf-8")))
    print(f"[*] {data['source']}")
    for k, v in summarize(data).items():
        print(f"    {k:16s} {v}")

    if args.export_reference:
        rows = build_reference_corpus(data)
        with open(args.export_reference, "w", encoding="utf-8", newline="\n") as fp:
            fp.write(json.dumps({"_meta": {"source": data["source"], "bundle_sha256": digest,
                                           "records": len(rows)}}, ensure_ascii=False) + "\n")
            for row in rows:
                fp.write(json.dumps(row, ensure_ascii=False, sort_keys=True) + "\n")
        print(f"[*] Đã ghi {len(rows)} kỹ thuật -> {args.export_reference}")
        return 0
    if not args.apply:
        print("[*] DRY-RUN: không ghi gì vào Neo4j. Thêm --apply --confirm-live-neo4j để nạp.")
        return 0
    if not args.confirm_live_neo4j:
        print("[!] --apply cần thêm --confirm-live-neo4j.")
        return 2

    from dotenv import load_dotenv

    load_dotenv()
    uri = os.getenv("NEO4J_URI")
    user = os.getenv("NEO4J_USER") or os.getenv("NEO4J_USERNAME")
    password = os.getenv("NEO4J_PASSWORD")
    database = os.getenv("NEO4J_DATABASE") or None
    if not (uri and user and password):
        print("[!] Thiếu NEO4J_URI/NEO4J_USER/NEO4J_PASSWORD trong môi trường.")
        return 2
    if "+ssc" in str(uri):
        print("[!] Từ chối URI +ssc (bỏ xác minh chứng chỉ).")
        return 2

    driver = open_verified_driver(uri, user, password)
    try:
        driver.verify_connectivity()
        before = graph_counts(driver, database)
        print(f"[*] Trước khi nạp: {before['nodes_total']} nodes / {before['rels_total']} relationships")
        stamp = _dt.datetime.now(_dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        backup_path = os.path.join(args.backup_dir, f"neo4j-before-attack-stix-{stamp}.json")
        b = backup_graph(driver, database, backup_path)
        print(f"[*] Sao lưu {b['nodes']} nodes / {b['relationships']} rels -> {backup_path}")
        if b["nodes"] != before["nodes_total"] or b["relationships"] != before["rels_total"]:
            print("[!] Bản sao lưu không khớp số lượng — dừng, không ghi.")
            return 3
        print("[*] Đang nạp…")
        ingest(driver, database, data, batch_size=args.batch_size)
        after = graph_counts(driver, database)
        print(f"[*] Sau khi nạp: {after['nodes_total']} nodes / {after['rels_total']} relationships")
        print(json.dumps({"labels": after["labels"], "relationships": after["relationships"]}, indent=1))
    finally:
        driver.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
