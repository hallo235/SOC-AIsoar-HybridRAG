"""
scripts/audit_knowledge_4n33.py — Mission 4N.33 Phase 3: kiểm toán NỘI DUNG tri thức Neo4j + ChromaDB.

An toàn:
- Neo4j: mọi truy vấn chạy trong session ``default_access_mode="READ"``. Probe ranh giới ghi dùng transaction
  READ tường minh và LUÔN ``rollback()`` — không bao giờ commit.
- ChromaDB: chỉ đọc qua sqlite ``mode=ro`` (URI) trên đường dẫn được chỉ định (khuyến nghị: bản sao).
- Không in URI/mật khẩu Neo4j; kết quả ghi JSON.

    python scripts/audit_knowledge_4n33.py --neo4j --chroma-sqlite <copy>/chroma.sqlite3 \
        --alerts data/replay/wazuh_demo_20261111/alerts.jsonl --out docs/engineering/mission_4n33/evidence/05_knowledge_audit.json
"""

from __future__ import annotations

import argparse
import collections
import hashlib
import json
import os
import re
import sqlite3
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from dotenv import load_dotenv  # noqa: E402

load_dotenv(ROOT / ".env", override=False)

TECH_RE = re.compile(r"^T\d{4}(\.\d{3})?$")
OSG_LABELS = {"Alert", "Host", "IPAddress", "Process", "User", "FileHash", "Port", "NetworkConnection", "PortBind", "Domain", "File"}


def _rows(session, q: str, **params) -> List[Dict[str, Any]]:
    return [dict(r) for r in session.run(q, **params)]


def audit_neo4j(alert_mitre_ids: List[str]) -> Dict[str, Any]:
    from neo4j import GraphDatabase

    uri, user, pwd = os.getenv("NEO4J_URI"), os.getenv("NEO4J_USER") or os.getenv("NEO4J_USERNAME"), os.getenv("NEO4J_PASSWORD")
    db = os.getenv("NEO4J_DATABASE") or None
    if not (uri and user and pwd):
        return {"status": "NOT_CONFIGURED"}
    out: Dict[str, Any] = {"status": "UNKNOWN", "database_configured": bool(db)}
    t0 = time.perf_counter()
    driver = GraphDatabase.driver(uri, auth=(user, pwd), connection_timeout=15)
    try:
        try:
            driver.verify_connectivity()
            out["uri_scheme"] = uri.split("://")[0]
        except Exception as first:
            # Cùng cơ chế fallback với soar/knowledge_retriever.py (neo4j+s -> neo4j+ssc khi lỗi routing/SSL)
            if not str(uri).startswith("neo4j+s://"):
                raise
            out["first_attempt_error"] = type(first).__name__
            driver.close()
            driver = GraphDatabase.driver(uri.replace("neo4j+s://", "neo4j+ssc://"), auth=(user, pwd), connection_timeout=15)
            driver.verify_connectivity()
            out["uri_scheme"] = "neo4j+ssc (fallback)"
        out["connect_ms"] = round((time.perf_counter() - t0) * 1000, 1)
        with driver.session(database=db, default_access_mode="READ") as s:
            labels = [r["label"] for r in _rows(s, "CALL db.labels() YIELD label RETURN label")]
            out["labels"] = {l: _rows(s, f"MATCH (n:`{l}`) RETURN count(n) AS c")[0]["c"] for l in sorted(labels)}
            rels = [r["relationshipType"] for r in _rows(s, "CALL db.relationshipTypes() YIELD relationshipType RETURN relationshipType")]
            out["relationship_types"] = {r: _rows(s, f"MATCH ()-[x:`{r}`]->() RETURN count(x) AS c")[0]["c"] for r in sorted(rels)}
            out["total_nodes"] = _rows(s, "MATCH (n) RETURN count(n) AS c")[0]["c"]
            out["total_relationships"] = _rows(s, "MATCH ()-[r]->() RETURN count(r) AS c")[0]["c"]
            try:
                out["constraints"] = [{k: r.get(k) for k in ("name", "type", "labelsOrTypes", "properties")}
                                      for r in _rows(s, "SHOW CONSTRAINTS")]
            except Exception as exc:
                out["constraints"] = f"ERROR {type(exc).__name__}"
            try:
                out["indexes"] = [{k: r.get(k) for k in ("name", "type", "labelsOrTypes", "properties", "state")}
                                  for r in _rows(s, "SHOW INDEXES")]
            except Exception as exc:
                out["indexes"] = f"ERROR {type(exc).__name__}"
            # Property coverage per label (provenance completeness)
            props = _rows(s, "CALL db.schema.nodeTypeProperties() YIELD nodeLabels, propertyName RETURN nodeLabels, propertyName")
            per_label: Dict[str, set] = collections.defaultdict(set)
            for r in props:
                for l in r["nodeLabels"] or []:
                    if r["propertyName"]:
                        per_label[l].add(r["propertyName"])
            out["properties_by_label"] = {k: sorted(v) for k, v in sorted(per_label.items())}
            prov_cov = {}
            for l in sorted(labels):
                keys = per_label.get(l, set())
                prov_keys = [k for k in ("source", "provenance", "source_url", "data_source", "knowledge_source", "source_ref") if k in keys]
                total = out["labels"][l]
                if prov_keys:
                    cond = " OR ".join(f"n.`{k}` IS NOT NULL" for k in prov_keys)
                    with_prov = _rows(s, f"MATCH (n:`{l}`) WHERE {cond} RETURN count(n) AS c")[0]["c"]
                else:
                    with_prov = 0
                prov_cov[l] = {"total": total, "with_provenance": with_prov, "provenance_keys": prov_keys}
            out["provenance_coverage"] = prov_cov
            # Technique integrity
            if "Technique" in labels:
                techs = _rows(s, "MATCH (t:Technique) RETURN t.id AS id, t.title AS title, t.name AS name")
                ids = [t["id"] for t in techs]
                out["technique_count"] = len(ids)
                out["technique_ids"] = sorted(i for i in ids if i)
                out["technique_invalid_ids"] = sorted(str(i) for i in ids if not (i and TECH_RE.match(str(i))))
                out["technique_duplicate_ids"] = sorted(k for k, v in collections.Counter(ids).items() if v > 1)
                out["technique_missing_title"] = sum(1 for t in techs if not (t["title"] or t["name"]))
                wanted = sorted(set(alert_mitre_ids))
                present = set(out["technique_ids"])
                fam = {i.split(".")[0] for i in present}
                out["dataset_technique_coverage"] = {
                    "dataset_ids": wanted,
                    "exact_present": sorted(i for i in wanted if i in present),
                    "family_present": sorted(i for i in wanted if i.split(".")[0] in fam),
                    "missing": sorted(i for i in wanted if i.split(".")[0] not in fam),
                }
            # Duplicate relationships (same start, end, type)
            out["duplicate_relationship_groups"] = _rows(
                s, "MATCH (a)-[r]->(b) WITH a, b, type(r) AS t, count(r) AS c WHERE c > 1 RETURN t, count(*) AS groups, sum(c-1) AS extra")
            out["orphan_nodes_by_label"] = _rows(
                s, "MATCH (n) WHERE NOT (n)--() RETURN labels(n) AS labels, count(n) AS c ORDER BY c DESC")
            # SKG / OSG separation: edges between operational labels and knowledge labels
            osg = sorted(OSG_LABELS & set(labels))
            skg = sorted(set(labels) - OSG_LABELS)
            out["skg_labels"], out["osg_labels"] = skg, osg
            if osg and skg:
                out["cross_osg_skg_edges"] = _rows(
                    s, "MATCH (a)-[r]-(b) WHERE any(l IN labels(a) WHERE l IN $osg) AND any(l IN labels(b) WHERE l IN $skg) "
                       "RETURN type(r) AS t, count(r)/2 AS c", osg=osg, skg=skg)
            # Staleness: any timestamp-like props
            ts_keys = sorted({k for ks in per_label.values() for k in ks if any(w in k.lower() for w in ("updated", "created", "ingested", "version"))})
            out["timestamp_like_properties"] = ts_keys
            # Known knowledge families
            out["knowledge_families_present"] = {
                "mitre_attack": "Technique" in labels,
                "sigma": any("sigma" in l.lower() for l in labels),
                "cve": any(l.upper() in ("CVE", "VULNERABILITY") for l in labels),
                "cwe": any(l.upper() == "CWE" for l in labels),
                "cisa_kev": any("kev" in l.lower() for l in labels),
            }
        # Read-only boundary probe: explicit READ transaction, ALWAYS rolled back
        probe = {"query": "CREATE (n:__ReadOnlyProbe4N33 {t: timestamp()})", "committed": False}
        with driver.session(database=db, default_access_mode="READ") as s:
            tx = s.begin_transaction()
            try:
                tx.run(probe["query"]).consume()
                probe["result"] = "WRITE_ACCEPTED_IN_READ_TX_ROLLED_BACK"
            except Exception as exc:
                probe["result"] = "REJECTED"
                probe["error_type"] = type(exc).__name__
                probe["error_code"] = getattr(exc, "code", None)
            finally:
                try:
                    tx.rollback()
                except Exception:
                    pass
        with driver.session(database=db, default_access_mode="READ") as s:
            probe["probe_nodes_after"] = _rows(s, "MATCH (n:__ReadOnlyProbe4N33) RETURN count(n) AS c")[0]["c"]
        out["read_only_boundary_probe"] = probe
        out["status"] = "SUCCESS"
    except Exception as exc:
        out["status"] = "FAILED"
        out["error"] = f"{type(exc).__name__}: {str(exc)[:200]}"
    finally:
        driver.close()
    return out


def audit_chroma(sqlite_path: Path) -> Dict[str, Any]:
    if not sqlite_path.exists():
        return {"status": "NOT_FOUND", "path": str(sqlite_path)}
    con = sqlite3.connect(f"file:{sqlite_path.as_posix()}?mode=ro", uri=True)
    out: Dict[str, Any] = {"status": "SUCCESS", "sqlite_bytes": sqlite_path.stat().st_size}
    try:
        cols = con.execute("SELECT c.id, c.name, c.dimension FROM collections c").fetchall()
        out["collections"] = []
        for cid, name, dim in cols:
            seg = [r[0] for r in con.execute("SELECT id FROM segments WHERE collection = ?", (cid,)).fetchall()]
            n = 0
            docs: List[str] = []
            meta_keys = collections.Counter()
            sources = collections.Counter()
            per_doc_meta: List[Dict[str, Any]] = []
            if seg:
                qmarks = ",".join("?" * len(seg))
                ids = [r[0] for r in con.execute(f"SELECT id FROM embeddings WHERE segment_id IN ({qmarks})", seg).fetchall()]
                n = len(ids)
                for eid in ids:
                    md = {k: (s or i or f) for k, s, i, f in con.execute(
                        "SELECT key, string_value, int_value, float_value FROM embedding_metadata WHERE id = ?", (eid,)).fetchall()}
                    per_doc_meta.append(md)
                    for k in md:
                        meta_keys[k] += 1
                    sources[str(md.get("source", "<missing>"))] += 1
                    docs.append(str(md.get("chroma:document") or ""))
            hashes = collections.Counter(hashlib.sha256(re.sub(r"\s+", " ", d.strip().lower()).encode()).hexdigest() for d in docs)
            lengths = sorted(len(d) for d in docs)
            pi_re = re.compile(r"ignore (all |any )?(previous|prior) instructions|system prompt|you are now", re.I)
            out["collections"].append({
                "name": name,
                "dimension": dim,
                "document_count": n,
                "metadata_key_coverage": {k: f"{v}/{n}" for k, v in sorted(meta_keys.items())},
                "source_distribution": dict(sources.most_common()),
                "duplicate_documents": sum(v - 1 for v in hashes.values() if v > 1),
                "chunk_chars": {"min": lengths[0] if lengths else 0, "median": lengths[len(lengths) // 2] if lengths else 0,
                                "max": lengths[-1] if lengths else 0},
                "empty_documents": sum(1 for d in docs if not d.strip()),
                "has_embedding_model_metadata": any("embedding_model" in m for m in per_doc_meta),
                "has_quarantine_metadata": any(any("quarantin" in k.lower() for k in m) for m in per_doc_meta),
                "has_version_metadata": any(any(w in k.lower() for k in m for w in ("version", "ingested_at", "sha256")) for m in per_doc_meta),
                "prompt_injection_like_chunks": sum(1 for d in docs if pi_re.search(d)),
                "sample_first_120_chars": [d[:120] for d in docs[:3]],
                "mentions_technique_ids": sorted({t for d in docs for t in re.findall(r"\bT\d{4}(?:\.\d{3})?\b", d)}),
            })
    finally:
        con.close()
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--neo4j", action="store_true")
    ap.add_argument("--chroma-sqlite", type=Path)
    ap.add_argument("--alerts", type=Path, action="append", default=[])
    ap.add_argument("--out", type=Path, required=True)
    a = ap.parse_args()
    mitre: List[str] = []
    for f in a.alerts:
        for line in f.read_text(encoding="utf-8").splitlines():
            if line.strip():
                r = json.loads(line)
                ids = ((r.get("rule") or {}).get("mitre") or {}).get("id") or []
                mitre.extend(ids if isinstance(ids, list) else [ids])
    report: Dict[str, Any] = {"mission": "4N.33", "generated_at": datetime.now(timezone.utc).isoformat(), "mode": "READ_ONLY"}
    if a.neo4j:
        report["neo4j"] = audit_neo4j(mitre)
    if a.chroma_sqlite:
        report["chroma"] = audit_chroma(a.chroma_sqlite)
    a.out.parent.mkdir(parents=True, exist_ok=True)
    a.out.write_text(json.dumps(report, ensure_ascii=False, indent=1, default=str), encoding="utf-8")
    n = report.get("neo4j", {})
    print(json.dumps({"neo4j_status": n.get("status"), "nodes": n.get("total_nodes"), "rels": n.get("total_relationships"),
                      "probe": (n.get("read_only_boundary_probe") or {}).get("result"),
                      "chroma": [(c["name"], c["document_count"], c["dimension"]) for c in (report.get("chroma") or {}).get("collections", [])]}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
