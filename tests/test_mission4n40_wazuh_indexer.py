"""
Mission 4N.40 — Wazuh Indexer pull: config, TLS, client, puller, checkpoint, layered health.

NHÃN: **MOCK** — server HTTPS cục bộ (127.0.0.1) với CA tự sinh trong tmp_path, mô phỏng API OpenSearch của Wazuh
Indexer. TLS/hostname/auth/retry/pagination chạy thật qua socket, nhưng ĐÂY KHÔNG PHẢI kiểm chứng hạ tầng Wazuh thật
(xem tests/test_mission4n40_wazuh_indexer_live.py).
"""

from __future__ import annotations

from typing import Any
import base64
import datetime as dt
import json
import socket
import ssl
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

cryptography = pytest.importorskip("cryptography")
from cryptography import x509  # noqa: E402
from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec  # noqa: E402
from cryptography.x509.oid import NameOID  # noqa: E402

from soar.wazuh_indexer import client as ic  # noqa: E402
from soar.wazuh_indexer.client import IndexerError, WazuhIndexerClient, build_tls_context, classify_exception  # noqa: E402
from soar.wazuh_indexer.config import IndexerConfigError, load_config  # noqa: E402
from soar.wazuh_indexer.puller import IndexerPuller  # noqa: E402

USER, PASSWORD = "soar_reader", "pw-" + uuid.uuid4().hex


# ── PKI helpers ───────────────────────────────────────────────────────────────
def _key():
    return ec.generate_private_key(ec.SECP256R1())


def _name(cn):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def make_ca(cn="test-wazuh-root-ca"):
    key = _key()
    now = dt.datetime.now(dt.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(_name(cn)).issuer_name(_name(cn)).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - dt.timedelta(days=1))
            .not_valid_after(now + dt.timedelta(days=30))
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .add_extension(x509.KeyUsage(digital_signature=True, content_commitment=False, key_encipherment=False,
                                         data_encipherment=False, key_agreement=False, key_cert_sign=True,
                                         crl_sign=True, encipher_only=False, decipher_only=False), critical=True)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
            .sign(key, hashes.SHA256()))
    return key, cert


def make_leaf(ca_key, ca_cert, dns_names, ips=(), with_aki=True):
    import ipaddress
    key = _key()
    now = dt.datetime.now(dt.timezone.utc)
    san = [x509.DNSName(n) for n in dns_names] + [x509.IPAddress(ipaddress.ip_address(i)) for i in ips]
    builder = (x509.CertificateBuilder().subject_name(_name(dns_names[0])).issuer_name(ca_cert.subject)
               .public_key(key.public_key()).serial_number(x509.random_serial_number())
               .not_valid_before(now - dt.timedelta(days=1)).not_valid_after(now + dt.timedelta(days=30))
               .add_extension(x509.SubjectAlternativeName(san), critical=False)
               .add_extension(x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.SERVER_AUTH]), critical=False))
    if with_aki:  # RFC 5280: Python 3.13 bật VERIFY_X509_STRICT -> leaf thiếu AKI bị từ chối
        builder = builder.add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_cert.public_key()), critical=False)
    return key, builder.sign(ca_key, hashes.SHA256())


def write_pem(path: Path, obj, key=False):
    if key:
        path.write_bytes(obj.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                           serialization.NoEncryption()))
    else:
        path.write_bytes(obj.public_bytes(serialization.Encoding.PEM))
    return str(path)


# ── mock Indexer ──────────────────────────────────────────────────────────────
BASE_TS = int(dt.datetime(2026, 11, 27, 8, 0, tzinfo=dt.timezone.utc).timestamp() * 1000)


def wazuh_doc(i, *, ts_ms=None, rule_id="31103"):
    ts_ms = BASE_TS + i * 1000 if ts_ms is None else ts_ms
    iso = dt.datetime.fromtimestamp(ts_ms / 1000, tz=dt.timezone.utc).isoformat(timespec="milliseconds")
    alert_id = f"{ts_ms // 1000}.{1000 + i}"
    return {
        "_index": "wazuh-alerts-4.x-2026.11.27", "_id": f"doc-{i}",
        "_source": {"timestamp": iso, "id": alert_id, "rule": {"id": rule_id, "level": 7, "description": "SQLi"},
                    "agent": {"id": "005", "name": "dvwa-web"}, "manager": {"name": "wazuh01"},
                    "data": {"srcip": "10.10.40.66", "url": f"/dvwa/vulnerabilities/sqli/?id={i}"},
                    "@timestamp": iso, "location": "/var/log/nginx/access.log"},
        "sort": [ts_ms, alert_id],
    }


class MockIndexer:
    def __init__(self, cert_file, key_file):
        self.docs = []
        self.requests = []
        self.fail_plan = []  # danh sách status code trả trước khi phục vụ bình thường
        self.delay_s = 0.0
        self.auth_ok = f"Basic {base64.b64encode(f'{USER}:{PASSWORD}'.encode()).decode()}"
        self.forbid = set()  # path prefix -> 403
        mock = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:  # im lặng
                pass

            def _send(self, code, doc):
                raw = json.dumps(doc).encode() if not isinstance(doc, bytes) else doc
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def _handle(self, method):
                length = int(self.headers.get("Content-Length") or 0)
                body = json.loads(self.rfile.read(length)) if length else None
                mock.requests.append({"method": method, "path": self.path, "auth": self.headers.get("Authorization"),
                                      "body": body})
                if mock.delay_s:
                    time.sleep(mock.delay_s)
                if mock.fail_plan:
                    code = mock.fail_plan.pop(0)
                    return self._send(code, b"not-json" if code == 299 else {"error": {"type": "simulated"}})
                if self.headers.get("Authorization") != mock.auth_ok:
                    return self._send(401, {"error": {"type": "security_exception", "reason": "unauthorized"}})
                for prefix in mock.forbid:
                    if self.path.startswith(prefix):
                        return self._send(403, {"error": {"type": "security_exception"}})
                if method == "GET" and self.path == "/":
                    return self._send(200, {"version": {"number": "2.19.1", "distribution": "opensearch"}})
                if method == "GET" and self.path.startswith("/_cat/indices/"):
                    return self._send(200, [{"index": "wazuh-alerts-4.x-2026.11.27", "health": "green",
                                             "status": "open", "docs.count": str(len(mock.docs))}])
                if method == "POST" and "/_search" in self.path:
                    return self._send(200, mock.search(body))
                return self._send(404, {"error": {"type": "not_found"}})

            def do_GET(self):
                self._handle("GET")

            def do_POST(self):
                self._handle("POST")

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), H)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cert_file, key_file)
        self.server.socket = ctx.wrap_socket(self.server.socket, server_side=True)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def search(self, body):
        rng = body["query"]["bool"]["filter"][0]["range"]["timestamp"]
        lo = dt.datetime.fromisoformat(rng["gte"].replace("Z", "+00:00")).timestamp() * 1000
        hi = dt.datetime.fromisoformat(rng["lte"].replace("Z", "+00:00")).timestamp() * 1000
        rows = [d for d in self.docs if lo <= d["sort"][0] <= hi]
        desc = body["sort"][0]["timestamp"]["order"] == "desc"
        rows.sort(key=lambda d: tuple(d["sort"]), reverse=desc)
        after = body.get("search_after")
        if after:
            rows = [d for d in rows if (tuple(d["sort"]) < tuple(after) if desc else tuple(d["sort"]) > tuple(after))]
        return {"timed_out": False, "_shards": {"total": 1, "failed": 0}, "hits": {"hits": rows[: body["size"]]}}

    def close(self):
        self.server.shutdown()
        self.server.server_close()


@pytest.fixture
def pki(tmp_path):
    ca_key, ca_cert = make_ca()
    leaf_key, leaf_cert = make_leaf(ca_key, ca_cert, ["localhost", "wazuh-indexer.example-tailnet.ts.net"], ips=["127.0.0.1"])
    other_ca_key, other_ca = make_ca("unrelated-ca")
    return {
        "ca": write_pem(tmp_path / "ca.pem", ca_cert),
        "other_ca": write_pem(tmp_path / "other-ca.pem", other_ca),
        "cert": write_pem(tmp_path / "srv.pem", leaf_cert),
        "key": write_pem(tmp_path / "srv.key", leaf_key, key=True),
        "ca_key": ca_key, "ca_cert": ca_cert, "tmp": tmp_path,
    }


@pytest.fixture
def indexer(pki):
    m = MockIndexer(pki["cert"], pki["key"])
    yield m
    m.close()


def env_for(port, ca, **over):
    env = {"WAZUH_PULL_ENABLED": "true", "WAZUH_INDEXER_URL": f"https://127.0.0.1:{port}",
           "WAZUH_INDEXER_USERNAME": USER, "WAZUH_INDEXER_PASSWORD": PASSWORD, "WAZUH_INDEXER_CA_CERT": ca,
           "WAZUH_CONNECT_TIMEOUT": "2", "WAZUH_READ_TIMEOUT": "2", "WAZUH_PULL_MAX_RETRIES": "2",
           "WAZUH_PULL_BATCH_SIZE": "3", "WAZUH_PULL_OVERLAP": "60", "WAZUH_PULL_LOOKBACK": "86400"}
    env.update(over)
    return env


def client_for(indexer, pki, **over):
    return WazuhIndexerClient(load_config(env_for(indexer.port, pki["ca"], **over)), sleep=lambda s: None)


# ── config (unit) ─────────────────────────────────────────────────────────────
class TestConfig:
    def test_disabled_by_default(self):
        cfg = load_config({})
        assert cfg.enabled is False and cfg.is_valid is False
        with pytest.raises(IndexerConfigError):
            cfg.require_valid()

    @pytest.mark.parametrize("over,needle", [
        ({"WAZUH_INDEXER_URL": "http://localhost:9200"}, "https://"),
        ({"WAZUH_INDEXER_URL": "https://u:p@localhost:9200"}, "embed credentials"),
        ({"WAZUH_INDEXER_CA_CERT": ""}, "CA_CERT is required"),
        ({"WAZUH_INDEXER_CA_CERT": "/nonexistent/ca.pem"}, "readable file"),
        ({"WAZUH_INDEXER_VERIFY_TLS": "false"}, "cannot be disabled"),
        ({"WAZUH_INDEXER_PASSWORD": ""}, "PASSWORD"),
        ({"WAZUH_INDEX_PATTERN": "wazuh-*/_delete"}, "unsupported characters"),
        ({"WAZUH_PULL_BATCH_SIZE": "5000"}, "between"),
    ])
    def test_invalid_configs_fail_clearly_without_secrets(self, pki, over, needle):
        cfg = load_config(env_for(9200, pki["ca"], **over))
        assert not cfg.is_valid and any(needle in e for e in cfg.errors)
        assert PASSWORD not in json.dumps(cfg.safe_summary()) and PASSWORD not in repr(cfg)

    def test_password_file_and_repr(self, pki, tmp_path):
        f = tmp_path / "pw"
        f.write_text(PASSWORD + "\n")
        cfg = load_config(env_for(9200, pki["ca"], WAZUH_INDEXER_PASSWORD="", WAZUH_INDEXER_PASSWORD_FILE=str(f)))
        assert cfg.is_valid and cfg.password == PASSWORD and PASSWORD not in repr(cfg)

    def test_tls_context_is_strict(self, pki):
        ctx = build_tls_context(pki["ca"])
        assert ctx.verify_mode == ssl.CERT_REQUIRED and ctx.check_hostname is True
        assert ctx.minimum_version >= ssl.TLSVersion.TLSv1_2

    def test_error_classification(self):
        assert classify_exception(socket.gaierror(11001, "x")).category == ic.DNS
        assert classify_exception(ConnectionRefusedError()).category == ic.CONNECTION_REFUSED
        assert classify_exception(socket.timeout()).category == ic.TIMEOUT
        assert IndexerError(ic.AUTH, "x").retryable is False and IndexerError(ic.SERVER_ERROR, "x").retryable


# ── client over real TLS (MOCK server) ────────────────────────────────────────
class TestClientMock:
    def test_info_with_correct_ca_and_basic_auth(self, indexer, pki):
        c = client_for(indexer, pki)
        assert c.info()["version"]["number"] == "2.19.1"
        assert PASSWORD not in repr(c)

    def test_wrong_ca_is_rejected(self, indexer, pki):
        with pytest.raises(IndexerError) as e:
            WazuhIndexerClient(load_config(env_for(indexer.port, pki["other_ca"]))).info()
        assert e.value.category == ic.TLS_VERIFY

    def test_hostname_mismatch_is_rejected(self, pki, tmp_path):
        key, cert = make_leaf(pki["ca_key"], pki["ca_cert"], ["some-other-host"])
        m = MockIndexer(write_pem(tmp_path / "o.pem", cert), write_pem(tmp_path / "o.key", key, key=True))
        try:
            with pytest.raises(IndexerError) as e:
                client_for(m, pki).info()
            assert e.value.category == ic.TLS_VERIFY
        finally:
            m.close()

    def test_non_rfc5280_leaf_without_aki_is_rejected(self, pki, tmp_path):
        """Chứng chỉ thiếu Authority Key Identifier bị từ chối (không có cờ nới lỏng). Rủi ro với cert Wazuh thật."""
        key, cert = make_leaf(pki["ca_key"], pki["ca_cert"], ["localhost"], ips=["127.0.0.1"], with_aki=False)
        m = MockIndexer(write_pem(tmp_path / "n.pem", cert), write_pem(tmp_path / "n.key", key, key=True))
        try:
            with pytest.raises(IndexerError) as e:
                client_for(m, pki).info()
            assert e.value.category == ic.TLS_VERIFY
        finally:
            m.close()

    def test_auth_failure_not_retried(self, indexer, pki):
        c = WazuhIndexerClient(load_config(env_for(indexer.port, pki["ca"], WAZUH_INDEXER_PASSWORD="wrong")),
                               sleep=lambda s: None)
        with pytest.raises(IndexerError) as e:
            c.search_alerts(since_iso="2026-01-01T00:00:00Z", until_iso="2027-01-01T00:00:00Z", size=1)
        assert e.value.category == ic.AUTH and len(indexer.requests) == 1
        assert "wrong" not in str(e.value) and PASSWORD not in str(e.value)

    def test_transient_5xx_is_retried_then_succeeds(self, indexer, pki):
        indexer.fail_plan = [503, 500]
        indexer.docs = [wazuh_doc(1)]
        hits = client_for(indexer, pki).search_alerts(since_iso="2026-01-01T00:00:00Z",
                                                      until_iso="2027-01-01T00:00:00Z", size=5)
        assert len(hits) == 1 and len(indexer.requests) == 3

    def test_retry_is_bounded(self, indexer, pki):
        indexer.fail_plan = [503] * 10
        with pytest.raises(IndexerError) as e:
            client_for(indexer, pki).search_alerts(since_iso="2026-01-01T00:00:00Z",
                                                   until_iso="2027-01-01T00:00:00Z", size=5)
        assert e.value.category == ic.SERVER_ERROR and len(indexer.requests) == 3  # 1 + WAZUH_PULL_MAX_RETRIES=2

    def test_read_timeout(self, indexer, pki):
        indexer.delay_s = 2.5
        c = client_for(indexer, pki, WAZUH_READ_TIMEOUT="1", WAZUH_PULL_MAX_RETRIES="0")
        with pytest.raises(IndexerError) as e:
            c.info()
        assert e.value.category == ic.TIMEOUT

    def test_connection_refused(self, pki):
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
        s.close()
        # Windows thử lại SYN ~2s trước khi báo refused -> connect timeout đủ dài để thấy đúng loại lỗi
        c = WazuhIndexerClient(load_config(env_for(port, pki["ca"], WAZUH_PULL_MAX_RETRIES="0",
                                                   WAZUH_CONNECT_TIMEOUT="10")))
        with pytest.raises(IndexerError) as e:
            c.info()
        assert e.value.category == ic.CONNECTION_REFUSED

    def test_invalid_json_and_shape(self, indexer, pki):
        indexer.fail_plan = [299]
        with pytest.raises(IndexerError) as e:
            client_for(indexer, pki, WAZUH_PULL_MAX_RETRIES="0").info()
        assert e.value.category == ic.BAD_RESPONSE
        with pytest.raises(IndexerError):
            ic.validate_search_response({"hits": {}})
        with pytest.raises(IndexerError) as e2:
            ic.validate_search_response({"_shards": {"failed": 2}, "hits": {"hits": []}})
        assert e2.value.category == ic.SERVER_ERROR

    def test_search_query_is_read_only_and_paginated(self, indexer, pki):
        indexer.docs = [wazuh_doc(i) for i in range(5)]
        c = client_for(indexer, pki)
        page1 = c.search_alerts(since_iso="2026-01-01T00:00:00Z", until_iso="2027-01-01T00:00:00Z", size=2)
        page2 = c.search_alerts(since_iso="2026-01-01T00:00:00Z", until_iso="2027-01-01T00:00:00Z", size=2,
                                search_after=page1[-1]["sort"])
        assert [h["_id"] for h in page1 + page2] == ["doc-0", "doc-1", "doc-2", "doc-3"]
        assert {r["method"] for r in indexer.requests} <= {"GET", "POST"}
        assert all("/_search" in r["path"] for r in indexer.requests if r["method"] == "POST")


# ── puller + checkpoint (MOCK Indexer, SQLite checkpoint, durable queue test engine) ──
@pytest.fixture
def stores():
    from soar.iam.db import SessionFactory, engine
    from soar.iam.models import Base
    from soar.persistence.models import SoarIngestCheckpoint, SoarIngestQueue
    from soar.durable_queue import DurableEventQueue
    from soar.wazuh_indexer.checkpoint import CheckpointStore

    Base.metadata.create_all(bind=engine)

    def wipe():
        with SessionFactory() as s:
            s.query(SoarIngestQueue).delete()
            s.query(SoarIngestCheckpoint).delete()
            s.commit()
    wipe()
    yield DurableEventQueue(), CheckpointStore()
    wipe()


def puller_for(indexer, pki, stores, owner="pull-test", **over):
    q, cps = stores
    cfg = load_config(env_for(indexer.port, pki["ca"], **over))
    return IndexerPuller(cfg, client=WazuhIndexerClient(cfg, sleep=lambda s: None), queue=q, checkpoints=cps,
                         owner=owner, clock=lambda: dt.datetime(2026, 11, 27, 9, 0, tzinfo=dt.timezone.utc))


def _rows():
    from soar.iam.db import SessionFactory
    from soar.persistence.models import SoarIngestQueue
    with SessionFactory() as s:
        return s.query(SoarIngestQueue).all()


class TestPullerMock:
    def test_incremental_pagination_checkpoint_and_provenance(self, indexer, pki, stores):
        indexer.docs = [wazuh_doc(i) for i in range(7)]
        res = puller_for(indexer, pki, stores).run_once()
        assert res.status == "OK" and res.fetched == 7 and res.enqueued == 7 and res.pages == 3
        cp = stores[1].get("wazuh-indexer", "wazuh-alerts-*")
        assert cp["events_ingested"] == 7 and cp["lease_owner"] is None
        assert cp["last_event_ts"].startswith("2026-11-27T08:00:06")
        rows = _rows()
        assert len(rows) == 7 and all(r.source_mode == "live" and r.source == "wazuh" for r in rows)
        assert all(r.payload["_ingest_provenance"]["channel"] == "indexer_pull" for r in rows)

    def test_overlap_refetch_is_idempotent_and_late_event_is_caught(self, indexer, pki, stores):
        indexer.docs = [wazuh_doc(i) for i in range(5)]
        assert puller_for(indexer, pki, stores).run_once().enqueued == 5
        # alert đến muộn (timestamp nằm trong cửa sổ chồng lấn 60s trước checkpoint)
        indexer.docs.append(wazuh_doc(99, ts_ms=BASE_TS + 2500))
        res = puller_for(indexer, pki, stores).run_once()
        assert res.status == "OK" and res.enqueued == 1 and res.duplicates == 5
        assert len(_rows()) == 6

    def test_crash_mid_cycle_does_not_advance_past_durable_page(self, indexer, pki, stores):
        indexer.docs = [wazuh_doc(i) for i in range(7)]
        q, cps = stores
        real_enqueue = q.enqueue
        calls = {"n": 0}

        def flaky(*a, **k):
            calls["n"] += 1
            if calls["n"] == 5:  # lỗi lưu khi đang ở trang 2
                raise RuntimeError("simulated PostgreSQL outage")
            return real_enqueue(*a, **k)
        q.enqueue = flaky
        res = puller_for(indexer, pki, stores).run_once()
        assert res.status == "ERROR" and res.error_category == "INGESTION"
        cp = cps.get("wazuh-indexer", "wazuh-alerts-*")
        assert cp["last_event_ts"].startswith("2026-11-27T08:00:02")  # hết trang 1 (doc 0..2)
        assert cp["last_error"] == "queue persistence failed (RuntimeError)"  # chỉ loại lỗi, không chi tiết
        q.enqueue = real_enqueue
        res2 = puller_for(indexer, pki, stores).run_once()
        assert res2.status == "OK"
        assert len(_rows()) == 7  # không mất, không trùng

    def test_non_durable_queue_never_advances(self, indexer, pki, stores):
        from soar.durable_queue import DurableEventQueue
        indexer.docs = [wazuh_doc(i) for i in range(3)]
        q, cps = stores
        mem = DurableEventQueue(prefer_db=False)
        p = puller_for(indexer, pki, (mem, cps))
        res = p.run_once()
        assert res.status == "ERROR" and res.error_category == "INGESTION"
        assert cps.get("wazuh-indexer", "wazuh-alerts-*")["last_event_ts"] is None

    def test_lease_held_by_other_puller(self, indexer, pki, stores):
        _q, cps = stores
        other = cps.acquire("wazuh-indexer", "wazuh-alerts-*", "other-host", ttl_s=300)
        assert other is not None
        assert puller_for(indexer, pki, stores).run_once().status == "LEASE_HELD"
        assert cps.acquire("wazuh-indexer", "wazuh-alerts-*", "third", ttl_s=300) is None

    def test_stale_lease_cannot_advance_after_takeover(self, stores):
        _q, cps = stores
        a = cps.acquire("src", "pat-*", "A", ttl_s=1)
        time.sleep(1.2)
        b = cps.acquire("src", "pat-*", "B", ttl_s=300)
        assert b is not None and b.lease_token > a.lease_token
        ts = dt.datetime(2026, 11, 27, tzinfo=dt.timezone.utc)
        assert cps.advance(a, ts, [1], 1, 60) is False
        assert cps.advance(b, ts, [1], 1, 60) is True
        assert cps.advance(b, ts - dt.timedelta(hours=1), [0], 0, 60) is True  # không lùi
        assert cps.get("src", "pat-*")["last_event_ts"].startswith("2026-11-27T00:00:00")

    def test_invalid_hits_are_skipped_and_counted(self, indexer, pki, stores):
        bad = wazuh_doc(1)
        bad["_source"]["rule"] = "not-an-object"
        indexer.docs = [wazuh_doc(0), bad, wazuh_doc(2)]
        res = puller_for(indexer, pki, stores).run_once()
        assert res.status == "OK" and res.invalid == 1 and res.enqueued == 2

    def test_push_then_pull_same_alert_is_duplicate(self, indexer, pki, stores):
        q, _ = stores
        doc = wazuh_doc(3)
        pushed, dup = q.enqueue(dict(doc["_source"]), source="wazuh", source_mode="live")
        assert dup is False
        indexer.docs = [doc]
        res = puller_for(indexer, pki, stores).run_once()
        assert res.duplicates == 1 and res.enqueued == 0 and len(_rows()) == 1

    def test_auth_failure_reports_error_and_keeps_checkpoint(self, indexer, pki, stores):
        indexer.docs = [wazuh_doc(0)]
        res = puller_for(indexer, pki, stores, WAZUH_INDEXER_PASSWORD="wrong").run_once()
        assert res.status == "ERROR" and res.error_category == ic.AUTH
        cp = stores[1].get("wazuh-indexer", "wazuh-alerts-*")
        assert cp["last_event_ts"] is None and cp["lease_owner"] is None and "AUTH" in cp["last_error"]

    def test_disabled_puller_is_not_configured(self, stores):
        q, cps = stores
        assert IndexerPuller(load_config({}), queue=q, checkpoints=cps).run_once().status == "NOT_CONFIGURED"


def test_tls_context_strict_flags_independent_of_python_version(pki):
    """W-08: Python 3.10 does not enable VERIFY_X509_STRICT by default; the client must set it explicitly."""
    from soar.wazuh_indexer.client import build_tls_context

    ctx = build_tls_context(pki["ca"])
    assert ctx.verify_flags & ssl.VERIFY_X509_STRICT
    assert ctx.verify_mode == ssl.CERT_REQUIRED and ctx.check_hostname
    assert ctx.minimum_version >= ssl.TLSVersion.TLSv1_2


# ── W-08: intermediate CA / partial chain (ADR-26 amendment) ──────────────────
def _make_intermediate(root_key, root_cert, cn="test-wazuh-intermediate-ca"):
    key = _key()
    now = dt.datetime.now(dt.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(_name(cn)).issuer_name(root_cert.subject)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - dt.timedelta(days=1)).not_valid_after(now + dt.timedelta(days=30))
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .add_extension(x509.KeyUsage(digital_signature=True, content_commitment=False, key_encipherment=False,
                                         data_encipherment=False, key_agreement=False, key_cert_sign=True,
                                         crl_sign=True, encipher_only=False, decipher_only=False), critical=True)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(root_cert.public_key()), critical=False)
            .sign(root_key, hashes.SHA256()))
    return key, cert


@pytest.fixture
def chain(tmp_path):
    root_key, root = make_ca("chain-root-ca")
    int_key, inter = _make_intermediate(root_key, root)
    leaf_key, leaf = make_leaf(int_key, inter, ["localhost"], ips=["127.0.0.1"])
    pem = lambda c: c.public_bytes(serialization.Encoding.PEM)  # noqa: E731
    full = tmp_path / "full-chain.pem"
    full.write_bytes(pem(leaf) + pem(inter))
    return {"root": write_pem(tmp_path / "root.pem", root), "inter": write_pem(tmp_path / "inter.pem", inter),
            "full": str(full), "leaf_only": write_pem(tmp_path / "leaf-only.pem", leaf),
            "key": write_pem(tmp_path / "leaf.key", leaf_key, key=True)}


def _info(cert_file, key_file, ca_file):
    m = MockIndexer(cert_file, key_file)
    try:
        return WazuhIndexerClient(load_config(env_for(m.port, ca_file)), sleep=lambda s: None).info()
    finally:
        m.close()


def test_partial_chain_flag_cleared(pki):
    ctx = build_tls_context(pki["ca"])
    assert not ctx.verify_flags & ssl.VERIFY_X509_PARTIAL_CHAIN


def test_chain_via_intermediate_to_trusted_root_is_accepted(chain):
    assert _info(chain["full"], chain["key"], chain["root"]) is not None


def test_intermediate_only_ca_bundle_is_rejected(chain):
    with pytest.raises(IndexerError) as e:
        _info(chain["full"], chain["key"], chain["inter"])
    assert e.value.category == ic.TLS_VERIFY


def test_server_without_intermediate_is_rejected(chain):
    with pytest.raises(IndexerError) as e:
        _info(chain["leaf_only"], chain["key"], chain["root"])
    assert e.value.category == ic.TLS_VERIFY
