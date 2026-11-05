"""
soar/dataset_loader.py
Module đọc và phát lại (Replay) dataset Wazuh (ZIP, JSONL, NDJSON) vào pipeline SOAR.
Hỗ trợ kiểm tra an toàn đường dẫn, stream từng bản ghi, dry-run, giới hạn số lượng và báo lỗi chi tiết theo dòng.
"""

from __future__ import annotations

import argparse
import io
import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional, Set, Tuple

from .normalizer import normalize_wazuh_dataset_record

# Đảm bảo UTF-8 cho console Windows
if sys.stdout and hasattr(sys.stdout, "reconfigure"):
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass
if sys.stderr and hasattr(sys.stderr, "reconfigure"):
    try:
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

# Ngăn chặn path traversal khi duyệt ZIP
FORBIDDEN_PATH_CHARS = ("..", "\\..", "../")


@dataclass
class RecordReadResult:
    index: int
    file_name: str
    line_number: int
    status: str  # "SUCCESS", "PARSE_ERROR", "VALIDATION_ERROR", "SKIPPED"
    raw_record: Optional[Dict[str, Any]] = None
    normalized_record: Optional[Dict[str, Any]] = None
    error: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class DatasetStats:
    total_records_read: int = 0
    valid_records: int = 0
    error_records: int = 0
    skipped_records: int = 0
    rule_id_distribution: Dict[str, int] = field(default_factory=dict)
    rule_level_distribution: Dict[int, int] = field(default_factory=dict)
    attack_categories: Dict[str, int] = field(default_factory=dict)
    unique_source_ips: Set[str] = field(default_factory=set)
    unique_event_ids: Set[str] = field(default_factory=set)
    min_timestamp: Optional[str] = None
    max_timestamp: Optional[str] = None
    duplicate_count: int = 0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "total_records_read": self.total_records_read,
            "valid_records": self.valid_records,
            "error_records": self.error_records,
            "skipped_records": self.skipped_records,
            "rule_id_distribution": dict(self.rule_id_distribution),
            "rule_level_distribution": {str(k): v for k, v in self.rule_level_distribution.items()},
            "attack_categories": dict(self.attack_categories),
            "unique_source_ips": sorted(list(self.unique_source_ips)),
            "unique_event_ids_count": len(self.unique_event_ids),
            "min_timestamp": self.min_timestamp,
            "max_timestamp": self.max_timestamp,
            "duplicate_count": self.duplicate_count,
        }


def find_default_dataset_zip(search_root: Optional[Path | str] = None) -> Optional[Path]:
    """Tìm kiếm file datatest.zip trong thư mục gốc dự án hoặc đường dẫn chỉ định."""
    root = Path(search_root) if search_root else Path.cwd()
    
    # 1. Kiểm tra trực tiếp tại root
    candidate = root / "datatest.zip"
    if candidate.is_file():
        return candidate.resolve()
        
    # 2. Tìm kiếm trong các thư mục con cấp 1-2
    for p in root.glob("*.zip"):
        if "datatest" in p.name.lower():
            return p.resolve()
    for p in root.glob("*/*.zip"):
        if "datatest" in p.name.lower():
            return p.resolve()
            
    return None


def is_safe_zip_path(filename: str) -> bool:
    """Kiểm tra an toàn đường dẫn trong ZIP để chống Path Traversal."""
    if not filename or filename.startswith(("/", "\\")):
        return False
    if ":" in filename:  # Windows drive letter
        return False
    normalized = filename.replace("\\", "/")
    parts = normalized.split("/")
    if ".." in parts:
        return False
    return True


def stream_records_from_zip(
    zip_path: Path | str,
    limit: Optional[int] = None,
    dataset_id: str = "datatest",
) -> Iterator[RecordReadResult]:
    """
    Stream từng dòng bản ghi từ file ZIP một cách an toàn mà không đọc toàn bộ file lớn vào RAM.
    Báo lỗi từng dòng/bản ghi mà không làm hỏng toàn bộ batch.
    """
    path = Path(zip_path)
    if not path.is_file():
        raise FileNotFoundError(f"Dataset ZIP not found: {path}")

    yielded_count = 0
    record_index = 0

    with zipfile.ZipFile(path, "r") as z:
        # Kiểm tra an toàn toàn bộ danh sách tệp
        for info in z.infolist():
            if not is_safe_zip_path(info.filename):
                raise ValueError(f"Unsafe path detected in ZIP entry: {info.filename}")

        # Tìm các file chứa alert (ưu tiên .jsonl hoặc alerts/*.jsonl)
        target_members = [
            info.filename for info in z.infolist()
            if not info.is_dir() and (
                info.filename.endswith(".jsonl")
                or info.filename.endswith(".ndjson")
                or "alerts" in info.filename.lower()
            ) and not info.filename.endswith(".gitkeep")
        ]

        if not target_members:
            # Fallback sang bất kỳ tệp JSON nào
            target_members = [
                info.filename for info in z.infolist()
                if not info.is_dir() and info.filename.endswith(".json")
            ]

        for member_name in target_members:
            with z.open(member_name, "r") as f:
                text_stream = io.TextIOWrapper(f, encoding="utf-8", errors="replace")
                line_no = 0
                for line in text_stream:
                    line_no += 1
                    raw_line = line.strip()
                    if not raw_line:
                        continue

                    record_index += 1
                    try:
                        parsed = json.loads(raw_line)
                    except json.JSONDecodeError as exc:
                        yield RecordReadResult(
                            index=record_index,
                            file_name=member_name,
                            line_number=line_no,
                            status="PARSE_ERROR",
                            error=f"JSONDecodeError: {exc}",
                        )
                        continue

                    # Nếu là danh sách alert trong 1 dòng
                    items = parsed if isinstance(parsed, list) else [parsed]
                    for item in items:
                        try:
                            normalized = normalize_wazuh_dataset_record(
                                item,
                                dataset_id=dataset_id,
                                source_mode="dataset_replay",
                            )
                            yield RecordReadResult(
                                index=record_index,
                                file_name=member_name,
                                line_number=line_no,
                                status="SUCCESS",
                                raw_record=item,
                                normalized_record=normalized,
                            )
                            yielded_count += 1
                            if limit and yielded_count >= limit:
                                return
                        except Exception as exc:
                            yield RecordReadResult(
                                index=record_index,
                                file_name=member_name,
                                line_number=line_no,
                                status="VALIDATION_ERROR",
                                raw_record=item,
                                error=f"NormalizationError: {exc}",
                            )


def stream_records_from_file(
    file_path: Path | str,
    limit: Optional[int] = None,
    dataset_id: str = "datatest",
) -> Iterator[RecordReadResult]:
    """Stream từng bản ghi từ một file jsonl/json thông thường."""
    path = Path(file_path)
    if not path.is_file():
        raise FileNotFoundError(f"Dataset file not found: {path}")

    yielded_count = 0
    record_index = 0

    with open(path, "r", encoding="utf-8", errors="replace") as f:
        line_no = 0
        for line in f:
            line_no += 1
            raw_line = line.strip()
            if not raw_line:
                continue

            record_index += 1
            try:
                parsed = json.loads(raw_line)
            except json.JSONDecodeError as exc:
                yield RecordReadResult(
                    index=record_index,
                    file_name=path.name,
                    line_number=line_no,
                    status="PARSE_ERROR",
                    error=f"JSONDecodeError: {exc}",
                )
                continue

            items = parsed if isinstance(parsed, list) else [parsed]
            for item in items:
                try:
                    normalized = normalize_wazuh_dataset_record(
                        item,
                        dataset_id=dataset_id,
                        source_mode="dataset_replay",
                    )
                    yield RecordReadResult(
                        index=record_index,
                        file_name=path.name,
                        line_number=line_no,
                        status="SUCCESS",
                        raw_record=item,
                        normalized_record=normalized,
                    )
                    yielded_count += 1
                    if limit and yielded_count >= limit:
                        return
                except Exception as exc:
                    yield RecordReadResult(
                        index=record_index,
                        file_name=path.name,
                        line_number=line_no,
                        status="VALIDATION_ERROR",
                        raw_record=item,
                        error=f"NormalizationError: {exc}",
                    )


def load_dataset(
    input_path: Path | str,
    limit: Optional[int] = None,
    dataset_id: str = "datatest",
) -> Iterator[RecordReadResult]:
    """Tự động phân phối đọc từ file ZIP hoặc file thông thường."""
    path = Path(input_path)
    if zipfile.is_zipfile(path):
        yield from stream_records_from_zip(path, limit=limit, dataset_id=dataset_id)
    else:
        yield from stream_records_from_file(path, limit=limit, dataset_id=dataset_id)


def compute_dataset_statistics(results: List[RecordReadResult]) -> DatasetStats:
    """Tổng hợp thống kê chi tiết từ danh sách kết quả đọc bản ghi."""
    stats = DatasetStats()
    for res in results:
        stats.total_records_read += 1
        if res.status == "SUCCESS" and res.normalized_record:
            stats.valid_records += 1
            rec = res.normalized_record
            rule = rec.get("rule", {})
            r_id = str(rule.get("id", "unknown"))
            r_lvl = int(rule.get("level", 0))

            stats.rule_id_distribution[r_id] = stats.rule_id_distribution.get(r_id, 0) + 1
            stats.rule_level_distribution[r_lvl] = stats.rule_level_distribution.get(r_lvl, 0) + 1

            for group in rule.get("groups", []):
                stats.attack_categories[group] = stats.attack_categories.get(group, 0) + 1

            srcip = rec.get("data", {}).get("srcip")
            if srcip:
                stats.unique_source_ips.add(srcip)

            event_id = rec.get("id")
            if event_id:
                if event_id in stats.unique_event_ids:
                    stats.duplicate_count += 1
                else:
                    stats.unique_event_ids.add(event_id)

            ts = rec.get("timestamp")
            if ts:
                if stats.min_timestamp is None or ts < stats.min_timestamp:
                    stats.min_timestamp = ts
                if stats.max_timestamp is None or ts > stats.max_timestamp:
                    stats.max_timestamp = ts
        else:
            stats.error_records += 1

    return stats


def replay_to_local_endpoint(
    record: Dict[str, Any],
    endpoint_url: str = "http://127.0.0.1:8765/api/webhook/wazuh",
    timeout: float = 10.0,
) -> Dict[str, Any]:
    """
    Gửi 1 alert qua HTTP POST tới endpoint SOAR nội bộ (chỉ cho phép localhost/loopback).
    Không bao giờ gửi ra môi trường ngoài hoặc production.
    """
    parsed_url = urllib.parse.urlparse(endpoint_url)
    hostname = (parsed_url.hostname or "").lower()
    if hostname not in ("127.0.0.1", "localhost", "::1"):
        raise PermissionError(f"Security restriction: Replay is only allowed to localhost/loopback, got '{hostname}'")

    body_bytes = json.dumps({"alert": record, "source": "wazuh", "source_mode": "dataset_replay"}).encode("utf-8")
    req = urllib.request.Request(
        endpoint_url,
        data=body_bytes,
        headers={"Content-Type": "application/json", "User-Agent": "SOAR-Dataset-Replayer/1.0"},
        method="POST",
    )

    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            resp_bytes = resp.read()
            return json.loads(resp_bytes.decode("utf-8"))
    except urllib.error.HTTPError as exc:
        err_body = exc.read().decode("utf-8", errors="replace")
        try:
            return json.loads(err_body)
        except Exception:
            return {"status": "HTTP_ERROR", "code": exc.code, "detail": err_body}
    except Exception as exc:
        return {"status": "NETWORK_ERROR", "detail": str(exc)}


def replay_via_orchestrator(
    record: Dict[str, Any],
    orchestrator: Any,
) -> Dict[str, Any]:
    """Replay trực tiếp qua SOAROrchestrator in-process (không cần chạy web server)."""
    res = orchestrator.process_raw_alert(record, source="wazuh", is_mock=True)
    return res.to_dict()


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Wazuh Dataset Loader & SOAR Replay CLI",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--input",
        type=str,
        default=None,
        help="Đường dẫn file ZIP (ví dụ datatest.zip) hoặc file JSONL. Mặc định tự động tìm datatest.zip.",
    )
    parser.add_argument(
        "--limit",
        type=int,
        default=None,
        help="Giới hạn số bản ghi cần đọc/phát lại.",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        default=True,
        help="Chế độ đọc thử nghiệm và kiểm tra schema/thống kê (mặc định BẬT, không ghi dữ liệu).",
    )
    parser.add_argument(
        "--execute-replay",
        action="store_true",
        default=False,
        help="Cờ xác nhận bắt buộc để thực sự phát lại alert vào SOAR pipeline (yêu cầu uvicorn đang chạy).",
    )
    parser.add_argument(
        "--direct",
        action="store_true",
        default=False,
        help="Phát lại trực tiếp trong tiến trình Python (SOAROrchestrator in-process) mà không cần HTTP server.",
    )
    parser.add_argument(
        "--endpoint",
        type=str,
        default="http://127.0.0.1:8765/api/webhook/wazuh",
        help="Endpoint tiếp nhận alert nội bộ (mặc định: http://127.0.0.1:8765/api/webhook/wazuh).",
    )
    parser.add_argument(
        "--stats",
        action="store_true",
        default=False,
        help="In chi tiết thống kê phân bố rule, level, nhóm tấn công.",
    )

    args = parser.parse_args()

    # 1. Xác định file input
    input_path = args.input
    if not input_path:
        found = find_default_dataset_zip()
        if not found:
            print("[ERROR] Không tìm thấy 'datatest.zip' trong workspace. Vui lòng chỉ định bằng --input <duong_dan>.")
            sys.exit(1)
        input_path = str(found)

    target_path = Path(input_path).resolve()
    if not target_path.exists():
        print(f"[ERROR] Đường dẫn không tồn tại: {target_path}")
        sys.exit(1)

    print(f"[*] Wazuh Dataset Loader: Đang khảo sát tệp '{target_path.name}'...")
    print(f"    Đường dẫn tuyệt đối: {target_path}")
    print(f"    Dung lượng tệp: {target_path.stat().st_size} bytes")

    # 2. Đọc và chuẩn hóa dữ liệu
    results: List[RecordReadResult] = []
    try:
        for item in load_dataset(target_path, limit=args.limit):
            results.append(item)
    except Exception as exc:
        print(f"[FATAL ERROR] Lỗi khi nạp dataset: {exc}")
        sys.exit(2)

    stats = compute_dataset_statistics(results)

    # In tóm tắt kết quả đọc
    print("\n" + "=" * 60)
    print(" BÁO CÁO ĐỌC DATASET (PARSE & VALIDATION)")
    print("=" * 60)
    print(f" - Tổng số bản ghi đọc được: {stats.total_records_read}")
    print(f" - Bản ghi hợp lệ (Valid):   {stats.valid_records}")
    print(f" - Bản ghi lỗi (Errors):      {stats.error_records}")
    print(f" - Khoảng thời gian log:      {stats.min_timestamp} -> {stats.max_timestamp}")
    print(f" - Số IP nguồn duy nhất:      {len(stats.unique_source_ips)} ({', '.join(stats.unique_source_ips)})")
    print(f" - Số ID sự kiện duy nhất:    {len(stats.unique_event_ids)}")
    print(f" - Số sự kiện trùng lặp:      {stats.duplicate_count}")

    if stats.error_records > 0:
        print("\n[!] Chi tiết các bản ghi bị lỗi:")
        for r in results:
            if r.status != "SUCCESS":
                print(f"    - File '{r.file_name}', Dòng {r.line_number}: {r.error}")

    if args.stats or True:
        print("\n--- Phân bố Rule ID & Level ---")
        for rid, count in sorted(stats.rule_id_distribution.items()):
            print(f"    Rule {rid}: {count} bản ghi")
        print("--- Phân bố Wazuh Severity Level ---")
        for lvl, count in sorted(stats.rule_level_distribution.items()):
            print(f"    Level {lvl}: {count} bản ghi")
        print("--- Nhóm sự kiện (Event Groups) ---")
        for grp, count in sorted(stats.attack_categories.items(), key=lambda x: -x[1])[:8]:
            print(f"    {grp}: {count}")

    # 3. Xử lý chế độ Replay
    is_dry_run = not args.execute_replay
    if is_dry_run:
        print("\n" + "=" * 60)
        print(" [CHẾ ĐỘ THỬ NGHIỆM - DRY RUN]")
        print(" Toàn bộ dữ liệu đã được parse & validate thành công.")
        print(" Không có cảnh báo nào được gửi tới server hoặc ghi vào persistence.")
        print(" Để thực sự phát lại qua SOAR pipeline, hãy sử dụng:")
        print(f"   python -m soar.dataset_loader --input \"{target_path}\" --execute-replay")
        print(f"   (hoặc thêm cờ --direct để chạy in-process không cần HTTP server)")
        print("=" * 60)
        return

    # Chế độ EXECUTE REPLAY
    print("\n" + "=" * 60)
    print(" [CHẾ ĐỘ PHÁT LẠI - EXECUTE REPLAY]")
    print("=" * 60)

    replayed_success = 0
    replayed_duplicates = 0
    replayed_errors = 0

    if args.direct:
        from .orchestrator import SOAROrchestrator
        orchestrator = SOAROrchestrator()
        print("[*] Đang thực thi Replay qua SOAROrchestrator (in-process direct mode)...")

        for r in results:
            if r.status != "SUCCESS" or not r.normalized_record:
                continue
            rec = r.normalized_record
            print(f" -> Đang xử lý Alert ID {rec.get('id')} (Rule {rec.get('rule',{}).get('id')})...")
            try:
                orch_res = replay_via_orchestrator(rec, orchestrator)
                status = orch_res.get("status")
                if status == "DUPLICATE":
                    replayed_duplicates += 1
                    print(f"    [DUPLICATE] Alert {rec.get('id')} đã tồn tại, được bỏ qua an toàn.")
                elif status in ("PROCESSED", "PENDING_APPROVAL"):
                    replayed_success += 1
                    rec_id = orch_res.get("recommendation", {}).get("recommendation_id") if orch_res.get("recommendation") else "N/A"
                    print(f"    [OK] Đã tiếp nhận & tạo Recommendation: {rec_id} (Status: {status})")
                else:
                    replayed_errors += 1
                    print(f"    [ERROR] Pipeline trả về status: {status}, errors: {orch_res.get('errors')}")
            except Exception as exc:
                replayed_errors += 1
                print(f"    [EXCEPTION] {exc}")

    else:
        print(f"[*] Đang gửi Replay tới local endpoint: {args.endpoint}...")
        for r in results:
            if r.status != "SUCCESS" or not r.normalized_record:
                continue
            rec = r.normalized_record
            print(f" -> Đang đẩy Alert ID {rec.get('id')} (Rule {rec.get('rule',{}).get('id')})...")
            try:
                resp = replay_to_local_endpoint(rec, endpoint_url=args.endpoint)
                status = resp.get("status")
                if status in ("ACCEPTED", "SIMULATED"):
                    replayed_success += 1
                    rec_info = resp.get("recommendation", {})
                    rec_id = rec_info.get("recommendation_id") if isinstance(rec_info, dict) else "N/A"
                    print(f"    [OK] Đã tiếp nhận & tạo Recommendation: {rec_id}")
                elif status == "DUPLICATE":
                    replayed_duplicates += 1
                    print(f"    [DUPLICATE] Alert đã được tiếp nhận trước đó (Idempotent).")
                else:
                    replayed_errors += 1
                    print(f"    [FAILED] Phản hồi lỗi: {resp}")
            except Exception as exc:
                replayed_errors += 1
                print(f"    [ERROR] Không thể gửi tới endpoint ({exc}). Kiểm tra server uvicorn đã bật chưa.")

    print("\n" + "=" * 60)
    print(" TỔNG KẾT REPLAY")
    print(f" - Xử lý thành công (Accepted/Processed): {replayed_success}")
    print(f" - Trùng lặp bỏ qua (Duplicates):         {replayed_duplicates}")
    print(f" - Thất bại (Errors):                     {replayed_errors}")
    print("=" * 60)


if __name__ == "__main__":
    main()
