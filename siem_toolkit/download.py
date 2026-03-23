#!/usr/bin/env python3
"""
siem_toolkit.download — SIEM Dataset Bulk Downloader v2

HuggingFace + 공개 보안 로그 데이터 일괄 다운로드.
각 데이터셋마다 전체 파일 + 샘플 10건 + 통계 저장.

CLI: siem-download
"""

import collections
import csv
import gzip
import io
import json
import sys
import traceback
import zipfile
from datetime import datetime
from pathlib import Path

import requests

BASE_DIR = Path(__file__).parent.parent / "siem_data"

REPORT: list[dict] = []


def log(msg: str, indent: int = 0) -> None:
    print("  " * indent + msg)


def save_json(data, path: Path) -> None:
    with open(path, "w") as f:
        json.dump(data, f, indent=2, default=str, ensure_ascii=False)


def save_sample(records: list, path: Path, n: int = 10) -> None:
    save_json(records[:n], path)
    log(f"sample saved  -> {path.name}", 2)


def field_stats(records: list[dict], fields: list[str]) -> dict:
    stats = {}
    for field in fields:
        vals = [r.get(field) for r in records if r.get(field) is not None]
        if vals:
            stats[field] = dict(collections.Counter(vals).most_common(10))
    return stats


def report_ok(name: str, records: int, columns: list, notes: str = "") -> None:
    REPORT.append({"dataset": name, "status": "OK", "records": records,
                   "columns": columns, "notes": notes})


def report_skip(name: str, records: int, columns: list) -> None:
    REPORT.append({"dataset": name, "status": "skipped (cached)",
                   "records": records, "columns": columns, "notes": ""})


def report_fail(name: str, err) -> None:
    REPORT.append({"dataset": name, "status": f"FAILED: {err}",
                   "records": 0, "columns": [], "notes": ""})


def already_done(path: Path) -> bool:
    return path.exists() and path.stat().st_size > 100


def load_existing(path: Path) -> list:
    with open(path) as f:
        return json.load(f)


# ─────────────────────────────────────────────────────────────────
# 1. HuggingFace — 표준 load_dataset()
# ─────────────────────────────────────────────────────────────────

HF_STANDARD = [
    {
        "id": "darkknight25/Advanced_SIEM_Dataset",
        "slug": "advanced_siem",
        "split": "train",
        "stat_fields": ["event_type", "severity", "protocol", "alert_type"],
        "desc": "100k SIEM 로그 (firewall, windows_event, auth, cloud, network)",
    },
    {
        "id": "dattaraj/security-attacks-MITRE",
        "slug": "mitre_attacks",
        "split": "train",
        "stat_fields": ["tactic", "technique", "platform"],
        "desc": "MITRE ATT&CK 매핑 보안 공격 271건",
    },
]

HF_RAW_JSONL = [
    {
        "id": "darkknight25/WAF_DETECTION_DATASET",
        "filename": "WAF_DETECTION_DATASET.jsonl",
        "slug": "waf_detection",
        "stat_fields": ["waf_provider", "status_code", "target_url"],
        "desc": "WAF 탐지 로그 (Cloudflare, AWS WAF, Imperva) – raw JSONL",
    },
    {
        "id": "darkknight25/Incident_Response_Playbook_Dataset",
        "filename": "incident_response_playbook_dataset.jsonl",
        "slug": "ir_playbook",
        "stat_fields": ["incident_type", "severity", "category"],
        "desc": "IR 플레이북 175건 – raw JSONL",
    },
]


def download_hf_standard() -> None:
    try:
        from datasets import load_dataset
    except ImportError:
        log("[ERROR] datasets 패키지 없음. poetry install 로 설치하세요.")
        sys.exit(1)

    for cfg in HF_STANDARD:
        slug = cfg["slug"]
        out_dir = BASE_DIR / slug
        out_dir.mkdir(parents=True, exist_ok=True)
        full_path = out_dir / f"{slug}_full.json"

        log(f"\n[HF standard] {cfg['id']}")
        log(cfg["desc"], 1)

        if already_done(full_path):
            records = load_existing(full_path)
            log(f"cached ({len(records):,} records), skip", 2)
            report_skip(cfg["id"], len(records), list(records[0].keys()) if records else [])
            sample_path = out_dir / f"{slug}_sample10.json"
            if not sample_path.exists():
                save_sample(records, sample_path)
            continue

        try:
            ds = load_dataset(cfg["id"], split=cfg["split"])
            records = [dict(r) for r in ds]

            save_json(records, full_path)
            log(f"full ({len(records):,} rows) -> {full_path.name}", 2)

            save_sample(records, out_dir / f"{slug}_sample10.json")

            stats = field_stats(records, cfg["stat_fields"])
            save_json(stats, out_dir / f"{slug}_stats.json")
            log(f"stats saved   -> {slug}_stats.json", 2)

            report_ok(cfg["id"], len(records), list(records[0].keys()) if records else [])

        except Exception as e:
            log(f"[FAILED] {e}", 2)
            report_fail(cfg["id"], e)


def download_hf_raw_jsonl() -> None:
    try:
        from huggingface_hub import hf_hub_download
    except ImportError:
        log("[WARN] huggingface_hub not installed, skipping raw JSONL")
        return

    for cfg in HF_RAW_JSONL:
        slug = cfg["slug"]
        out_dir = BASE_DIR / slug
        out_dir.mkdir(parents=True, exist_ok=True)
        full_path = out_dir / f"{slug}_full.json"

        log(f"\n[HF raw JSONL] {cfg['id']}")
        log(cfg["desc"], 1)

        if already_done(full_path):
            records = load_existing(full_path)
            log(f"cached ({len(records):,} records), skip", 2)
            report_skip(cfg["id"], len(records), list(records[0].keys()) if records else [])
            sample_path = out_dir / f"{slug}_sample10.json"
            if not sample_path.exists():
                save_sample(records, sample_path)
            continue

        try:
            local_path = hf_hub_download(
                repo_id=cfg["id"],
                filename=cfg["filename"],
                repo_type="dataset",
            )
            log(f"downloaded raw -> {local_path}", 2)

            records = []
            bad = 0
            with open(local_path, "r", encoding="utf-8", errors="replace") as f:
                for line in f:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        records.append(json.loads(line))
                    except json.JSONDecodeError:
                        bad += 1

            log(f"parsed {len(records):,} records ({bad} bad lines skipped)", 2)

            save_json(records, full_path)
            log(f"full saved    -> {full_path.name}", 2)

            save_sample(records, out_dir / f"{slug}_sample10.json")

            stats = field_stats(records, cfg["stat_fields"])
            save_json(stats, out_dir / f"{slug}_stats.json")
            log(f"stats saved   -> {slug}_stats.json", 2)

            report_ok(cfg["id"], len(records),
                      list(records[0].keys()) if records else [],
                      f"{bad} bad lines skipped")

        except Exception as e:
            log(f"[FAILED] {e}", 2)
            report_fail(cfg["id"], e)


# ─────────────────────────────────────────────────────────────────
# 2. 공개 HTTP 데이터셋
# ─────────────────────────────────────────────────────────────────

def http_get(url: str, timeout: int = 60):
    resp = requests.get(url, timeout=timeout,
                        headers={"User-Agent": "Mozilla/5.0"},
                        allow_redirects=True)
    resp.raise_for_status()
    return resp


def fetch_secrepo_auth() -> None:
    slug = "secrepo_auth"
    out_dir = BASE_DIR / slug
    out_dir.mkdir(parents=True, exist_ok=True)
    full_path = out_dir / f"{slug}.log"

    log(f"\n[Public] SecRepo auth.log")
    log("실제 Linux SSH 인증 로그 (브루트포스 포함)", 1)

    if already_done(full_path):
        lines = full_path.read_text(errors="replace").splitlines()
        log(f"cached ({len(lines):,} lines), skip", 2)
        report_skip("SecRepo auth.log", len(lines), ["raw_line"])
        return

    urls_to_try = [
        "http://www.secrepo.com/auth.log/auth.log.gz",
        "https://github.com/logpai/loghub/raw/master/Linux/Linux_2k.log",
    ]
    for url in urls_to_try:
        try:
            log(f"trying {url}", 2)
            resp = http_get(url)
            if url.endswith(".gz"):
                raw = gzip.decompress(resp.content).decode("utf-8", errors="replace")
            else:
                raw = resp.text
            lines = raw.splitlines()
            full_path.write_text(raw)
            log(f"saved {len(lines):,} lines -> {full_path.name}", 2)
            sample_path = out_dir / f"{slug}_sample10.txt"
            sample_path.write_text("\n".join(lines[:10]))
            log(f"sample saved  -> {sample_path.name}", 2)
            report_ok("SecRepo/loghub auth.log", len(lines), ["raw_line"])
            return
        except Exception as e:
            log(f"  failed: {e}", 2)

    report_fail("SecRepo auth.log", "all URLs failed")


LOGHUB_FILES = [
    {
        "slug": "loghub_hdfs",
        "url": "https://raw.githubusercontent.com/logpai/loghub/master/HDFS/HDFS_2k.log",
        "desc": "LogHub HDFS 로그 2k 샘플",
    },
    {
        "slug": "loghub_apache",
        "url": "https://raw.githubusercontent.com/logpai/loghub/master/Apache/Apache_2k.log",
        "desc": "LogHub Apache 액세스 로그 2k 샘플",
    },
    {
        "slug": "loghub_sshd",
        "url": "https://raw.githubusercontent.com/logpai/loghub/master/OpenSSH/OpenSSH_2k.log",
        "desc": "LogHub OpenSSH 인증 로그 2k 샘플",
    },
    {
        "slug": "loghub_windows",
        "url": "https://raw.githubusercontent.com/logpai/loghub/master/Windows/Windows_2k.log",
        "desc": "LogHub Windows 이벤트 로그 2k 샘플",
    },
    {
        "slug": "loghub_linux",
        "url": "https://raw.githubusercontent.com/logpai/loghub/master/Linux/Linux_2k.log",
        "desc": "LogHub Linux syslog 2k 샘플",
    },
]


def fetch_loghub_samples() -> None:
    for cfg in LOGHUB_FILES:
        slug = cfg["slug"]
        out_dir = BASE_DIR / slug
        out_dir.mkdir(parents=True, exist_ok=True)
        raw_path = out_dir / f"{slug}.log"

        log(f"\n[Public] {slug}")
        log(cfg["desc"], 1)

        if already_done(raw_path):
            lines = raw_path.read_text(errors="replace").splitlines()
            log(f"cached ({len(lines):,} lines), skip", 2)
            report_skip(cfg["desc"], len(lines), ["raw_line"])
            continue

        try:
            resp = http_get(cfg["url"])
            lines = resp.text.splitlines()
            raw_path.write_text(resp.text)
            log(f"saved {len(lines):,} lines -> {raw_path.name}", 2)

            sample_path = out_dir / f"{slug}_sample10.txt"
            sample_path.write_text("\n".join(lines[:10]))
            log(f"sample saved  -> {sample_path.name}", 2)

            report_ok(cfg["desc"], len(lines), ["raw_line"])
        except Exception as e:
            log(f"[FAILED] {e}", 2)
            report_fail(cfg["desc"], e)


NSL_KDD_COLS = [
    "duration", "protocol_type", "service", "flag", "src_bytes", "dst_bytes",
    "land", "wrong_fragment", "urgent", "hot", "num_failed_logins", "logged_in",
    "num_compromised", "root_shell", "su_attempted", "num_root", "num_file_creations",
    "num_shells", "num_access_files", "num_outbound_cmds", "is_host_login",
    "is_guest_login", "count", "srv_count", "serror_rate", "srv_serror_rate",
    "rerror_rate", "srv_rerror_rate", "same_srv_rate", "diff_srv_rate",
    "srv_diff_host_rate", "dst_host_count", "dst_host_srv_count",
    "dst_host_same_srv_rate", "dst_host_diff_srv_rate", "dst_host_same_src_port_rate",
    "dst_host_srv_diff_host_rate", "dst_host_serror_rate", "dst_host_srv_serror_rate",
    "dst_host_rerror_rate", "dst_host_srv_rerror_rate", "label", "difficulty",
]

NSL_KDD_URLS = [
    {
        "slug": "nsl_kdd_train",
        "url": "https://raw.githubusercontent.com/Mamcose/NSL-KDD-Network-Intrusion-Detection/master/NSL_KDD_Train.csv",
        "desc": "NSL-KDD 네트워크 침입 탐지 – 트레인셋",
    },
    {
        "slug": "nsl_kdd_test",
        "url": "https://raw.githubusercontent.com/defcom17/NSL_KDD/master/KDDTest%2B.txt",
        "desc": "NSL-KDD 네트워크 침입 탐지 – 테스트셋",
    },
]


def fetch_nsl_kdd() -> None:
    for cfg in NSL_KDD_URLS:
        slug = cfg["slug"]
        out_dir = BASE_DIR / slug
        out_dir.mkdir(parents=True, exist_ok=True)
        full_path = out_dir / f"{slug}_full.json"

        log(f"\n[Public] {slug}")
        log(cfg["desc"], 1)

        if already_done(full_path):
            records = load_existing(full_path)
            log(f"cached ({len(records):,} records), skip", 2)
            report_skip(cfg["desc"], len(records), NSL_KDD_COLS[:5])
            continue

        try:
            resp = http_get(cfg["url"])
            reader = csv.reader(io.StringIO(resp.text))
            records = []
            for row in reader:
                if not row:
                    continue
                if row[0] == "duration":
                    continue
                if len(row) >= len(NSL_KDD_COLS):
                    records.append(dict(zip(NSL_KDD_COLS, row)))
                elif row:
                    records.append({"raw": ",".join(row)})

            save_json(records, full_path)
            log(f"full ({len(records):,} rows) -> {full_path.name}", 2)

            save_sample(records, out_dir / f"{slug}_sample10.json")

            stats = field_stats(records, ["protocol_type", "service", "label", "flag"])
            save_json(stats, out_dir / f"{slug}_stats.json")
            log(f"stats saved   -> {slug}_stats.json", 2)

            report_ok(cfg["desc"], len(records), NSL_KDD_COLS[:6])
        except Exception as e:
            log(f"[FAILED] {e}", 2)
            report_fail(cfg["desc"], e)


OTRF_SAMPLES = [
    {
        "slug": "otrf_mimikatz",
        "url": "https://raw.githubusercontent.com/OTRF/Security-Datasets/master/datasets/atomic/windows/credential_access/host/empire_mimikatz_logonpasswords.zip",
        "desc": "OTRF Mimikatz 자격증명 덤프 Windows 이벤트 로그",
    },
    {
        "slug": "otrf_psexec",
        "url": "https://raw.githubusercontent.com/OTRF/Security-Datasets/master/datasets/atomic/windows/lateral_movement/host/empire_psexec_dcerpc_tcp_svcctl.zip",
        "desc": "OTRF PsExec 횡적이동 Windows 이벤트 로그",
    },
    {
        "slug": "otrf_powershell_encoded",
        "url": "https://raw.githubusercontent.com/OTRF/Security-Datasets/master/datasets/atomic/windows/execution/host/empire_launcher_vbs.zip",
        "desc": "OTRF VBS 런처 실행 Windows 이벤트 로그",
    },
]


def fetch_otrf_samples() -> None:
    for cfg in OTRF_SAMPLES:
        slug = cfg["slug"]
        out_dir = BASE_DIR / slug
        out_dir.mkdir(parents=True, exist_ok=True)
        full_path = out_dir / f"{slug}_full.json"

        log(f"\n[Public] {slug}")
        log(cfg["desc"], 1)

        if already_done(full_path):
            records = load_existing(full_path)
            log(f"cached ({len(records):,} records), skip", 2)
            report_skip(cfg["desc"], len(records), list(records[0].keys())[:6] if records else [])
            continue

        try:
            resp = http_get(cfg["url"], timeout=60)
            z = zipfile.ZipFile(io.BytesIO(resp.content))

            records = []
            for name in z.namelist():
                if name.endswith(".json"):
                    raw = z.read(name).decode("utf-8", errors="replace")
                    for line in raw.splitlines():
                        line = line.strip()
                        if not line:
                            continue
                        try:
                            records.append(json.loads(line))
                        except Exception:
                            pass

            if not records:
                log(f"[WARN] no JSON lines found in zip", 2)
                report_fail(cfg["desc"], "empty zip")
                continue

            save_json(records, full_path)
            log(f"full ({len(records):,} events) -> {full_path.name}", 2)

            save_sample(records, out_dir / f"{slug}_sample10.json")

            stat_fields = ["EventID", "Channel", "Provider_Name", "Computer"]
            stats = field_stats(records, stat_fields)
            save_json(stats, out_dir / f"{slug}_stats.json")
            log(f"stats saved   -> {slug}_stats.json", 2)

            cols = list(records[0].keys()) if records else []
            report_ok(cfg["desc"], len(records), cols[:6])

        except Exception as e:
            log(f"[FAILED] {e}", 2)
            report_fail(cfg["desc"], e)


def fetch_evtx_index() -> None:
    slug = "evtx_attack_index"
    out_dir = BASE_DIR / slug
    out_dir.mkdir(parents=True, exist_ok=True)
    index_path = out_dir / "evtx_file_list.json"

    log(f"\n[Public] EVTX Attack Samples index")
    log("실제 Windows 공격 EVTX 파일 목록 (GitHub)", 1)

    if already_done(index_path):
        data = load_existing(index_path)
        log(f"cached ({len(data):,} items), skip", 2)
        report_skip("EVTX-ATTACK-SAMPLES index", len(data), ["name", "type", "url"])
        return

    try:
        resp = http_get("https://api.github.com/repos/sbousseaden/EVTX-ATTACK-SAMPLES/contents")
        items = resp.json()
        simplified = [{"name": i["name"], "type": i["type"],
                       "url": i.get("html_url", ""), "download_url": i.get("download_url", "")}
                      for i in items if isinstance(i, dict)]
        save_json(simplified, index_path)
        log(f"index ({len(simplified)} items) -> {index_path.name}", 2)
        report_ok("EVTX-ATTACK-SAMPLES index", len(simplified), ["name", "type", "url"])
    except Exception as e:
        log(f"[FAILED] {e}", 2)
        report_fail("EVTX-ATTACK-SAMPLES index", e)


FIREWALL_SAMPLES = [
    {
        "slug": "fw_palo_alto_traffic",
        "url": "https://raw.githubusercontent.com/jcustenborder/palo-alto-syslog-parser/master/src/test/resources/data/traffic.json",
        "desc": "Palo Alto 트래픽 로그 샘플 (JSON)",
        "fmt": "json",
    },
    {
        "slug": "fw_palo_alto_threat",
        "url": "https://raw.githubusercontent.com/jcustenborder/palo-alto-syslog-parser/master/src/test/resources/data/threat.json",
        "desc": "Palo Alto 위협 탐지 로그 샘플 (JSON)",
        "fmt": "json",
    },
    {
        "slug": "fw_proxifier_sample",
        "url": "https://raw.githubusercontent.com/logpai/loghub/master/Proxifier/Proxifier_2k.log",
        "desc": "Proxifier 프록시 네트워크 로그 2k 샘플 (LogHub)",
        "fmt": "text",
    },
    {
        "slug": "fw_lsass_zeek",
        "url": "https://raw.githubusercontent.com/OTRF/Security-Datasets/master/datasets/compound/LSASS_campaign_01/metasploit_logonpasswords_lsass_memory_dump_zeek_logs.zip",
        "desc": "OTRF LSASS 캠페인 Zeek 네트워크 로그 (compound)",
        "fmt": "zip_json",
    },
]


def fetch_firewall_samples() -> None:
    for cfg in FIREWALL_SAMPLES:
        slug = cfg["slug"]
        out_dir = BASE_DIR / slug
        out_dir.mkdir(parents=True, exist_ok=True)
        raw_path = out_dir / f"{slug}.log"
        full_path = out_dir / f"{slug}_full.json"

        log(f"\n[Public] {slug}")
        log(cfg["desc"], 1)

        target = full_path if cfg["fmt"] in ["zip_json", "json"] else raw_path
        if already_done(target):
            log(f"cached, skip", 2)
            report_skip(cfg["desc"], 0, [])
            continue

        try:
            resp = http_get(cfg["url"], timeout=90)

            if cfg["fmt"] == "text":
                lines = resp.text.splitlines()
                raw_path.write_text(resp.text)
                log(f"saved {len(lines):,} lines -> {raw_path.name}", 2)
                (out_dir / f"{slug}_sample10.txt").write_text("\n".join(lines[:10]))
                log(f"sample saved  -> {slug}_sample10.txt", 2)
                report_ok(cfg["desc"], len(lines), ["raw_line"])

            elif cfg["fmt"] == "json":
                data = resp.json()
                if not isinstance(data, list):
                    data = [data]
                save_json(data, full_path)
                log(f"full ({len(data):,} records) -> {full_path.name}", 2)
                save_sample(data, out_dir / f"{slug}_sample10.json")
                report_ok(cfg["desc"], len(data), list(data[0].keys())[:6] if data else [])

            elif cfg["fmt"] == "zip_json":
                z = zipfile.ZipFile(io.BytesIO(resp.content))
                all_files = z.namelist()
                save_json({"files_in_zip": all_files}, out_dir / f"{slug}_contents.json")

                records = []
                for name in all_files:
                    if name.endswith(".json"):
                        raw = z.read(name).decode("utf-8", errors="replace")
                        for line in raw.splitlines():
                            line = line.strip()
                            if not line:
                                continue
                            try:
                                records.append(json.loads(line))
                            except Exception:
                                pass

                if records:
                    save_json(records, full_path)
                    log(f"full ({len(records):,} events) -> {full_path.name}", 2)
                    save_sample(records, out_dir / f"{slug}_sample10.json")
                    report_ok(cfg["desc"], len(records),
                              list(records[0].keys())[:6] if records else [])
                else:
                    log(f"zip has {len(all_files)} files (no JSON lines), index saved", 2)
                    report_ok(cfg["desc"], len(all_files), ["filename"],
                              "zip index only - no parseable JSON lines")

        except Exception as e:
            log(f"[FAILED] {e}", 2)
            report_fail(cfg["desc"], e)


# ─────────────────────────────────────────────────────────────────
# 리포트 저장
# ─────────────────────────────────────────────────────────────────

def save_report() -> None:
    report_path = BASE_DIR / "DOWNLOAD_REPORT.json"
    payload = {"generated_at": datetime.now().isoformat(), "datasets": REPORT}
    save_json(payload, report_path)

    log(f"\n{'='*62}")
    log("DOWNLOAD SUMMARY")
    log(f"{'='*62}")
    ok, skipped, failed = 0, 0, 0
    for r in REPORT:
        st = r["status"]
        if st.startswith("OK"):
            icon, ok = "✓", ok + 1
        elif st.startswith("skipped"):
            icon, skipped = "↩", skipped + 1
        else:
            icon, failed = "✗", failed + 1
        log(f"{icon} {r['dataset']}")
        log(f"   {st}  |  {r['records']:,} records", 1)
    log(f"\n  ✓ OK: {ok}  ↩ cached: {skipped}  ✗ failed: {failed}")
    log(f"\nReport -> {report_path}")
    log(f"Base   -> {BASE_DIR}")


# ─────────────────────────────────────────────────────────────────
# Entry point
# ─────────────────────────────────────────────────────────────────

def main() -> None:
    BASE_DIR.mkdir(parents=True, exist_ok=True)

    log("=" * 62)
    log("SIEM Dataset Bulk Downloader  v2")
    log(f"Base dir: {BASE_DIR}")
    log("=" * 62)

    log("\n>>> [1] HuggingFace - standard load_dataset")
    download_hf_standard()

    log("\n>>> [2] HuggingFace - broken JSONL direct parse")
    download_hf_raw_jsonl()

    log("\n>>> [3] Public HTTP Datasets")
    fetch_secrepo_auth()
    fetch_loghub_samples()
    fetch_nsl_kdd()
    fetch_otrf_samples()
    fetch_evtx_index()
    fetch_firewall_samples()

    save_report()


if __name__ == "__main__":
    main()
