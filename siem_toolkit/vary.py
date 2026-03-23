#!/usr/bin/env python3
"""
siem_toolkit.vary — SIEM 로그 베리에이션 생성기 v3

config/datasets_config.yaml 에서 데이터셋별 timestamp 포맷 & 익명화 필드 읽기.

타임스탬프 포맷 지원:
  strptime 문자열  → "%Y-%m-%d %H:%M:%S" 등
  iso8601          → 2020-08-07T14:32:25.358Z
  syslog           → Nov 30 06:39:00  (연도 없음)
  apache_clf       → Sun Dec 04 04:47:44 2005
  hdfs             → 081109 203615  (YYMMDD HHmmSS)

CLI: siem-vary
"""

import argparse
import copy
import json
import random
import re
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

try:
    import yaml
except ImportError:
    print("[ERROR] PyYAML 없음. poetry install 로 설치하세요.")
    sys.exit(1)

CONFIG_PATH = Path(__file__).parent.parent / "config" / "datasets_config.yaml"
OUT_DIR     = Path(__file__).parent.parent / "siem_data" / "variations"


def load_config() -> dict:
    with open(CONFIG_PATH) as f:
        cfg = yaml.safe_load(f)
    return cfg["datasets"]


# ─────────────────────────────────────────────────────────────────
# Timestamp 파서 & 포매터
# ─────────────────────────────────────────────────────────────────

SYSLOG_MONTHS = {
    "Jan": 1, "Feb": 2, "Mar": 3, "Apr": 4,
    "May": 5, "Jun": 6, "Jul": 7, "Aug": 8,
    "Sep": 9, "Oct": 10, "Nov": 11, "Dec": 12,
}
MONTH_NAMES   = ["Jan", "Feb", "Mar", "Apr", "May", "Jun",
                 "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"]
WEEKDAY_NAMES = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"]


def parse_ts(value: str, fmt: str) -> datetime | None:
    if not value:
        return None
    value = str(value).strip()
    try:
        if fmt == "iso8601":
            v = value.rstrip("Z").split("+")[0]
            if "." in v:
                base, frac = v.split(".", 1)
                frac = frac[:6]
                v = f"{base}.{frac}"
                return datetime.strptime(v, "%Y-%m-%dT%H:%M:%S.%f")
            return datetime.strptime(v, "%Y-%m-%dT%H:%M:%S")

        if fmt == "syslog":
            parts = value.split()
            month = SYSLOG_MONTHS.get(parts[0], 1)
            day   = int(parts[1])
            h, m, s = map(int, parts[2].split(":"))
            return datetime(datetime.now().year, month, day, h, m, s)

        if fmt == "apache_clf":
            parts = value.split()
            month = SYSLOG_MONTHS.get(parts[1], 1)
            day   = int(parts[2])
            h, m, s = map(int, parts[3].split(":"))
            year  = int(parts[4])
            return datetime(year, month, day, h, m, s)

        if fmt == "hdfs":
            date_part, time_part = value.split()
            year   = 2000 + int(date_part[0:2])
            month  = int(date_part[2:4])
            day    = int(date_part[4:6])
            hour   = int(time_part[0:2])
            minute = int(time_part[2:4])
            sec    = int(time_part[4:6])
            return datetime(year, month, day, hour, minute, sec)

        return datetime.strptime(value, fmt)

    except Exception:
        return None


def fmt_ts(dt: datetime | None, fmt: str) -> str | None:
    if dt is None:
        return None
    try:
        if fmt == "iso8601":
            return dt.strftime("%Y-%m-%dT%H:%M:%S.000Z")
        if fmt == "syslog":
            return f"{MONTH_NAMES[dt.month-1]} {dt.day:2d} {dt.hour:02d}:{dt.minute:02d}:{dt.second:02d}"
        if fmt == "apache_clf":
            wd = WEEKDAY_NAMES[dt.weekday()]
            mo = MONTH_NAMES[dt.month-1]
            return f"{wd} {mo} {dt.day:02d} {dt.hour:02d}:{dt.minute:02d}:{dt.second:02d} {dt.year}"
        if fmt == "hdfs":
            return f"{dt.strftime('%y%m%d')} {dt.strftime('%H%M%S')}"
        return dt.strftime(fmt)
    except Exception:
        return None


# ─────────────────────────────────────────────────────────────────
# TimeSlider: 원본 범위 → window 안으로 압축 + 슬라이딩
# ─────────────────────────────────────────────────────────────────

class TimeSlider:
    """
    원본 타임스탬프 전체 범위를 window_sec 창 안에 비율 보존하며 매핑.
    결과는 항상 [now - window_sec, now - end_offset] 범위에 위치.
    """
    def __init__(self, all_ts: list[datetime], window_sec: int, rng: random.Random):
        valid = [t for t in all_ts if t is not None]
        if len(valid) < 2:
            self._mode = "fixed"
            now = datetime.now(timezone.utc).replace(tzinfo=None)
            self._fixed = now - timedelta(seconds=rng.randint(0, window_sec))
            return

        self._mode      = "scale"
        self._orig_min  = min(valid)
        orig_max        = max(valid)
        self._orig_span = max((orig_max - self._orig_min).total_seconds(), 1.0)

        now = datetime.now(timezone.utc).replace(tzinfo=None)
        end_jitter    = rng.randint(0, window_sec // 4)
        self._new_max = now - timedelta(seconds=end_jitter)
        self._new_min = self._new_max - timedelta(seconds=window_sec)

    def shift(self, ts: datetime | None) -> datetime | None:
        if ts is None:
            return None
        if self._mode == "fixed":
            return self._fixed
        ratio = (ts - self._orig_min).total_seconds() / self._orig_span
        ratio = max(0.0, min(1.0, ratio))
        span  = (self._new_max - self._new_min).total_seconds()
        return self._new_min + timedelta(seconds=ratio * span)


# ─────────────────────────────────────────────────────────────────
# AnonMap: 필드별 익명화 (일관성 보장)
# ─────────────────────────────────────────────────────────────────

class AnonMap:
    def __init__(self, rng: random.Random):
        self.rng   = rng
        self._ip   : dict[str, str] = {}
        self._user : dict[str, str] = {}
        self._host : dict[str, str] = {}
        self._ic, self._uc, self._hc = 1, 1, 1
        self.SKIP_USERS = {"SYSTEM", "NT AUTHORITY", "LOCAL SERVICE", "-", "", "root"}
        self.SKIP_HOSTS = {"-", "", "localhost"}

    def ip(self, v: str | None) -> str | None:
        if not v:
            return v
        if v not in self._ip:
            self._ip[v] = f"10.{self.rng.randint(0,255)}.{self.rng.randint(0,255)}.{self.rng.randint(1,254)}"
            self._ic += 1
        return self._ip[v]

    def user(self, v: str | None) -> str | None:
        if not v or v in self.SKIP_USERS:
            return v
        if v not in self._user:
            self._user[v] = f"user_{self._uc:04d}"
            self._uc += 1
        return self._user[v]

    def host(self, v: str | None) -> str | None:
        if not v or v in self.SKIP_HOSTS:
            return v
        if v not in self._host:
            self._host[v] = f"host-{self._hc:04d}.internal"
            self._hc += 1
        return self._host[v]


# ─────────────────────────────────────────────────────────────────
# JSON Array 베리에이션
# ─────────────────────────────────────────────────────────────────

def collect_all_ts_json(records: list[dict], ts_cfgs: list[dict]) -> list[datetime]:
    all_ts = []
    primary_cfgs = [c for c in ts_cfgs if c.get("role") == "primary"]
    for r in records:
        for tc in primary_cfgs:
            dt = parse_ts(r.get(tc["field"]), tc["format"])
            if dt:
                all_ts.append(dt)
    return all_ts


def vary_json_record(rec: dict, ts_cfgs: list[dict], anon_cfg: dict,
                     vary_fields: list[dict], slider: TimeSlider,
                     anon: AnonMap, rng: random.Random) -> dict:
    r = copy.deepcopy(rec)

    for tc in ts_cfgs:
        field = tc["field"]
        fmt   = tc["format"]
        v     = r.get(field)
        if v is None:
            continue
        dt     = parse_ts(str(v), fmt)
        new_dt = slider.shift(dt)
        if new_dt:
            r[field] = fmt_ts(new_dt, fmt)

    for field in anon_cfg.get("ip", []):
        r[field] = anon.ip(r.get(field))

    for field in anon_cfg.get("user", []):
        r[field] = anon.user(r.get(field))

    for field in anon_cfg.get("host", []):
        r[field] = anon.host(r.get(field))

    for vf in vary_fields:
        r[vf["field"]] = rng.choice(vf["values"])

    return r


def vary_json_array(records: list[dict], ds_cfg: dict,
                    window_sec: int, rng: random.Random) -> list[dict]:
    ts_cfgs     = ds_cfg.get("timestamps", [])
    anon_cfg    = ds_cfg.get("anonymize", {})
    vary_fields = ds_cfg.get("vary_fields", [])

    all_ts = collect_all_ts_json(records, ts_cfgs)
    slider = TimeSlider(all_ts, window_sec, rng)
    anon   = AnonMap(rng)

    return [vary_json_record(r, ts_cfgs, anon_cfg, vary_fields, slider, anon, rng)
            for r in records]


# ─────────────────────────────────────────────────────────────────
# Syslog 텍스트 베리에이션
# ─────────────────────────────────────────────────────────────────

def collect_all_ts_syslog(lines: list[str], ts_cfg: dict) -> list[datetime]:
    pat    = re.compile(ts_cfg["pattern"])
    fmt    = ts_cfg["format"]
    all_ts = []
    for line in lines:
        m = pat.search(line)
        if m:
            dt = parse_ts(m.group(1), fmt)
            if dt:
                all_ts.append(dt)
    return all_ts


def vary_syslog(lines: list[str], ds_cfg: dict,
                window_sec: int, rng: random.Random) -> list[str]:
    ts_cfgs    = ds_cfg.get("timestamps", [])
    ip_pattern = ds_cfg.get("ip_pattern", r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")
    ip_pat     = re.compile(ip_pattern)

    slider     = None
    primary_tc = next((tc for tc in ts_cfgs if tc.get("role") == "primary"), None)
    if primary_tc:
        all_ts = collect_all_ts_syslog(lines, primary_tc)
        slider = TimeSlider(all_ts, window_sec, rng)
        ts_pat = re.compile(primary_tc["pattern"])
        ts_fmt = primary_tc["format"]

    anon = AnonMap(rng)
    out  = []

    for line in lines:
        if slider and primary_tc:
            m = ts_pat.search(line)
            if m:
                orig_str = m.group(1)
                dt       = parse_ts(orig_str, ts_fmt)
                new_dt   = slider.shift(dt)
                new_str  = fmt_ts(new_dt, ts_fmt)
                if new_str:
                    line = line.replace(orig_str, new_str, 1)

        def replace_ip(match):
            return anon.ip(match.group(1))
        line = ip_pat.sub(replace_ip, line)

        out.append(line)
    return out


# ─────────────────────────────────────────────────────────────────
# 출력 헬퍼
# ─────────────────────────────────────────────────────────────────

def write_ndjson(records: list[dict], path: Path, index: str) -> None:
    meta = json.dumps({"index": {"_index": index}})
    with open(path, "w") as f:
        for r in records:
            f.write(meta + "\n")
            f.write(json.dumps(r, default=str, ensure_ascii=False) + "\n")


def write_json(records: list[dict], path: Path) -> None:
    with open(path, "w") as f:
        json.dump(records, f, indent=2, default=str, ensure_ascii=False)


def write_text(lines: list[str], path: Path) -> None:
    path.write_text("\n".join(lines) + "\n")


# ─────────────────────────────────────────────────────────────────
# 데이터셋 처리
# ─────────────────────────────────────────────────────────────────

def process(slug: str, ds_cfg: dict, n_variations: int, window_sec: int,
            out_dir: Path, use_ndjson: bool, index_override: str, base_seed: int) -> None:

    data_path = Path(ds_cfg["path"])
    if not data_path.is_absolute():
        data_path = Path(__file__).parent.parent / data_path

    if not data_path.exists():
        print(f"  [SKIP] 파일 없음: {data_path}")
        return

    fmt      = ds_cfg["format"]
    slug_dir = out_dir / slug
    slug_dir.mkdir(parents=True, exist_ok=True)

    if fmt == "json_array":
        with open(data_path) as f:
            records = json.load(f)
        print(f"  loaded {len(records):,} records  (json_array)")
    elif fmt == "syslog":
        lines = data_path.read_text(errors="replace").splitlines()
        print(f"  loaded {len(lines):,} lines  (syslog/text)")
    else:
        print(f"  [SKIP] 지원하지 않는 format: {fmt}")
        return

    for v in range(1, n_variations + 1):
        seed = base_seed + v * 7919
        rng  = random.Random(seed)

        if fmt == "json_array":
            varied = vary_json_array(records, ds_cfg, window_sec, rng)
            index  = index_override or ds_cfg.get("opensearch_index", f"siem-{slug}")
            if use_ndjson:
                out_path = slug_dir / f"{slug}_v{v}.ndjson"
                write_ndjson(varied, out_path, index)
            else:
                out_path = slug_dir / f"{slug}_v{v}.json"
                write_json(varied, out_path)

        elif fmt == "syslog":
            varied_lines = vary_syslog(lines, ds_cfg, window_sec, rng)
            out_path     = slug_dir / f"{slug}_v{v}.log"
            write_text(varied_lines, out_path)

        size_kb = out_path.stat().st_size // 1024
        print(f"  v{v} -> {out_path.name}  ({size_kb:,} KB, seed={seed})")


# ─────────────────────────────────────────────────────────────────
# CLI
# ─────────────────────────────────────────────────────────────────

def main() -> None:
    all_cfgs = load_config()

    parser = argparse.ArgumentParser(
        description="SIEM 로그 베리에이션 생성기 (config/datasets_config.yaml 기반)",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  siem-vary --list
  siem-vary --dataset advanced_siem --variations 3 --ndjson
  siem-vary --dataset otrf_mimikatz --variations 2 --ndjson
  siem-vary --all --variations 2 --window 172800
        """,
    )
    parser.add_argument("--list",       action="store_true", help="지원 데이터셋 목록")
    parser.add_argument("--dataset",    help="대상 slug")
    parser.add_argument("--all",        action="store_true", help="모든 데이터셋 처리")
    parser.add_argument("--variations", type=int, default=1, help="베리에이션 수 (기본 1)")
    parser.add_argument("--window",     type=int, default=86400,
                        help="타임스탬프 분산 범위(초, 기본 86400=24h)")
    parser.add_argument("--out-dir",    default=str(OUT_DIR))
    parser.add_argument("--ndjson",     action="store_true", help="OpenSearch bulk NDJSON 출력")
    parser.add_argument("--index",      default="", help="OpenSearch index 이름 (--ndjson 시)")
    parser.add_argument("--seed",       type=int, default=42)
    args = parser.parse_args()

    if args.list:
        print(f"\n{'slug':30s}  {'format':10s}  {'description'}")
        print("-" * 80)
        for slug, cfg in all_cfgs.items():
            print(f"  {slug:28s}  {cfg['format']:10s}  {cfg.get('description','')}")
        print()
        return

    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    if args.all:
        targets = list(all_cfgs.keys())
    elif args.dataset:
        if args.dataset not in all_cfgs:
            print(f"[ERROR] '{args.dataset}' 없음. --list 로 확인하세요.")
            sys.exit(1)
        targets = [args.dataset]
    else:
        parser.print_help()
        sys.exit(1)

    print("=" * 62)
    print("SIEM Log Variation Generator  v3")
    print(f"  config     : {CONFIG_PATH.name}")
    print(f"  targets    : {targets}")
    print(f"  variations : {args.variations}")
    print(f"  window     : {args.window}s  ({args.window/3600:.1f}h)")
    print(f"  format     : {'NDJSON (OpenSearch bulk)' if args.ndjson else 'JSON / text'}")
    print(f"  out_dir    : {out_dir}")
    print("=" * 62)

    for slug in targets:
        ds_cfg = all_cfgs[slug]
        print(f"\n[{slug}]  {ds_cfg.get('description','')}")
        try:
            process(slug, ds_cfg, args.variations, args.window,
                    out_dir, args.ndjson, args.index, args.seed)
        except Exception as e:
            import traceback
            print(f"  [ERROR] {e}")
            traceback.print_exc()

    print(f"\n{'='*62}")
    print(f"완료! 결과물: {out_dir}")
    print(f"{'='*62}")


if __name__ == "__main__":
    main()
