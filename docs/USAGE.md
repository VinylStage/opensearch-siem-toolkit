# 상세 사용 가이드

## 목차

1. [환경 설정](#1-환경-설정)
2. [siem-download](#2-siem-download)
3. [siem-vary](#3-siem-vary)
4. [출력 파일 형식](#4-출력-파일-형식)
5. [타임스탬프 슬라이딩 원리](#5-타임스탬프-슬라이딩-원리)
6. [datasets_config.yaml 레퍼런스](#6-datasets_configyaml-레퍼런스)
7. [새 데이터셋 추가](#7-새-데이터셋-추가)
8. [OpenSearch 인제스트](#8-opensearch-인제스트)
9. [문제 해결](#9-문제-해결)

---

## 1. 환경 설정

### Poetry 설치

```bash
# macOS / Linux
curl -sSL https://install.python-poetry.org | python3 -

# Windows (PowerShell)
(Invoke-WebRequest -Uri https://install.python-poetry.org -UseBasicParsing).Content | python -
```

설치 후 `poetry --version`으로 확인.

### 의존성 설치

```bash
cd opensearch-siem-toolkit
poetry install
```

Poetry는 자동으로 `.venv/` 가상환경을 프로젝트 내에 생성하고 의존성을 격리한다.

### 커맨드 실행 방식

두 가지 방식 모두 동일하게 동작한다.

```bash
poetry run siem-download       # poetry 가상환경에서 실행 (권장)
poetry run siem-vary --list

# 또는 가상환경 활성화 후 직접 실행
poetry shell
siem-download
siem-vary --list
```

---

## 2. siem-download

전체 데이터셋을 `siem_data/` 디렉터리에 다운로드한다.

### 기본 실행

```bash
poetry run siem-download
```

### 동작 방식

- 이미 다운로드된 파일은 자동으로 스킵 (캐시 재사용)
- 각 데이터셋마다 전체 파일 + 샘플 10건 + 통계 파일 저장
- 완료 후 `siem_data/DOWNLOAD_REPORT.json`에 결과 요약 저장

### 출력 예시

```
==============================================================
SIEM Dataset Bulk Downloader  v2
Base dir: .../siem_data
==============================================================

>>> [1] HuggingFace - standard load_dataset

[HF standard] darkknight25/Advanced_SIEM_Dataset
  100k SIEM 로그 (firewall, windows_event, auth, cloud, network)
  full (100,000 rows) -> advanced_siem_full.json
  sample saved  -> advanced_siem_sample10.json
  stats saved   -> advanced_siem_stats.json

...

==============================================================
DOWNLOAD SUMMARY
==============================================================
✓ darkknight25/Advanced_SIEM_Dataset
   OK  |  100,000 records
↩ SecRepo auth.log
   skipped (cached)  |  86,839 records
✗ some_dataset
   FAILED: connection timeout  |  0 records

  ✓ OK: 8  ↩ cached: 4  ✗ failed: 1
```

### 다운로드 소스

| 소스 | 데이터셋 |
|------|---------|
| HuggingFace `load_dataset` | Advanced SIEM (100k), MITRE ATT&CK (271건) |
| HuggingFace raw JSONL | WAF Detection (644건), IR Playbook (173건) |
| GitHub raw | LogHub 5종 (각 2k줄) |
| 공개 HTTP | NSL-KDD train/test, OTRF 3종, Palo Alto, Zeek |

---

## 3. siem-vary

다운로드된 원본 데이터를 기반으로 베리에이션 파일을 생성한다.

### 옵션 레퍼런스

| 옵션 | 타입 | 기본값 | 설명 |
|------|------|--------|------|
| `--list` | flag | | 지원 데이터셋 slug 목록 출력 후 종료 |
| `--dataset SLUG` | str | | 단일 데이터셋 처리 |
| `--all` | flag | | 모든 데이터셋 처리 |
| `--variations N` | int | 1 | 생성할 베리에이션 수 |
| `--window SECONDS` | int | 86400 | 타임스탬프 분산 범위 (초) |
| `--out-dir PATH` | str | `siem_data/variations` | 출력 디렉터리 |
| `--ndjson` | flag | | OpenSearch Bulk API 형식 출력 |
| `--index NAME` | str | (config 기본값) | NDJSON `_index` 이름 오버라이드 |
| `--seed N` | int | 42 | 랜덤 seed (재현성) |

### 사용 예시

```bash
# 지원 데이터셋 목록 확인
poetry run siem-vary --list

# Advanced SIEM 3개 베리에이션 (NDJSON)
poetry run siem-vary --dataset advanced_siem --variations 3 --ndjson

# 모든 데이터셋 2개씩 생성
poetry run siem-vary --all --variations 2 --ndjson

# 타임스탬프 창 48시간으로 설정
poetry run siem-vary --dataset advanced_siem --variations 1 --ndjson --window 172800

# 인덱스명 오버라이드
poetry run siem-vary --dataset advanced_siem --variations 1 --ndjson --index my-siem-2026-03

# seed 고정으로 재현 가능한 결과 생성
poetry run siem-vary --dataset advanced_siem --variations 5 --ndjson --seed 1234

# 출력 디렉터리 변경
poetry run siem-vary --dataset advanced_siem --variations 1 --ndjson --out-dir /tmp/demo
```

### 처리 내용

각 베리에이션마다 아래 작업이 수행된다.

**타임스탬프 슬라이딩**: 원본 타임스탬프의 시간 순서·간격 비율을 보존하면서 현재 시각 기준 `--window` 범위 안으로 이동.

**IP 익명화**: `src_ip`, `dst_ip` 등을 `10.x.x.x` RFC-1918 범위로 일관성 있게 대체. 베리에이션 내에서 동일 원본 IP는 항상 동일한 익명 IP로 변환.

**사용자명 익명화**: 지정된 필드 값을 `user_0001`, `user_0002` 형식으로 대체. `SYSTEM`, `root` 등 시스템 계정은 그대로 유지.

**호스트명 익명화**: 지정된 필드 값을 `host-0001.internal` 형식으로 대체.

**필드 랜덤화**: `vary_fields`에 정의된 필드는 지정된 값 목록에서 랜덤 선택 (WAF 제조사 등).

### 출력 예시

```
==============================================================
SIEM Log Variation Generator  v3
  config     : datasets_config.yaml
  targets    : ['advanced_siem']
  variations : 3
  window     : 86400s  (24.0h)
  format     : NDJSON (OpenSearch bulk)
  out_dir    : siem_data/variations
==============================================================

[advanced_siem]  100k SIEM 이벤트 (endpoint/firewall/auth/cloud/network)
  loaded 100,000 records  (json_array)
  v1 -> advanced_siem_v1.ndjson  (24,183 KB, seed=7961)
  v2 -> advanced_siem_v2.ndjson  (24,183 KB, seed=15880)
  v3 -> advanced_siem_v3.ndjson  (24,183 KB, seed=23799)

==============================================================
완료! 결과물: siem_data/variations
==============================================================
```

---

## 4. 출력 파일 형식

### NDJSON (--ndjson) — OpenSearch Bulk API 직접 사용 가능

메타 라인과 도큐먼트 라인이 교대로 위치한다.

```
{"index":{"_index":"siem-advanced"}}
{"timestamp":"2026-03-23T11:42:07.000Z","event_type":"firewall","src_ip":"10.45.112.23",...}
{"index":{"_index":"siem-advanced"}}
{"timestamp":"2026-03-23T11:43:55.000Z","event_type":"auth","src_ip":"10.78.204.91",...}
```

파일명: `siem_data/variations/{slug}/{slug}_v{N}.ndjson`

### JSON (기본값) — 일반 JSON 배열

```json
[
  {"timestamp": "2026-03-23T11:42:07.000Z", "event_type": "firewall", ...},
  {"timestamp": "2026-03-23T11:43:55.000Z", "event_type": "auth", ...}
]
```

파일명: `siem_data/variations/{slug}/{slug}_v{N}.json`

### 텍스트 (.log) — syslog 포맷 데이터셋

```
Mar 23 11:42:07 sshd[1234]: Invalid user admin from 10.45.112.23 port 54892
Mar 23 11:43:55 sshd[1235]: Failed password for root from 10.78.204.91 port 39821
```

파일명: `siem_data/variations/{slug}/{slug}_v{N}.log`

---

## 5. 타임스탬프 슬라이딩 원리

```
원본 데이터 타임스탬프 범위:  [2022-01-01] ──────────────────── [2022-12-31]
                                      ↓ 비율 보존 압축 + 현재 시각으로 이동
현재 시각 기준 window 범위:   [now - 24h] ──────────────────────── [now]
```

**비율 보존**: 원본에서 두 이벤트의 시간 간격이 전체 범위의 30%였다면, 슬라이딩 후에도 window의 30% 위치에 매핑된다. OpenSearch Anomaly Detection(RCF)에서 정상적인 시계열 패턴을 볼 수 있는 이유다.

**seed 재현성**: 동일한 `--seed` 값을 사용하면 항상 같은 결과가 나온다. 강의 리허설에서 동일한 데이터셋으로 반복 테스트할 때 유용하다.

---

## 6. datasets_config.yaml 레퍼런스

설정 파일 위치: `config/datasets_config.yaml`

### 전체 구조

```yaml
datasets:
  {slug}:
    description: "설명"
    path: "siem_data/{slug}/{파일명}"
    format: json_array | syslog
    timestamps:
      - field: 필드명
        format: 포맷 문자열
        role: primary | secondary
    anonymize:
      ip:   [필드명, ...]
      user: [필드명, ...]
      host: [필드명, ...]
    vary_fields:
      - field: 필드명
        values: [값1, 값2, ...]
    opensearch_index: 인덱스명
```

### format 값

| 값 | 설명 |
|----|------|
| `json_array` | JSON 배열 파일 `[{...}, {...}]` |
| `syslog` | 텍스트 로그 (한 줄 = 한 이벤트) |

### timestamps.format 값

| 값 | 예시 |
|----|------|
| `"%Y-%m-%d %H:%M:%S"` | `2025-05-28 23:46:49` |
| `iso8601` | `2020-08-07T14:32:25.358Z` |
| `syslog` | `Nov 30 06:39:00` |
| `apache_clf` | `Sun Dec 04 04:47:44 2005` |
| `hdfs` | `081109 203615` |
| `"%Y-%m-%d %H:%M:%S.%f"` | `2020-08-07 14:32:22.692` |

### timestamps.role 값

| 값 | 설명 |
|----|------|
| `primary` | TimeSlider 기준 필드. 전체 범위 분석에 사용 |
| `secondary` | primary와 동일한 비율로 이동 |

otrf 데이터셋처럼 `EventTime`, `EventReceivedTime`, `@timestamp`, `UtcTime` 등 여러 타임스탬프 필드가 있을 때 모두 동기화된다.

### anonymize 필드 동작

```yaml
anonymize:
  ip:   [src_ip, dst_ip]      # → 10.x.x.x (RFC-1918)
  user: [user, AccountName]   # → user_0001, user_0002, ...
  host: [Hostname, Computer]  # → host-0001.internal, ...
```

익명화 제외 값 (그대로 유지):
- user: `SYSTEM`, `NT AUTHORITY`, `LOCAL SERVICE`, `-`, `root`
- host: `-`, `localhost`

---

## 7. 새 데이터셋 추가

`config/datasets_config.yaml`에 항목을 추가하면 된다. `siem_toolkit/` 코드 수정 불필요.

```yaml
datasets:
  my_new_dataset:
    description: "내 커스텀 로그"
    path: siem_data/my_new_dataset/my_log.json
    format: json_array
    timestamps:
      - field: event_time
        format: "%Y-%m-%dT%H:%M:%SZ"
        role: primary
    anonymize:
      ip:   [client_ip, server_ip]
      user: [username]
      host: []
    vary_fields: []
    opensearch_index: siem-my-custom
```

추가 후 동작 확인:

```bash
poetry run siem-vary --list
poetry run siem-vary --dataset my_new_dataset --variations 1 --ndjson
```

---

## 8. OpenSearch 인제스트

### Bulk API 직접 사용

```bash
curl -s -X POST "http://localhost:9200/_bulk" \
  -H "Content-Type: application/x-ndjson" \
  --data-binary @siem_data/variations/advanced_siem/advanced_siem_v1.ndjson \
  | python3 -c "import sys,json; r=json.load(sys.stdin); print('OK' if not r['errors'] else 'ERRORS', r['took'], 'ms')"
```

### 여러 베리에이션 일괄 인제스트

```bash
for f in siem_data/variations/advanced_siem/*.ndjson; do
  echo "Ingesting: $f"
  curl -s -X POST "http://localhost:9200/_bulk" \
    -H "Content-Type: application/x-ndjson" \
    --data-binary @"$f" \
    | python3 -c "import sys,json; r=json.load(sys.stdin); print('errors:', r['errors'], '| took:', r['took'], 'ms')"
done
```

### 인증이 있는 경우

```bash
curl -s -X POST "http://192.168.50.72:9200/_bulk" \
  -u "admin:admin" \
  -H "Content-Type: application/x-ndjson" \
  --data-binary @siem_data/variations/advanced_siem/advanced_siem_v1.ndjson
```

### 인제스트 결과 확인

```bash
curl -s "http://localhost:9200/siem-advanced/_count" | python3 -m json.tool

curl -s -X POST "http://localhost:9200/siem-advanced/_search" \
  -H "Content-Type: application/json" \
  -d '{"size":5,"sort":[{"timestamp":{"order":"desc"}}],"_source":["timestamp","event_type","severity","src_ip"]}' \
  | python3 -m json.tool
```

---

## 9. 문제 해결

### `[SKIP] 파일 없음`

```
[SKIP] 파일 없음: siem_data/advanced_siem/advanced_siem_full.json
```

원인: 데이터셋이 다운로드되지 않았다.

해결: `poetry run siem-download` 먼저 실행.

### `[ERROR] PyYAML 없음`

```
[ERROR] PyYAML 없음. poetry install 로 설치하세요.
```

원인: 가상환경 외부에서 스크립트를 직접 실행했다.

해결: `poetry run siem-vary` 또는 `poetry shell` 후 실행.

### 타임스탬프가 파싱되지 않는 경우

타임스탬프를 파싱할 수 없는 레코드는 현재 시각 기준 랜덤 오프셋으로 채워진다. 정상 동작이며 경고 없이 처리된다.

새 포맷이 필요하다면 `siem_toolkit/vary.py`의 `parse_ts()` / `fmt_ts()` 함수에 케이스를 추가하고 `config/datasets_config.yaml`의 `format` 값에 키워드를 정의한다.

### HuggingFace 다운로드 실패

```
[FAILED] requests.exceptions.ConnectionError: ...
```

원인: 네트워크 문제 또는 HuggingFace 점검.

해결: 잠시 후 `poetry run siem-download` 재실행. 이미 다운로드된 파일은 스킵된다.
