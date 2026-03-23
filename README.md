# opensearch-siem-toolkit

OpenSearch AI SIEM 강의 데모용 보안 로그 데이터셋 CLI 툴킷.

공개 보안 로그 데이터셋을 다운로드하고, 타임스탬프를 현재 시각으로 슬라이딩하여 OpenSearch에 바로 인제스트할 수 있는 베리에이션을 생성한다.

---

## 설치

### 사전 조건

- Python 3.10 이상
- [Poetry](https://python-poetry.org/docs/#installation) 설치

```bash
# Poetry 설치 (미설치 시)
curl -sSL https://install.python-poetry.org | python3 -
```

### 프로젝트 클론 및 패키지 설치

```bash
git clone <repo-url> opensearch-siem-toolkit
cd opensearch-siem-toolkit

poetry install
```

설치가 완료되면 `siem-download`와 `siem-vary` 커맨드를 사용할 수 있다.

```bash
poetry run siem-vary --list
```

---

## 빠른 시작

### 1단계: 데이터셋 다운로드

```bash
poetry run siem-download
```

최초 실행 시 약 10~20분 소요. 이후 재실행 시 캐시된 파일은 자동으로 스킵된다.

### 2단계: 베리에이션 생성

```bash
poetry run siem-vary --dataset advanced_siem --variations 3 --ndjson
```

`siem_data/variations/advanced_siem/` 아래에 NDJSON 파일 3개가 생성된다.

### 3단계: OpenSearch 인제스트

```bash
curl -s -X POST "http://localhost:9200/_bulk" \
  -H "Content-Type: application/x-ndjson" \
  --data-binary @siem_data/variations/advanced_siem/advanced_siem_v1.ndjson \
  | python3 -c "import sys,json; r=json.load(sys.stdin); print('OK' if not r['errors'] else 'ERRORS')"
```

---

## 커맨드 요약

```bash
siem-download                                          # 전체 데이터셋 다운로드
siem-vary --list                                       # 지원 데이터셋 목록
siem-vary --dataset advanced_siem --variations 3 --ndjson
siem-vary --all --variations 2 --ndjson
```

---

## 문서

- [상세 사용 가이드](docs/USAGE.md) — CLI 옵션 전체, 타임스탬프 슬라이딩 원리, 새 데이터셋 추가법
- [데이터셋 카탈로그](docs/DATASETS.md) — 지원 데이터셋 목록, 강의 세션별 권장 데이터셋

## 라이선스

[MIT](LICENSE)
