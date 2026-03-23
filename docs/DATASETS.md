# 데이터셋 카탈로그

`siem-download`로 다운로드되는 전체 데이터셋 목록과 강의 활용 가이드.

---

## 지원 데이터셋

```bash
poetry run siem-vary --list
```

| slug | format | 레코드 수 | 설명 |
|------|--------|----------|------|
| `advanced_siem` | json_array | 100,000 | SIEM 통합 이벤트 (firewall/auth/cloud/network/endpoint) |
| `waf_detection` | json_array | 644 | WAF 탐지 로그 (Cloudflare/AWS WAF/Imperva) |
| `otrf_mimikatz` | json_array | 6,026 | Mimikatz 자격증명 덤프 Windows 이벤트 로그 (실제 공격) |
| `otrf_psexec` | json_array | 4,348 | PsExec 횡적이동 Windows 이벤트 로그 (실제 공격) |
| `otrf_powershell_encoded` | json_array | 2,067 | VBS 런처 실행 Windows 이벤트 로그 (실제 공격) |
| `ir_playbook` | json_array | 173 | IR 플레이북 |
| `secrepo_auth` | syslog | 86,839줄 | 실제 SSH 브루트포스 auth.log |
| `loghub_sshd` | syslog | 2,000줄 | LogHub OpenSSH 인증 로그 샘플 |
| `loghub_linux` | syslog | 2,000줄 | LogHub Linux syslog 샘플 |
| `loghub_apache` | syslog | 2,000줄 | LogHub Apache access.log 샘플 |
| `loghub_hdfs` | syslog | 2,000줄 | LogHub HDFS 로그 샘플 |
| `loghub_windows` | syslog | 2,000줄 | LogHub Windows 이벤트 로그 (raw text) |

---

## 데이터셋 상세

### advanced_siem

**출처**: HuggingFace `darkknight25/Advanced_SIEM_Dataset`

100,000건의 정규화된 SIEM 이벤트. 강의 데모의 핵심 데이터셋.

주요 필드: `timestamp`, `event_type`, `severity`, `src_ip`, `dst_ip`, `user`, `protocol`, `alert_type`, `risk_score`, `confidence`

이벤트 타입: `firewall`, `windows_event`, `auth`, `cloud`, `network`, `endpoint`

OpenSearch 인덱스 기본값: `siem-advanced`

---

### waf_detection

**출처**: HuggingFace `darkknight25/WAF_DETECTION_DATASET`

WAF 탐지 로그 644건. 타임스탬프 필드 없음. `vary_fields`로 WAF 제조사, 상태 코드, 탐지 기법을 베리에이션마다 랜덤 변경.

주요 필드: `waf`, `status_code`, `technique`, `target_url`, `attack_type`

OpenSearch 인덱스 기본값: `siem-waf`

---

### otrf_mimikatz / otrf_psexec / otrf_powershell_encoded

**출처**: [OTRF Security-Datasets](https://github.com/OTRF/Security-Datasets) (실제 공격 시뮬레이션 Windows 이벤트 로그)

실제 Red Team 공격 시뮬레이션에서 수집한 Windows 이벤트 로그. 타임스탬프 필드 4개를 동기화해서 슬라이딩.

타임스탬프 필드: `EventTime` (primary), `EventReceivedTime`, `@timestamp`, `UtcTime`

주요 필드: `EventID`, `Channel`, `Provider_Name`, `Computer`, `AccountName`

| slug | 공격 기법 | 인덱스 |
|------|---------|--------|
| `otrf_mimikatz` | Mimikatz LogonPasswords (자격증명 덤프) | `siem-windows-mimikatz` |
| `otrf_psexec` | PsExec DCERPC 횡적이동 | `siem-windows-psexec` |
| `otrf_powershell_encoded` | VBS 런처 + Empire | `siem-windows-vbs` |

---

### secrepo_auth

**출처**: [SecRepo](http://www.secrepo.com) auth.log (폴백: LogHub Linux_2k.log)

실제 Linux SSH 인증 로그 86,839줄. SSH 브루트포스, 불법 사용자 접근 시도 포함.

형식: syslog (`Nov 30 06:39:00 hostname sshd[1234]: ...`)

OpenSearch 인덱스 기본값: `siem-auth-log`

---

### loghub_sshd / loghub_linux / loghub_apache / loghub_hdfs / loghub_windows

**출처**: [LogHub](https://github.com/logpai/loghub) — 공개 로그 분석 연구 데이터셋

각 2,000줄 샘플. 타임스탬프 포맷이 모두 다르며 각 형식에 맞는 파서가 적용된다.

| slug | 타임스탬프 포맷 | 예시 |
|------|--------------|------|
| `loghub_sshd` | syslog | `Nov 30 06:39:00` |
| `loghub_linux` | syslog | `Nov 30 06:39:00` |
| `loghub_apache` | apache_clf | `Sun Dec 04 04:47:44 2005` |
| `loghub_hdfs` | hdfs | `081109 203615` |
| `loghub_windows` | `%Y-%m-%d %H:%M:%S` | `2005-02-07 14:32:00` |

---

## 다운로드만 되는 데이터셋 (vary 미지원)

아래 데이터셋은 `siem-download`로 다운로드되지만 `config/datasets_config.yaml`에 등록되지 않아 `siem-vary`로 처리할 수 없다.

| 데이터셋 | 설명 |
|---------|------|
| `mitre_attacks` | MITRE ATT&CK 매핑 271건 (Session 3 RAG용) |
| `ir_playbook` | IR 플레이북 173건 (Session 3 RAG용) |
| `nsl_kdd_train/test` | NSL-KDD 네트워크 침입 탐지 (타임스탬프 없음) |
| `fw_palo_alto_*` | Palo Alto 방화벽 샘플 |
| `fw_lsass_zeek` | OTRF LSASS 캠페인 Zeek 로그 |
| `evtx_attack_index` | EVTX-ATTACK-SAMPLES 파일 목록 인덱스 |

필요하다면 `config/datasets_config.yaml`에 항목을 추가해 vary 지원을 활성화할 수 있다. 추가 방법은 [USAGE.md — 새 데이터셋 추가](USAGE.md#7-새-데이터셋-추가) 참고.

---

## 강의 세션별 권장 데이터셋

| 세션 | 권장 slug | 이유 |
|------|---------|------|
| Session 1: SIEM 인제스트 + 대시보드 | `advanced_siem` | 100k 이벤트, 이벤트 타입 다양, 정규화된 필드 |
| Session 2: RCF 이상탐지 | `advanced_siem` + `secrepo_auth` | 브루트포스 패턴이 RCF 이상 신호로 적합 |
| Session 3: 벡터 검색 + RAG | `ir_playbook` + `mitre_attacks` | 텍스트 기반, IR 시나리오 설명문 포함 |
| Session 4: AI Agent | `advanced_siem` + `otrf_mimikatz` | 고급 위협 시나리오, 다단계 공격 이벤트 |

---

## 수강생 수에 따른 베리에이션 권장 수

| 수강생 수 | 권장 베리에이션 수 | 명령어 |
|----------|----------------|--------|
| ~10명 | 3개 | `--variations 3` |
| ~30명 | 5개 | `--variations 5` |
| ~50명 | 10개 | `--variations 10` |
| 강의 리허설 | seed 고정 | `--seed 1234` |
