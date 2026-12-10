# KCN — 취약점 모니터링 서버 (React + FastAPI + PostgreSQL + GPT 번역)

아티팩트로 돌던 "크리티컬 취약점 레이더"를 자체 서버에 올리는 버전입니다.
화면(HTML/JS/CSS)과 수집 로직은 원본과 같고, 바뀐 부분은 다음과 같습니다.

| 원본 (아티팩트) | 서버판 |
|---|---|
| 상태를 `data/*.json` 파일로 보관 | **PostgreSQL** 테이블에 보관 |
| 한국어 한 줄 요약을 사람이(Claude가) 작성 | **GPT**(en→ko) 기계 번역, 백그라운드 큐에서 여러 문장을 한 요청에 묶어 번역 |
| KISA 공지를 외부에서 가져와 넘겨줌 | worker가 boho.or.kr 목록을 **직접 수집** |
| 예약 작업으로 하루 한 번 | worker 컨테이너 안 cron (`COLLECT_CRON`) |
| CSV는 아티팩트 다운로드 기능 | 브라우저 일반 다운로드 |
| 바닐라 JS 한 파일 | **React(Vite)** 화면, Docker 빌드 때 함께 빌드 |
| — | **KNVD RSS**(보안공지·공개 취약점)를 30분마다 읽어 DB에 계속 쌓음 |
| AI 요약 하루 1번, 최신 것만 | **하루 3번(7·12·19시)**, 모든 요약을 기록으로 보관 |
| — | **해외 정보원 15곳**(CISA·CERT-EU·JVN, MSRC·Cisco·Fortinet·Palo Alto, ZDI·Exploit-DB·watchTowr, 보안 뉴스 4곳)을 1시간마다 수집해 AI 요약에 함께 분석 |

## 구성

```
┌────────┐  /data/*.json   ┌─────┐
│ 브라우저 │ ─────────────▶ │ web │ ──┐
└────────┘                 └─────┘   │ snapshots 읽기
                                     ▼
                     ┌──────────────────────┐
                     │  db (PostgreSQL 16)  │
                     └──────────────────────┘
                                     ▲ 상태·스냅샷·번역 쓰기
┌──────────────────┐  번역·요약    ┌────────┐   CISA KEV, cvelistV5, GitHub Advisory, OpenSSF,
│ OpenAI API (GPT) │ ◀─────────── │ worker │ ─ KISA 보호나라, KNVD RSS,
│                  │              └────────┘   해외 정부·CERT·PSIRT·익스플로잇·뉴스 RSS, EPSS
└──────────────────┘
```

- **web**: FastAPI. `/`에 정적 페이지, `/data/<name>.json`은 DB의 `snapshots` 테이블에서 바로 내려줍니다(gzip·ETag 캐시).
- **worker**: `COLLECT_CRON`마다 수집 → 스냅샷 갱신 → 번역 대기열 정리. 사이사이 번역 대기열을 GPT로 처리합니다(번역 전용 키 `TRANSLATE_OPENAI_API_KEY`).
- **libretranslate**(선택): `TRANSLATE_ENGINE=libretranslate`와 `COMPOSE_PROFILES=libretranslate`를 넣었을 때만 뜹니다. 내부망 전용, 첫 기동 때 en↔ko 모델을 받습니다.

## 빠르게 시작

```bash
cp .env.example .env
# POSTGRES_PASSWORD를 꼭 바꾸세요 (URL에 들어가므로 영문·숫자 권장)
openssl rand -hex 24      # 예시 비밀번호

docker compose up -d --build
docker compose logs -f worker
```

브라우저에서 `http://<서버>:8080` 을 엽니다.

### 첫 기동 때 일어나는 일

1. **seed/** 폴더에 원본 아티팩트의 마지막 데이터가 들어 있습니다. DB가 비어 있으면 worker가 이걸 먼저 넣습니다.
   - seed의 커서가 CVE deltaLog 보관 기간(약 30일) 안이면 **증분 수집**(1~2분)으로 바로 최신화됩니다.
   - 30일이 지났거나 seed를 지우면 **전체 재구축**: 최근 90일치 일별 CVE 압축본을 받아 다시 만듭니다(네트워크에 따라 10~30분, 메모리 1GB 안팎).
   - seed의 한국어 요약(약 400건, 사람이 쓴 문장)은 `seed` 엔진으로 들어가며 기계 번역이 덮어쓰지 않습니다. 전부 기계 번역으로 바꾸고 싶으면 `ko-reset --seed`.
2. **번역**은 `TRANSLATE_OPENAI_API_KEY`가 있어야 시작합니다(요약용 `OPENAI_API_KEY`와 별개). 키가 없거나 키·모델이 잘못되면 번역만 멈추고, 대기열은 그대로 남아 있다가 설정을 고치면 이어서 번역합니다.
3. 번역 대기열은 처음에 수천 건(KEV 90일 → 최근 Critical → 제품 업데이트 → 패키지 권고 → 15~90일 Critical 순)입니다. `TRANSLATE_BATCH`(30)건씩 한 요청에 묶어 보내므로 수천 건이면 요청 수는 백 단위입니다. 그동안 페이지는 영문 원문/한국어 템플릿 문장으로 보입니다. 이후에는 하루 수십~수백 건만 새로 번역합니다.

## 화면 (React)

`app/frontend`에 있는 React(Vite) 앱입니다. `docker compose up --build` 때 Dockerfile 첫 단계에서 빌드되어 web 컨테이너의 `/app/static`으로 들어가므로 따로 할 일은 없습니다.

```bash
# 화면만 고치며 개발할 때 (서버는 이미 떠 있는 web을 씀)
cd app/frontend
npm install
KCN_API=http://localhost:8080 npm run dev     # http://localhost:5173
```

### 인프라 분석 (`#infra`)

인프라 엔지니어용 심층 분석 화면입니다. 왼쪽 메뉴 **인프라 분석**에서 엽니다. 서버에 새 데이터를 요구하지 않고, 이미 내려받은 KEV·CVSS 9.0+·제품 업데이트를 브라우저에서 다시 분석합니다(`app/frontend/src/lib/infra.js`).

- **계층 분류**: 경계·네트워크 장비, 파일 전송(MFT), 가상화·컨테이너, 원격관리(RMM·BMC), 인증·디렉터리, 메일·협업, 백업·스토리지, CI/CD, DB·메시징, 웹서버·WAS, 서버 OS. 벤더·제품명 키워드로 추정하며, 브라우저·오피스·모바일은 빠집니다.
- **오늘 점검할 것**: 긴급 패치(P0, 기한 1일)·72시간 패치(P1, 기한 3일), 침해 흔적 점검, 최근 3일 인프라 업데이트 공지, 일상 점검(경계 장비 노출·백업·실패한 패치)을 체크리스트로 만듭니다. 항목마다 점검 순서(자산 확인 → 노출 확인 → 업데이트 버전 → 침해 흔적 → 적용 확인)와 기한 초과 일수를 보여 주고, 체크는 브라우저에 그날만 저장됩니다. 보고 복사에도 `[ ]`/`[x]`로 들어갑니다.
- **계층별 위협 지도**: 실제 악용·30일 추세·원격 무인증·랜섬웨어·P0/P1·최고 EPSS·주요 벤더. 행을 누르면 아래 패치 큐와 체크리스트가 그 계층으로 좁혀집니다.
- **패치 SLA(P0 24시간 ~ P3 정기)**: KEV/SSVC 악용, 인증 없는 원격, 외부 노출 계층, 랜섬웨어, 자동화, EPSS를 조합해 정합니다. 항목마다 CVSS 벡터, CWE·공격 유형, 공개→악용 속도, SSVC, 고정 버전, CISA 조치 문구를 함께 보여 줍니다.
- **공격 유형·공격 경로·반복 악용 벤더·공개→악용 중간값·침해 흔적 점검 대상**, 계층별 **패치 전 임시 조치 체크리스트**, 인프라 제품 업데이트(30일), 보고용 텍스트 복사.

### 인프라 AI 심층 분석 (Ceph·리눅스 커널·가상화·네트워크)

인프라 분석 화면의 **AI 심층 분석** 카드에서 주제(Ceph·커널·가상화·네트워크)와 기간(3·7·14·30일)을 고르고 **AI 분석 요청**을 누르면, web 컨테이너가 그 요청 안에서 차례로(동기) 처리하고 결과를 바로 돌려줍니다(보통 1~3분).

1. **NVD CVE API 2.0**에서 키워드로 해당 기간 공개 CVE를 받습니다: `Linux kernel`(항상), `ceph`, `QEMU`·`libvirt`·`Xen`, `Open vSwitch`·`FRRouting`.
2. 커널 CVE는 패치 제목의 서브시스템으로 주제를 붙입니다: `net`·`netfilter`·`tcp`·`bridge`·NIC 드라이버 → 네트워크, `KVM`·`virtio`·`vhost`·`vfio`·`xen` → 가상화, `ceph`·`libceph`·`rbd` → Ceph.
3. FIRST EPSS를 붙이고 KEV·EPSS·원격 무인증·CVSS 순으로 정렬해 상위 `INFRA_AI_MAX_ITEMS`(120)건을 GPT에 보냅니다.
4. GPT가 주제별 위험도, CVE별 영향·조치·우선순위(P0~P3), 지금 할 조치, 오늘 점검할 것, 커널 업데이트 전략을 JSON으로 씁니다. 입력에 없는 CVE 번호는 서버가 지웁니다.
5. 결과는 `infra_ai_history`에 쌓이고 화면에서 지난 분석을 고를 수 있습니다. 오늘 받은 분석의 점검 항목은 **오늘 점검할 것**에 "AI 제안"으로 들어갑니다.

- 키: 요약과 같은 `OPENAI_API_KEY`·`OPENAI_BASE_URL`을 씁니다. 모델만 바꾸려면 `INFRA_AI_MODEL`.
- NVD API 키(`NVD_API_KEY`)가 없으면 NVD 제한(30초에 5회) 때문에 요청을 6.5초 간격으로 보내 검색에만 40초쯤 걸립니다. 키를 넣으면 몇 초로 줄어듭니다.
- 비용 보호: 같은 주제·기간을 `INFRA_AI_COOLDOWN_MIN`(30분) 안에 다시 요청하면 저장된 결과를 돌려주고, 동시에 하나만 실행합니다(나머지는 409). 외부에 열린 서버라면 `INFRA_AI_TOKEN`을 넣으세요. 화면에 토큰 입력 칸이 생기고, `X-KCN-Token` 헤더가 맞아야 실행됩니다.

```bash
curl -s -X POST localhost:8080/api/infra/ai -H 'Content-Type: application/json' \
  -d '{"topics":["kernel","network"],"days":7}' | jq '{headline, actions}'
curl -s "localhost:8080/api/infra/ai" | jq '.history[] | {id, at, headline}'
```

## KNVD RSS (보안공지·공개 취약점)

worker가 `RSS_INTERVAL_MIN`(기본 30분)마다 아래 피드를 읽습니다.

- 보안공지: https://knvd.krcert.or.kr/rss/security/notice
- 공개 취약점: https://knvd.krcert.or.kr/rss/security/info

피드에는 최신 10건 정도만 나오기 때문에, 읽은 글은 모두 `rss_items` 테이블에 쌓고 지우지 않습니다. 화면의 **KNVD** 탭은 최근 180일을 바로 보여 주고, 더 오래된 글은 "이전 기록 더 불러오기"로 DB에서 가져옵니다(`/api/rss`).

- 다른 사이트의 RSS/Atom도 `RSS_FEEDS`에 `이름|표시 이름|URL`을 `;`로 이어 붙이면 같이 쌓입니다.
- 글이 영어면(본문 대부분이 영문) 제목과 본문 앞부분을 번역 대기열에 넣고, 번역이 끝나면 화면에 한국어로 보여 줍니다("기계 번역" 표시, 원문은 마우스를 올리거나 본문에서 확인). KEV·CVE 등 다른 출처의 영어 설명도 원래대로 번역됩니다.
- KNVD 글의 CVE가 KEV에 있으면 "실제 악용" 배지가 붙고, "오늘" 화면의 주간 타임라인과 AI 요약 입력에도 들어갑니다.

```bash
docker compose exec worker python -m radar rss      # 지금 바로 한 번 읽기
curl -s "http://localhost:8080/api/rss?feed=knvd-vuln&q=지니언스" | jq '.items[].title'
```

## 해외 소식 (정부·CERT, 제조사 PSIRT, 익스플로잇, 보안 뉴스)

worker가 아래 피드를 `INTEL_INTERVAL_MIN`(기본 60분)마다 읽어 KNVD와 같은 `rss_items` 테이블에 쌓습니다(지우지 않음). 화면의 **해외 소식** 탭에서 종류·피드별로 보고, "CVE 있는 글만"으로 좁힐 수 있습니다.

| 종류 | 피드 |
|---|---|
| 정부·CERT (`gov`) | CISA 사이버보안 권고, CISA ICS 권고, CERT-EU, JVN(일본, 영문) |
| 제조사 PSIRT (`vendor`) | Microsoft MSRC, Cisco, Fortinet, Palo Alto Networks |
| 익스플로잇·연구 (`exploit`) | Zero Day Initiative, Exploit-DB, watchTowr Labs |
| 보안 뉴스 (`news`) | The Hacker News, BleepingComputer, SecurityWeek, SANS ISC |

- 목록을 바꾸려면 `.env`의 `INTEL_FEEDS`에 `이름|표시 이름|URL|종류`를 `;`로 이어 씁니다. 비우면 위 기본 목록, `INTEL_ENABLED=false`면 끕니다. RSS 2.0·Atom·RSS 1.0(RDF) 모두 읽습니다.
- MSRC처럼 수천 건을 한 번에 내놓는 피드는 최근 `INTEL_MAX_AGE_DAYS`(60일) 안의 최신 `INTEL_MAX_PER_FETCH`(60건)만 저장하고, 기사 본문은 `INTEL_BODY_MAX`(3000자)까지만 보관합니다. 화면에는 최근 `INTEL_SNAPSHOT_DAYS`(30일)가 바로 보이고 그 전은 DB에서 불러옵니다.
- 영어 글은 제목·본문 앞부분을 번역 대기열에 넣습니다. KEV·최신 Critical 번역이 먼저 되도록 우선순위를 한 단계 낮췄습니다.
- 본문에 "CVSS score 9.8"처럼 점수가 적혀 있으면(ZDI, Fortinet 등) 점수 칸에 보여 줍니다.

```bash
docker compose exec worker python -m radar rss        # KNVD + 해외 피드를 지금 바로 한 번 읽기(간격 무시)
curl -s "http://localhost:8080/api/rss?group=intel&q=CVE-2026-123007" | jq '.items[] | {feed, title}'
```

## 오늘의 AI 요약 (ChatGPT)

`.env`에 `OPENAI_API_KEY`를 넣으면 매일 **오전 7시, 낮 12시, 저녁 7시**(`SUMMARY_CRON`)에 요약을 쓰고, "오늘" 화면에 최신 요약 카드가 생깁니다. 요약 시각에 데이터가 `SUMMARY_FRESH_HOURS`(기본 3시간)보다 오래됐으면 먼저 증분 수집을 돌립니다.

- 쓴 요약은 모두 `summary_history` 테이블에 남고, 화면의 **AI 요약 기록** 탭에서 날짜·시각별로 볼 수 있습니다(`/api/summaries`).

- OpenAI Chat Completions API(`https://api.openai.com/v1/chat/completions`)를 쓰고, 기본 모델은 `gpt-5-mini`(`OPENAI_MODEL`)입니다. 응답은 `response_format: json_object`로 받습니다.
- 추론 모델은 `OPENAI_REASONING_EFFORT`(`minimal`/`low`/`medium`/`high`, 기본 `low`)로 추론 양을 조절합니다. 추론 토큰도 `SUMMARY_MAX_TOKENS`(기본 8000, `max_completion_tokens`)에 포함됩니다. `gpt-4o`·`gpt-4.1`처럼 추론하지 않는 모델이면 `OPENAI_REASONING_EFFORT=`(비움)로 두세요.
- OpenAI 호환 엔드포인트(Azure 프록시, vLLM 등)도 `OPENAI_BASE_URL`만 바꾸면 됩니다.

### 지금 바로 요약 쓰기 (`POST /api/summarize`)

예약 시각을 기다리지 않고 요청으로 요약을 쓰게 할 수 있습니다. 서버 `.env`에는 **Ed25519 개인키**를 두고, 요청에는 그 **공개키**를 보냅니다. 서버가 개인키에서 공개키를 계산해 보낸 값과 같을 때만 ChatGPT를 부릅니다.

**1) 키 쌍 만들기 — 내 PC에서** (서버·컨테이너 안에서 실행할 필요 없음, OpenSSL만 있으면 됨)

```bash
sh scripts/summary-keygen.sh
# SUMMARY_PRIVATE_KEY=Wm3k...=   ← PaaS 환경변수에 넣을 값 (한 줄짜리 base64)
# public_key=gwQ2...=            ← 호출하는 쪽에 보관
```

OpenSSL로 직접 만들어도 같습니다(Windows는 Git Bash에서):

```bash
openssl genpkey -algorithm ed25519 -out summary.pem
openssl pkey -in summary.pem -outform DER | tail -c 32 | base64          # SUMMARY_PRIVATE_KEY
openssl pkey -in summary.pem -pubout -outform DER | tail -c 32 | base64  # public_key
rm summary.pem
```

`SUMMARY_PRIVATE_KEY`에는 PEM(`-----BEGIN PRIVATE KEY-----...`)을 그대로 넣어도 되고, 환경변수 칸이 한 줄만 받으면 줄바꿈을 `\n`으로 바꿔 넣어도 됩니다. 컨테이너에 접속할 수 있으면 `python -m radar keygen`으로 만들어도 됩니다.

**2) 서버 환경변수**에 `SUMMARY_PRIVATE_KEY`와 `OPENAI_API_KEY`를 넣고 재배포합니다. 공개키는 서버에 넣지 않습니다(개인키에서 계산함).

**3) 호출** (base64 공개키 또는 PEM 공개키 모두 됨; 헤더 `X-Public-Key`로 보내도 됨)

```bash
curl -s -X POST https://<서비스 주소>/api/summarize \
  -H 'Content-Type: application/json' \
  -d '{"public_key":"<공개키>"}'
```

| 응답 | 뜻 |
|---|---|
| `200` `{"ok":true,"points":4,"headline":"..."}` | 요약 저장 완료 (화면·기록에 바로 반영) |
| `401` | 공개키 불일치 |
| `409` | 이미 요약을 쓰는 중 |
| `502` `{"failed":"..."}` | OpenAI 호출 실패 (이전 요약은 그대로 남음) |
| `503` | `SUMMARY_PRIVATE_KEY` 또는 `OPENAI_API_KEY` 미설정 |

- 요약은 요청을 받은 web 컨테이너가 바로 쓰고(수십 초~1분 걸릴 수 있음), 그 시점에 DB에 있는 데이터를 씁니다. 수집을 먼저 돌리지는 않습니다.
- 공개키는 이 엔드포인트의 **호출 권한** 역할을 합니다. 아는 사람은 누구나 요약(=OpenAI 과금)을 일으킬 수 있으니 공개 저장소·프런트엔드 코드에 넣지 마세요. 새 키 쌍을 만들어 `.env`만 바꾸면 이전 공개키는 바로 무효가 됩니다.
- 모델에는 최근 2일치 수집 결과만 보냅니다: 새 KEV, 악용 새로 확인, 원격·무인증 + PoC Critical, 주요 벤더 업데이트, KISA·KNVD, 그리고 **해외 소식**.
  - 해외 글은 KEV CVE 포함·"실제 악용/제로데이" 언급·익스플로잇 공개·CVSS·여러 출처 언급으로 점수를 매겨 상위 `INTEL_DIGEST_MAX`(30건)만 넣습니다. 한 피드가 자리를 다 차지하지 않도록 피드당 6건까지입니다. MSRC "정보성 변경" 같은 잡음과 취약점과 무관한 뉴스는 뺍니다.
  - **여러 출처가 함께 다룬 CVE**(예: Cisco·Palo Alto·CERT-EU가 같은 nginx CVE를 다룸)를 따로 묶어 알려 줍니다.
  - 입력에 나온 CVE의 **EPSS**(30일 내 악용 확률, FIRST)를 조회해 높은 순으로 넣습니다. 조회가 실패하면 EPSS 없이 진행합니다.
  - 모델은 같은 이슈를 하나로 묶고, 각 항목에 근거 출처(`sources`)를 붙입니다. 화면의 요약 카드에 출처가 배지로 보입니다. 뉴스·블로그에만 나온 "악용" 주장은 KEV·정부·제조사 확인 전까지 "지금"이 아니라 "이번 주"로 둡니다.
- 모델이 입력에 없던 CVE 번호나 출처 이름을 쓰면 화면에 나오기 전에 지웁니다.
- 실패하면 이전 요약이 그대로 남고, 카드에 작성 날짜가 함께 보입니다. 실패 사유는 `radar status` 또는 `/api/status`에서 확인합니다.
- 키가 없으면 요약 카드만 안 보이고 나머지 기능은 그대로입니다.

```bash
# 모델에 보낼 입력만 미리 보기
docker compose exec worker python -m radar summarize --dry-run
# 지금 바로 다시 생성
docker compose exec worker python -m radar summarize --force
```

## 운영 명령

```bash
# 지금 바로 수집 (증분)
docker compose exec worker python -m radar collect
# 전체 재구축
docker compose exec worker python -m radar collect --full
# 번역 대기열 한 번에 다 처리 / 실패 건 재시도
docker compose exec worker python -m radar translate --all
docker compose exec worker python -m radar translate --retry-failed --all
# 최근 실행 기록과 번역 현황
docker compose exec worker python -m radar status
curl -s http://localhost:8080/api/status | jq

# 기계 번역이 어색한 항목을 직접 고치기 (이후 수집·번역이 덮어쓰지 않음)
docker compose exec worker python -m radar ko-set CVE-2026-12345 "로그인 없이 원격 코드 실행이 가능한 취약점"
# 다시 기계 번역에 맡기기
docker compose exec worker python -m radar ko-reset CVE-2026-12345
# seed의 사람이 쓴 요약을 모두 기계 번역으로 교체
docker compose exec worker python -m radar ko-reset --seed
```

같은 수집이 겹치지 않도록 PostgreSQL advisory lock을 씁니다. 수동 `collect`가 예약 수집과 겹치면 뒤에 온 쪽이 "이미 실행 중"으로 끝납니다.

## 설정 (.env)

| 변수 | 기본값 | 설명 |
|---|---|---|
| `COLLECT_CRON` | `40 8 * * *` | 수집 일정, `TZ` 기준. 증분이라 가벼우니 `40 */6 * * *`(6시간마다)도 괜찮습니다 |
| `COLLECT_ON_START` | `false` | worker 재시작 때마다 바로 한 번 수집 |
| `WEB_BIND` / `WEB_PORT` | `0.0.0.0` / `8080` | 리버스 프록시 뒤라면 `127.0.0.1` |
| `KISA_ENABLED` / `KISA_PAGES` | `true` / `3` | 보호나라 목록 몇 페이지(페이지당 10건)를 읽을지 |
| `TRANSLATE_ENGINE` | `openai` | `openai`(GPT) 또는 `libretranslate` |
| `TRANSLATE_OPENAI_API_KEY` | 빈 값 | 번역 전용 OpenAI 키 (요약 키와 별개). 비우면 번역 안 함 |
| `TRANSLATE_OPENAI_BASE_URL` | `OPENAI_BASE_URL` | 다른 OpenAI 호환 주소를 쓸 때 |
| `TRANSLATE_MODEL` / `TRANSLATE_REASONING_EFFORT` | `gpt-6.1-terra` / 빈 값 | 번역 모델과 추론 양(비우면 보내지 않음) |
| `TRANSLATE_BATCH` / `TRANSLATE_CONCURRENCY` | `30` / `2` | 한 요청에 묶는 문장 수 / 동시 요청 수 |
| `TRANSLATE_MAX_TOKENS` | `16000` | 요청당 최대 출력 토큰(추론 포함). 응답이 잘리면 묶음은 반으로 나눠 다시 보냄 |
| `LT_IMAGE` / `LT_THREADS` | `libretranslate/libretranslate:latest` / `4` | LibreTranslate를 쓸 때만 |
| `LT_BATCH` / `LT_CONCURRENCY` / `LT_API_KEY` | `8` / `2` / 빈 값 | LibreTranslate를 쓸 때만 |
| `TRANSLATE_ARCHIVE` | `true` | 15~90일 지난 Critical까지 번역 (끄면 대기열이 약 절반) |
| `TRANSLATE_PACKAGES` | `true` | GitHub 패키지 권고 요약 번역 |
| `RSS_FEEDS` | KNVD 보안공지·공개 취약점 | `이름\|표시 이름\|URL` 을 `;`로 구분 |
| `RSS_INTERVAL_MIN` | `30` | RSS 읽는 간격(분) |
| `INTEL_FEEDS` | 해외 15곳 | `이름\|표시 이름\|URL\|종류` 를 `;`로 구분. 비우면 기본 목록 |
| `INTEL_ENABLED` / `INTEL_INTERVAL_MIN` | `true` / `60` | 해외 소식 수집 켜기 / 간격(분) |
| `INTEL_DIGEST_MAX` | `30` | AI 요약에 넣는 해외 글 수 |
| `EPSS_URL` | FIRST API | 비우면 EPSS 조회 끔 |
| `SUMMARY_CRON` | `0 7,12,19 * * *` | AI 요약 시각, `TZ` 기준 |
| `OPENAI_MODEL` / `OPENAI_REASONING_EFFORT` | `gpt-5-mini` / `low` | 요약 모델과 추론 양 |
| `SUMMARY_PRIVATE_KEY` | 빈 값 | `POST /api/summarize` 인증용 Ed25519 개인키 |

## 리버스 프록시 예시 (Caddy)

```caddyfile
radar.example.com {
    encode zstd gzip
    reverse_proxy 127.0.0.1:8080
}
```

`/data/*.json`은 이미 gzip으로 내려가므로 프록시에서 다시 압축하지 않아도 됩니다.

## DB 테이블

| 테이블 | 내용 |
|---|---|
| `snapshots` | 브라우저가 읽는 JSON (meta, kev, critical, archive, updates, packages, kisa, changes, insights, ko) |
| `cve_store` | 90일 보관 CVE (9.0 이상, 주요 벤더는 7.0 이상) |
| `kev_cache` | KEV CVE 보강 정보 캐시 |
| `kisa_notices` | KISA 공지 90일 |
| `change_days` | 실행 간 변화(PoC 공개, 실제 악용 전환 등) 14일 |
| `translations` | 한국어 문장. `engine` = openai / libretranslate / manual / seed, `status` = pending / done / failed |
| `runs` | 수집 실행 기록 (최근 500건) |
| `kv_state` | RSS 피드별 마지막 수집 상태 |
| `rss_items` | KNVD·해외 소식 RSS 글 전체 (지우지 않음) |
| `summary_history` | ChatGPT 요약 전체 (지우지 않음) |
| `infra_ai_history` | 인프라 AI 심층 분석 결과 전체 (지우지 않음) |
| `cve_history` / `kisa_history` | 지금까지 수집한 CVE·KISA 공지 전체 (`cve_store`·`kisa_notices`는 90일만 유지) |

백업은 `docker compose exec db pg_dump -U radar radar > radar.sql` 하나면 됩니다. 사라져도 전체 재구축으로 다시 만들 수 있고, 잃는 건 `ko-set`으로 직접 고친 문장뿐입니다.

## 나가는 네트워크

worker가 접속하는 곳: `raw.githubusercontent.com`, `github.com`(cvelistV5 릴리스 zip, advisory-database·malicious-packages git), `www.boho.or.kr`, `knvd.krcert.or.kr`(RSS), OpenAI API(`api.openai.com`: 번역·요약, web 컨테이너도 `POST /api/summarize` 때 접속).
해외 소식 RSS: `www.cisa.gov`, `cert.europa.eu`, `jvn.jp`, `api.msrc.microsoft.com`, `sec.cloudapps.cisco.com`, `filestore.fortinet.com`, `security.paloaltonetworks.com`, `www.zerodayinitiative.com`, `www.exploit-db.com`, `labs.watchtowr.com`, `feeds.feedburner.com`, `www.bleepingcomputer.com`, `www.securityweek.com`, `isc.sans.edu`. EPSS: `api.first.org`(AI 요약 때, worker·web). 인프라 AI 분석: `services.nvd.nist.gov`(web, 요청 때만).
LibreTranslate를 켜면 첫 기동 때 모델 저장소(argos-net.com 등)에서 모델을 받습니다.
브라우저는 Google Fonts를 불러옵니다(막혀 있으면 시스템 글꼴로 표시).

## 참고

- 한국어 문장은 기계 번역이라 어색할 수 있습니다. 판단은 원문과 벤더 공지로 하세요.
- "확인함" 표시는 각 브라우저의 localStorage에 저장됩니다(서버에 올라가지 않음). 이전 화면에서 체크한 것은 그대로 옮겨집니다.
- 원본 페이지 하단의 제작자 표기(GitHub · cpprhtn)는 그대로 두었습니다. 공개 서비스로 올린다면 원작자에게 한 번 알리는 것을 권합니다.
