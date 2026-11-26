# OSINT Lab: 피싱 URL 조사 실습 환경

이 프로젝트는 가천대학교 스마트보안학과 사이버테러대응기술 과목의 OSINT 실습을 위해 만들어졌습니다.
가상 머신 한 대 안에 작은 인터넷을 만들어, 신고된 피싱 URL 하나에서 출발해 공격자의 인프라 전체를 조사하는 OSINT 실습 환경입니다.

- **실제 도구를 그대로 사용:** `dig`, `whois`, `curl`, `openssl`을 그대로 쓰고, Python 조회 코드도 실제 서비스와 같은 API를 호출합니다.
- **모의 OSINT 서비스:** RDAP, crt.sh, Shodan, urlscan, Wayback Machine, passive DNS, URLhaus, MalwareBazaar와 같은 서비스를 같은 경로와 JSON 형식으로 흉내 냅니다.
- **모의 피싱 사이트:** 계정과 OTP를 차례로 빼돌리는 2단계 피싱 킷, 입력값 수집 서버, 정상 포털이 실제 웹 서버(nginx와 PHP)로 동작합니다.
- **브라우저 에이전트:** LLM이 피싱 페이지와 상호작용하며 증거를 모읍니다. 입력값은 코드가 만든 가짜 값으로만 제한됩니다.
- **자동화와 공유:** 모듈-이벤트 구조의 조사 파이프라인, 프록시 로그 처리, 차단 목록·요약 보고서·MISP 이벤트를 생성합니다.
- **안전:** 도메인은 예약 TLD `.example`(RFC 2606), IP는 문서용 대역(RFC 5737)만 쓰므로 실제 인터넷의 어떤 호스트와도 겹치지 않습니다.

## 구성

```
┌─────────────────────────── Ubuntu VM ───────────────────────────┐
│                                                                 │
│  분석 도구            lab0 (가상 인터페이스)                         │
│  dig, whois, curl  ─>  분할 DNS: *.example 만  ─>  실습 DNS·WHOIS    │
│  Python, 브라우저,                                  모의 피싱 서버    │
│  에이전트                                           모의 OSINT 서비스 │
│                                                                 │
└──────────────── 외부 인터넷은 LLM API 호출에만 사용 ────────────────────┘
```

| 실제 서비스 | 모의 서비스 |
|---|---|
| WHOIS / RDAP | `whois.example`, `rdap.example` |
| CIRCL Passive DNS | `pdns.circl.example` |
| crt.sh | `crt.example` |
| Team Cymru, ipinfo | `whois.cymru.example`, `ipinfo.example` |
| Shodan | `api.shodan.example`, `shodan.example` |
| urlscan.io, Wayback Machine | `urlscan.example`, `web.archive.example` |
| URLhaus, MalwareBazaar | `urlhaus-api.abuse.example`, `mb-api.abuse.example` |

모든 데이터는 `world/world.py`의 시나리오 하나에서 생성됩니다.

## 요구 사항

- Ubuntu 26.04 LTS Desktop (24.04에서도 동작)
- RAM 4GB 이상, CPU 2개, 디스크 25GB
- 설치 중 인터넷 연결 (약 500MB 내려받기)
- (선택) OpenAI, Anthropic, Gemini 중 하나의 API 키: 에이전트용

## 설치

일반 사용자 계정으로 로그인한 뒤 실행합니다. root 계정으로는 실행하지 않습니다.

```bash
git clone https://github.com/shjeon90/osing-lab.git osint-lab
cd osint-lab
sudo ./setup/setup.sh
```

마지막 줄에 `16/16 checks passed`가 나오면 완료입니다. 새 터미널을 열면 `~/lab` 폴더와 Python 환경이 자동으로 준비됩니다.

```bash
python labcheck.py
```

## 실습 구성

| 스크립트 | 내용 |
|---|---|
| `lab01_intake.py` | 신고 메일에서 URL 추출과 defang, 조사 질문(PIR/IR) 작성 |
| `lab02_registration.py` | WHOIS와 RDAP으로 등록일, 등록 대행업체, 네임서버 확인 |
| `lab03_dns.py` | 레코드 유형별 DNS 조회, 역방향 DNS, passive DNS 이력 |
| `lab04_ct.py` | 인증서 SAN 읽기, CT 로그 검색과 결과 판단 |
| `lab05_ip.py` | IP → 네트워크 → ASN → 운영 기관 → 호스팅 유형 |
| `lab06_scan.py` | 스캔 데이터의 호스트 기록, favicon 해시와 JARM으로 같은 구성의 서버 찾기 |
| `lab07_web.py` | 리다이렉트 경로, 페이지 소스의 흔적, 공개 스캔 기록, 웹 아카이브 |
| `agent.py` | 피싱 흐름을 끝까지 따라가며 증거를 모으는 브라우저 에이전트 |
| `lab09_mail.py` | 메일 전달 경로, SPF/DKIM/DMARC 검증, 발신 도메인 나이, 평판 조회 |
| `lab10_pivot.py` | 공유 값으로 pivot, fan-out과 관측 시기로 연결 거르기, 캠페인 그래프 |
| `lab11_pipeline.py` | 신고 메일 하나에서 시작하는 모듈-이벤트 자동화 파이프라인 |
| `lab11_report.py` | 프록시 로그로 방문 단말 찾기, 차단 목록·요약 보고서·MISP 이벤트 생성 |

공통 조회 함수는 `osint.py`에 있습니다. `osint.SVC`의 주소를 바꾸면 같은 코드로 실제 서비스를 조회할 수 있습니다.

### 에이전트 실행

```bash
export LLM_PROVIDER=openai OPENAI_API_KEY=...       # anthropic / gemini 도 가능
python llm_check.py
python agent.py "https://login-univ-portal.example/auth?id=kim" --policy llm
```

API 키가 없거나 호출이 실패하면 규칙 기반 정책으로 자동 전환되며, 처음부터 `--policy rule`로 실행할 수도 있습니다. 브라우저는 `.example` 이름만 해석하므로 실제 사이트에는 접속할 수 없습니다.

## 시나리오

대학 포털 사용자에게 "비밀번호 만료" 피싱 메일이 도착하고, 한 사용자가 이를 신고합니다. 조사를 진행하면 다음을 차례로 밝혀냅니다.

- 신고 이틀 전에 등록된 피싱 도메인과, 같은 인증서·같은 서버를 쓰는 형제 도메인
- 아직 신고되지 않은 같은 구성의 서버
- 계정과 OTP가 전송되는 입력값 수집 서버
- 피싱 사이트에 접속하거나 계정을 입력한 내부 단말

IP 재할당이나 공유 네임서버처럼 잘못된 연결로 이어지는 기록도 함께 들어 있습니다.

## 디렉터리 구조

```
world/world.py        시나리오 데이터
build/build.py        인증서, DNS 존, RDAP, CT, 스캔 데이터, 메일, 로그 생성
services/labnet.py    실습 DNS, WHOIS, 모의 OSINT 서비스
sites/                모의 피싱 킷, 입력값 수집 서버, 정상 포털
setup/                설치 스크립트, nginx 설정 생성기, 가상 네트워크, 실습 브라우저
student/              실습 폴더 (~/lab 로 복사됨)
```

## 문제 해결

| 증상 | 조치 |
|---|---|
| `labcheck.py`에 FAIL | `sudo systemctl restart osint-lab-net osint-labnet nginx` |
| 모듈이 없다는 오류 | 새 터미널을 열거나 `source ~/.bashrc` |
| `dig`만 응답 없음 | `dig @192.0.2.53 ...`로 실습 DNS에 직접 질의 |
| 실습 폴더를 되돌리고 싶음 | `lab-reset` |

## 주의

이 저장소의 도메인, IP, 인증서, 메일, 로그는 모두 가상 데이터입니다. 모의 피싱 킷은 `.example` 도메인 안에서만 동작하며, 실제 계정 정보를 입력하거나 저장하지 않습니다.
