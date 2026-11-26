# OSINT 실습 키트 (사이버테러대응기술 11주차)

강의자료 `11_osint_lab.pptx` 의 실습 1~11 을 그대로 실행하는 VirtualBox VM 구성 키트입니다.

## 1. 설계 원칙

| 원칙 | 구현 |
|---|---|
| 강의자료와 같은 값 | 강의 예시의 도메인, IP, 인증서, 메일 헤더, 프록시 로그를 `world/world.py` 한 파일에 정의하고, 모든 데이터와 서버를 여기서 생성 |
| 접속 실패 없음 | 피싱 사이트와 OSINT 서비스를 VM 안에 모두 둠. 실습 중 인터넷은 실습 8 의 LLM 호출에만 사용 |
| 실제 인터넷과 겹치지 않음 | 도메인은 예약 TLD `.example`(RFC 2606), IP 는 문서용 대역(RFC 5737), AS 번호는 문서용 번호(RFC 5398) |
| 실제 도구와 같은 사용법 | `dig`, `whois`, `curl`, `openssl` 을 그대로 쓰고, 미러는 실제 서비스와 같은 경로와 JSON 필드를 사용 (crt.sh → crt.example) |
| 검증한 환경 | Ubuntu 26.04 의 Python 3.14, PHP 8.5, Playwright 1.63 (26.04 는 Playwright 1.61 부터 지원) |
| 실패해도 멈추지 않음 | LLM 키 오류 시 규칙 기반 정책으로 자동 전환, `lab-reset` 으로 실습 폴더 복구, 브라우저는 Playwright 가 버전을 고정해 설치 |

## 2. VM 만들기 (학생 각자, 수업 전)

설치 과정에서 패키지와 브라우저를 내려받으므로(약 500MB, 10~20분) **수업 전에** 끝내도록 안내합니다.

1. VirtualBox 에 Ubuntu 26.04 LTS Desktop 설치 (RAM 4GB 이상, CPU 2개, 디스크 25GB, 네트워크 NAT)
   - 계정 이름은 자유. 설치 때 만든 계정 하나로 실습하며, root 로 실습하지 않음
2. 키트 압축 파일을 VM 에 내려받아 풀고 실행
   ```bash
   unzip osint-lab-kit.zip && cd osint-lab
   sudo ./setup/setup.sh
   ```
3. 마지막 줄이 `16/16 checks passed` 이면 완료. VM 을 끄고 VirtualBox 스냅샷 `clean` 을 만듦
4. 새 터미널을 열면 자동으로 `~/lab` 폴더와 Python 환경이 준비됨

수업 시작 때 `python labcheck.py` 결과를 한 번 더 확인합니다. 설치가 끝나지 않은 학생은 옆 학생 화면으로 함께 진행하고, 수업 뒤 설치를 마칩니다.

참고: 학생마다 인증서 키와 DKIM 키는 다르게 생성되지만, 슬라이드에 나오는 값(도메인, IP, 날짜, 인증서 일련번호, 해시, 개수)은 모두 같습니다. JARM 값만 학생 VM 의 OpenSSL 에서 측정한 값이 쓰입니다.

## 3. 수업 흐름 (4시간)

| 실습 | 슬라이드 위치 | 시간 | 학생이 실행하는 것 |
|---|---|---|---|
| 환경, 1 | Legal and Ethical Boundaries 뒤 | 15분 | `python labcheck.py`, `python lab01_intake.py` |
| 2 | Registration Data for OSINT 뒤 | 20분 | `whois`, `curl rdap.example`, `lab02_registration.py` |
| 3 | Passive DNS 뒤 | 15분 | `dig`, `curl pdns.circl.example`, `lab03_dns.py` |
| 4 | CT for OSINT: Uses and Limits 뒤 | 20분 | `openssl s_client`, `curl crt.example`, `lab04_ct.py` |
| 5 | IP Geolocation 뒤 | 15분 | `curl rdap.example/ip`, `whois -h whois.cymru.example`, `lab05_ip.py` |
| 6 | Scan Data: Uses and Limits 뒤 | 25분 | `curl api.shodan.example`, `lab06_scan.py` |
| 7 | Web Archives 뒤 | 20분 | `curl -sI`, `curl urlscan.example`, `lab07_web.py` |
| 8 | 실습 7 바로 뒤 | 35분 | `llm_check.py`, `agent.py` |
| 9 | Hash and Reputation Services 뒤 | 25분 | `lab09_mail.py` |
| 10 | Example: A Campaign Graph 뒤 | 20분 | `lab10_pivot.py` |
| 11 | MISP 뒤 | 30분 | `lab11_pipeline.py`, `lab11_report.py` |

각 실습 슬라이드의 노트에 진행 방법과 해석 포인트를 적어 두었습니다.

## 4. 실습 폴더 (`~/lab`) 구성

### 처음부터 있는 파일

| 이름 | 종류 | 의미 | 쓰는 실습 |
|---|---|---|---|
| `labcheck.py` | 스크립트 | 실습 서비스 16가지가 모두 응답하는지 점검 | 실습 1, 수업 시작 때 |
| `lab01_intake.py` | 스크립트 | 신고 메일에서 URL 을 꺼내 defang 하고, 조사 질문(PIR/IR)을 `case/requirements.md` 로 저장 | 실습 1 |
| `lab02_registration.py` | 스크립트 | RDAP 으로 신고 도메인과 정상 포털의 등록일, 등록 대행업체, 네임서버 비교 | 실습 2 |
| `lab03_dns.py` | 스크립트 | 레코드 유형별 DNS 조회, 역방향 DNS, passive DNS 의 IP 이력 | 실습 3 |
| `lab04_ct.py` | 스크립트 | 서버 인증서의 SAN 읽기, CT 로그 검색 결과를 하나씩 판단 | 실습 4 |
| `lab05_ip.py` | 스크립트 | IP → 네트워크 → ASN → 운영 기관 → 호스팅 유형 판단 (공격자 IP 와 정상 포털 IP 비교) | 실습 5 |
| `lab06_scan.py` | 스크립트 | 스캔 데이터의 호스트 기록, favicon 해시와 JARM 계산, 결합 검색 | 실습 6 |
| `lab07_web.py` | 스크립트 | 리다이렉트 경로, 페이지 소스의 흔적(form 전송 대상, 추적 ID), urlscan 기록, 웹 아카이브 | 실습 7 |
| `agent.py` | 스크립트 | 피싱 페이지에 가짜 값을 입력하며 흐름을 끝까지 따라가 증거를 모으는 브라우저 에이전트 | 실습 8 |
| `llm_check.py` | 스크립트 | 실습 8 전에 LLM API 키가 동작하는지 한 번만 확인 | 실습 8 |
| `lab09_mail.py` | 스크립트 | 메일 전달 경로, SPF/DKIM/DMARC 와 DKIM 직접 검증, 발신 도메인 나이, 해시·URL 평판 | 실습 9 |
| `lab10_pivot.py` | 스크립트 | 공유 값(IP, 인증서, 네임서버, favicon+JARM)으로 pivot 하고 fan-out 과 관측 시기로 거른 뒤 그래프 생성 | 실습 10 |
| `lab11_pipeline.py` | 스크립트 | 신고 메일 하나에서 시작해 모든 조회를 모듈-이벤트 구조로 자동 실행 | 실습 11 |
| `lab11_report.py` | 스크립트 | 프록시 로그로 방문 단말 찾기, 차단 목록·요약 보고서·MISP 이벤트 생성 | 실습 11 |
| `osint.py` | 라이브러리 | 위 스크립트들이 공통으로 쓰는 조회 함수 모음 (출처 하나당 함수 하나) | 전체 |
| `case/` | 폴더 | 사건 자료와 실습 결과가 모이는 곳 | 전체 |
| `case/report.eml` | 사건 자료 | 사용자가 신고한 피싱 메일 원본 (헤더, 본문, 첨부 파일 포함) | 실습 1, 9, 11 |
| `case/proxy_access.log` | 사건 자료 | 우리 기관 웹 프록시 로그 (약 2,400줄) | 실습 11 |
| `__pycache__/` | 자동 생성 | Python 이 만든 컴파일 캐시. 실습과 무관하며 지워도 됨 | - |

실습 8 은 별도의 `lab08_*.py` 없이 `agent.py` 와 `llm_check.py` 로 진행합니다.

### 실습하면서 생기는 파일

| 이름 | 만드는 스크립트 | 내용 |
|---|---|---|
| `case/requirements.md` | `lab01_intake.py` | 조사 질문 PIR-1, IR-1~3 |
| `case/pivot_graph.png` | `lab10_pivot.py` | 캠페인 그래프 그림 |
| `case/events.json` | `lab11_pipeline.py` | 파이프라인이 만든 이벤트 전체 |
| `case/out/visits.json` | `lab11_report.py` | 피싱 도메인에 접속한 내부 단말 기록 |
| `case/out/blocklist.txt` | `lab11_report.py` | 보안관제(SOC)에 넘길 차단 도메인과 IP |
| `case/out/brief.md` | `lab11_report.py` | 경영진에게 보낼 한 페이지 판단 요약 |
| `case/out/misp_event.json` | `lab11_report.py` | 다른 기관과 공유할 MISP 이벤트 (TLP:AMBER) |
| `evidence/<시각>/` | `agent.py` | 단계별 스크린샷(`stepNN.png`), 페이지 소스(`stepNN.html`), 요약(`summary.json`), 해시 목록(`SHA256SUMS`) |

폴더를 처음 상태로 되돌리려면 `lab-reset` 을 실행합니다 (기존 폴더는 `~/lab.bak-*` 로 보관).

## 5. 학생 사전 공지

- 2절의 VM 구성을 수업 전에 완료
- LLM API 키 발급 (OpenAI, Anthropic, Gemini 중 하나). 실습 8 에서 다음처럼 설정
  ```bash
  export LLM_PROVIDER=openai OPENAI_API_KEY=...      # anthropic: ANTHROPIC_API_KEY, gemini: GEMINI_API_KEY
  export LLM_MODEL=...                                 # 선택. 기본값이 바뀌었으면 지정
  ```
  키가 없어도 `--policy rule` 로 같은 증거를 얻습니다.

## 6. 문제 해결

| 증상 | 조치 |
|---|---|
| `labcheck.py` 에 FAIL | `sudo systemctl restart osint-lab-net osint-labnet nginx` 후 다시 실행 |
| `dig` 만 응답 없음 | `dig @192.0.2.53 ...` 로 실습 DNS 에 직접 질의 (결과 동일) |
| Python 스크립트의 DNS 오류 | `export LAB_DNS=192.0.2.53` 후 다시 실행 |
| 실습 폴더를 망가뜨림 | `lab-reset` (기존 폴더는 `~/lab.bak-*` 로 보관) |
| LLM 호출 실패 | 자동으로 규칙 기반으로 전환됨. 처음부터 `--policy rule` 사용 가능 |
| 학생 PC 가 프록시를 씀 | `.bashrc` 에 `no_proxy=.example` 이 설정되어 있음. 에이전트 브라우저는 프록시를 쓰지 않음 |
| VM 자체가 이상함 | 스냅샷 `clean` 으로 복원 |
| `setup.sh` 가 중간에 실패 | 네트워크 확인 뒤 같은 명령을 다시 실행 (처음부터 다시 실행해도 됨) |
| Apple Silicon Mac | Ubuntu 26.04 ARM64 이미지 사용. Python 패키지는 ARM64 용이 모두 있으나 실제 설치는 검증하지 않음 |

## 7. 시나리오 요약 (`world/world.py`)

- 신고 메일: 2026-11-23 09:00 KST, `it-center@univ-notice.example` (2026-11-20 등록), 발송 서버 198.51.100.50, 첨부 `portal_notice.html`
- 신고 도메인: `login-univ-portal.example` (2026-11-21 등록) → 203.0.113.10 (AS64500 EXAMPLE-HOSTING, CA)
- 같은 운영자: 인증서 SAN 의 `univ-portal-verify`, `webmail-univ-login` (203.0.113.24), 같은 IP 의 `mail-univ-auth`, `univ-sso-check`, favicon+JARM 으로 찾는 `univ-library-login` (198.51.100.120)
- 거짓 연결: 같은 IP 의 2025년 기록 `bakery-shop-online`, 네임서버 `ns1.cheap-dns.example` (도메인 1,247개 공유)
- 입력값 수집 서버: `collect-data.example/gate.php` (198.51.100.77, 2026-10-30 부터 평판 기록 있음)
- 내부 방문 단말: 10.20.5.37, 10.20.7.112, 10.20.3.58 (gate.php 로 POST)

시나리오를 바꾸려면 `world.py` 만 고친 뒤 `setup.sh` 를 다시 실행합니다. 슬라이드의 출력 예시도 함께 고쳐야 합니다.

## 8. 실제 서비스로 바꾸기 (교수 시연)

`osint.py` 의 `SVC` 주소만 바꾸면 같은 코드로 실제 서비스를 조회합니다. 예: `o.SVC["crt"] = "https://crt.sh"`.
Shodan 은 실제 API 키가 필요하고, 실제 피싱 사이트 접속은 별도 격리 환경에서 교수 화면으로만 시연합니다.

## 9. 파일 구조

```
world/world.py        시나리오 데이터 (단일 원천)
build/build.py        인증서, DNS 존, RDAP, CT, 스캔, 메일, 로그 생성 (stage1), JARM·스크린샷 (stage2)
services/labnet.py    실습 DNS, WHOIS, OSINT 미러 (한 프로세스)
sites/                모의 피싱 킷(PHP), 입력값 수집 서버, 정상 포털
setup/                VM 구성 스크립트, nginx 설정 생성기, lab0 네트워크, labbrowser, lab-reset
student/              학생 실습 폴더 (~/lab): osint.py, lab01~lab11, agent.py, labcheck.py
```
