# ---------------------------------------------------------------------------
# 사건 기준 시각 (UTC). 신고 메일 수신: 2026-11-23 09:00:11 KST = 00:00:11Z
# ---------------------------------------------------------------------------
REPORT_TIME = "2026-11-23T00:00:11Z"

# ---------------------------------------------------------------------------
# 네트워크 (IP 대역 -> AS)
# ---------------------------------------------------------------------------
NETWORKS = [
    {
        "prefix": "203.0.113.0/24", "asn": 64500, "as_name": "EXAMPLE-HOSTING",
        "org": "Example Hosting", "cc": "CA", "registry": "arin",
        "city": "Toronto", "region": "Ontario", "net_name": "EXAMPLE-HOSTING-NET",
        "allocated": "2019-04-02", "abuse": "abuse@example-hosting.example",
        "kind": "Cloud / VPS",
    },
    {
        "prefix": "198.51.100.0/24", "asn": 64510, "as_name": "EXAMPLE-NET",
        "org": "Example Net B.V.", "cc": "NL", "registry": "ripencc",
        "city": "Amsterdam", "region": "North Holland", "net_name": "EXAMPLE-NET-NL",
        "allocated": "2017-09-14", "abuse": "abuse@example-net.example",
        "kind": "Cloud / VPS",
    },
    {
        "prefix": "192.0.2.0/24", "asn": 64496, "as_name": "UNIV-NET",
        "org": "Example University", "cc": "KR", "registry": "apnic",
        "city": "Seongnam", "region": "Gyeonggi-do", "net_name": "UNIV-NET-KR",
        "allocated": "2009-06-01", "abuse": "csirt@univ.example",
        "kind": "University / enterprise",
    },
]

# ---------------------------------------------------------------------------
# 등록 대행업체
# ---------------------------------------------------------------------------
REGISTRARS = {
    "example-registrar": {"name": "Example Registrar, LLC", "iana_id": "9991",
                          "abuse": "abuse@example-registrar.example",
                          "url": "https://www.example-registrar.example"},
    "another-registrar": {"name": "Another Registrar Inc.", "iana_id": "9992",
                          "abuse": "abuse@another-registrar.example",
                          "url": "https://www.another-registrar.example"},
    "univ-registry": {"name": "Example Registry Services", "iana_id": "9993",
                      "abuse": "abuse@example-registry.example",
                      "url": "https://www.example-registry.example"},
}

CHEAP_NS = ["ns1.cheap-dns.example", "ns2.cheap-dns.example"]
PARK_NS = ["ns1.dns-park.example", "ns2.dns-park.example"]
UNIV_NS = ["ns.univ.example"]

# ---------------------------------------------------------------------------
# 도메인. role: seed(신고된 도메인), sibling(같은 운영자), sender(메일 발송),
#        gate(입력값 수집 서버), legit(우리 기관), extra(favicon으로 새로 찾음)
# ---------------------------------------------------------------------------
DOMAINS = {
    "login-univ-portal.example": {
        "role": "seed", "registrar": "example-registrar",
        "created": "2026-11-21T08:14:02Z", "expires": "2027-11-21T08:14:02Z",
        "ns": CHEAP_NS, "status": ["client transfer prohibited"],
        "a": "203.0.113.10", "mx": None, "txt": [],
        "title": "Univ Portal Login",
    },
    "univ-portal-verify.example": {
        "role": "sibling", "registrar": "example-registrar",
        "created": "2026-11-19T06:02:44Z", "expires": "2027-11-19T06:02:44Z",
        "ns": CHEAP_NS, "status": ["client transfer prohibited"],
        "a": "203.0.113.24", "mx": None, "txt": [],
        "title": "Univ Portal Login",
    },
    "webmail-univ-login.example": {
        "role": "sibling", "registrar": "example-registrar",
        "created": "2026-11-20T11:40:51Z", "expires": "2027-11-20T11:40:51Z",
        "ns": CHEAP_NS, "status": ["client transfer prohibited"],
        "a": "203.0.113.24", "mx": None, "txt": [],
        "title": "Univ Webmail Login",
    },
    "mail-univ-auth.example": {
        "role": "sibling", "registrar": "example-registrar",
        "created": "2026-11-21T09:41:17Z", "expires": "2027-11-21T09:41:17Z",
        "ns": CHEAP_NS, "status": ["client transfer prohibited"],
        "a": "203.0.113.10", "mx": None, "txt": [],
        "title": "Univ Webmail Login",
    },
    "univ-sso-check.example": {
        "role": "sibling", "registrar": "example-registrar",
        "created": "2026-11-22T01:05:33Z", "expires": "2027-11-22T01:05:33Z",
        "ns": CHEAP_NS, "status": ["client transfer prohibited"],
        "a": "203.0.113.10", "mx": None, "txt": [],
        "title": "Univ SSO Check",
    },
    "univ-library-login.example": {
        "role": "extra", "registrar": "example-registrar",
        "created": "2026-11-24T02:47:19Z", "expires": "2027-11-24T02:47:19Z",
        "ns": CHEAP_NS, "status": ["client transfer prohibited"],
        "a": "198.51.100.120", "mx": None, "txt": [],
        "title": "Univ Portal Login",
    },
    "collect-data.example": {
        "role": "gate", "registrar": "another-registrar",
        "created": "2026-10-28T14:22:40Z", "expires": "2027-10-28T14:22:40Z",
        "ns": PARK_NS, "status": ["client transfer prohibited"],
        "a": "198.51.100.77", "mx": None, "txt": [],
        "title": None,
    },
    "univ-notice.example": {
        "role": "sender", "registrar": "example-registrar",
        "created": "2026-11-20T03:12:09Z", "expires": "2027-11-20T03:12:09Z",
        "ns": CHEAP_NS, "status": ["client transfer prohibited"],
        "a": None, "mx": "mail.univ-notice.example",
        "txt": ["v=spf1 ip4:198.51.100.50 -all"],
        "title": None,
    },
    "univ-portal.ac.example": {
        "role": "legit", "registrar": "univ-registry",
        "created": "2015-03-02T00:51:12Z", "expires": "2027-03-02T00:51:12Z",
        "ns": UNIV_NS, "status": ["client delete prohibited", "client transfer prohibited"],
        "a": "192.0.2.80", "mx": "mx.univ.example", "txt": ["v=spf1 mx -all"],
        "title": "Univ Portal Login",
    },
    "univ.example": {
        "role": "legit", "registrar": "univ-registry",
        "created": "2009-05-11T02:00:00Z", "expires": "2027-05-11T02:00:00Z",
        "ns": UNIV_NS, "status": ["client delete prohibited", "client transfer prohibited"],
        "a": "192.0.2.80", "mx": "mx.univ.example", "txt": ["v=spf1 mx -all"],
        "title": None,
    },
}

# 등록 도메인이 아닌 호스트 이름 (A 레코드만)
HOSTS = {
    "mail.univ-notice.example": "198.51.100.50",
    "mx.univ.example": "192.0.2.25",
    "mail-gw.univ.example": "192.0.2.26",
    "ns.univ.example": "192.0.2.54",
    "ns1.cheap-dns.example": "203.0.113.2",
    "ns2.cheap-dns.example": "203.0.113.3",
    "ns1.dns-park.example": "198.51.100.2",
    "ns2.dns-park.example": "198.51.100.3",
}

# 역방향 DNS (PTR) - IP 소유자가 설정한 이름
PTR = {
    "203.0.113.10": "vps-1187.example-hosting.example",
    "203.0.113.24": "vps-1203.example-hosting.example",
    "198.51.100.77": "static-77.example-net.example",
    "198.51.100.120": "static-120.example-net.example",
    "198.51.100.50": "mail.univ-notice.example",
    "192.0.2.80": "portal.univ.example",
    "192.0.2.25": "mx.univ.example",
}

# DKIM / DMARC (발송 도메인)
DKIM_SELECTOR = "sel1"
DKIM_DOMAIN = "univ-notice.example"
DMARC = {"univ-notice.example": "v=DMARC1; p=none",
         "univ.example": "v=DMARC1; p=reject"}

# ---------------------------------------------------------------------------
# 인증서. CT 로그에 그대로 기록된다.
#   A: 신고된 도메인과 형제 도메인을 함께 묶은 인증서 (SAN pivot의 핵심)
# ---------------------------------------------------------------------------
CERTS = {
    "A": {"san": ["login-univ-portal.example", "univ-portal-verify.example",
                  "webmail-univ-login.example"],
          "not_before": "2026-11-21T08:20:31Z", "days": 90, "issuer": "R11",
          "logged": "2026-11-21T08:21:02Z"},
    "C": {"san": ["univ-portal-verify.example"],
          "not_before": "2026-11-19T06:31:07Z", "days": 90, "issuer": "R11",
          "logged": "2026-11-19T06:31:40Z"},
    "D": {"san": ["mail-univ-auth.example"],
          "not_before": "2026-11-21T09:50:12Z", "days": 90, "issuer": "R11",
          "logged": "2026-11-21T09:50:44Z"},
    "E": {"san": ["univ-sso-check.example"],
          "not_before": "2026-11-22T01:12:58Z", "days": 90, "issuer": "R11",
          "logged": "2026-11-22T01:13:30Z"},
    "F": {"san": ["univ-library-login.example"],
          "not_before": "2026-11-24T03:02:05Z", "days": 90, "issuer": "R11",
          "logged": "2026-11-24T03:02:37Z"},
    "G": {"san": ["collect-data.example"],
          "not_before": "2026-10-28T14:40:00Z", "days": 90, "issuer": "R11",
          "logged": "2026-10-28T14:40:31Z"},
    "L": {"san": ["univ-portal.ac.example", "www.univ-portal.ac.example"],
          "not_before": "2025-03-02T00:00:00Z", "days": 730, "issuer": "Example CA",
          "logged": "2025-03-02T00:00:41Z"},
}

# 웹 서버 구성: IP -> 이 IP에서 서비스하는 이름과 사용할 인증서
#   첫 번째 항목이 SNI 없이 IP로 접속했을 때 보이는 기본 서버
WEB = {
    "203.0.113.10": [("login-univ-portal.example", "A"),
                     ("mail-univ-auth.example", "D"),
                     ("univ-sso-check.example", "E")],
    "203.0.113.24": [("univ-portal-verify.example", "A"),
                     ("webmail-univ-login.example", "A")],
    "198.51.100.77": [("collect-data.example", "G")],
    "192.0.2.80": [("univ-portal.ac.example", "L")],
}

PHISH_SERVER_HEADER = "nginx/1.18.0 (Ubuntu)"
LEGIT_SERVER_HEADER = "Apache/2.4.58 (Ubuntu)"
TRACKING_ID = "G-EXAMPLE01"

# ---------------------------------------------------------------------------
# Passive DNS 관측 기록 (CIRCL pDNS 형식). count는 관측 횟수
# ---------------------------------------------------------------------------
PDNS = [
    # rrname, rrtype, rdata, time_first, time_last, count
    ("login-univ-portal.example", "A", "203.0.113.10", "2026-11-21T08:31:15Z", "2026-11-25T22:10:03Z", 412),
    ("mail-univ-auth.example", "A", "203.0.113.10", "2026-11-21T10:02:48Z", "2026-11-25T21:55:40Z", 97),
    ("univ-sso-check.example", "A", "203.0.113.10", "2026-11-22T01:20:11Z", "2026-11-25T20:41:09Z", 58),
    # 같은 IP를 예전에 다른 고객이 쓰던 기록 (IP 재할당 -> 거짓 연결)
    ("bakery-shop-online.example", "A", "203.0.113.10", "2025-02-03T04:11:52Z", "2025-06-17T09:30:27Z", 1311),
    ("univ-portal-verify.example", "A", "203.0.113.24", "2026-11-19T06:40:22Z", "2026-11-25T23:01:44Z", 203),
    ("webmail-univ-login.example", "A", "203.0.113.24", "2026-11-20T12:02:10Z", "2026-11-25T19:12:36Z", 71),
    ("univ-library-login.example", "A", "198.51.100.120", "2026-11-24T03:10:41Z", "2026-11-25T18:20:02Z", 12),
    ("collect-data.example", "A", "198.51.100.77", "2026-10-28T15:01:09Z", "2026-11-25T23:30:12Z", 2240),
    ("univ-portal.ac.example", "A", "192.0.2.80", "2016-01-10T00:00:00Z", "2026-11-25T23:59:00Z", 8812044),
]
# ns1.cheap-dns.example 을 쓰는 무관한 도메인 수 (약한 pivot 키 = fan-out 큼)
CHEAP_DNS_UNRELATED = 1240

# ---------------------------------------------------------------------------
# 인터넷 스캔 기록 (Shodan 형식). favicon/jarm/html 해시는 build 시 계산
# ---------------------------------------------------------------------------
SCAN_HOSTS = {
    "203.0.113.10": {"ports": [22, 80, 443], "last_seen": "2026-11-22T17:41:09Z",
                     "ssh": "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.10",
                     "hostnames": ["vps-1187.example-hosting.example"]},
    "203.0.113.24": {"ports": [22, 80, 443], "last_seen": "2026-11-23T05:12:44Z",
                     "ssh": "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.10",
                     "hostnames": ["vps-1203.example-hosting.example"]},
    "198.51.100.120": {"ports": [80, 443], "last_seen": "2026-11-24T11:03:27Z",
                       "ssh": None, "hostnames": ["static-120.example-net.example"]},
    "198.51.100.77": {"ports": [443], "last_seen": "2026-11-21T22:15:50Z",
                      "ssh": None, "hostnames": ["static-77.example-net.example"]},
    "192.0.2.80": {"ports": [80, 443], "last_seen": "2026-11-25T02:30:18Z",
                   "ssh": None, "hostnames": ["portal.univ.example"]},
}
# 같은 기본 nginx 설정을 쓰는 무관한 서버 수 (JARM 단독 검색의 fan-out)
DEFAULT_NGINX_HOSTS = 1512

# ---------------------------------------------------------------------------
# 우리 기관 내부 단말의 웹 프록시 방문 기록 (IR: 누가 접속했나)
#   epoch, 내부 IP, method, url, dst ip, status, bytes
# ---------------------------------------------------------------------------
PROXY_HITS = [
    (1795251642.118, "10.20.5.37", "GET", "http://login-univ-portal.example/auth", "203.0.113.10", 200, 5120),
    (1795392851.402, "10.20.7.112", "GET", "https://login-univ-portal.example/auth?id=lee", "203.0.113.10", 200, 5120),
    (1795393874.019, "10.20.3.58", "GET", "https://login-univ-portal.example/auth?id=park", "203.0.113.10", 200, 5120),
    (1795393911.746, "10.20.3.58", "POST", "https://collect-data.example/gate.php", "198.51.100.77", 302, 412),
    (1795393915.230, "10.20.3.58", "GET", "https://login-univ-portal.example/verify", "203.0.113.10", 200, 3911),
]
