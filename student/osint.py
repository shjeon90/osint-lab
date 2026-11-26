import base64, datetime as dt, hashlib, json, os, re, socket, ssl
from urllib.parse import urlsplit

try:
    import requests, dns.resolver, tldextract, playwright  # noqa: F401
except ModuleNotFoundError as e:
    raise SystemExit(f"[osint-lab] {e.name} 모듈이 없습니다. 실습 Python 환경이 켜져 있지 않습니다.\n"
                     "            새 터미널을 열거나 'source ~/.bashrc' 를 실행한 뒤 다시 실행하세요.")

SVC = {
    "rdap": "https://rdap.example",
    "crt": "https://crt.example",
    "shodan": "https://api.shodan.example",
    "urlscan": "https://urlscan.example",
    "wayback": "https://web.archive.example",
    "pdns": "https://pdns.circl.example",
    "ipinfo": "https://ipinfo.example",
    "cymru": "whois.cymru.example",
    "whois": "whois.example",
    "urlhaus": "https://urlhaus-api.abuse.example",
    "bazaar": "https://mb-api.abuse.example",
}
SHODAN_KEY = os.environ.get("SHODAN_KEY", "lab")
VERIFY = os.environ.get("REQUESTS_CA_BUNDLE", True)
HTTP = requests.Session()
HTTP.trust_env = True
TIMEOUT = 10


def _get(url, **kw):
    r = HTTP.get(url, timeout=TIMEOUT, verify=VERIFY, **kw)
    r.raise_for_status()
    return r


# ---------------------------------------------------------------------------
# 공통: defang, 등록 도메인
# ---------------------------------------------------------------------------
def defang(s: str) -> str:
    """hxxps://evil[.]example 처럼 클릭되지 않게 바꾼다."""
    return s.replace("http", "hxxp").replace(".", "[.]")


def refang(s: str) -> str:
    return s.replace("hxxp", "http").replace("[.]", ".")


_TLD = None


def registered_domain(url_or_name: str) -> str:
    """Public Suffix List 로 등록 도메인을 뽑는다 (인터넷 없이 내장 PSL 사용).

    .example 은 PSL 에 없는 예약 TLD 이므로 실습용 접미사로 추가한다."""
    global _TLD
    import tldextract
    if _TLD is None:
        _TLD = tldextract.TLDExtract(suffix_list_urls=(), extra_suffixes=("example", "ac.example"))
    host = urlsplit(url_or_name).hostname if "://" in url_or_name else url_or_name
    r = _TLD(host)
    return getattr(r, "top_domain_under_public_suffix", None) or r.registered_domain


# ---------------------------------------------------------------------------
# 등록 정보: WHOIS(TCP 43) / RDAP(HTTPS JSON)
# ---------------------------------------------------------------------------
def whois_raw(query: str, server: str = None) -> str:
    with socket.create_connection((server or SVC["whois"], 43), timeout=TIMEOUT) as s:
        s.sendall((query + "\r\n").encode())
        chunks = []
        while data := s.recv(4096):
            chunks.append(data)
    return b"".join(chunks).decode(errors="replace")


def rdap_domain(domain: str) -> dict:
    return _get(f"{SVC['rdap']}/domain/{domain}").json()


def rdap_summary(domain: str) -> dict:
    """RDAP 응답에서 조사에 쓰는 필드만 꺼낸다."""
    j = rdap_domain(domain)
    ev = {e["eventAction"]: e["eventDate"] for e in j.get("events", [])}
    reg, abuse = None, None
    for ent in j.get("entities", []):
        if "registrar" in ent.get("roles", []):
            reg = ent["vcardArray"][1][1][3]
            for sub in ent.get("entities", []):
                for f in sub["vcardArray"][1]:
                    if f[0] == "email":
                        abuse = f[3]
    return {"domain": domain, "created": ev.get("registration"), "expires": ev.get("expiration"),
            "registrar": reg, "abuse_email": abuse, "status": j.get("status", []),
            "nameservers": [n["ldhName"].lower() for n in j.get("nameservers", [])]}


def age_days(iso_time: str, now: str = "2026-11-23T00:00:11Z") -> float:
    """사건 기준 시각(신고 메일 수신) 기준 경과 일수."""
    t = dt.datetime.fromisoformat(iso_time.replace("Z", "+00:00"))
    n = dt.datetime.fromisoformat(now.replace("Z", "+00:00"))
    return round((n - t).total_seconds() / 86400, 1)


# ---------------------------------------------------------------------------
# DNS: 현재 레코드와 passive DNS
# ---------------------------------------------------------------------------
def _resolver():
    import dns.resolver
    r = dns.resolver.Resolver()
    if os.environ.get("LAB_DNS"):
        r.nameservers = [os.environ["LAB_DNS"]]
    return r


def dns_records(name: str, types=("A", "AAAA", "CNAME", "NS", "MX", "TXT")) -> dict:
    import dns.resolver
    out, r = {}, _resolver()
    for t in types:
        try:
            out[t] = sorted(x.to_text().rstrip(".") for x in r.resolve(name, t))
        except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
            out[t] = []
    return out


def ptr(ip: str) -> str | None:
    import dns.resolver, dns.reversename
    try:
        return _resolver().resolve(dns.reversename.from_address(ip), "PTR")[0].to_text().rstrip(".")
    except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
        return None


def pdns(query: str) -> list[dict]:
    """CIRCL passive DNS 형식. 이름으로 조회하면 IP 이력, IP 로 조회하면 그 IP 를 쓴 이름들."""
    rows = [json.loads(l) for l in _get(f"{SVC['pdns']}/pdns/query/{query}").text.splitlines() if l.strip()]
    for r in rows:
        r["first"] = dt.datetime.fromtimestamp(r["time_first"], dt.timezone.utc).strftime("%Y-%m-%d")
        r["last"] = dt.datetime.fromtimestamp(r["time_last"], dt.timezone.utc).strftime("%Y-%m-%d")
    return rows


# ---------------------------------------------------------------------------
# 인증서와 CT
# ---------------------------------------------------------------------------
def tls_certificate(host: str, port: int = 443) -> dict:
    """서버가 보여주는 인증서를 직접 받는다 (능동 수집: 분석 VM 에서만)."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    ctx = ssl.create_default_context()
    ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
    with socket.create_connection((host, port), timeout=TIMEOUT) as s, ctx.wrap_socket(s, server_hostname=host) as t:
        c = x509.load_der_x509_certificate(t.getpeercert(binary_form=True))
    san = c.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.DNSName)
    return {"subject_cn": c.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)[0].value,
            "issuer": c.issuer.rfc4514_string(), "san": san, "serial": format(c.serial_number, "x"),
            "not_before": c.not_valid_before_utc.isoformat(), "not_after": c.not_valid_after_utc.isoformat(),
            "sha256": c.fingerprint(hashes.SHA256()).hex()}


def ct_search(pattern: str) -> list[dict]:
    """crt.sh 형식. % 는 와일드카드."""
    rows = _get(SVC["crt"] + "/", params={"q": pattern, "output": "json"}).json()
    for r in rows:
        r["names"] = r["name_value"].split("\n")
    return rows


# ---------------------------------------------------------------------------
# IP 와 네트워크
# ---------------------------------------------------------------------------
def rdap_ip(ip: str) -> dict:
    j = _get(f"{SVC['rdap']}/ip/{ip}").json()
    org = j["entities"][0]["vcardArray"][1][1][3]
    return {"network": j["name"], "range": f"{j['startAddress']} - {j['endAddress']}", "country": j["country"], "org": org}


def asn_lookup(ip: str) -> dict:
    """Team Cymru 형식 WHOIS 로 IP -> ASN."""
    lines = whois_raw(f" -v {ip}", SVC["cymru"]).strip().splitlines()
    vals = [v.strip() for v in lines[-1].split("|")]
    return {"asn": f"AS{vals[0]}", "ip": vals[1], "prefix": vals[2], "cc": vals[3], "registry": vals[4],
            "allocated": vals[5], "as_name": vals[6]}


def geo(ip: str) -> dict:
    return _get(f"{SVC['ipinfo']}/{ip}/json").json()


NETWORK_HINTS = {  # 강의 "Mapping an IP to Its Network" 표 (위에서부터 먼저 맞는 것)
    "UNIV": "University / enterprise: possibly a hijacked server",
    "HOSTING": "Cloud / VPS: a server rented by the attacker",
    "EXAMPLE-NET": "Cloud / VPS: a server rented by the attacker",
}


def network_kind(as_name: str, ptr_name: str | None) -> str:
    for k, v in NETWORK_HINTS.items():
        if k in as_name.upper():
            return v
    if ptr_name and ("vps" in ptr_name or "static" in ptr_name):
        return "Cloud / VPS (from PTR name)"
    return "unknown"


# ---------------------------------------------------------------------------
# 인터넷 스캔 데이터 (Shodan 형식)
# ---------------------------------------------------------------------------
def shodan_host(ip: str) -> dict:
    return _get(f"{SVC['shodan']}/shodan/host/{ip}", params={"key": SHODAN_KEY}).json()


def shodan_search(query: str) -> dict:
    return _get(f"{SVC['shodan']}/shodan/host/search", params={"key": SHODAN_KEY, "query": query}).json()


def shodan_count(query: str) -> int:
    return _get(f"{SVC['shodan']}/shodan/host/count", params={"key": SHODAN_KEY, "query": query}).json()["total"]


def favicon_hash(url: str) -> int:
    """Shodan 방식: 줄바꿈 포함 Base64 인코딩 후 MurmurHash3 32비트 (능동 수집)."""
    import mmh3
    return mmh3.hash(base64.encodebytes(_get(url).content))


def jarm(host: str, port: int = 443) -> str:
    """JARM 지문 (TLS Client Hello 10개를 보내므로 능동 수집)."""
    import subprocess, sys
    env = {k: v for k, v in os.environ.items() if "proxy" not in k.lower()}
    out = subprocess.run([sys.executable, "-m", "jarm", f"{host}"], capture_output=True, text=True,
                         timeout=60, env=env).stdout
    m = re.search(r"JARM:\s*([0-9a-f]{62})", out)
    return m.group(1) if m else None


# ---------------------------------------------------------------------------
# 웹 콘텐츠
# ---------------------------------------------------------------------------
def redirect_chain(url: str, max_hops: int = 5) -> list[dict]:
    """리다이렉트를 한 단계씩 따라가며 상태 코드와 헤더를 기록한다 (능동 수집)."""
    hops = []
    for _ in range(max_hops):
        r = HTTP.get(url, allow_redirects=False, timeout=TIMEOUT, verify=VERIFY)
        hops.append({"url": url, "status": r.status_code, "server": r.headers.get("Server"),
                     "location": r.headers.get("Location"), "set_cookie": r.headers.get("Set-Cookie")})
        if r.status_code not in (301, 302, 303, 307, 308):
            break
        url = requests.compat.urljoin(url, r.headers["Location"])
    return hops


def html_artifacts(html: str, base: str) -> dict:
    """페이지 소스에서 조사 단서를 뽑는다: 제목, 아이콘, 폼 전송 대상, 입력 필드, 추적 ID."""
    from bs4 import BeautifulSoup
    s = BeautifulSoup(html, "html.parser")
    forms = [{"action": requests.compat.urljoin(base, f.get("action", "")), "method": f.get("method", "GET").upper(),
              "inputs": [i.get("name") for i in f.find_all("input")]} for f in s.find_all("form")]
    icon = s.find("link", rel=lambda v: v and "icon" in v)
    return {"title": s.title.string if s.title else None,
            "favicon": requests.compat.urljoin(base, icon["href"]) if icon else None,
            "forms": forms,
            "tracking_ids": sorted(set(re.findall(r"\b(?:G-[A-Z0-9]{6,}|UA-\d+-\d+)\b", html))),
            "kit_comments": re.findall(r"<!--\s*(kit[^>]*?)\s*-->", html)}


def urlscan_search(q: str) -> list[dict]:
    return _get(f"{SVC['urlscan']}/api/v1/search/", params={"q": q}).json()["results"]


def urlscan_result(uuid: str) -> dict:
    return _get(f"{SVC['urlscan']}/api/v1/result/{uuid}/").json()


def wayback_snapshots(url: str, limit: int = 20) -> list[str]:
    t = _get(f"{SVC['wayback']}/cdx/search/cdx", params={"url": url, "limit": limit}).text
    return [l.split()[1] for l in t.splitlines() if l.strip()]


# ---------------------------------------------------------------------------
# 메일과 평판
# ---------------------------------------------------------------------------
def parse_eml(path: str) -> dict:
    import email
    from email import policy
    raw = open(path, "rb").read()
    m = email.message_from_bytes(raw, policy=policy.default)
    received = [" ".join(h.split()) for h in m.get_all("Received", [])]
    hops = []
    for r in reversed(received):  # 아래(가장 오래된 것)부터
        mm = re.search(r"from (\S+) \(([^)]*?)\[(\d+\.\d+\.\d+\.\d+)\]\)\s+by (\S+)", r)
        if mm:
            hops.append({"from": mm.group(1), "ip": mm.group(3), "by": mm.group(4)})
    body, urls, attachments = "", set(), []
    for part in m.walk():
        if part.get_content_disposition() == "attachment":
            data = part.get_payload(decode=True)
            attachments.append({"filename": part.get_filename(), "sha256": hashlib.sha256(data).hexdigest(),
                                "size": len(data)})
            urls |= set(re.findall(r"https?://[^\s\"'<>]+", data.decode(errors="ignore")))
        elif part.get_content_type() in ("text/plain", "text/html"):
            t = part.get_content()
            body += t
            urls |= set(re.findall(r"https?://[^\s\"'<>]+", t))
    return {"from": m["From"], "return_path": m["Return-Path"], "subject": m["Subject"], "date": m["Date"],
            "received_hops": hops, "auth_results": " ".join((m["Authentication-Results"] or "").split()),
            "urls": sorted(urls), "attachments": attachments, "raw": raw}


def dkim_verify(raw: bytes) -> bool:
    """DKIM 서명을 공개키(DNS TXT)로 직접 검증한다."""
    import dkim
    if os.environ.get("LAB_DNS"):
        import dns.resolver
        def txt(name, timeout=5):
            return b"".join(_resolver().resolve(name.decode().rstrip("."), "TXT")[0].strings)
        return dkim.verify(raw, dnsfunc=txt)
    return dkim.verify(raw)


def urlhaus_host(host: str) -> dict:
    r = HTTP.post(f"{SVC['urlhaus']}/v1/host/", data={"host": host}, timeout=TIMEOUT, verify=VERIFY)
    return r.json()


def bazaar_hash(sha256: str) -> dict:
    r = HTTP.post(f"{SVC['bazaar']}/api/v1/", data={"query": "get_info", "hash": sha256}, timeout=TIMEOUT, verify=VERIFY)
    return r.json()


def show(obj):
    """결과를 보기 좋게 출력."""
    print(json.dumps(obj, indent=2, ensure_ascii=False, default=str))
