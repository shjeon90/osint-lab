#!/usr/bin/env python3
import argparse, base64, datetime as dt, email.utils, hashlib, ipaddress, json, os, random, shutil, subprocess, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT / "world"))
import world as W  # noqa: E402

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, ec
from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID

MIRRORS = {
    # 실제 서비스 이름의 TLD를 .example 로 바꾼 실습용 미러
    "rdap.example": "192.0.2.101",
    "crt.example": "192.0.2.102",
    "api.shodan.example": "192.0.2.103",
    "shodan.example": "192.0.2.103",
    "urlscan.example": "192.0.2.104",
    "web.archive.example": "192.0.2.105",
    "pdns.circl.example": "192.0.2.106",
    "ipinfo.example": "192.0.2.107",
    "urlhaus-api.abuse.example": "192.0.2.108",
    "mb-api.abuse.example": "192.0.2.108",
}
WHOIS_HOSTS = {"whois.example": "192.0.2.43", "whois.cymru.example": "192.0.2.43"}
DNS_IP = "192.0.2.53"


def ts(s):
    return dt.datetime.fromisoformat(s.replace("Z", "+00:00"))


def iso(d):
    return d.astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def network_of(ip):
    a = ipaddress.ip_address(ip)
    for n in W.NETWORKS:
        if a in ipaddress.ip_network(n["prefix"]):
            return n
    return None


def all_bind_ips():
    ips = set(W.WEB) | set(MIRRORS.values()) | set(WHOIS_HOSTS.values()) | {DNS_IP}
    return sorted(ips, key=ipaddress.ip_address)


# ---------------------------------------------------------------------------
# 1. 인증서
# ---------------------------------------------------------------------------
def _name(cn, org=None):
    attrs = []
    if org:
        attrs.append(x509.NameAttribute(NameOID.ORGANIZATION_NAME, org))
    attrs.append(x509.NameAttribute(NameOID.COMMON_NAME, cn))
    return x509.Name(attrs)


def _ca(cn, org, signer=None, signer_key=None, nb=None, days=3650):
    key = ec.generate_private_key(ec.SECP256R1())
    nb = nb or ts("2024-01-01T00:00:00Z")
    b = (x509.CertificateBuilder()
         .subject_name(_name(cn, org))
         .issuer_name(signer.subject if signer else _name(cn, org))
         .public_key(key.public_key())
         .serial_number(x509.random_serial_number())
         .not_valid_before(nb).not_valid_after(nb + dt.timedelta(days=days))
         .add_extension(x509.BasicConstraints(ca=True, path_length=None if signer is None else 0), True)
         .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), True)
         .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), False)
         .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(
             (signer_key or key).public_key()), False))
    cert = b.sign(signer_key or key, hashes.SHA256())
    return cert, key


def _leaf(sans, ca_cert, ca_key, nb, days, serial=None):
    key = ec.generate_private_key(ec.SECP256R1())
    b = (x509.CertificateBuilder()
         .subject_name(_name(sans[0]))
         .issuer_name(ca_cert.subject)
         .public_key(key.public_key())
         .serial_number(serial or x509.random_serial_number())
         .not_valid_before(nb).not_valid_after(nb + dt.timedelta(days=days))
         .add_extension(x509.SubjectAlternativeName([x509.DNSName(s) for s in sans]), False)
         .add_extension(x509.BasicConstraints(ca=False, path_length=None), True)
         .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), False)
         .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), False)
         .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), False)
         .add_extension(x509.KeyUsage(True, False, False, False, False, False, False, False, False), True))
    return b.sign(ca_key, hashes.SHA256()), key


def pem(c):
    return c.public_bytes(serialization.Encoding.PEM)


def kpem(k):
    return k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                           serialization.NoEncryption())


def build_certs(out):
    d = out / "tls"
    d.mkdir(parents=True, exist_ok=True)
    root, rkey = _ca("Lab Root CA (simulated)", "OSINT Lab")
    r11, r11key = _ca("R11", "Lab Encrypt (simulated)", root, rkey)
    exca, exkey = _ca("Example CA", "Example Trust (simulated)", root, rkey)
    svc, svckey = _ca("Lab Services CA", "OSINT Lab", root, rkey)
    (d / "root.pem").write_bytes(pem(root))
    issuers = {"R11": (r11, r11key), "Example CA": (exca, exkey)}
    meta = {}
    for cid, c in W.CERTS.items():
        ca_cert, ca_key = issuers[c["issuer"]]
        # 일련번호는 시나리오마다 고정 (슬라이드의 값과 같게)
        serial = int(hashlib.sha256(("osint-lab-cert-" + cid).encode()).hexdigest()[:32], 16) >> 1
        leaf, key = _leaf(c["san"], ca_cert, ca_key, ts(c["not_before"]), c["days"], serial)
        (d / f"cert_{cid}.pem").write_bytes(pem(leaf) + pem(ca_cert))  # fullchain
        (d / f"cert_{cid}.key").write_bytes(kpem(key))
        meta[cid] = {
            "serial": format(leaf.serial_number, "x"),
            "sha256": leaf.fingerprint(hashes.SHA256()).hex(),
            "issuer": ", ".join(f"{a.oid._name if a.oid._name!='organizationName' else 'O'}={a.value}"
                                for a in ca_cert.subject).replace("commonName", "CN"),
            "issuer_cn": c["issuer"], "san": c["san"],
            "not_before": iso(leaf.not_valid_before_utc), "not_after": iso(leaf.not_valid_after_utc),
            "logged": c["logged"],
        }
    names = list(MIRRORS) + list(WHOIS_HOSTS)
    leaf, key = _leaf(names, svc, svckey, ts("2026-01-01T00:00:00Z"), 1500)
    (d / "mirrors.pem").write_bytes(pem(leaf) + pem(svc))
    (d / "mirrors.key").write_bytes(kpem(key))
    (out / "certs.json").write_text(json.dumps(meta, indent=2))
    return meta


# ---------------------------------------------------------------------------
# 2. DNS 존 (labnet.py 가 그대로 응답)
# ---------------------------------------------------------------------------
def build_zone(out, dkim_pub_txt):
    rr = []  # (name, type, value, ttl)

    def add(n, t, v, ttl=300):
        rr.append([n.lower().rstrip("."), t, v, ttl])

    for name, d in W.DOMAINS.items():
        for ns in d["ns"]:
            add(name, "NS", ns + ".", 3600)
        if d["a"]:
            add(name, "A", d["a"])
        if d["mx"]:
            add(name, "MX", f"10 {d['mx']}.")
        for t in d["txt"]:
            add(name, "TXT", t)
        if name in W.DMARC:
            add("_dmarc." + name, "TXT", W.DMARC[name])
    add("www.univ-portal.ac.example", "A", "192.0.2.80")
    add("lms.univ.example", "A", "192.0.2.81")
    for h, ip in {**W.HOSTS, **MIRRORS, **WHOIS_HOSTS}.items():
        add(h, "A", ip)
    add(f"{W.DKIM_SELECTOR}._domainkey.{W.DKIM_DOMAIN}", "TXT", dkim_pub_txt)
    for ip, name in W.PTR.items():
        rev = ".".join(reversed(ip.split("."))) + ".in-addr.arpa"
        add(rev, "PTR", name + ".")
    (out / "zone.json").write_text(json.dumps(rr, indent=1, ensure_ascii=False))
    return rr


# ---------------------------------------------------------------------------
# 3. RDAP / WHOIS
# ---------------------------------------------------------------------------
def rdap_domain(name, d):
    reg = W.REGISTRARS[d["registrar"]]
    return {
        "objectClassName": "domain",
        "rdapConformance": ["rdap_level_0", "icann_rdap_response_profile_1"],
        "handle": hashlib.md5(name.encode()).hexdigest()[:12].upper() + "_DOMAIN_EXAMPLE",
        "ldhName": name.upper(),
        "status": d["status"],
        "events": [
            {"eventAction": "registration", "eventDate": d["created"]},
            {"eventAction": "expiration", "eventDate": d["expires"]},
            {"eventAction": "last update of RDAP database", "eventDate": "2026-11-26T00:00:00Z"},
        ],
        "entities": [
            {"objectClassName": "entity", "roles": ["registrar"], "handle": reg["iana_id"],
             "publicIds": [{"type": "IANA Registrar ID", "identifier": reg["iana_id"]}],
             "vcardArray": ["vcard", [["version", {}, "text", "4.0"], ["fn", {}, "text", reg["name"]]]],
             "entities": [{"objectClassName": "entity", "roles": ["abuse"],
                           "vcardArray": ["vcard", [["version", {}, "text", "4.0"], ["fn", {}, "text", "Abuse Contact"],
                                                    ["email", {}, "text", reg["abuse"]]]]}]},
            {"objectClassName": "entity", "roles": ["registrant"],
             "remarks": [{"title": "REDACTED FOR PRIVACY",
                          "description": ["Some of the data in this object has been removed."]}],
             "vcardArray": ["vcard", [["version", {}, "text", "4.0"], ["fn", {}, "text", "REDACTED FOR PRIVACY"]]]},
        ],
        "nameservers": [{"objectClassName": "nameserver", "ldhName": ns.upper()} for ns in d["ns"]],
        "secureDNS": {"delegationSigned": False},
        "notices": [{"title": "Lab notice", "description": ["OSINT lab mirror of an RDAP service. Simulated data."]}],
    }


def rdap_ip(n):
    net = ipaddress.ip_network(n["prefix"])
    return {
        "objectClassName": "ip network", "rdapConformance": ["rdap_level_0"],
        "handle": "NET-" + str(net.network_address).replace(".", "-") + "-1",
        "startAddress": str(net.network_address), "endAddress": str(net.broadcast_address),
        "ipVersion": "v4", "name": n["net_name"], "type": "ALLOCATION", "country": n["cc"],
        "cidr0_cidrs": [{"v4prefix": str(net.network_address), "length": net.prefixlen}],
        "events": [{"eventAction": "registration", "eventDate": n["allocated"] + "T00:00:00Z"}],
        "entities": [{"objectClassName": "entity", "roles": ["registrant"],
                      "vcardArray": ["vcard", [["version", {}, "text", "4.0"], ["fn", {}, "text", n["org"]]]],
                      "entities": [{"objectClassName": "entity", "roles": ["abuse"],
                                    "vcardArray": ["vcard", [["version", {}, "text", "4.0"],
                                                             ["email", {}, "text", n["abuse"]]]]}]}],
        "port43": f"whois.{n['registry']}.example",
        "remarks": [{"title": "Origin AS", "description": [f"AS{n['asn']}"]}],
    }


def whois_text(name, d):
    reg = W.REGISTRARS[d["registrar"]]
    lines = [
        f"Domain Name: {name.upper()}",
        f"Registry Domain ID: {hashlib.md5(name.encode()).hexdigest()[:12].upper()}_DOMAIN_EXAMPLE",
        f"Registrar WHOIS Server: whois.example",
        f"Updated Date: 2026-11-26T00:00:00Z",
        f"Creation Date: {d['created']}",
        f"Registry Expiry Date: {d['expires']}",
        f"Registrar: {reg['name']}",
        f"Registrar IANA ID: {reg['iana_id']}",
        f"Registrar Abuse Contact Email: {reg['abuse']}",
    ]
    lines += [f"Domain Status: {s.replace(' ', '')}" for s in d["status"]]
    lines += [f"Name Server: {ns.upper()}" for ns in d["ns"]]
    lines += ["DNSSEC: unsigned",
              "Registrant Name: REDACTED FOR PRIVACY",
              "Registrant Organization: REDACTED FOR PRIVACY",
              "Registrant Email: Please query the RDAP service of the Registrar",
              ">>> Last update of WHOIS database: 2026-11-26T00:00:00Z <<<",
              "", "% OSINT lab mirror. Simulated data."]
    return "\n".join(lines) + "\n"


def build_registration(out):
    dom = {n: rdap_domain(n, d) for n, d in W.DOMAINS.items()}
    ipn = [dict(rdap_ip(n), _prefix=n["prefix"]) for n in W.NETWORKS]
    who = {n: whois_text(n, d) for n, d in W.DOMAINS.items()}
    (out / "rdap_domain.json").write_text(json.dumps(dom, indent=1))
    (out / "rdap_ip.json").write_text(json.dumps(ipn, indent=1))
    (out / "whois.json").write_text(json.dumps(who, indent=1))
    asn = [{"prefix": n["prefix"], "asn": n["asn"], "as_name": n["as_name"], "cc": n["cc"],
            "registry": n["registry"], "allocated": n["allocated"], "org": n["org"],
            "city": n["city"], "region": n["region"], "kind": n["kind"]} for n in W.NETWORKS]
    (out / "asn.json").write_text(json.dumps(asn, indent=1))


# ---------------------------------------------------------------------------
# 4. CT 로그 (crt.sh JSON 형식)
# ---------------------------------------------------------------------------
def build_ct(out, meta):
    rows = []
    cid = 15200000000
    for k, m in sorted(meta.items(), key=lambda x: x[1]["logged"]):
        cid += random.Random(k).randint(1000, 90000)
        rows.append({
            "issuer_ca_id": 295810 if m["issuer_cn"] == "R11" else 104,
            "issuer_name": m["issuer"],
            "common_name": m["san"][0],
            "name_value": "\n".join(m["san"]),
            "id": cid,
            "entry_timestamp": m["logged"].replace("Z", ".000"),
            "not_before": m["not_before"].replace("Z", ""),
            "not_after": m["not_after"].replace("Z", ""),
            "serial_number": m["serial"],
            "result_count": len(m["san"]),
            "sha256": m["sha256"],
        })
    (out / "ct.json").write_text(json.dumps(rows, indent=1))


# ---------------------------------------------------------------------------
# 5. Passive DNS
# ---------------------------------------------------------------------------
def build_pdns(out):
    recs = []
    for rrname, t, rdata, f, l, c in W.PDNS:
        recs.append({"rrname": rrname, "rrtype": t, "rdata": rdata, "time_first": int(ts(f).timestamp()),
                     "time_last": int(ts(l).timestamp()), "count": c, "bailiwick": rrname.split(".", 1)[-1],
                     "sensor_id": "lab"})
    for name, d in W.DOMAINS.items():
        for ns in d["ns"]:
            f = ts(d["created"]) + dt.timedelta(minutes=9)
            recs.append({"rrname": name, "rrtype": "NS", "rdata": ns, "time_first": int(f.timestamp()),
                         "time_last": int(ts("2026-11-25T23:00:00Z").timestamp()), "count": 30,
                         "bailiwick": "example", "sensor_id": "lab"})
    rnd = random.Random(7)
    words = ["shop", "blog", "travel", "pet", "game", "cafe", "studio", "market", "photo", "music", "farm",
             "auto", "fit", "kids", "book", "tech", "home", "garden", "art", "food", "deal", "cloud", "news"]
    seen = set()
    while len(seen) < W.CHEAP_DNS_UNRELATED:
        n = f"{rnd.choice(words)}-{rnd.choice(words)}{rnd.randint(1, 999)}.example"
        if n in seen:
            continue
        seen.add(n)
        f = ts("2021-01-01T00:00:00Z") + dt.timedelta(days=rnd.randint(0, 2100))
        l = min(f + dt.timedelta(days=rnd.randint(20, 900)), ts("2026-11-25T00:00:00Z"))
        for ns in W.CHEAP_NS:
            recs.append({"rrname": n, "rrtype": "NS", "rdata": ns, "time_first": int(f.timestamp()),
                         "time_last": int(l.timestamp()), "count": rnd.randint(3, 4000),
                         "bailiwick": "example", "sensor_id": "lab"})
    (out / "pdns.json").write_text(json.dumps(recs))


# ---------------------------------------------------------------------------
# 6. 스캔 데이터 (Shodan 형식). stage2 에서 jarm/html 해시를 채운다
# ---------------------------------------------------------------------------
def mmh3_favicon(data: bytes) -> int:
    import mmh3
    return mmh3.hash(base64.encodebytes(data))


def build_scan(out, meta, jarm_attacker="__JARM__", html_hashes=None):
    html_hashes = html_hashes or {}
    fav = mmh3_favicon((ROOT / "sites/kit/kit/favicon.ico").read_bytes())
    legit_jarm = "2ad2ad16d2ad2ad22c42d42d00042d58c7162162b6a603b3c4a7a1d5d6a42f"
    hosts = {}
    title_by_ip = {"203.0.113.10": "Univ Portal Login", "203.0.113.24": "Univ Portal Login",
                   "198.51.100.120": "Univ Portal Login", "192.0.2.80": "Univ Portal Login",
                   "198.51.100.77": None}
    cert_by_ip = {"203.0.113.10": "A", "203.0.113.24": "A", "198.51.100.120": "F",
                  "198.51.100.77": "G", "192.0.2.80": "L"}
    for ip, h in W.SCAN_HOSTS.items():
        n = network_of(ip)
        legit = ip == "192.0.2.80"
        server = W.LEGIT_SERVER_HEADER if legit else W.PHISH_SERVER_HEADER
        data = []
        for p in h["ports"]:
            svc = {"ip_str": ip, "port": p, "transport": "tcp", "timestamp": h["last_seen"].replace("Z", ".000000"),
                   "org": n["org"], "isp": n["org"], "asn": f"AS{n['asn']}", "hostnames": h["hostnames"],
                   "location": {"country_code": n["cc"], "city": n["city"]}}
            if p == 22:
                svc.update(product="OpenSSH", version="8.9p1 Ubuntu-3ubuntu0.10", data=h["ssh"] + "\n")
            elif p == 80:
                svc.update(product="nginx" if not legit else "Apache httpd",
                           data=f"HTTP/1.1 301 Moved Permanently\r\nServer: {server}\r\nLocation: https://{ip}/\r\n\r\n",
                           http={"status": 301, "server": server, "title": None})
            elif p == 443:
                m = meta[cert_by_ip[ip]]
                title = title_by_ip.get(ip)
                status = 404 if ip == "198.51.100.77" else 200
                svc.update(product="nginx" if not legit else "Apache httpd",
                           data=f"HTTP/1.1 {status} {'OK' if status == 200 else 'Not Found'}\r\nServer: {server}\r\n"
                                f"Content-Type: text/html; charset=UTF-8\r\n\r\n",
                           http={"status": status, "server": server, "title": title,
                                 "html_hash": html_hashes.get(ip, 0),
                                 "favicon": {"hash": fav, "location": "/kit/favicon.ico" if not legit else "/favicon.ico"}
                                 if title else None},
                           ssl={"jarm": legit_jarm if legit else jarm_attacker,
                                "cert": {"subject": {"CN": m["san"][0]}, "issuer": {"CN": m["issuer_cn"]},
                                         "serial": m["serial"], "expires": m["not_after"],
                                         "issued": m["not_before"],
                                         "extensions": {"subjectAltName": m["san"]},
                                         "fingerprint": {"sha256": m["sha256"]}}})
            data.append(svc)
        hosts[ip] = {"ip_str": ip, "org": n["org"], "isp": n["org"], "asn": f"AS{n['asn']}",
                     "country_code": n["cc"], "city": n["city"], "hostnames": h["hostnames"],
                     "ports": h["ports"], "last_update": h["last_seen"].replace("Z", ".000000"), "data": data}
    # 배경 데이터: 기본 nginx 설정이 같은 무관한 서버들 (RFC 2544 벤치마크 대역)
    rnd = random.Random(11)
    clouds = [("Example Cloud A", 64501, "US"), ("Example Cloud B", 64502, "DE"), ("Example Cloud C", 64503, "SG"),
              ("Example Hosting", 64500, "CA"), ("Example Net B.V.", 64510, "NL")]
    titles = ["Welcome to nginx!", "403 Forbidden", "Index of /", None, "Coming Soon", "Login", "Dashboard"]
    bg = []
    for i in range(W.DEFAULT_NGINX_HOSTS):
        ip = str(ipaddress.ip_address("198.18.0.10") + i * 37)
        org, asn, cc = rnd.choice(clouds)
        t = rnd.choice(titles)
        bg.append({"ip_str": ip, "port": 443, "org": org, "asn": f"AS{asn}", "hostnames": [],
                   "location": {"country_code": cc}, "product": "nginx",
                   "timestamp": f"2026-11-{rnd.randint(10, 25):02d}T{rnd.randint(0, 23):02d}:{rnd.randint(0, 59):02d}:00.000000",
                   "data": f"HTTP/1.1 200 OK\r\nServer: nginx\r\n\r\n",
                   "http": {"status": 200, "server": "nginx", "title": t, "favicon": None},
                   "ssl": {"jarm": jarm_attacker, "cert": {"subject": {"CN": f"host{i}.example-cloud.example"}}}})
    # 배너 문자열에 203.0.113.10 이 들어 있을 뿐 무관한 서버 (IP를 텍스트로 검색하면 함께 나옴)
    for i, txt in enumerate(["Location: http://203.0.113.10/old-site/\r\n",
                             "X-Upstream: 203.0.113.10:8080\r\n",
                             "stun-server=203.0.113.10:3478\r\n"]):
        ip = str(ipaddress.ip_address("198.19.200.1") + i)
        bg.append({"ip_str": ip, "port": 80 + i, "org": "Example Cloud B", "asn": "AS64502", "hostnames": [],
                   "location": {"country_code": "DE"}, "product": "nginx",
                   "timestamp": "2026-11-20T08:00:00.000000",
                   "data": f"HTTP/1.1 302 Found\r\nServer: nginx\r\n{txt}\r\n",
                   "http": {"status": 302, "server": "nginx", "title": None, "favicon": None}})
    (out / "scan.json").write_text(json.dumps({"hosts": hosts, "background": bg, "favicon_hash": fav}, indent=1))


# ---------------------------------------------------------------------------
# 7. 지오로케이션 (ipinfo 형식)
# ---------------------------------------------------------------------------
def build_geo(out):
    g = {}
    for ip in set(W.PTR) | set(W.WEB) | set(W.SCAN_HOSTS):
        n = network_of(ip)
        g[ip] = {"ip": ip, "hostname": W.PTR.get(ip), "city": n["city"], "region": n["region"],
                 "country": n["cc"], "org": f"AS{n['asn']} {n['org']}",
                 "readme": "OSINT lab mirror. Location is a database estimate."}
    (out / "geo.json").write_text(json.dumps(g, indent=1))


# ---------------------------------------------------------------------------
# 8. 신고 메일 (.eml) - 실제 DKIM 서명 포함
# ---------------------------------------------------------------------------
def build_mail(out, case):
    import dkim
    from email.message import EmailMessage
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    priv = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
                             serialization.NoEncryption())
    pub = key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    dkim_txt = "v=DKIM1; k=rsa; p=" + base64.b64encode(pub).decode()

    url = "https://login-univ-portal.example/auth?id=kim"
    attach = (f'<!DOCTYPE html><html><head><meta charset="utf-8">'
              f'<meta http-equiv="refresh" content="0; url={url}"><title>Portal notice</title></head>'
              f'<body>포털 비밀번호 갱신 페이지로 이동합니다...</body></html>\n').encode()
    m = EmailMessage()
    m["From"] = '"Univ IT Center" <it-center@univ-notice.example>'
    m["To"] = "kim@univ.example"
    m["Subject"] = "[정보전산원] 통합 포털 비밀번호 만료 안내"
    m["Date"] = "Mon, 23 Nov 2026 09:00:05 +0900"
    m["Message-ID"] = "<20261123000005.4f2a91@mail.univ-notice.example>"
    m["Reply-To"] = "it-center@univ-notice.example"
    m.set_content("통합 포털 비밀번호가 오늘 만료됩니다.\n"
                  f"아래 주소에서 다시 로그인하여 계정을 유지하세요.\n\n{url}\n\n정보전산원\n")
    m.add_alternative(f"<p>통합 포털 비밀번호가 <b>오늘 만료</b>됩니다.</p>"
                      f"<p><a href=\"{url}\">포털에서 계정 유지하기</a></p><p>정보전산원</p>", subtype="html")
    m.add_attachment(attach, maintype="text", subtype="html", filename="portal_notice.html")
    raw = m.as_bytes(policy=m.policy.clone(linesep="\r\n"))
    sig = dkim.sign(raw, W.DKIM_SELECTOR.encode(), W.DKIM_DOMAIN.encode(), priv,
                    include_headers=[b"from", b"to", b"subject", b"date", b"message-id"])
    received = (
        "Received: from mx.univ.example (mx.univ.example [192.0.2.25])\r\n"
        "\tby mail-gw.univ.example with ESMTPS id 7C1E2A0031\r\n"
        "\tfor <kim@univ.example>; Mon, 23 Nov 2026 09:00:12 +0900\r\n"
        "Authentication-Results: mx.univ.example;\r\n"
        "\tspf=pass smtp.mailfrom=bounce@univ-notice.example;\r\n"
        "\tdkim=pass header.d=univ-notice.example header.s=sel1;\r\n"
        "\tdmarc=pass header.from=univ-notice.example\r\n"
        "Received: from mail.univ-notice.example (mail.univ-notice.example [198.51.100.50])\r\n"
        "\tby mx.univ.example with ESMTPS id 3B90F11E2;\r\n"
        "\tMon, 23 Nov 2026 09:00:11 +0900\r\n"
        "Return-Path: <bounce@univ-notice.example>\r\n"
    ).encode()
    eml = received + sig + raw
    (case / "report.eml").write_bytes(eml)
    sha = hashlib.sha256(attach).hexdigest()
    (out / "attachment.json").write_text(json.dumps({"sha256": sha, "md5": hashlib.md5(attach).hexdigest(),
                                                     "size": len(attach)}))
    return dkim_txt, sha


# ---------------------------------------------------------------------------
# 9. urlscan, Wayback, 평판
# ---------------------------------------------------------------------------
URLSCAN_UUID = "8f1c0a52-3e4b-4d71-9a2e-61b0d7c4e9a1"


def build_web_history(out, att_sha):
    scan = {
        "task": {"uuid": URLSCAN_UUID, "time": "2026-11-22T13:02:11.284Z", "url": "https://login-univ-portal.example/auth",
                 "visibility": "public", "method": "api", "source": "lab",
                 "screenshotURL": f"https://urlscan.example/screenshots/{URLSCAN_UUID}.png",
                 "reportURL": f"https://urlscan.example/result/{URLSCAN_UUID}/"},
        "page": {"url": "https://login-univ-portal.example/auth", "domain": "login-univ-portal.example",
                 "ip": "203.0.113.10", "asn": "AS64500", "asnname": "EXAMPLE-HOSTING", "country": "CA",
                 "server": W.PHISH_SERVER_HEADER, "status": "200", "title": "Univ Portal Login",
                 "tlsIssuer": "R11", "tlsValidFrom": W.CERTS["A"]["not_before"], "tlsAgeDays": 1,
                 "redirected": None, "mimeType": "text/html"},
        "data": {"requests": [
            {"request": {"request": {"url": "https://login-univ-portal.example/auth", "method": "GET"}},
             "response": {"response": {"status": 200, "mimeType": "text/html", "remoteIPAddress": "203.0.113.10",
                                       "headers": {"server": W.PHISH_SERVER_HEADER}}}},
            {"request": {"request": {"url": "https://login-univ-portal.example/kit/style.css", "method": "GET"}},
             "response": {"response": {"status": 200, "mimeType": "text/css", "remoteIPAddress": "203.0.113.10"}}},
            {"request": {"request": {"url": "https://login-univ-portal.example/kit/favicon.ico", "method": "GET"}},
             "response": {"response": {"status": 200, "mimeType": "image/x-icon", "remoteIPAddress": "203.0.113.10"}}},
        ]},
        "lists": {"ips": ["203.0.113.10"], "domains": ["login-univ-portal.example"],
                  "urls": ["https://login-univ-portal.example/auth"], "certificates": [], "hashes": []},
        "verdicts": {"overall": {"score": 0, "malicious": False, "categories": [], "brands": []},
                     "urlscan": {"score": 0, "malicious": False}},
        "stats": {"uniqIPs": 1, "uniqCountries": 1, "totalLinks": 0},
    }
    (out / "urlscan.json").write_text(json.dumps({URLSCAN_UUID: scan}, indent=1))
    cdx = {"univ-portal.ac.example": [
        ("20250310051522", "http://univ-portal.ac.example/", "text/html", "200"),
        ("20250612220930", "http://univ-portal.ac.example/", "text/html", "200"),
        ("20251104013305", "https://univ-portal.ac.example/", "text/html", "200")]}
    (out / "wayback.json").write_text(json.dumps(cdx, indent=1))
    rep = {
        "hosts": {"collect-data.example": {
            "query_status": "ok", "host": "collect-data.example", "firstseen": "2026-10-30 02:11:09 UTC",
            "url_count": "2", "blacklists": {"spamhaus_dbl": "not listed", "surbl": "not listed"},
            "urls": [{"id": "3310021", "url": "https://collect-data.example/gate.php", "url_status": "online",
                      "date_added": "2026-10-30 02:11:09 UTC", "threat": "phishing", "reporter": "lab-csirt-b",
                      "tags": ["phishing", "credential-gate", "univ"]},
                     {"id": "3310022", "url": "https://collect-data.example/next.php", "url_status": "offline",
                      "date_added": "2026-10-30 02:14:51 UTC", "threat": "phishing", "reporter": "lab-csirt-b",
                      "tags": ["phishing"]}]}},
        "hashes": {att_sha: {
            "sha256_hash": att_sha, "file_name": "portal_notice.html", "file_type": "html",
            "file_type_mime": "text/html", "first_seen": "2026-11-22 23:58:40", "last_seen": "2026-11-23 01:12:03",
            "reporter": "lab-csirt-c", "signature": None, "tags": ["phishing", "html", "univ"],
            "delivery_method": "email_attachment", "intelligence": {"clamav": None, "downloads": "4", "uploads": "3"}}},
    }
    (out / "reputation.json").write_text(json.dumps(rep, indent=1))


# ---------------------------------------------------------------------------
# 10. 웹 프록시 로그 (squid native 형식) - 강의 "Processing" 슬라이드의 원본 로그 형식
# ---------------------------------------------------------------------------
def build_proxy_log(case):
    rnd = random.Random(3)
    benign = [("lms.univ.example", "192.0.2.81"), ("univ.example", "192.0.2.80"),
              ("news.example", "198.18.3.10"), ("video-cdn.example", "198.18.9.44"),
              ("mail.univ.example", "192.0.2.25"), ("library.univ.example", "192.0.2.82"),
              ("weather.example", "198.18.4.20"), ("search.example", "198.18.1.1")]
    lines = []
    start = ts("2026-11-21T00:00:00Z").timestamp()
    end = ts("2026-11-23T02:00:00Z").timestamp()
    for _ in range(2400):
        t = rnd.uniform(start, end)
        host, ip = rnd.choice(benign)
        src = f"10.20.{rnd.randint(1, 9)}.{rnd.randint(10, 250)}"
        sch = "https" if rnd.random() < .7 else "http"
        path = rnd.choice(["/", "/index.html", "/static/app.js", "/api/v1/feed", "/img/logo.png", "/course/list"])
        lines.append((t, f"{t:.3f} {rnd.randint(5, 900):5d} {src} TCP_MISS/200 {rnd.randint(300, 90000)} GET "
                         f"{sch}://{host}{path} - HIER_DIRECT/{ip} text/html"))
    for t, src, meth, url, dip, st, by in W.PROXY_HITS:
        res = "TCP_MISS/%d" % st
        lines.append((t, f"{t:.3f} {3021:5d} {src} {res} {by} {meth} {url} - HIER_DIRECT/{dip} text/html"))
    lines.sort()
    (case / "proxy_access.log").write_text("\n".join(l for _, l in lines) + "\n")


# ---------------------------------------------------------------------------
def stage1(out):
    out.mkdir(parents=True, exist_ok=True)
    case = out / "case"
    case.mkdir(exist_ok=True)
    meta = build_certs(out)
    dkim_txt, att_sha = build_mail(out, case)
    build_zone(out, dkim_txt)
    build_registration(out)
    build_ct(out, meta)
    build_pdns(out)
    build_scan(out, meta)
    build_geo(out)
    build_web_history(out, att_sha)
    build_proxy_log(case)
    cfg = {"bind_ips": all_bind_ips(), "dns_ip": DNS_IP, "mirrors": MIRRORS, "whois_hosts": WHOIS_HOSTS,
           "web": {ip: [[n, c] for n, c in v] for ip, v in W.WEB.items()},
           "phish_server": W.PHISH_SERVER_HEADER, "legit_server": W.LEGIT_SERVER_HEADER,
           "urlscan_uuid": URLSCAN_UUID}
    (out / "labconfig.json").write_text(json.dumps(cfg, indent=1))
    print("[stage1] done ->", out)


def stage2(out):
    """서비스가 떠 있는 상태에서 실행: JARM, html 해시, urlscan 스크린샷."""
    import mmh3, requests
    meta = json.loads((out / "certs.json").read_text())
    ca = str(out / "tls/root.pem")
    env = {k: v for k, v in os.environ.items() if "proxy" not in k.lower()}
    jr = subprocess.run([sys.executable, "-m", "jarm", "203.0.113.10"], capture_output=True, text=True,
                        timeout=120, env=env)
    jarm_val = None
    for tok in jr.stdout.split():
        if len(tok) == 62 and all(c in "0123456789abcdef" for c in tok):
            jarm_val = tok
    if not jarm_val:
        raise SystemExit("JARM 계산 실패: " + jr.stdout + jr.stderr)
    hh = {}
    for ip, host in [("203.0.113.10", "login-univ-portal.example"), ("203.0.113.24", "univ-portal-verify.example"),
                     ("198.51.100.120", "login-univ-portal.example"), ("192.0.2.80", "univ-portal.ac.example")]:
        body = requests.get(f"https://{host}/auth" if ip != "192.0.2.80" else f"https://{host}/",
                            verify=ca, timeout=10).text
        hh[ip] = mmh3.hash(body.split('name="sid"')[0])  # 세션마다 바뀌는 부분 앞까지만
    build_scan(out, meta, jarm_attacker=jarm_val, html_hashes=hh)
    # urlscan 스크린샷: 실습 VM 안의 모의 사이트만 접속
    shot = out / "screenshots"
    shot.mkdir(exist_ok=True)
    png = shot / f"{URLSCAN_UUID}.png"
    from playwright.sync_api import sync_playwright
    with sync_playwright() as pw:
        b = pw.chromium.launch(env={k: v for k, v in os.environ.items() if "proxy" not in k.lower()},
                               args=["--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE *.example", "--no-proxy-server"])
        pg = b.new_page(viewport={"width": 1280, "height": 900})
        pg.goto("https://login-univ-portal.example/auth", wait_until="load")
        pg.screenshot(path=str(png))
        b.close()
    if not png.exists():
        print("[stage2] 경고: 스크린샷 생성 실패 (urlscan 미러는 스크린샷 없이 동작)")
    print("[stage2] JARM =", jarm_val)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("stage", choices=["stage1", "stage2"])
    ap.add_argument("--out", default="/opt/osint-lab/data")
    a = ap.parse_args()
    (stage1 if a.stage == "stage1" else stage2)(Path(a.out))
