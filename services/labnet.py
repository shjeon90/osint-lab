#!/usr/bin/env python3
import argparse, fnmatch, html, ipaddress, json, re, socketserver, sys, threading, time
from pathlib import Path

from dnslib import RR, QTYPE, RCODE, A, NS, MX, TXT, PTR, SOA
from dnslib.server import DNSServer, BaseResolver
from flask import Flask, Response, abort, jsonify, request, send_file

DATA = Path("/opt/osint-lab/data")
AUTH_ZONES = ["example", "113.0.203.in-addr.arpa", "100.51.198.in-addr.arpa", "2.0.192.in-addr.arpa"]


def load(name):
    return json.loads((DATA / name).read_text())


# ===========================================================================
# DNS
# ===========================================================================
class ZoneResolver(BaseResolver):
    def __init__(self):
        self.rr = {}
        for name, t, v, ttl in load("zone.json"):
            self.rr.setdefault(name, []).append((t, v, ttl))

    @staticmethod
    def zone_of(qname):
        for z in AUTH_ZONES:
            if qname == z or qname.endswith("." + z):
                return z
        return None

    def soa(self, zone):
        return RR(zone + ".", QTYPE.SOA, ttl=300,
                  rdata=SOA("ns.lab.example.", "hostmaster.lab.example.", (2026112601, 3600, 600, 86400, 300)))

    def resolve(self, request, handler):
        reply = request.reply()
        qname = str(request.q.qname).rstrip(".").lower()
        qtype = QTYPE[request.q.qtype]
        zone = self.zone_of(qname)
        if zone is None:
            reply.header.rcode = RCODE.REFUSED
            return reply
        reply.header.aa = 1
        recs = self.rr.get(qname)
        if not recs:
            # 하위 이름이 있으면 NOERROR(빈 응답), 없으면 NXDOMAIN
            if not any(n.endswith("." + qname) for n in self.rr):
                reply.header.rcode = RCODE.NXDOMAIN
            reply.add_auth(self.soa(zone))
            return reply
        for t, v, ttl in recs:
            if qtype not in (t, "ANY"):
                continue
            rd = {"A": lambda: A(v), "NS": lambda: NS(v), "PTR": lambda: PTR(v),
                  "TXT": lambda: TXT([v[i:i + 255] for i in range(0, len(v), 255)]),
                  "MX": lambda: MX(v.split()[1], int(v.split()[0]))}[t]()
            reply.add_answer(RR(qname + ".", getattr(QTYPE, t), ttl=ttl, rdata=rd))
        if not reply.rr:
            reply.add_auth(self.soa(zone))
        return reply


# ===========================================================================
# WHOIS (RFC 3912) - 도메인 질의와 Team Cymru 형식(" -v IP") 질의
# ===========================================================================
class WhoisHandler(socketserver.StreamRequestHandler):
    def handle(self):
        q = self.rfile.readline(512).decode(errors="ignore").strip()
        self.wfile.write(whois_answer(q).encode())


def whois_answer(q):
    who = load("whois.json")
    m = re.search(r"\b(\d+\.\d+\.\d+\.\d+)\b", q)
    if m:
        ip = m.group(1)
        verbose = "-v" in q
        row = None
        for n in load("asn.json"):
            if ipaddress.ip_address(ip) in ipaddress.ip_network(n["prefix"]):
                row = n
        if verbose:
            hdr = "AS      | IP               | BGP Prefix          | CC | Registry | Allocated  | AS Name\n"
            if not row:
                return hdr + f"NA      | {ip:<16} | NA                  | NA | NA       | NA         | NA\n"
            return hdr + (f"{row['asn']:<7} | {ip:<16} | {row['prefix']:<19} | {row['cc']} | {row['registry']:<8} | "
                          f"{row['allocated']} | {row['as_name']}, {row['cc']}\n")
        hdr = "AS      | IP               | AS Name\n"
        return hdr + (f"{row['asn']:<7} | {ip:<16} | {row['as_name']}, {row['cc']}\n" if row else f"NA      | {ip:<16} | NA\n")
    dom = q.lower().strip()
    if dom in who:
        return who[dom]
    return f'No match for "{q.upper()}".\n>>> Last update of WHOIS database: 2026-11-26T00:00:00Z <<<\n'


class TCPServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


# ===========================================================================
# OSINT 서비스 미러 (Host 헤더로 서비스 구분)
# ===========================================================================
app = Flask(__name__)
app.json.sort_keys = False
app.json.ensure_ascii = False


def host():
    return request.host.split(":")[0].lower()


def page(title, body):
    return Response(f"<!DOCTYPE html><html><head><meta charset='utf-8'><title>{html.escape(title)}</title>"
                    "<style>body{font-family:sans-serif;margin:24px}table{border-collapse:collapse}"
                    "td,th{border:1px solid #000;padding:4px 8px;font-size:13px;vertical-align:top}"
                    "th{background:#e6e6e6}.lab{color:#a00;font-size:12px}pre{background:#f2f2f2;padding:8px}</style>"
                    f"</head><body>{body}<p class='lab'>OSINT lab mirror - simulated data</p></body></html>",
                    mimetype="text/html")


@app.route("/", defaults={"p": ""}, methods=["GET", "POST"])
@app.route("/<path:p>", methods=["GET", "POST"])
def dispatch(p):
    h = host()
    fn = ROUTES.get(h)
    if not fn:
        abort(404)
    return fn("/" + p)


# ---------------- RDAP -----------------------------------------------------
def rdap(p):
    if p == "/bootstrap/dns.json":
        return jsonify({"version": "1.0", "publication": "2026-11-01T00:00:00Z",
                        "services": [[["example"], ["https://rdap.example/"]]]})
    m = re.match(r"^/domain/([^/]+)$", p)
    if m:
        d = load("rdap_domain.json").get(m.group(1).lower())
        if not d:
            return Response(json.dumps({"errorCode": 404, "title": "Not Found"}), 404, mimetype="application/rdap+json")
        return Response(json.dumps(d, indent=2), mimetype="application/rdap+json")
    m = re.match(r"^/ip/([0-9.]+)$", p)
    if m:
        for n in load("rdap_ip.json"):
            if ipaddress.ip_address(m.group(1)) in ipaddress.ip_network(n["_prefix"]):
                n = {k: v for k, v in n.items() if k != "_prefix"}
                return Response(json.dumps(n, indent=2), mimetype="application/rdap+json")
        return Response(json.dumps({"errorCode": 404, "title": "Not Found"}), 404, mimetype="application/rdap+json")
    abort(404)


# ---------------- crt.sh ---------------------------------------------------
def like(pattern, value):
    return fnmatch.fnmatchcase(value.lower(), pattern.lower().replace("%", "*").replace("_", "?"))


def crt(p):
    q = request.args.get("q") or request.args.get("identity") or ""
    if not q:
        return page("crt.example", "<h2>crt.example</h2><form>Identity: <input name=q> <button>Search</button></form>"
                    "<p>Use % as a wildcard, e.g. %univ-portal%</p>")
    rows = [r for r in load("ct.json") if any(like(q, n) for n in r["name_value"].split("\n"))]
    rows.sort(key=lambda r: r["entry_timestamp"], reverse=True)
    if request.args.get("output") == "json":
        return jsonify([{k: v for k, v in r.items() if k != "sha256"} for r in rows])
    trs = "".join(f"<tr><td>{r['id']}</td><td>{r['entry_timestamp'][:10]}</td><td>{r['not_before'][:10]}</td>"
                  f"<td>{r['not_after'][:10]}</td><td>{html.escape(r['common_name'])}</td>"
                  f"<td>{'<br>'.join(map(html.escape, r['name_value'].split(chr(10))))}</td>"
                  f"<td>{html.escape(r['issuer_name'])}</td></tr>" for r in rows)
    return page(f"crt.example | {q}", f"<h2>Certificates matching {html.escape(q)}</h2><table><tr><th>crt.sh ID</th>"
                f"<th>Logged At</th><th>Not Before</th><th>Not After</th><th>Common Name</th><th>Matching Identities</th>"
                f"<th>Issuer Name</th></tr>{trs}</table>")


# ---------------- Shodan ---------------------------------------------------
FILTERS = {
    "org": lambda s, v: v.lower() in (s.get("org") or "").lower(),
    "asn": lambda s, v: (s.get("asn") or "").lower() == v.lower(),
    "port": lambda s, v: str(s.get("port")) == v,
    "product": lambda s, v: v.lower() in (s.get("product") or "").lower(),
    "hostname": lambda s, v: any(v.lower() in hn for hn in s.get("hostnames", [])),
    "http.title": lambda s, v: v.lower() in ((s.get("http") or {}).get("title") or "").lower(),
    "http.html_hash": lambda s, v: str((s.get("http") or {}).get("html_hash")) == v,
    "http.favicon.hash": lambda s, v: str(((s.get("http") or {}).get("favicon") or {}).get("hash")) == v,
    "ssl.jarm": lambda s, v: (s.get("ssl") or {}).get("jarm") == v,
    "ssl.cert.subject.cn": lambda s, v: v.lower() in (((s.get("ssl") or {}).get("cert") or {}).get("subject", {}).get("CN") or "").lower(),
    "ssl.cert.serial": lambda s, v: (((s.get("ssl") or {}).get("cert") or {}).get("serial") or "").lower() == v.lower(),
}


def shodan_services():
    sc = load("scan.json")
    out = []
    for h in sc["hosts"].values():
        out += h["data"]
    return out + sc["background"]


def shodan_query(q):
    terms = re.findall(r'([\w.]+):"([^"]*)"|([\w.]+):(\S+)|"([^"]*)"|(\S+)', q)
    res = shodan_services()
    for k1, v1, k2, v2, t1, t2 in terms:
        k, v = (k1 or k2), (v1 or v2)
        if k:
            f = FILTERS.get(k)
            if not f:
                return None, f"Unsupported filter in lab mirror: {k}"
            res = [s for s in res if f(s, v)]
        else:
            t = (t1 or t2).lower()
            res = [s for s in res if t in (s.get("data") or "").lower() or t in json.dumps(s.get("http") or {}).lower()]
    return res, None


def shodan(p):
    if h_is("api.shodan.example") and not request.args.get("key"):
        return jsonify({"error": "Please provide a valid API key (any value works in the lab, e.g. key=lab)"}), 401
    m = re.match(r"^/(?:shodan/)?host/(\d+\.\d+\.\d+\.\d+)$", p)
    if m:
        hst = load("scan.json")["hosts"].get(m.group(1))
        if not hst:
            return jsonify({"error": "No information available for that IP."}), 404
        if h_is("shodan.example"):
            svc = "".join(f"<h3>{s['port']}/tcp {html.escape(s.get('product') or '')}</h3><pre>{html.escape(s.get('data',''))}"
                          f"{html.escape(json.dumps({k: s[k] for k in ('http', 'ssl') if k in s}, indent=1))}</pre>"
                          for s in hst["data"])
            return page(hst["ip_str"], f"<h2>{hst['ip_str']}</h2><table><tr><th>Hostnames</th><td>{', '.join(hst['hostnames'])}</td></tr>"
                        f"<tr><th>Organization</th><td>{hst['org']}</td></tr><tr><th>ASN</th><td>{hst['asn']}</td></tr>"
                        f"<tr><th>Country</th><td>{hst['country_code']}</td></tr><tr><th>Ports</th><td>{hst['ports']}</td></tr>"
                        f"<tr><th>Last Seen</th><td>{hst['last_update'][:10]}</td></tr></table>{svc}")
        return jsonify(hst)
    if p in ("/shodan/host/search", "/shodan/host/count", "/search"):
        q = request.args.get("query", "")
        res, err = shodan_query(q)
        if err:
            return jsonify({"error": err}), 400
        page_no = max(1, int(request.args.get("page", 1)))
        if h_is("shodan.example"):
            trs = "".join(f"<tr><td><a href='/host/{s['ip_str']}'>{s['ip_str']}</a></td><td>{s['port']}</td><td>{html.escape(s.get('org',''))}</td>"
                          f"<td>{html.escape(str((s.get('http') or {}).get('title')))}</td></tr>" for s in res[:100])
            return page(q, f"<h2>Total results: {len(res)}</h2><form action='/search'><input name=query size=60 value='{html.escape(q)}'>"
                        f"<button>Search</button></form><table><tr><th>IP</th><th>Port</th><th>Org</th><th>Title</th></tr>{trs}</table>")
        if p == "/shodan/host/count":
            return jsonify({"matches": [], "total": len(res)})
        return jsonify({"matches": res[(page_no - 1) * 100: page_no * 100], "total": len(res)})
    if p == "/" and h_is("shodan.example"):
        return page("shodan.example", "<h2>shodan.example</h2><form action='/search'><input name=query size=60>"
                    "<button>Search</button></form>")
    abort(404)


def h_is(name):
    return host() == name


# ---------------- urlscan --------------------------------------------------
def urlscan(p):
    scans = load("urlscan.json")
    if p.startswith("/api/v1/search"):
        q = request.args.get("q", "")
        hits = []
        for uid, s in scans.items():
            pg = s["page"]
            ok = any(q == f"{k}:{v}" for k, v in [("domain", pg["domain"]), ("page.domain", pg["domain"]),
                                                   ("ip", pg["ip"]), ("page.ip", pg["ip"]), ("page.asn", pg["asn"])])
            if ok or q in (pg["domain"], pg["ip"]):
                hits.append({"task": s["task"], "page": pg, "_id": uid,
                             "result": f"https://urlscan.example/api/v1/result/{uid}/",
                             "screenshot": f"https://urlscan.example/screenshots/{uid}.png",
                             "stats": s["stats"]})
        return jsonify({"results": hits, "total": len(hits), "took": 3, "has_more": False})
    m = re.match(r"^/api/v1/result/([0-9a-f-]+)/?$", p)
    if m:
        s = scans.get(m.group(1))
        return jsonify(s) if s else (jsonify({"message": "Scan not found"}), 404)
    m = re.match(r"^/screenshots/([0-9a-f-]+)\.png$", p)
    if m:
        f = DATA / "screenshots" / f"{m.group(1)}.png"
        return send_file(f, mimetype="image/png") if f.exists() else abort(404)
    m = re.match(r"^/result/([0-9a-f-]+)/?$", p)
    if m and m.group(1) in scans:
        s = scans[m.group(1)]
        reqs = "".join(f"<tr><td>{r['request']['request']['method']}</td><td>{html.escape(r['request']['request']['url'])}</td>"
                       f"<td>{r['response']['response']['status']}</td><td>{r['response']['response']['remoteIPAddress']}</td></tr>"
                       for r in s["data"]["requests"])
        pg = s["page"]
        return page("urlscan " + pg["domain"], f"<h2>{html.escape(pg['url'])}</h2><p>Scanned {s['task']['time']} | "
                    f"{pg['ip']} ({pg['asnname']}, {pg['country']}) | Verdict: no classification</p>"
                    f"<img src='/screenshots/{m.group(1)}.png' width=640 style='border:1px solid #000'>"
                    f"<h3>HTTP transactions</h3><table><tr><th>Method</th><th>URL</th><th>Status</th><th>IP</th></tr>{reqs}</table>")
    if p == "/":
        return page("urlscan.example", "<h2>urlscan.example</h2><p>Search: /api/v1/search/?q=domain:NAME</p>")
    abort(404)


# ---------------- Wayback --------------------------------------------------
def wayback(p):
    snaps = load("wayback.json")
    if p == "/cdx/search/cdx":
        url = request.args.get("url", "").lower()
        hostpart = re.sub(r"^https?://", "", url).split("/")[0]
        rows = snaps.get(hostpart, [])
        limit = int(request.args.get("limit", 10000))
        parts = hostpart.split(".")
        urlkey = ",".join(reversed(parts)) + ")/"
        lines = [[urlkey, t, u, mt, st, "SHA1" + t[-6:] + "LABDIGEST", "4120"] for t, u, mt, st in rows][:limit]
        if request.args.get("output") == "json":
            return jsonify(([["urlkey", "timestamp", "original", "mimetype", "statuscode", "digest", "length"]] + lines)
                           if lines else [])
        return Response("".join(" ".join(l) + "\n" for l in lines), mimetype="text/plain")
    m = re.match(r"^/web/(\d{14})/(.+)$", p)
    if m:
        legit = (Path(__file__).resolve().parent.parent / "sites/legit/index.html")
        body = legit.read_text() if legit.exists() else "<p>archived page</p>"
        banner = (f"<div style='background:#222;color:#fff;padding:6px;font:12px sans-serif'>Lab Wayback | captured "
                  f"{m.group(1)} | {html.escape(m.group(2))}</div>")
        return Response(body.replace("<body>", "<body>" + banner), mimetype="text/html")
    abort(404)


# ---------------- CIRCL passive DNS -----------------------------------------
def pdns(p):
    m = re.match(r"^/pdns/query/(.+)$", p)
    if not m:
        abort(404)
    q = m.group(1).lower().rstrip(".")
    rows = [r for r in load("pdns.json") if r["rrname"] == q or r["rdata"] == q]
    rows.sort(key=lambda r: r["time_last"], reverse=True)
    return Response("".join(json.dumps(r) + "\n" for r in rows), mimetype="application/x-ndjson")


# ---------------- ipinfo ----------------------------------------------------
def ipinfo(p):
    m = re.match(r"^/(\d+\.\d+\.\d+\.\d+)(?:/json)?$", p)
    if not m:
        abort(404)
    g = load("geo.json").get(m.group(1))
    return jsonify(g) if g else (jsonify({"ip": m.group(1), "bogon": True}), 200)


# ---------------- URLhaus / MalwareBazaar -----------------------------------
def abusech(p):
    rep = load("reputation.json")
    if host() == "urlhaus-api.abuse.example":
        if p.rstrip("/") == "/v1/host":
            hname = (request.form.get("host") or "").lower()
            return jsonify(rep["hosts"].get(hname, {"query_status": "no_results"}))
        if p.rstrip("/") == "/v1/url":
            u = request.form.get("url") or ""
            for hdata in rep["hosts"].values():
                for x in hdata["urls"]:
                    if x["url"] == u:
                        return jsonify(dict(x, query_status="ok"))
            return jsonify({"query_status": "no_results"})
    if host() == "mb-api.abuse.example" and p.rstrip("/") == "/api/v1":
        if request.form.get("query") == "get_info":
            hsh = (request.form.get("hash") or "").lower()
            d = rep["hashes"].get(hsh)
            return jsonify({"query_status": "ok", "data": [d]} if d else {"query_status": "hash_not_found"})
        return jsonify({"query_status": "illegal_query"})
    abort(404)


ROUTES = {
    "rdap.example": rdap, "crt.example": crt, "api.shodan.example": shodan, "shodan.example": shodan,
    "urlscan.example": urlscan, "web.archive.example": wayback, "pdns.circl.example": pdns,
    "ipinfo.example": ipinfo, "urlhaus-api.abuse.example": abusech, "mb-api.abuse.example": abusech,
}


# ===========================================================================
def main():
    global DATA
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", default=str(DATA))
    ap.add_argument("--dns-ip", default=None)
    ap.add_argument("--whois-ip", default="192.0.2.43")
    ap.add_argument("--http", default="127.0.0.1:8080")
    a = ap.parse_args()
    DATA = Path(a.data)
    cfg = load("labconfig.json")
    dns_ip = a.dns_ip or cfg["dns_ip"]
    resolver = ZoneResolver()
    for tcp in (False, True):
        DNSServer(resolver, address=dns_ip, port=53, tcp=tcp).start_thread()
    ws = TCPServer((a.whois_ip, 43), WhoisHandler)
    threading.Thread(target=ws.serve_forever, daemon=True).start()
    hh, hp = a.http.split(":")
    print(f"[labnet] DNS {dns_ip}:53  WHOIS {a.whois_ip}:43  HTTP {a.http}", flush=True)
    from waitress import serve
    serve(app, host=hh, port=int(hp), threads=8, ident="labnet")


if __name__ == "__main__":
    main()
