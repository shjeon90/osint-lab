#!/usr/bin/env python3
import datetime as dt, json, re
from pathlib import Path
from urllib.parse import urlsplit
import osint as o

OUT = Path("case/out")
OUT.mkdir(exist_ok=True)
ev = json.load(open("case/events.json"))
ours = {"univ.example", "univ-portal.ac.example"}
domains = sorted({e["value"] for e in ev if e["type"] == "DOMAIN"} - ours)
ips = sorted({e["value"] for e in ev if e["type"] == "IP_ADDRESS"})
reg = {e["value"]["domain"]: e["value"] for e in ev if e["type"] == "REGISTRATION"}
gate = [e["value"] for e in ev if e["type"] == "FORM_TARGET_URL"]
sha = [e["value"] for e in ev if e["type"] == "FILE_SHA256"]
url = [e["value"] for e in ev if e["type"] == "URL"]
sender = [e["value"] for e in ev if e["type"] == "SENDER_DOMAIN"]

# ---------------- (1) Processing: 정규화, 필터링, 보강 ---------------------------
LINE = re.compile(r"^(?P<ts>\d+\.\d+)\s+\d+\s+(?P<src>\S+)\s+\S+/(?P<st>\d+)\s+\d+\s+(?P<m>\S+)\s+(?P<url>\S+)\s+\S+\s+\S+/(?P<dst>\S+)")
geo_cache = {}


def normalize(line):
    m = LINE.match(line)
    if not m:
        return None
    dst = m["dst"]
    if dst not in geo_cache:
        try:
            g = o.geo(dst)
            geo_cache[dst] = (g.get("org"), g.get("country"))
        except Exception:
            geo_cache[dst] = (None, None)
    return {"timestamp": dt.datetime.fromtimestamp(float(m["ts"]), dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "src_host": m["src"], "method": m["m"], "domain": urlsplit(m["url"]).hostname, "url": m["url"],
            "dst_ip": dst, "http_status": int(m["st"]),
            "ip_asn": geo_cache[dst][0], "ip_country": geo_cache[dst][1]}


lines = open("case/proxy_access.log").read().splitlines()
print(f"Raw proxy log lines: {len(lines)}")
print("Example (raw)       :", next(l for l in lines if "login-univ-portal" in l))
hits = [r for r in (normalize(l) for l in lines if any(d in l for d in domains)) if r and r["domain"] in domains]
print("Example (processed) :")
o.show(hits[0])
print(f"\nIR-2  Which of our users visited? -> {len({h['src_host'] for h in hits})} internal devices")
for h in hits:
    flag = "  <- submitted a form to the gate" if h["method"] == "POST" else ""
    print(f"  {h['timestamp']}  {h['src_host']:<12} {h['method']:<5} {h['url']}{flag}")
json.dump(hits, open(OUT / "visits.json", "w"), indent=1)

# ---------------- (2) Dissemination ----------------------------------------------
(OUT / "blocklist.txt").write_text("\n".join(["# domains"] + domains + ["# ip addresses"] +
                                             [i for i in ips if not i.startswith("192.0.2.")]) + "\n")
submitted = sorted({h["src_host"] for h in hits if h["method"] == "POST"})
seed = o.registered_domain(url[0])
brief = f"""# Phishing case brief (TLP:AMBER)

**Judgment: likely a credential phishing campaign aimed at our portal users (high confidence).**

| Question | Answer |
|---|---|
| PIR-1 Is this URL malicious? | Yes. {seed} was registered {reg[seed]['age_days']} days before the email and copies our login form. |
| IR-1 Who operates it, what else? | The same operator runs {len(domains) - 2} more phishing domains (shared IP, certificate SAN) on rented VPS hosting. |
| IR-2 Which users visited? | {len({h['src_host'] for h in hits})} devices. {', '.join(submitted) or 'none'} submitted the form. |
| IR-3 Where do credentials go? | {', '.join(gate)} (already reported elsewhere on 2026-10-30). |

**Actions**
1. Block the {len(domains)} domains and attacker IPs in `blocklist.txt`.
2. Reset passwords and sessions of users on {', '.join(submitted) or '-'}.
3. Report abuse to the registrar: {reg[seed]['abuse']}.
"""
(OUT / "brief.md").write_text(brief)

from pymisp import MISPEvent
e = MISPEvent()
e.info = f"Credential phishing against university portal ({seed})"
e.distribution, e.threat_level_id, e.analysis = 0, 2, 2
e.add_tag("tlp:amber")
for d in domains:
    e.add_attribute("domain", d, to_ids=True, comment="phishing infrastructure" if d not in o.registered_domain(gate[0]) else "credential gate")
for i in ips:
    if not i.startswith("192.0.2."):
        e.add_attribute("ip-dst", i, to_ids=True)
for u in url + gate:
    e.add_attribute("url", u, to_ids=True)
for h in sha:
    e.add_attribute("sha256", h, to_ids=True, comment="HTML attachment portal_notice.html")
for s in sender:
    e.add_attribute("email-src", f"it-center@{s}", to_ids=False, comment="sender address seen in the report")
(OUT / "misp_event.json").write_text(e.to_json(indent=1))
print(f"\nWrote {OUT}/blocklist.txt ({len(domains)} domains), brief.md, misp_event.json ({len(e.attributes)} attributes)")
