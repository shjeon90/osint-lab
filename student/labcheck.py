#!/usr/bin/env python3
import os, subprocess, sys
import osint as o

checks = []


def check(name, fn):
    try:
        detail = fn()
        checks.append(True)
        print(f"[ OK ] {name:<34} {detail}")
    except Exception as e:
        checks.append(False)
        print(f"[FAIL] {name:<34} {type(e).__name__}: {str(e)[:70]}")


check("DNS (lab resolver)", lambda: o.dns_records("login-univ-portal.example", ["A"])["A"][0])
check("Reverse DNS", lambda: o.ptr("203.0.113.10"))
check("TLS trust (lab root CA)", lambda: o.redirect_chain("https://login-univ-portal.example/")[0]["status"])
check("WHOIS (TCP 43)", lambda: o.whois_raw("login-univ-portal.example").splitlines()[0])
check("RDAP", lambda: o.rdap_summary("login-univ-portal.example")["created"])
check("Team Cymru WHOIS", lambda: o.asn_lookup("203.0.113.10")["asn"])
check("CT search (crt)", lambda: f"{len(o.ct_search('%univ-portal%'))} certificates")
check("Passive DNS", lambda: f"{len(o.pdns('203.0.113.10'))} records")
check("Scan data (shodan)", lambda: o.shodan_host("203.0.113.10")["org"])
check("urlscan", lambda: f"{len(o.urlscan_search('domain:login-univ-portal.example'))} scan")
check("Wayback CDX", lambda: f"{len(o.wayback_snapshots('univ-portal.ac.example'))} snapshots")
check("IP geolocation", lambda: o.geo("203.0.113.10")["country"])
check("URLhaus / MalwareBazaar", lambda: o.urlhaus_host("collect-data.example")["query_status"])
check("Case files", lambda: f"{len(open('case/proxy_access.log').readlines())} log lines, report.eml "
      f"{os.path.getsize('case/report.eml')} bytes")
def dig():
    out = subprocess.run(["dig", "+short", "login-univ-portal.example"], capture_output=True, text=True,
                         timeout=5).stdout.strip()
    if out != "203.0.113.10":
        raise RuntimeError("system resolver does not reach the lab DNS (see README: troubleshooting)")
    return out


check("dig via system resolver", dig)


def browser():
    from playwright.sync_api import sync_playwright
    with sync_playwright() as pw:
        b = pw.chromium.launch(headless=True, args=["--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE *.example"])
        p = b.new_page()
        p.goto("https://login-univ-portal.example/auth")
        t = p.title()
        b.close()
        return t


check("Browser for the agent", browser)
if any(os.environ.get(k) for k in ("OPENAI_API_KEY", "ANTHROPIC_API_KEY", "GEMINI_API_KEY")):
    print("[INFO] LLM API key found:", os.environ.get("LLM_PROVIDER", "openai"))
else:
    print("[INFO] No LLM API key set. Lab 8 still runs with --policy rule.")
print(f"\n{sum(checks)}/{len(checks)} checks passed")
sys.exit(0 if all(checks) else 1)
