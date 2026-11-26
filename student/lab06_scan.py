#!/usr/bin/env python3
import osint as o

ip = "203.0.113.10"
h = o.shodan_host(ip)
print(f"{ip}  org={h['org']}  asn={h['asn']}  ports={h['ports']}  last seen={h['last_update'][:10]}")
for s in h["data"]:
    extra = (s.get("http") or {}).get("title") or s.get("data", "").split("\n")[0]
    print(f"  {s['port']:>4}/tcp  {s.get('product', ''):<8} {extra}")

fav = o.favicon_hash("https://login-univ-portal.example/kit/favicon.ico")   # 능동
jrm = o.jarm("login-univ-portal.example")                                    # 능동
print(f"\nfavicon hash = {fav}\nJARM         = {jrm}\n")

queries = [f"http.favicon.hash:{fav}", f"ssl.jarm:{jrm}",
           f"http.favicon.hash:{fav} ssl.jarm:{jrm}"]
for q in queries:
    res = o.shodan_search(q)
    ips = [m["ip_str"] for m in res["matches"]][:5]
    print(f"{res['total']:>5} hosts  <- {q[:60]}")
    if res["total"] <= 10:
        for m in res["matches"]:
            print(f"         {m['ip_str']:<15} {m['org']:<20} {m['http']['title']}")
