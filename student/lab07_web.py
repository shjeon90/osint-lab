#!/usr/bin/env python3
import osint as o

start = "https://login-univ-portal.example/"
print("Redirect chain (active, from the analysis VM):")
for h in o.redirect_chain(start):
    print(f"  {h['status']}  {h['url']}  Server={h['server']}  Location={h['location']}  Cookie={h['set_cookie']}")

html = o.HTTP.get("https://login-univ-portal.example/auth", verify=o.VERIFY, timeout=10).text
art = o.html_artifacts(html, "https://login-univ-portal.example/auth")
print("\nHTML artifacts:")
o.show(art)

print("\nurlscan (passive: read an existing public scan):")
for r in o.urlscan_search("domain:login-univ-portal.example"):
    print(f"  {r['task']['time']}  {r['page']['url']}  ip={r['page']['ip']}  title={r['page']['title']}")
    print(f"  report: https://urlscan.example/result/{r['_id']}/")

for d in ["univ-portal.ac.example", "login-univ-portal.example"]:
    snaps = o.wayback_snapshots(d)
    print(f"\nWayback {d}: {len(snaps)} snapshots {snaps[:3]}")
