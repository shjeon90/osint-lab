#!/usr/bin/env python3
import osint as o

seed = "login-univ-portal.example"
for t, v in o.dns_records(seed).items():
    print(f"{t:<6} {', '.join(v) if v else '(no answer)'}")
ip = o.dns_records(seed, ["A"])["A"][0]
print(f"PTR    {ip} -> {o.ptr(ip)}")

print(f"\nPassive DNS: IP history of {seed}")
for r in o.pdns(seed):
    if r["rrtype"] == "A":
        print(f"  {r['rdata']:<16} first {r['first']}  last {r['last']}  count {r['count']}")
