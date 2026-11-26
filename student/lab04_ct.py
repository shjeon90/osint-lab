#!/usr/bin/env python3
import osint as o

seed = "login-univ-portal.example"
ours = {"univ-portal.ac.example", "univ.example"}          # 우리 기관이 실제로 쓰는 도메인

c = o.tls_certificate(seed)                                 # 능동 수집 (분석 VM 에서만)
print("Certificate presented by", seed)
print("  SAN        ", ", ".join(c["san"]))
print("  notBefore  ", c["not_before"], " issuer", c["issuer"])
print("  serial     ", c["serial"])

print("\nCT search: %univ-portal%")
for r in o.ct_search("%univ-portal%"):
    names = r["names"]
    if seed in names:
        status = "Seed and siblings (SAN)"
    elif set(names) <= set(c["san"]):
        status = "Sibling, issued earlier"
    elif any(o.registered_domain(n) in ours for n in names):
        status = "Legitimate, false match"
    else:
        status = "New: check it"
    issuer = r["issuer_name"].split("CN=")[-1]
    print(f"  {r['entry_timestamp'][:10]}  {', '.join(names):<78} {issuer:<11} {status}")
