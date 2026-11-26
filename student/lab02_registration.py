#!/usr/bin/env python3
import osint as o

for d in ["login-univ-portal.example", "univ-portal.ac.example"]:
    r = o.rdap_summary(d)
    print(f"{d}")
    print(f"  created    {r['created']}  ({o.age_days(r['created'])} days before the report)")
    print(f"  registrar  {r['registrar']}  abuse={r['abuse_email']}")
    print(f"  name srv   {', '.join(r['nameservers'])}")
    print(f"  status     {', '.join(r['status'])}\n")
