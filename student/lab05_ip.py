#!/usr/bin/env python3
import osint as o

for ip in ["203.0.113.10", "192.0.2.80"]:
    n, a, g, p = o.rdap_ip(ip), o.asn_lookup(ip), o.geo(ip), o.ptr(ip)
    print(ip)
    print(f"  IP RDAP   {n['network']} ({n['range']}), org={n['org']}")
    print(f"  ASN       {a['asn']} {a['as_name']}  prefix={a['prefix']}  registry={a['registry']}")
    print(f"  PTR       {p}")
    print(f"  Geo       {g['city']}, {g['country']}   (database estimate, not the attacker's location)")
    print(f"  Meaning   {o.network_kind(a['as_name'], p)}\n")
