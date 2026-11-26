#!/usr/bin/env python3
import osint as o

m = o.parse_eml("case/report.eml")
print("From        :", m["from"])
print("Return-Path :", m["return_path"])
print("\nReceived hops (oldest first):")
for i, h in enumerate(m["received_hops"]):
    print(f"  {i}. {h['from']} [{h['ip']}] -> {h['by']}")
first_ext = m["received_hops"][0]
print("First external hop:", first_ext["ip"], "->", o.asn_lookup(first_ext["ip"])["as_name"])

print("\nAuthentication-Results:", m["auth_results"])
print("DKIM verified by us   :", o.dkim_verify(m["raw"]))
spf = o.dns_records("univ-notice.example", ["TXT"])["TXT"]
print("SPF record            :", spf)
sender = o.rdap_summary("univ-notice.example")
print(f"Sender domain created : {sender['created']} ({o.age_days(sender['created'])} days before the report)")

print("\nReputation:")
for a in m["attachments"]:
    r = o.bazaar_hash(a["sha256"])
    d = r["data"][0] if r["query_status"] == "ok" else {}
    print(f"  {a['filename']} sha256={a['sha256'][:16]}... -> {r['query_status']} {d.get('first_seen', '')} {d.get('tags', '')}")
for host in ["login-univ-portal.example", "collect-data.example"]:
    r = o.urlhaus_host(host)
    print(f"  {host:<28} -> {r['query_status']} {r.get('firstseen', '')}")
