#!/usr/bin/env python3
import argparse, collections, datetime as dt, json
import osint as o

REPORT = dt.datetime(2026, 11, 23, tzinfo=dt.timezone.utc)
MODULES = []


def module(consumes, active=False):
    def reg(fn):
        MODULES.append((consumes, active, fn))
        return fn
    return reg


# ---------------- 모듈 ------------------------------------------------------
@module("EMAIL_FILE")
def m_email(v):
    m = o.parse_eml(v)
    for u in m["urls"]:
        yield "URL", u
    yield "MAIL_RELAY_IP", m["received_hops"][0]["ip"]
    yield "SENDER_DOMAIN", o.registered_domain(m["from"].split("@")[-1].rstrip(">"))
    for a in m["attachments"]:
        yield "FILE_SHA256", a["sha256"]


@module("URL")
def m_url(v):
    yield "DOMAIN", o.registered_domain(v)


@module("URL", active=True)
def m_page(v):
    html = o.HTTP.get(v, verify=o.VERIFY, timeout=10).text
    art = o.html_artifacts(html, v)
    for f in art["forms"]:
        yield "FORM_TARGET_URL", f["action"]
    for t in art["tracking_ids"]:
        yield "TRACKING_ID", t


@module("FORM_TARGET_URL")
def m_form(v):
    yield "GATE_DOMAIN", o.registered_domain(v)


@module("DOMAIN")
def m_rdap(v):
    r = o.rdap_summary(v)
    yield "REGISTRATION", {"domain": v, "created": r["created"], "age_days": o.age_days(r["created"]),
                           "registrar": r["registrar"], "abuse": r["abuse_email"]}


@module("DOMAIN")
def m_dns(v):
    for ip in o.dns_records(v, ["A"])["A"]:
        yield "IP_ADDRESS", ip
    for ns in o.dns_records(v, ["NS"])["NS"]:
        yield "NAMESERVER", ns


@module("DOMAIN", active=True)
def m_cert(v):
    for n in o.tls_certificate(v)["san"]:
        if n != v:
            yield "SIBLING_DOMAIN", n


@module("IP_ADDRESS")
def m_ipinfo(v):
    a = o.asn_lookup(v)
    yield "NETWORK", {"ip": v, "asn": a["asn"], "as_name": a["as_name"], "cc": a["cc"], "ptr": o.ptr(v),
                      "kind": o.network_kind(a["as_name"], o.ptr(v))}


@module("IP_ADDRESS")
def m_pdns_ip(v):
    rows = o.pdns(v)
    recent = {r["rrname"] for r in rows if r["time_last"] >= (REPORT - dt.timedelta(days=30)).timestamp()}
    if len(recent) <= 10:                       # fan-out 이 작을 때만 같은 운영자로 본다
        for n in recent:
            yield "SIBLING_DOMAIN", n


@module("NAMESERVER")
def m_pdns_ns(v):
    fo = len({r["rrname"] for r in o.pdns(v)})
    # 네임서버는 공유되는 경우가 많으므로 fan-out 만 기록하고 펼치지 않는다
    yield "KEY_FANOUT", {"key": "NS", "value": v, "fanout": fo, "strength": "weak" if fo > 1000 else "check"}


@module("SIBLING_DOMAIN")
def m_sibling(v):
    yield "DOMAIN", v


@module("GATE_DOMAIN")
def m_gate(v):
    yield "DOMAIN", v
    r = o.urlhaus_host(v)
    yield "REPUTATION", {"value": v, "status": r["query_status"], "first_seen": r.get("firstseen")}


@module("SENDER_DOMAIN")
def m_sender(v):
    r = o.rdap_summary(v)
    yield "REGISTRATION", {"domain": v, "created": r["created"], "age_days": o.age_days(r["created"]),
                           "registrar": r["registrar"], "abuse": r["abuse_email"]}


@module("MAIL_RELAY_IP")
def m_relay(v):
    yield "IP_ADDRESS", v


@module("FILE_SHA256")
def m_hash(v):
    r = o.bazaar_hash(v)
    d = r["data"][0] if r["query_status"] == "ok" else {}
    yield "REPUTATION", {"value": v, "status": r["query_status"], "first_seen": d.get("first_seen"),
                         "tags": d.get("tags")}


# ---------------- 엔진 ------------------------------------------------------
def run(seed_type, seed_value, passive):
    queue = collections.deque([(seed_type, seed_value, None)])
    seen, events = set(), []
    while queue:
        t, v, src = queue.popleft()
        key = (t, json.dumps(v, sort_keys=True))
        if key in seen:
            continue
        seen.add(key)
        events.append({"type": t, "value": v, "module": src})
        print(f"  {t:<16} {json.dumps(v, ensure_ascii=False)[:90]:<92} <- {src or 'seed'}")
        for consumes, active, fn in MODULES:
            if consumes == t and not (passive and active):
                try:
                    for nt, nv in fn(v):
                        queue.append((nt, nv, fn.__name__))
                except Exception as e:               # 출처 하나가 실패해도 나머지는 계속
                    print(f"  ! {fn.__name__} failed: {e}")
    return events


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--passive", action="store_true")
    a = ap.parse_args()
    ev = run("EMAIL_FILE", "case/report.eml", a.passive)
    json.dump(ev, open("case/events.json", "w"), indent=1, ensure_ascii=False)
    print(f"\n{len(ev)} events -> case/events.json")
    print(collections.Counter(e["type"] for e in ev))
