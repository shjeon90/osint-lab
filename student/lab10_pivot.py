#!/usr/bin/env python3
import datetime as dt
import networkx as nx
import osint as o

SEED = "login-univ-portal.example"
REPORT = dt.datetime(2026, 11, 23, tzinfo=dt.timezone.utc)
WINDOW = dt.timedelta(days=30)          # 신고 시각 앞뒤 30일 안에 관측된 기록만 같은 사건으로 본다
STRONG_MAX, MEDIUM_MAX = 10, 1000        # 강의 "Pivot Key Strength" 표의 대략적인 경계

G = nx.DiGraph()
G.add_node(SEED, kind="domain", status="known")


def strength(fanout):
    return "strong" if fanout <= STRONG_MAX else "medium" if fanout <= MEDIUM_MAX else "weak"


def in_window(r):
    last = dt.datetime.fromtimestamp(r["time_last"], dt.timezone.utc)
    return last >= REPORT - WINDOW


def edge(u, v, key, fanout, decision):
    G.add_edge(u, v, key=key, fanout=fanout, decision=decision)
    print(f"  {u:<28} --{key:<14}--> {v:<34} fanout={fanout:<5} {decision}")


print("Pivot 1: seed -> IP (A record) -> other names on the same IP")
ip = o.dns_records(SEED, ["A"])["A"][0]
G.add_node(ip, kind="ip", status="known")
edge(SEED, ip, "A record", 1, "resolves")
rows = o.pdns(ip)
recent = [r for r in rows if in_window(r)]
fo = len({r["rrname"] for r in recent})
for r in rows:
    if r["rrname"] == SEED:
        continue
    if in_window(r):
        G.add_node(r["rrname"], kind="domain", status="new")
        edge(ip, r["rrname"], "same IP", fo, f"{strength(fo)}: follow")
    else:
        G.add_node(r["rrname"], kind="domain", status="false")
        edge(ip, r["rrname"], "same IP (old)", fo, f"false link: last seen {r['last']}, IP reassigned")

print("\nPivot 2: seed -> TLS certificate -> other names in SAN")
cert = o.tls_certificate(SEED)
cnode = f"cert {cert['serial'][:8]}"
G.add_node(cnode, kind="cert", status="known")
edge(SEED, cnode, "presents", 1, "certificate")
for n in cert["san"]:
    if n != SEED:
        G.add_node(n, kind="domain", status="new")
        edge(cnode, n, "SAN entry", len(cert["san"]), "strong: follow")

print("\nPivot 3: seed IP -> favicon hash AND JARM (scan data) -> other servers")
fav = o.favicon_hash(f"https://{SEED}/kit/favicon.ico")
jrm = o.jarm(SEED)
res = o.shodan_search(f"http.favicon.hash:{fav} ssl.jarm:{jrm}")
for m in res["matches"]:
    if m["ip_str"] == ip:
        continue
    G.add_node(m["ip_str"], kind="ip", status="new")
    edge(ip, m["ip_str"], "favicon+JARM", res["total"], f"{strength(res['total'])}: follow")
    for r in o.pdns(m["ip_str"]):
        if in_window(r):
            G.add_node(r["rrname"], kind="domain", status="new")
            edge(m["ip_str"], r["rrname"], "A record", 1, "resolves")

print("\nPivot 4: seed -> name server -> other domains on it")
ns = o.dns_records(SEED, ["NS"])["NS"][0]
G.add_node(ns, kind="ns", status="known")
edge(SEED, ns, "NS", 1, "delegation")
fo = len({r["rrname"] for r in o.pdns(ns)})
G.add_node(f"{fo} domains on this NS", kind="many", status="weak")
edge(ns, f"{fo} domains on this NS", "same NS", fo, f"{strength(fo)}: set aside")

new = sorted(n for n, d in G.nodes(data=True) if d["kind"] == "domain" and d["status"] == "new")
print(f"\nNew domains found: {len(new)}")
for n in new:
    print("  ", o.defang(n))

# 그림: 흰 바탕, 검은 글씨, 새로 찾은 노드만 붉게
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
depth = nx.single_source_shortest_path_length(G, SEED)       # 출발점에서 몇 번 pivot 했는지
layers = {}
for n in G:                                                    # 발견한 순서대로 층마다 위에서 아래로
    layers.setdefault(depth.get(n, 3), []).append(n)
for d in sorted(layers)[2:]:                                   # 부모 순서대로 정렬해 선이 덜 겹치게
    prev = {n: i for i, n in enumerate(layers[d - 1])}
    layers[d].sort(key=lambda n: min(prev.get(p, 99) for p in G.predecessors(n)))
pos = {n: (d * 3.0, -i * 1.0 + (len(ns) - 1) / 2) for d, ns in layers.items() for i, n in enumerate(ns)}
plt.figure(figsize=(11, 6.2))
colors = ["#b00000" if G.nodes[n].get("status") == "new" else "black" for n in G]
styles = ["dashed" if G.edges[e]["decision"].startswith(("weak", "false")) else "solid" for e in G.edges]
nx.draw_networkx_edges(G, pos, style=styles, arrows=True, edge_color="black",
                       connectionstyle="arc3,rad=0.08", node_size=3000)
nx.draw_networkx_labels(G, pos, font_size=10, font_color="black",
                        bbox=dict(boxstyle="square", fc="white", ec="black"))
for n, c in zip(G, colors):
    if c != "black":
        x, y = pos[n]
        plt.text(x, y - 0.36, "new", color=c, fontsize=10, ha="center")
nx.draw_networkx_edge_labels(G, pos, edge_labels={e: G.edges[e]["key"] for e in G.edges}, font_size=9,
                             label_pos=0.35, bbox=dict(fc="white", ec="none"),
                             connectionstyle="arc3,rad=0.08", node_size=3000)
plt.xlim(-1.6, max(x for x, _ in pos.values()) + 1.6)
plt.axis("off")
plt.tight_layout()
plt.savefig("case/pivot_graph.png", dpi=130, facecolor="white")
print("\nSaved case/pivot_graph.png")
