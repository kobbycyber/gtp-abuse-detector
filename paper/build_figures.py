#!/usr/bin/env python3
"""Draw the paper's figures from the result files in results/.

Each figure is written as a vector PDF and a 300 dpi PNG under paper/figures/.
Requires reportlab and pypdfium2.

    python3 paper/build_figures.py
"""
import csv
import json
from pathlib import Path

import pypdfium2
from reportlab.lib.colors import HexColor, white
from reportlab.pdfgen.canvas import Canvas

ROOT = Path(__file__).resolve().parents[1]
RES = ROOT / "results"
OUT = ROOT / "paper" / "figures"

INK = HexColor("#1b2733")
MUTED = HexColor("#5b6b7a")
RULE = HexColor("#9fb0bf")
OUTER = HexColor("#dfe7ee")      # outer headers
TPDU = HexColor("#cfe8df")       # subscriber IP packet
NEST = HexColor("#f6d7b0")       # nested GTP-U header
CTRL = HexColor("#e9cfe6")       # control-plane indicator
ACC = HexColor("#1f6f8b")
ENGINE = HexColor("#1f6f8b")
ABL = HexColor("#c7833a")
BASE = HexColor("#8a96a3")
FONT, BOLD = "Helvetica", "Helvetica-Bold"


def load(rel):
    return json.loads((RES / rel).read_text())


def txt(c, x, y, s, size=8.5, bold=False, color=INK, anchor="l"):
    c.setFont(BOLD if bold else FONT, size)
    c.setFillColor(color)
    {"l": c.drawString, "c": c.drawCentredString, "r": c.drawRightString}[anchor](x, y, s)


def box(c, x, y, w, h, fill, label=None, sub=None, size=7.5, stroke=RULE, radius=2):
    c.setStrokeColor(stroke)
    c.setLineWidth(0.6)
    c.setFillColor(fill)
    c.roundRect(x, y, w, h, radius, fill=1, stroke=1)
    if label:
        ty = y + h / 2 + (1.5 if sub else -2.5)
        txt(c, x + w / 2, ty, label, size=size, bold=True, anchor="c")
    if sub:
        txt(c, x + w / 2, y + h / 2 - 8, sub, size=size - 1, color=MUTED, anchor="c")


def arrow(c, x1, y1, x2, y2, color=ACC, width=0.9):
    import math
    c.setStrokeColor(color)
    c.setFillColor(color)
    c.setLineWidth(width)
    c.line(x1, y1, x2, y2)
    a = math.atan2(y2 - y1, x2 - x1)
    p = c.beginPath()
    p.moveTo(x2, y2)
    p.lineTo(x2 - 5 * math.cos(a - 0.4), y2 - 5 * math.sin(a - 0.4))
    p.lineTo(x2 - 5 * math.cos(a + 0.4), y2 - 5 * math.sin(a + 0.4))
    p.close()
    c.drawPath(p, fill=1, stroke=0)


def save(name, w, h, draw):
    OUT.mkdir(parents=True, exist_ok=True)
    pdf = OUT / f"{name}.pdf"
    c = Canvas(str(pdf), pagesize=(w, h), invariant=True)
    draw(c, w, h)
    c.showPage()
    c.save()
    with pypdfium2.PdfDocument(str(pdf)) as doc:
        doc[0].render(scale=300 / 72).to_pil().save(OUT / f"{name}.png", dpi=(300, 300))


# --------------------------------------------------------------------------- #
# Fig. 1  Packet constructions
# --------------------------------------------------------------------------- #
def fig_constructions(c, W, H):
    rows = [
        ("(a) Conformant uplink G-PDU", [("Outer IP", OUTER, 46), ("UDP 2152", OUTER, 44), ("GTP-U  E=1", OUTER, 56),
                                          ("PSC  QFI", OUTER, 44), ("IPv4  0x45", TPDU, 62), ("subscriber data", TPDU, 110)],
         "T-PDU starts 0x4X: decoded as IPv4"),
        ("(b) Bare-nested GTP-U", [("Outer IP", OUTER, 46), ("UDP 2152", OUTER, 44), ("GTP-U  E=1", OUTER, 56),
                                    ("PSC  QFI", OUTER, 44), ("GTP-U  0x30 0xFF", NEST, 80), ("IPv4", TPDU, 40), ("data", TPDU, 52)],
         "T-PDU starts 0x3X: not IP, not decoded as GTP-U"),
        ("(c) IP-wrapped nested GTP-U", [("Outer IP", OUTER, 46), ("UDP 2152", OUTER, 44), ("GTP-U  E=1", OUTER, 56),
                                          ("PSC  QFI", OUTER, 44), ("IPv4", TPDU, 34), ("UDP 2152", NEST, 46), ("GTP-U", NEST, 38),
                                          ("IPv4", TPDU, 34), ("data", TPDU, 20)],
         "T-PDU is IPv4: the inner UDP port leads dissectors to GTP-U"),
        ("(d) Plane crossing", [("Outer IP", OUTER, 46), ("UDP 2152", OUTER, 44), ("GTP-U  E=1", OUTER, 56),
                                ("PSC  QFI", OUTER, 44), ("IPv4  dst = core", TPDU, 74), ("SCTP, or UDP 8805 / 2123", CTRL, 98)],
         "Valid IPv4 aimed at a core address or carrying a control-plane transport"),
    ]
    x0, y = 12, H - 26
    for title, fields, note in rows:
        txt(c, x0, y + 3, title, size=8.5, bold=True)
        txt(c, W - 12, y + 3, note, size=7.5, color=MUTED, anchor="r")
        x = x0
        yb = y - 26
        for i, (lab, col, w) in enumerate(fields):
            box(c, x, yb, w, 20, col, lab, size=7)
            x += w + 2
        # bracket over the T-PDU
        tstart = x0 + sum(f[2] + 2 for f in fields[:4])
        c.setStrokeColor(ACC)
        c.setLineWidth(0.7)
        c.line(tstart, yb - 4, x - 2, yb - 4)
        c.line(tstart, yb - 4, tstart, yb - 1)
        c.line(x - 2, yb - 4, x - 2, yb - 1)
        txt(c, tstart + 2, yb - 12, "T-PDU", size=6.5, color=ACC)
        y -= 58
    lx = x0
    for lab, col in [("outer tunnel headers", OUTER), ("IP packet", TPDU), ("nested tunnel header", NEST), ("control-plane transport", CTRL)]:
        box(c, lx, 6, 10, 8, col)
        txt(c, lx + 14, 7.5, lab, size=7, color=MUTED)
        lx += 120


# --------------------------------------------------------------------------- #
# Fig. 2  Detection pipeline
# --------------------------------------------------------------------------- #
def fig_pipeline(c, W, H):
    cx, bw = 150, 250
    steps = [
        ("Frame carries a GTP-U header (UDP 2152)", None),
        ("Locate the T-PDU", "walk the extension-header chain; stop at the outer Length"),
        ("Use the dissector's layer if it is IP or GTP", "IP only if structurally valid (Table 2)"),
        ("Otherwise recover the T-PDU bytes", "nibble 4/6 and valid -> IP;  GTP gate -> nested header;  else opaque"),
        ("Evaluate R1-R4 independently", "rule exceptions are contained and counted"),
        ("Passive finding (alert only)", None),
    ]
    y = H - 10
    ys = []
    for i, (t, s_) in enumerate(steps):
        h = 30 if s_ else 22
        fill = HexColor("#fff3e2") if i == 3 else HexColor("#eef4f8")
        box(c, cx - bw / 2, y - h, bw, h, fill, t, s_, size=7.6)
        ys.append((y, y - h))
        y -= h + 13
    for (top, bot), (ntop, _) in zip(ys, ys[1:]):
        arrow(c, cx, bot, cx, ntop + 1)
    px = 312
    txt(c, px, H - 20, "Rules", size=8.5, bold=True)
    rules = [("R1", "nested GTP header whose own T-PDU", "is one valid IP datagram"),
             ("R2", "(receiver, TEID) seen from a source", "other than the first; gNB allowlist"),
             ("R3", "inner SCTP, or UDP to 8805, 2123", "or 2152 (transport indicator)"),
             ("R4", "inner destination in the configured", "set of core addresses")]
    yy = H - 30
    for rid, a, b in rules:
        box(c, px, yy - 30, 26, 30, HexColor("#e3edf3"), rid, size=8)
        txt(c, px + 32, yy - 12, a, size=7.4)
        txt(c, px + 32, yy - 23, b, size=7.4)
        yy -= 38
    mid = (ys[4][0] + ys[4][1]) / 2
    c.setStrokeColor(RULE)
    c.setLineWidth(0.8)
    c.line(px - 10, H - 30, px - 10, yy + 8)
    arrow(c, cx + bw / 2, mid, px - 12, mid, color=RULE)


# --------------------------------------------------------------------------- #
# Fig. 3  Testbed
# --------------------------------------------------------------------------- #
def fig_testbed(c, W, H):
    # networks
    c.setStrokeColor(RULE)
    c.setDash(3, 2)
    c.setFillColor(HexColor("#f7f9fb"))
    c.roundRect(8, 60, 300, H - 70, 5, fill=1, stroke=1)
    c.roundRect(316, 60, W - 324, H - 70, 5, fill=1, stroke=1)
    c.setDash()
    txt(c, 16, H - 22, "lab network 10.10.10.0/24 (internal; N2, N3)", size=7.5, color=MUTED)
    txt(c, 324, H - 22, "n6 network 10.10.20.0/24 (internal)", size=7.5, color=MUTED)
    box(c, 20, H - 82, 116, 44, HexColor("#eef4f8"), "UERANSIM v3.2.6", "gNB 10.10.10.20, 3 UEs", size=7.6)
    box(c, 20, H - 142, 116, 40, HexColor("#fff3e2"), "N3 injector", "10.10.10.66 (labelled corpus)", size=7.6)
    box(c, 20, H - 190, 116, 32, HexColor("#eef4f8"), "MongoDB 7", "10.10.10.5", size=7.6)
    # core
    box(c, 170, 74, 210, H - 104, HexColor("#e8f1ec"))
    txt(c, 178, H - 46, "Open5GS 2.8.0 core (AMF, SMF, UPF)", size=8, bold=True)
    txt(c, 178, H - 58, "N3 10.10.10.10   N6 10.10.20.10", size=7, color=MUTED)
    box(c, 182, H - 120, 120, 40, HexColor("#ffffff"), "Detector", "shares the core namespace;", size=7.6)
    txt(c, 242, H - 116, "reads N3 passively", size=6.5, color=MUTED, anchor="c")
    box(c, 182, H - 170, 120, 34, HexColor("#ffffff"), "UPF TUN ogstun", "UE pool 10.45.0.0/16", size=7.6)
    box(c, W - 118, H - 100, 100, 40, HexColor("#eef4f8"), "Lab data network", "10.10.20.100", size=7.6)
    # links
    arrow(c, 136, H - 60, 168, H - 92)
    txt(c, 146, H - 58, "N3", size=7, color=ACC)
    arrow(c, 136, H - 122, 168, H - 104)
    arrow(c, 380, H - 80, W - 120, H - 80)
    txt(c, 386, H - 74, "N6", size=7, color=ACC)
    # capture points
    marks = [(166, H - 98, "1"), (242, H - 174, "2"), (392, H - 86, "3")]
    for x, y, n in marks:
        c.setFillColor(ACC)
        c.circle(x, y, 5.5, fill=1, stroke=0)
        txt(c, x, y - 2.6, n, size=7, bold=True, color=white, anchor="c")
    # host strip
    box(c, 8, 8, W - 16, 42, HexColor("#f2f2f2"))
    txt(c, 16, 36, "Host (EC2 m7i-flex.large, Ubuntu 24.04): no route from either lab network; DOCKER-USER rules drop and count", size=7.3)
    txt(c, 16, 24, "lab-addressed packets on the uplink; a capture on the uplink (4) records any lab address that leaves.", size=7.3)
    txt(c, 16, 12, "Captures: (1) N3 at the sensor, (2) UPF decapsulated output, (3) N6, (4) host uplink.", size=7.3, color=MUTED)


# --------------------------------------------------------------------------- #
# Fig. 4  Effect of payload recovery
# --------------------------------------------------------------------------- #
def fig_recovery(c, W, H):
    plain = load("offline/heldout_plain_arms.json")["arms"]
    ext = load("offline/heldout_ext_arms.json")["arms"]
    fx = {a: v["by_label"] for a, v in load("offline/fixtures/score_s270.json")["summary"].items()}
    rows = [
        ("Held-out, plain outer header", [(a, plain[a]["recall_by_class"]["gtp_in_gtp"]["hit"], plain[a]["recall_by_class"]["gtp_in_gtp"]["total"]) for a in ("engine", "ablation", "naive")]),
        ("Held-out, PDU Session Container", [(a, ext[a]["recall_by_class"]["gtp_in_gtp"]["hit"], ext[a]["recall_by_class"]["gtp_in_gtp"]["total"]) for a in ("engine", "ablation", "naive")]),
        ("Fixtures, bare-nested in scope", [(a, fx[a]["bare_in_scope"]["any"], fx[a]["bare_in_scope"]["n"]) for a in ("engine", "ablation", "naive")]),
        ("Fixtures, hard negatives (flagged)", [(a, fx[a]["negative"]["any"], fx[a]["negative"]["n"]) for a in ("engine", "ablation", "naive")]),
    ]
    names = {"engine": ("Detector", ENGINE), "ablation": ("Recovery disabled", ABL), "naive": ("Decoded-layer baseline", BASE)}
    x0, bw = 170, W - 250
    y = H - 34
    for title, arms in rows:
        txt(c, 12, y - 14, title, size=8, bold=True)
        for i, (a, k, n) in enumerate(arms):
            yy = y - 8 - i * 11
            c.setFillColor(HexColor("#eef1f4"))
            c.rect(x0, yy - 7, bw, 8, fill=1, stroke=0)
            c.setFillColor(names[a][1])
            c.rect(x0, yy - 7, bw * (k / n if n else 0), 8, fill=1, stroke=0)
            txt(c, x0 + bw + 6, yy - 5.5, f"{k:,} / {n:,}", size=7.4)
        y -= 46
    lx = x0
    for a in ("engine", "ablation", "naive"):
        c.setFillColor(names[a][1])
        c.rect(lx, H - 14, 10, 7, fill=1, stroke=0)
        txt(c, lx + 14, H - 13, names[a][0], size=7.4, color=MUTED)
        lx += 108


# --------------------------------------------------------------------------- #
# Fig. 5  Sustained offered load
# --------------------------------------------------------------------------- #
def fig_load(c, W, H):
    rows = list(csv.DictReader(open(RES / "timing" / "sustained" / "results.tsv"), delimiter="\t"))
    secs = 30
    pts = [(int(r["rate"]), int(r["processed"]) / secs, float(r["cpu_mean"]), float(r["loss_frac"])) for r in rows]
    x0, y0, pw, ph = 52, 34, W - 120, H - 56
    xmax, ymax = 3000, 3000
    X = lambda v: x0 + pw * v / xmax
    Y = lambda v: y0 + ph * v / ymax
    c.setStrokeColor(RULE)
    c.setLineWidth(0.6)
    for v in range(0, 3001, 500):
        c.line(X(v), y0, X(v), y0 + ph)
        txt(c, X(v), y0 - 11, f"{v:,}", size=7, color=MUTED, anchor="c")
        c.line(x0, Y(v), x0 + pw, Y(v))
        txt(c, x0 - 4, Y(v) - 2.5, f"{v:,}", size=7, color=MUTED, anchor="r")
    txt(c, x0 + pw / 2, 6, "Offered load (packets per second)", size=7.8, anchor="c")
    c.saveState()
    c.translate(12, y0 + ph / 2)
    c.rotate(90)
    txt(c, 0, 0, "Processed (packets per second)", size=7.8, anchor="c")
    c.restoreState()
    c.setDash(2, 2)
    c.setStrokeColor(MUTED)
    c.line(X(0), Y(0), X(3000), Y(3000))
    c.setDash()
    txt(c, X(1900), Y(2150), "processed = offered", size=7, color=MUTED, anchor="r")
    c.setStrokeColor(ENGINE)
    c.setLineWidth(1.4)
    p = c.beginPath()
    for i, (r, proc, cpu, loss) in enumerate(pts):
        (p.moveTo if i == 0 else p.lineTo)(X(r), Y(proc))
    c.drawPath(p, stroke=1, fill=0)
    for r, proc, cpu, loss in pts:
        c.setFillColor(ENGINE)
        c.circle(X(r), Y(proc), 2.2, fill=1, stroke=0)
        if r in (250, 750, 1250):
            txt(c, X(r) - 5, Y(proc) + 4, f"{cpu:.0f}% CPU", size=6.8, color=MUTED, anchor="r")
        elif r > 1250:
            txt(c, X(r), Y(proc) - 13, f"{loss * 100:.1f}% lost", size=6.8, color=MUTED,
                anchor="c" if r < 3000 else "r")
    sat = [cpu for r, _p, cpu, _l in pts if r > 1250]
    txt(c, X(2250), Y(1500) + 8, f"{min(sat):.0f}-{max(sat):.0f}% CPU at saturation", size=6.8, color=MUTED, anchor="c")

if __name__ == "__main__":
    save("fig1_constructions", 520, 262, fig_constructions)
    save("fig2_pipeline", 520, 252, fig_pipeline)
    save("fig3_testbed", 520, 262, fig_testbed)
    save("fig4_recovery", 520, 214, fig_recovery)
    save("fig5_load", 400, 230, fig_load)
    print("figures written to", OUT)
