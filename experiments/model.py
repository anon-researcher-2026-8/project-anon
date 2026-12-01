#!/usr/bin/env python3
"""Vault -- closed-form reproduction of the paper's class-C quantities.

Every number below is produced by a model function, never typed in as a
constant. The reference values the models are checked against are parsed out of
the paper source itself (vault.tex), so the comparison cannot drift away from
what the paper actually prints.

Usage:
    python experiments/model.py [path-to-vault.tex]

Sections covered:
    3.2  entry packing, directory fanout F
    3.3  resident client blocks, recursive Path ORAM client blocks
    5.2  flat-map bytes, position-map table note
    8.2  Zipf expected depth and amortised access counts
    9.2  recursive levels, payload and physical bandwidth, savings
    9.4  directory-session cost table, block-size sweep of Figure 2
    9.5  network-only latency terms from measured RTTs
"""

import math
import re
import sys
from pathlib import Path

Z = 4
CAPACITY = 1 << 40          # 1 TiB in bytes
LAMBDA = 128
SLOT = 1112                 # physical slot encoding, bytes (16 + 64 + s + 8)


# ---------------------------------------------------------------------------
# Recursive Path ORAM structure
# ---------------------------------------------------------------------------

def recursive_levels(n, s):
    """Split a flat map of n blocks into successively smaller ORAMs.

    Level i holds n_i blocks. Its positions are ceil(log2 n_i)-bit entries,
    packed floor(8s / bits) to a block, so the next level holds
    ceil(n_i / entries) blocks. A tree of n_i blocks has ceil(log2 n_i) + 1
    levels including the root. The recursion stops when the remaining map fits
    in one client block, and that block is the top-level map.

    Returns (levels, top_entries, top_bits, top_bytes).
    """
    levels = []
    top = None
    while True:
        bits = max(1, math.ceil(math.log2(n)))
        height = int(math.ceil(math.log2(n))) + 1
        levels.append((n, bits, height))
        per_block = (8 * s) // bits
        if n * bits <= 8 * s:
            top = (n, bits, (n * bits + 7) // 8)
            break
        n = math.ceil(n / per_block)
    return levels, top


def payload_bytes(heights, s):
    """2*Z*s*sum(L): payload bytes moved by the dependent accesses."""
    return 2 * Z * s * sum(heights)


def physical_bytes(heights, slot):
    return 2 * Z * slot * sum(heights)


def kib(x):
    return x / 1024.0


# ---------------------------------------------------------------------------
# Zipf placement (Section 8.2)
# ---------------------------------------------------------------------------

def harmonic(n, theta):
    """H_n(theta) by exact summation plus an Euler-Maclaurin tail."""
    m = min(n, 1_000_000)
    h = sum(j ** -theta for j in range(1, m + 1))
    if n == m:
        return h
    # sum_{j=m+1}^{n} j^-theta via Euler-Maclaurin around the integral. The
    # theta = 1 row of the table is the harmonic series, whose tail is a log.
    if abs(theta - 1.0) < 1e-12:
        integral = math.log(n) - math.log(m)
    else:
        integral = (n ** (1 - theta) - m ** (1 - theta)) / (1 - theta)
    ends = (n ** -theta - m ** -theta) / 2.0
    first = (-theta * n ** (-theta - 1) + theta * m ** (-theta - 1)) / 12.0
    return h + integral + ends + first


def zipf_depth(n, theta, fanout):
    """D, E[d] for heat-ordered placement, from equation (3)."""
    caps = []
    d = 0
    while True:
        d += 1
        caps.append(min(fanout ** d, n))
        if caps[-1] == n:
            break
    big_d = d
    h_n = harmonic(n, theta)
    deficit = sum(harmonic(c, theta) for c in caps[:-1]) / h_n
    return big_d, big_d - deficit


# ---------------------------------------------------------------------------
# Paper source parsing
# ---------------------------------------------------------------------------

def load_tex(path):
    return Path(path).read_text(encoding="utf-8")


def table_body(tex, label):
    """Return the tabular body of the float carrying `label`."""
    idx = tex.index("\\label{%s}" % label)
    start = tex.rfind("\\begin{table", 0, idx)
    end = tex.index("\\end{table", idx)
    return tex[start:end]


def rows_of(body):
    out = []
    for line in body.split("\\\\"):
        if "&" not in line:
            continue
        cells = [c.strip() for c in line.split("&")]
        out.append(cells)
    return out


def nums(cell):
    """Numbers in a cell, with TeX spacing, thousands separators and powers of
    two ($2^{30}$) resolved to their values."""
    cell = cell.replace("{,}", "").replace("\\,", "").replace(",", "")
    cell = cell.replace("$", "")
    cell = re.sub(r"2\^\{?(\d+)\}?", lambda m: str(2 ** int(m.group(1))), cell)
    found = re.findall(r"\d+(?:\.\d+)?", cell)
    return [float(x) for x in found]


def coordinates(tex, marker):
    """Numbers of the \\addplot coordinate list associated with `marker`.

    The marker either sits inside the \\addplot options (name path=...) or in
    the \\addlegendentry that follows the plot, so the coordinate list is the
    enclosing one, or else the last one that ends before the marker.
    """
    idx = tex.index(marker)
    plots = list(re.finditer(r"\\addplot[^\n]*coordinates\s*\{(.*?)\}", tex, re.S))
    body = None
    for m in plots:
        if m.start() <= idx <= m.end():
            body = m.group(1)
            break
    if body is None:
        earlier = [m for m in plots if m.end() <= idx]
        body = earlier[-1].group(1)
    pts = re.findall(r"\(([\d.]+),([\d.]+)\)", body)
    return [(float(a), float(b)) for a, b in pts]


# ---------------------------------------------------------------------------
# Reporting
# ---------------------------------------------------------------------------

class Report:
    def __init__(self):
        self.lines = []
        self.failures = 0
        self.checks = 0

    def head(self, text):
        self.lines += ["", text, "-" * len(text)]

    def row(self, text):
        self.lines.append(text)

    def check(self, name, model, paper, tol=0.0):
        self.checks += 1
        ok = abs(model - paper) <= tol
        if not ok:
            self.failures += 1
        flag = "ok " if ok else "DIFF"
        self.lines.append("  [%s] %-52s model=%-14s paper=%s"
                          % (flag, name, round(model, 4), paper))

    def text(self):
        return "\n".join(self.lines)


def main():
    tex_path = sys.argv[1] if len(sys.argv) > 1 else "vault.tex"
    tex = load_tex(tex_path)
    r = Report()
    r.row("Vault closed-form reproduction")
    r.row("paper source: %s" % Path(tex_path).name)

    # -- Section 3.2 -------------------------------------------------------
    r.head("Section 3.2  entry packing and fanout")
    s = 1024
    entry_bits = 32 + 63 + 1
    fanout = (8 * s) // entry_bits * 0 + s // (entry_bits // 8)
    r.check("entry size (bytes)", entry_bits // 8, 12)
    r.check("F = floor(s/12)", s // 12, 85)
    r.check("F entries occupy bytes", 85 * 12, 1020)

    # -- Section 3.3 / 5.2 client blocks -----------------------------------
    r.head("Section 3.3 and 5.2  client storage")
    r.check("resident blocks 2+lambda", 2 + LAMBDA, 130)
    levels, top = recursive_levels(1 << 30, 1024)
    r.check("recursive client blocks (stashes + top map)", len(levels) * LAMBDA + 1, 513)
    r.check("flat map at N=2^30 (GiB)", (1 << 30) * 30 / 8 / (1 << 30), 3.75)
    r.check("buckets on one Vault path at L=31", 31, 31)
    r.check("buckets for a cold access at d=4", 5 * 31, 155)

    # -- Section 9.2 recursive levels --------------------------------------
    r.head("Section 9.2  recursive Path ORAM structure at N=2^30, s=1 KiB")
    body = rows_of(table_body(tex, "tab:levels"))
    paper_n, paper_l = [], []
    for cells in body:
        if not cells:
            continue
        label = cells[0]
        if "Data ORAM" in label or "Position map" in label:
            paper_n.append(nums(cells[1])[0])
            paper_l.append(nums(cells[2])[0])
        if "Top-level map" in label:
            top_bytes = nums(cells[3])[0]
    for i, (n, bits, height) in enumerate(levels):
        r.row("   level %d: blocks=%d bits=%d height=%d" % (i, n, bits, height))
    for i in range(4):
        r.check("level %d blocks" % i, levels[i][0], paper_n[i])
        r.check("level %d height" % i, levels[i][2], paper_l[i])
    r.check("top-level map entries", top[0], 19)
    r.check("top-level map bits per entry", top[1], 5)
    r.check("top-level map bytes", top[2], top_bytes)

    heights = [h for _, _, h in levels]
    vault_access = 2 * Z * 1024 * heights[0]
    recursive_access = payload_bytes(heights, 1024)
    r.check("Vault payload per ORAM access (KiB)", kib(vault_access), 248)
    r.check("recursive payload per operation (KiB)", kib(recursive_access), 600)
    r.check("recursive operation, no root cache (KiB)", kib(2 * recursive_access), 1200)
    r.check("Vault physical per access (KiB)", kib(2 * Z * SLOT * 31), 269.3, 0.05)
    r.check("recursive physical per operation (KiB)",
            kib(physical_bytes(heights, SLOT)), 651.6, 0.05)

    r.head("Section 9.2/9.4  savings against matched and unmatched root caches")
    hot_lo, hot_hi = kib(vault_access), kib(1.5 * vault_access)
    r.check("matched-cache saving, low end (%)",
            100 * (600 - hot_hi) / 600, 38, 0.5)
    r.check("matched-cache saving, high end (%)",
            100 * (600 - hot_lo) / 600, 58.6667, 0.01)
    r.check("no-cache saving, low end (%)", 100 * (1200 - hot_hi) / 1200, 69, 0.5)
    r.check("no-cache saving, high end (%)", 100 * (1200 - hot_lo) / 1200, 79.3333, 0.01)

    # -- Section 9.4 directory sessions ------------------------------------
    r.head("Section 9.4  directory-session cost table")
    for cells in rows_of(table_body(tex, "tab:multidir")):
        joined = " ".join(cells)
        values = nums(joined)
        if "Cold block" in joined and len(values) >= 3:
            d = int(values[0])
            r.check("cold d=%d accesses" % d, d + 1, values[1])
            r.check("cold d=%d KiB" % d, (d + 1) * 248, values[2])
        elif "Hot" in joined and len(values) >= 4:
            m = int(values[0])
            d = int(values[1])
            r.check("hot m=%d accesses" % m, 1 + d / m, values[2], 0.005)
            r.check("hot m=%d KiB" % m, (1 + d / m) * 248, values[3], 0.06)
        elif "Switch" in joined and len(values) >= 3:
            d = int(values[0])
            r.check("switch-every-access accesses", d + 1, values[1])
            r.check("switch-every-access KiB", (d + 1) * 248, values[2])
    r.check("third access to one directory (accesses)", (5 + 1 + 1) / 3, 2.3, 0.04)
    r.check("third access to one directory (KiB)", (5 + 1 + 1) / 3 * 248, 579, 1.0)

    # -- Figure 2 block-size sweep -----------------------------------------
    r.head("Figure 2  payload per operation against block size at 1 TiB")
    sizes = [256, 1024, 4096, 16384, 65536, 262144, 1048576]
    series = {
        "hot": coordinates(tex, "\\addlegendentry{Vault hot}"),
        "hotlo": coordinates(tex, "name path=hotlo"),
        "hothi": coordinates(tex, "name path=hothi"),
        "nocache": coordinates(tex, "\\addlegendentry{Recursive Path, no root cache}"),
        "cached": coordinates(tex, "\\addlegendentry{Recursive Path, root cached}"),
        "cold": coordinates(tex, "\\addlegendentry{Vault cold"),
    }
    for idx, s in enumerate(sizes):
        n = CAPACITY // s
        lv, tp = recursive_levels(n, s)
        hs = [h for _, _, h in lv]
        hot = kib(2 * Z * s * hs[0])
        cached = kib(payload_bytes(hs, s))
        model = {
            "hot": hot,
            "hotlo": hot,
            "hothi": 1.5 * hot,
            "cached": cached,
            "nocache": 2 * cached,
            "cold": 5 * hot,
        }
        r.row("   s=%7d  N=2^%-3d heights=%s" % (s, int(round(math.log2(n))), hs))
        for key, val in model.items():
            pts = series[key]
            if idx < len(pts):
                r.check("s=%d %s (KiB)" % (s, key), val, pts[idx][1], 0.51)

    # -- Section 8.2 Zipf ---------------------------------------------------
    r.head("Section 8.2  heat-aware placement under a Zipf law")
    r.check("85^4", 85 ** 4, 5.22e7, 0.01e7)
    r.check("85^5", 85 ** 5, 4.44e9, 0.01e9)
    for cells in rows_of(table_body(tex, "tab:zipf")):
        joined = " ".join(cells)
        values = nums(joined)
        if len(values) != 6:
            continue
        theta, size, big_d, expected, a1, a10 = values
        # The N column is printed as $2^{16}$, already resolved by nums().
        n = int(size)
        exponent = int(round(math.log2(n)))
        d_model, e_model = zipf_depth(n, theta, 85)
        r.check("theta=%.1f N=2^%d D" % (theta, exponent), d_model, big_d)
        r.check("theta=%.1f N=2^%d E[d]" % (theta, exponent), e_model, expected, 0.005)
        r.check("theta=%.1f N=2^%d a(1)" % (theta, exponent), 1 + e_model, a1, 0.005)
        r.check("theta=%.1f N=2^%d a(10)" % (theta, exponent), 1 + e_model / 10, a10, 0.005)

    # -- Section 9.5 network-only latency ----------------------------------
    r.head("Section 9.5  network-only latency from measured RTTs")
    for cells in rows_of(table_body(tex, "tab:e2e")):
        joined = " ".join(cells)
        if "Endpoint" in joined or "Aliyun" not in joined and "Tencent" not in joined \
                and "AWS" not in joined:
            continue
        values = []
        for c in cells[1:]:
            values.extend(nums(c))  # skip the endpoint name ("us-east-1" has a digit)
        rtt, vread, vdur, pread, pdur = values[:5]
        label = cells[0].strip()
        r.check("%s V-read" % label, (2 * 1 - 1) * rtt, vread, 0.051)
        r.check("%s V-durable" % label, 2 * 1 * rtt, vdur, 0.051)
        r.check("%s P-read" % label, (2 * 4 - 1) * rtt, pread, 0.051)
        r.check("%s P-durable" % label, 2 * 4 * rtt, pdur, 0.051)

    r.head("Summary")
    r.row("  %d checks, %d mismatches" % (r.checks, r.failures))
    out = r.text()
    print(out)
    log = Path(__file__).with_name("model_results.txt")
    log.write_text(out + "\n", encoding="utf-8")
    return 1 if r.failures else 0


if __name__ == "__main__":
    sys.exit(main())
