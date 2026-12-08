#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception
# Copyright 2026 Vansh Singh Ruhela (rootcoder007)
# The install banners: text versions of the two logos' motifs, printed by
# install.sh and install.ps1 after the file table.
#   noqtis:  the field waves and the ring in braille dots (2 x 4 dots a
#            character), in the logo's cyan, violet and magenta
#   crimlab: the proof tree in box-drawing characters, cream and red
# Usage: python3 dev/banner.py noqtis|crimlab PREFIX sh|ps
# prints the functions to paste into the installer, ASCII only: the sh
# rows are printf formats (UTF-8 as octal escapes), the ps rows tokens.
import math, sys

def grad(t):  # logo gradient: cyan #19e3e7 -> violet #8f6df2 -> magenta #f019c8
    a, b, c = (0x19, 0xe3, 0xe7), (0x8f, 0x6d, 0xf2), (0xf0, 0x19, 0xc8)
    if t < .5:
        u = t / .5; p, q = a, b
    else:
        u = (t - .5) / .5; p, q = b, c
    return tuple(round(p[i] + (q[i] - p[i]) * u) for i in range(3))

BR = [[0x01, 0x08], [0x02, 0x10], [0x04, 0x20], [0x40, 0x80]]

def waves(W=58, H=8):
    DW, DH = 2 * W, 4 * H
    dots = [[0] * DW for _ in range(DH)]       # 1 wave, 2 ring
    cx, cy, r = DW / 2, (DH - 1) / 2, 6.5
    for k in range(5):
        f = 1.1 + .35 * k
        ph = 1.3 * k
        amp = (DH / 2 - 2) * (.55 + .1 * k)
        for X in range(DW * 3):
            x = X / 3
            t = x / (DW - 1)
            env = max(0.0, math.sin(math.pi * min(t, 1.0))) ** .8  # meet at the ends
            y = cy + amp * env * math.sin(2 * math.pi * f * t + ph)
            xi, yi = int(x), int(round(y))
            if 0 <= yi < DH and math.hypot(xi - cx, (yi - cy) * 1.0) > r + 1.5:
                dots[yi][xi] = 1
    for a in range(1440):                         # the ring, two dots thick
        th = 2 * math.pi * a / 1440
        for rr in (r, r - .8):
            xi = int(round(cx + rr * math.cos(th)))
            yi = int(round(cy + rr * math.sin(th)))
            if 0 <= yi < DH and 0 <= xi < DW:
                dots[yi][xi] = 2
    rows = []
    for cyy in range(H):
        row = []
        for cxx in range(W):
            bits, ring = 0, False
            for dy in range(4):
                for dx in range(2):
                    v = dots[4 * cyy + dy][2 * cxx + dx]
                    if v:
                        bits |= BR[dy][dx]
                        ring = ring or v == 2
            if not bits:
                row.append((" ", None))
            else:
                col = (0xff, 0xff, 0xff) if ring else grad(cxx / (W - 1))
                row.append((chr(0x2800 + bits), col))
        rows.append(row)
    while rows and all(c == " " for c, _ in rows[0]): rows.pop(0)
    while rows and all(c == " " for c, _ in rows[-1]): rows.pop()
    return rows

CREAM, RED, GREY = (0xe9, 0xe3, 0xd3), (0xe0, 0x53, 0x3d), (0x8a, 0x8f, 0x98)

def tree():  # the logo's proof tree at its own proportions, 14 x 6
    art = [
        " ○ ○  ●  ○ ○",
        "━━━━━ ━━━━━━━",
        "  ▣      ▣",
        " ━━━━━━━━━━━",
        "    ┣━━ ██",
        "━━━━━━━━━━━━━━",
    ]
    red = {(0, 6), (4, 8), (4, 9)}
    rows = []
    for y, line in enumerate(art):
        rows.append([(ch, None if ch == " " else (RED if (y, x) in red else (GREY if y == 5 else CREAM)))
                     for x, ch in enumerate(line)])
    return pad(rows)

def pad(tree, W=28, H=10):
    # the proof tree in the middle of a 28 x 10 field
    rows = [[(" ", None)] * W for _ in range(H)]
    tw = max(len(t) for t in tree)
    top, left = (H - len(tree)) // 2, (W - tw) // 2
    for y, t in enumerate(tree):
        for x, cell in enumerate(t):
            if cell[1]:
                rows[top + y][left + x] = cell
    return rows

def sh_row(row):
    s, last = [], None
    for ch, col in row:
        if col and col != last:
            s.append("\\033[38;2;%d;%d;%dm" % col); last = col
        if ord(ch) < 128:
            s.append(ch)
        else:
            s.append("".join("\\%03o" % b for b in ch.encode()))
    return "".join(s).rstrip() + "\\033[0m"

def ps_row(row):
    t, last = [], None
    while row and row[-1][0] == " ":
        row = row[:-1]
    for ch, col in row:
        if col and col != last:
            t.append("c%02x%02x%02x" % col); last = col
        t.append("%x" % ord(ch))
    return " ".join(t)

def title(word, cols):
    # spaced capitals, one colour a letter
    sh = "".join("\\033[1;38;2;%d;%d;%dm%s " % (c + (l,)) for l, c in zip(word, cols))
    return sh.rstrip() + "\\033[0m"

def gradcols(n):
    return [grad(i / (n - 1)) for i in range(n)]

PK = {
  "noqtis": dict(rows=waves(), word="NOQTIS", cols=gradcols(6),
                 tag="post-quantum seals for the files your results came from",
                 next=[("make a key", "noqtis keygen -a ML-DSA-65 -o me"),
                       ("seal a folder", "noqtis seal -k me results/"),
                       ("check it", "noqtis check -p me.pub results/"),
                       ("every command", "noqtis help")]),
  "crimlab": dict(rows=tree(), word="CRIMLAB",
                  cols=[CREAM] * 4 + [RED] + [CREAM] * 2,
                  tag="criminology and sociolegal statistics from the shell",
                  next=[("every function", "crimlab -l"),
                        ("one function", "crimlab help orrisk"),
                        ("all options", "crimlab -h")]),
}

def sh(pkg, pre):
    p = PK[pkg]
    o = []
    o += ["# %sbanner VER: the logo's motif, the name and the tagline, after the" % pre,
          "# file table, on a UTF-8 terminal only: 24-bit colour when COLORTERM",
          "# says the terminal has it, the same characters uncoloured otherwise.",
          "# %snext: the first commands to try. Rows generated by dev/banner.py." % pre,
          "%sbanner() {" % pre,
          '  case "${LC_ALL:-${LC_CTYPE:-${LANG:-}}}" in',
          "    *[Uu][Tt][Ff]-8* | *[Uu][Tt][Ff]8*) ;;",
          "    *) return 0 ;;",
          "  esac",
          '  case "${COLORTERM:-}" in',
          "    truecolor | 24bit) bnc=1 ;;",
          "    *) bnc=0 ;;",
          "  esac",
          "  printf '\\n' >&2",
          "  while IFS= read -r bnrow; do",
          '    [ "$bnc" = 1 ] ||',
          "      bnrow=$(printf '%s\\n' \"$bnrow\" | sed 's/\\\\033\\[[0-9;]*m//g')",
          "    # shellcheck disable=SC2059 # each row is a format: escapes only",
          '    printf "  $bnrow\\n" >&2',
          "    sleep 0.04 2>/dev/null || :",
          "  done <<'EOF'"]
    o += [sh_row(r) for r in p["rows"]]
    o += ["EOF",
          "  bnt='%s'" % title(p["word"], p["cols"]),
          '  [ "$bnc" = 1 ] ||',
          "    bnt=$(printf '%s\\n' \"$bnt\" | sed 's/\\\\033\\[[0-9;]*m//g')",
          "  # shellcheck disable=SC2059",
          "  printf \"\\n  $bnt  \\033[2m%%s\\033[0m\\n  \\033[2m%s\\033[0m\\n\" \"$1\" >&2" % p["tag"],
          "}",
          "%snext() {" % pre,
          "  printf '\\n' >&2"]
    for k, v in p["next"]:
        o.append("  printf '  \\033[2m%%-16s\\033[0m%%s\\n' '%s:' '%s' >&2" % (k, v))
    o += ["}"]
    return "\n".join(o) + "\n"

def ps(pkg, pre):
    p = PK[pkg]
    rows = ",\n".join("    '%s'" % ps_row(r) for r in p["rows"])
    tl = " ".join("c%02x%02x%02x %x" % (c + (ord(l),)) for l, c in zip(p["word"], p["cols"]))
    nx = ",\n".join("    @('%s:', '%s')" % kv for kv in p["next"])
    return f"""  # The logo's motif, the name and the tagline after the file table,
  # then the first commands: 24-bit colour in Windows Terminal or where
  # COLORTERM says so, the same characters uncoloured otherwise. Rows are
  # tokens (cRRGGBB a colour, else a hex code point), from dev/banner.py.
  function Write-Row([string]$row, [string]$tail = '') {{
    $e = [char]27
    $c = $env:WT_SESSION -or ($env:COLORTERM -in 'truecolor', '24bit')
    $s = ''
    foreach ($t in ($row -split ' ')) {{
      if ($t -eq '') {{ continue }}
      if ($t[0] -eq 'c' -and $t.Length -eq 7) {{
        if ($c) {{
          $v = [Convert]::ToInt32($t.Substring(1), 16)
          $s += "${{e}}[38;2;$(($v -shr 16) -band 255);$(($v -shr 8) -band 255);$($v -band 255)m"
        }}
      }} else {{ $s += [string][char][Convert]::ToInt32($t, 16) }}
    }}
    if ($c) {{ $s += "${{e}}[0m" }}
    [Console]::Error.WriteLine("  $s$tail")
  }}
  function Write-{pre}Banner([string]$ver) {{
    $enc = [Console]::OutputEncoding
    try {{
      [Console]::OutputEncoding = [Text.Encoding]::UTF8
      [Console]::Error.WriteLine('')
      foreach ($r in @(
{rows})) {{
        Write-Row $r
        Start-Sleep -Milliseconds 40
      }}
      [Console]::Error.WriteLine('')
      Write-Row ('{tl}' -replace ' (c[0-9a-f]{{6}})', ' 20 $1') "  $ver"
      [Console]::Error.WriteLine("  {p['tag']}")
    }} finally {{ [Console]::OutputEncoding = $enc }}
  }}
  function Write-{pre}Next {{
    [Console]::Error.WriteLine('')
    foreach ($n in @(
{nx})) {{
      [Console]::Error.WriteLine(('  {{0,-16}}{{1}}' -f $n[0], $n[1]))
    }}
  }}
"""

if __name__ == "__main__":
    pkg, pre, kind = sys.argv[1:4]
    sys.stdout.write(sh(pkg, pre) if kind == "sh" else ps(pkg, pre))
