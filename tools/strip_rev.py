"""Writes the camera-ready source: every \\rev{...} replaced by its content, and the
highlighting machinery (xcolor, the switch, the colour) removed from the preamble."""
import sys

src, dst = sys.argv[1], sys.argv[2]
s = open(src).read()
head, body = s.split("\\begin{document}", 1)


def unwrap(t):
    out, i = [], 0
    while True:
        j = t.find("\\rev{", i)
        if j < 0:
            out.append(t[i:])
            return "".join(out)
        out.append(t[i:j])
        k, depth = j + 5, 1
        while depth:
            c = t[k]
            if c == "\\":
                k += 2
                continue
            depth += {"{": 1, "}": -1}.get(c, 0)
            k += 1
        out.append(t[j + 5 : k - 1])
        i = k


while "\\rev{" in body:
    body = unwrap(body)
head = head[: head.index("\\usepackage{xcolor}")] + head[head.index("\\graphicspath"):]
head = head[: head.index("% ---- change highlighting")] if "% ---- change highlighting" in head else head
lines = [l for l in head.splitlines() if "rev{" not in l and "revhl" not in l and "Revision for ANTIC" not in l
         and "same source gives the clean" not in l]
s = "\n".join(lines) + "\n\n\\begin{document}" + body
assert "\\rev" not in s and "xcolor" not in s, [l for l in s.splitlines() if "\\rev" in l or "xcolor" in l][:5]
open(dst, "w").write(s)
print("ok")
