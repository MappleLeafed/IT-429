"""
Render paper/main.tex as a Word document.

Springer's Word template is a separate artefact with its own named styles; this
produces the manuscript's content as editable .docx -- headings, OMML equations,
a real Word table and the figures -- for pasting into that template or for
reviewers who want to track changes.

The LaTeX stays the source of truth. Run after pdflatex+bibtex, since the
reference list is taken from main.bbl.

    python tools/make_docx.py
"""

import os
import re
import shutil
import subprocess
import tempfile

PAPER = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "paper")
MAIN = os.path.join(PAPER, "main.tex")
BBL = os.path.join(PAPER, "main.bbl")
OUT = os.path.join(PAPER, "main.docx")
FLOW_PNG = "fig_flow.png"


def run(cmd, cwd):
    p = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True)
    if p.returncode:
        raise SystemExit(f"{cmd[0]} failed:\n{p.stdout[-2000:]}\n{p.stderr[-2000:]}")
    return p.stdout


def render_tikz(src):
    """The message-flow figure is TikZ; Word needs a raster. Returns its PNG path."""
    m = re.search(r"\\begin\{tikzpicture\}.*?\\end\{tikzpicture\}", src, re.S)
    if not m:
        return None
    doc = (
        "\\documentclass[border=4pt]{standalone}\n"
        "\\usepackage{amsmath}\\usepackage{tikz}\n"
        "\\usetikzlibrary{arrows.meta}\n"
        "\\begin{document}\n" + m.group(0) + "\n\\end{document}\n"
    )
    tmp = tempfile.mkdtemp()
    with open(os.path.join(tmp, "flow.tex"), "w", newline="\n") as f:
        f.write(doc)
    run(["pdflatex", "-interaction=nonstopmode", "flow.tex"], tmp)
    run(["pdftoppm", "-png", "-r", "300", "flow.pdf", "flow"], tmp)
    produced = next(f for f in sorted(os.listdir(tmp)) if f.startswith("flow-") and f.endswith(".png"))
    dest = os.path.join(PAPER, "figures", FLOW_PNG)
    shutil.copy(os.path.join(tmp, produced), dest)
    return dest


def _span(cmd, src):
    """(start, arg_start, end) of \\cmd{...}, counting braces so nesting is safe."""
    i = src.find("\\" + cmd + "{")
    if i < 0:
        return None
    j = i + len(cmd) + 2
    depth = 1
    while j < len(src) and depth:
        depth += {"{": 1, "}": -1}.get(src[j], 0)
        j += 1
    return i, i + len(cmd) + 2, j - 1


def grab(cmd, src):
    sp = _span(cmd, src)
    return src[sp[1]:sp[2]] if sp else None


def drop(cmd, src):
    sp = _span(cmd, src)
    return src[:sp[0]] + src[sp[2] + 1:] if sp else src


def number_citations(src, bbl):
    """pandoc drops \\cite when the bibliography is a thebibliography it cannot
    resolve, so substitute the numbers bibtex already assigned."""
    order = re.findall(r"\\bibitem\{([^}]*)\}", bbl)
    num = {k: i + 1 for i, k in enumerate(order)}

    def one(m):
        keys = [k.strip() for k in m.group(1).split(",")]
        return "[" + ",".join(str(num[k]) for k in keys if k in num) + "]"

    return re.sub(r"\\cite\{([^}]*)\}", one, src)


def to_pandoc_source(src):
    """llncs is not a class pandoc knows; reduce the file to portable LaTeX."""
    # the TikZ float becomes an ordinary image
    src = re.sub(
        r"\\resizebox\{[^}]*\}\{!\}\{%?\s*\\begin\{tikzpicture\}.*?\\end\{tikzpicture\}\}",
        f"\\\\includegraphics[width=\\\\textwidth]{{{FLOW_PNG}}}",
        src,
        flags=re.S,
    )
    # \input is not followed by pandoc, so splice the generated tables in
    def splice(m):
        with open(os.path.join(PAPER, m.group(1) + ".tex")) as f:
            return f.read()
    src = re.sub(r"\\input\{([^}]+)\}", splice, src)
    # the reference list, resolved, from bibtex's output
    with open(BBL) as f:
        bbl = f.read()
    # a lambda, because the .bbl is full of backslashes re.sub would read as escapes
    src = number_citations(src, bbl)
    src = re.sub(r"\\bibliographystyle\{[^}]*\}\s*\\bibliography\{[^}]*\}", lambda _: bbl, src)
    # llncs-only markup
    src = src.replace("\\documentclass[runningheads]{llncs}", "\\documentclass{article}")
    # keep the affiliation: llncs puts it in \institute, article has nowhere for it,
    # so it becomes the first paragraph after the title block
    aff = grab("institute", src)
    for cmd in ("titlerunning", "authorrunning", "institute"):
        src = drop(cmd, src)
    if aff:
        text = " ".join(aff.replace("\\\\", " ").replace("\\email{", "{").split())
        authors = grab("author", src)
        if authors:
            src = src.replace("\\author{" + authors + "}",
                              "\\author{" + authors + " \\and " + text + "}", 1)
    src = re.sub(r"\\usepackage\{tikz\}|\\usetikzlibrary\{[^}]*\}", "", src)
    kw = grab("keywords", src)
    if kw:
        src = drop("keywords", src)
        src = src.replace("\\end{abstract}",
                          "\\textbf{Keywords: }" + kw.replace("\\and", "\u00b7")
                          + "\n\\end{abstract}", 1)
    src = re.sub(r"\\begin\{proof\}\[Argument\]", "\\\\paragraph{Argument.}", src)
    src = src.replace("\\end{proof}", "").replace("\\qed", "")
    # propositions lose their environment, so number them by hand and resolve the
    # \ref that would otherwise print as a raw label
    labels = re.findall(r"\\begin\{proposition\}\\label\{([^}]*)\}", src)
    counter = iter(range(1, len(labels) + 2))
    src = re.sub(
        r"\\begin\{proposition\}(?:\\label\{[^}]*\})?",
        lambda _: f"\\paragraph{{Proposition {next(counter)}.}}",
        src,
    )
    src = src.replace("\\end{proposition}", "")
    for i, lab in enumerate(labels, 1):
        src = src.replace(f"\\ref{{{lab}}}", str(i))
    src = re.sub(r"\\subsubsection\{([^}]*)\}", r"\\paragraph{\1}", src)
    # pandoc does not number display equations in docx, so references to them
    # become words rather than a dangling label
    src = src.replace("evaluate~(\\ref{eq:sk})", "evaluate the session key above")
    src = src.replace("(\\ref{eq:sk2})", "the repaired session key")
    leftover = re.findall(r"\\ref\{([^}]*)\}", src)
    for lab in leftover:
        if lab.startswith("eq:"):
            raise SystemExit(f"unhandled equation reference \\ref{{{lab}}}: give it wording above")
    return src


def main():
    with open(MAIN) as f:
        src = f.read()
    render_tikz(src)
    pandoc_src = to_pandoc_source(src)
    tmp = os.path.join(PAPER, ".main_docx.tex")
    with open(tmp, "w", newline="\n") as f:
        f.write(pandoc_src)
    run(
        [
            "pandoc", ".main_docx.tex",
            "--from", "latex", "--to", "docx",
            "--resource-path", "figures",
            "--number-sections",
            "-o", "main.docx",
        ],
        PAPER,
    )
    os.remove(tmp)
    print(f"Wrote {OUT} ({os.path.getsize(OUT):,} bytes)")


if __name__ == "__main__":
    main()
