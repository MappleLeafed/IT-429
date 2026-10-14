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


def run(cmd, cwd):
    p = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True)
    if p.returncode:
        raise SystemExit(f"{cmd[0]} failed:\n{p.stdout[-2000:]}\n{p.stderr[-2000:]}")
    return p.stdout


def render_tikz(src):
    """
    Word needs rasters. Every tikzpicture in the paper is compiled standalone and
    returned in document order, so the substitution below can replace each with
    its own PNG rather than reusing the first.
    """
    pics = re.findall(r"\\begin\{tikzpicture\}.*?\\end\{tikzpicture\}", src, re.S)
    names = []
    for i, pic in enumerate(pics, 1):
        doc = (
            "\\documentclass[border=4pt]{standalone}\n"
            "\\usepackage{amsmath}\\usepackage{tikz}\n"
            "\\usetikzlibrary{arrows.meta,positioning}\n"
            "\\begin{document}\n" + pic + "\n\\end{document}\n"
        )
        tmp = tempfile.mkdtemp()
        with open(os.path.join(tmp, "pic.tex"), "w", newline="\n") as f:
            f.write(doc)
        run(["pdflatex", "-interaction=nonstopmode", "pic.tex"], tmp)
        run(["pdftoppm", "-png", "-r", "300", "pic.pdf", "pic"], tmp)
        produced = next(f for f in sorted(os.listdir(tmp))
                        if f.startswith("pic-") and f.endswith(".png"))
        name = f"fig_tikz{i}.png"
        shutil.copy(os.path.join(tmp, produced), os.path.join(PAPER, "figures", name))
        shutil.rmtree(tmp)
        names.append(name)
    return names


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


def number_floats(src):
    """
    pandoc resolves \\ref to a float inconsistently, so figures and tables are
    numbered here in document order and every \\ref to one is substituted. The
    \\input tables have already been spliced in, so the order matches the paper.
    """
    import itertools

    counters = {"figure": itertools.count(1), "table": itertools.count(1)}
    numbers = {}
    for m in re.finditer(r"\\begin\{(figure|table)\}.*?\\end\{\1\}", src, re.S):
        n = next(counters[m.group(1)])
        for lab in re.findall(r"\\label\{((?:fig|tab):[^}]*)\}", m.group(0)):
            numbers[lab] = n
    for lab, n in numbers.items():
        src = src.replace(f"\\ref{{{lab}}}", str(n))
    return src


def number_equations(src):
    """
    pandoc emits display equations unnumbered, so a \\ref to one would print a
    dangling label. Number them in document order, write that number into the
    equation body where Word will show it, and resolve every \\ref to it.
    """
    labels = []

    def tag(m):
        body, label, end = m.group(1), m.group(2), m.group(3)
        labels.append(label)
        n = len(labels)
        return f"{body}\\quad\\quad({n})\n{end}"

    src = re.sub(
        r"((?:\\begin\{align\}|\\begin\{equation\}).*?)\\label\{(eq:[^}]*)\}\s*"
        r"(\\end\{align\}|\\end\{equation\})",
        tag, src, flags=re.S,
    )
    for i, lab in enumerate(labels, 1):
        src = src.replace(f"\\ref{{{lab}}}", str(i))
    found = re.findall(r"\\ref\{([^}]*)\}", src)
    leftover = [lab for lab in found if lab.startswith("eq:")]
    if leftover:
        raise SystemExit(f"equation labels not matched by the numberer: {leftover}")
    return src


def to_pandoc_source(src, tikz_names):
    """llncs is not a class pandoc knows; reduce the file to portable LaTeX."""
    # each TikZ float becomes an ordinary image, in document order
    names = iter(tikz_names)
    src = re.sub(
        r"\\resizebox\{[^}]*\}\{!\}\{%?\s*\\begin\{tikzpicture\}.*?\\end\{tikzpicture\}\}",
        lambda _: f"\\includegraphics[width=\\textwidth]{{{next(names)}}}",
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
    src = number_floats(src)
    src = number_equations(src)
    return src


def main():
    with open(MAIN) as f:
        src = f.read()
    tikz_names = render_tikz(src)
    pandoc_src = to_pandoc_source(src, tikz_names)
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
