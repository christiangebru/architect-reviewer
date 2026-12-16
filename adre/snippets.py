"""Source snippets for findings: light syntax colouring and which lines a
change added (from git), so the web UI can show the offending import in
context and say whether it is new."""
import os
import re
import subprocess
from html import escape

KEYWORDS = {
    "python": "and as assert async await break class continue def del elif else except False finally for from global if "
              "import in is lambda None nonlocal not or pass raise return True try while with yield",
    "javascript": "as async await break case catch class const continue default delete do else export extends false "
                  "finally for from function if import in instanceof let new null of return static super switch this "
                  "throw true try type typeof undefined var void while yield interface implements enum readonly",
    "java": "abstract boolean break byte case catch char class const continue default do double else enum extends final "
            "finally float for if implements import instanceof int interface long native new null package private "
            "protected public return short static super switch synchronized this throw throws true false try void "
            "volatile while var",
    "kotlin": "as break class continue do else false for fun if import in interface is null object package return super "
              "this throw true try typealias val var when while private public internal protected override data sealed",
    "go": "break case chan const continue default defer else fallthrough for func go goto if import interface map "
          "package range return select struct switch type var nil true false",
}
LANGUAGES = {
    ".py": "python", ".js": "javascript", ".jsx": "javascript", ".mjs": "javascript", ".cjs": "javascript",
    ".ts": "javascript", ".tsx": "javascript", ".java": "java", ".kt": "kotlin", ".kts": "kotlin", ".go": "go",
}
KEYWORD_SETS = {name: set(words.split()) for name, words in KEYWORDS.items()}
TOKEN = re.compile(
    r"(?P<comment>#.*$|//.*$)"
    r"|(?P<string>\"(?:[^\"\\]|\\.)*\"?|'(?:[^'\\]|\\.)*'?|`(?:[^`\\]|\\.)*`?)"
    r"|(?P<number>\b\d[\d_.]*\b)"
    r"|(?P<word>[A-Za-z_][A-Za-z0-9_]*)"
)


def language_for(path):
    return LANGUAGES.get(os.path.splitext(path or "")[1].lower(), "")


def highlight_line(text, language):
    """HTML for one source line with keywords, strings, comments and numbers
    wrapped in spans. Unknown languages are only escaped."""
    if not language:
        return escape(text)
    keywords = KEYWORD_SETS[language]
    out = []
    position = 0
    for match in TOKEN.finditer(text):
        kind = match.lastgroup
        value = match.group(0)
        if kind == "comment" and value.startswith("#") and language != "python":
            continue
        if kind == "word" and value not in keywords:
            continue
        out.append(escape(text[position:match.start()]))
        css = {"comment": "tok-comment", "string": "tok-string", "number": "tok-number", "word": "tok-keyword"}[kind]
        out.append('<span class="{0}">{1}</span>'.format(css, escape(value)))
        position = match.end()
    out.append(escape(text[position:]))
    return "".join(out)


def _git(project_path, args):
    try:
        return subprocess.run(
            ["git", "-C", project_path] + args, capture_output=True, text=True,
            encoding="utf-8", errors="replace", timeout=10, check=False
        )
    except (OSError, subprocess.SubprocessError):
        return None


def changed_lines(project_path, file_path, base=None):
    """Line numbers (in the current file) that differ from `base` (default:
    the last commit). Returns (lines, state): state is "changed", "new"
    (untracked or added since base), "unchanged" or None outside git."""
    root = _git(project_path, ["rev-parse", "--show-toplevel"])
    if root is None or root.returncode != 0:
        return set(), None
    absolute = os.path.join(project_path, file_path)
    target = "{0}...HEAD".format(base) if base else "HEAD"
    tracked = _git(project_path, ["ls-files", "--error-unmatch", "--", absolute])
    if base is None and tracked is not None and tracked.returncode != 0:
        return set(), "new"
    diff = _git(project_path, ["diff", "--no-color", "--no-ext-diff", "-U0", target, "--", absolute])
    if diff is None or diff.returncode != 0:
        return set(), None
    lines = set()
    new_file = False
    for line in diff.stdout.splitlines():
        if line.startswith("--- /dev/null"):
            new_file = True
        match = re.match(r"@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@", line)
        if match:
            start = int(match.group(1))
            count = int(match.group(2)) if match.group(2) is not None else 1
            lines.update(range(start, start + count))
    if new_file:
        return lines, "new"
    return lines, ("changed" if lines else "unchanged")
