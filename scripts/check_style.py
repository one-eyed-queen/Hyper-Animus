#!/usr/bin/env python3
"""Heuristic check of docs/CODING_STYLE.md's naming rules.

Regex-based, not a real C++ parser - it will miss things and occasionally
flag a false positive (template specializations, operator overloads,
macro-generated names). Treat findings as "go look," not "definitely
wrong." Checks only what's cheap to check from text: namespace case and
function-name case. The Hungarian variable-prefix rule isn't checked here
- too much legitimate variance (loop counters, range-for bindings) for a
regex to get right without a real AST.
"""
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SRC_EXTS = (".hpp", ".cpp", ".h")

NAMESPACE_RE = re.compile(r"^\s*namespace\s+([\w:]+)\s*\{?\s*$")
FUNC_DEF_RE = re.compile(
    r"^\s*(?:[\w:<>,&*\s]+?)\s+(?:(\w+)::)?([A-Za-z_]\w*)\s*\([^;]*\)\s*(?:const\s*)?(?:override\s*)?\{"
)

# words a Train_Case function name is allowed to spell out verbatim even
# though they look like they break the rule (acronyms, single words).
TRAIN_CASE_RE = re.compile(r"^[A-Z][a-z0-9]*(_[A-Z][a-z0-9]*)*$")

# C++ keywords that precede a parenthesized expression the same way a
# function name does ("if (x) {") - FUNC_DEF_RE can't tell those apart
# from a real definition without a real parser, so skip them by name.
KEYWORDS = {
    "if", "while", "for", "switch", "else", "catch", "do", "return",
    "sizeof", "new", "delete", "throw", "case", "static_assert", "noexcept",
}
# fundamental types - never a real function name, but "operator bool()"
# parses under FUNC_DEF_RE as a definition named "bool" (the "operator"
# token lands in the return-type group instead of being recognized).
FUNDAMENTAL_TYPES = {
    "bool", "int", "void", "char", "float", "double", "long", "short",
    "unsigned", "signed", "auto",
}
SKIP_NAMES = {"main"} | KEYWORDS | FUNDAMENTAL_TYPES  # "main" is conventional, not ours to rename


def check_namespace(name: str) -> bool:
    for part in name.split("::"):
        if part != part.lower():
            return False
    return True


def check_function(name: str) -> bool:
    if name in SKIP_NAMES or name.startswith("~") or name.startswith("operator"):
        return True
    return bool(TRAIN_CASE_RE.match(name))


def scan_file(path: Path):
    findings = []
    try:
        text = path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return findings
    for lineno, line in enumerate(text.splitlines(), 1):
        # A constructor initializer-list continuation ("    : szFile(szF),
        # ... {") parses under FUNC_DEF_RE as a definition named after
        # whichever member happens to come first - leading ':' is a
        # reliable enough tell to skip the line outright.
        if line.lstrip().startswith(":"):
            continue
        m = NAMESPACE_RE.match(line)
        if m and not check_namespace(m.group(1)):
            findings.append((lineno, f"namespace '{m.group(1)}' is not flatcase"))
        m = FUNC_DEF_RE.match(line)
        # [^;]* doesn't respect paren nesting, so a multi-line "if (f(x) ||\n
        # g(y)) {" can match with g mistaken for the function name and the
        # if's own closing paren mistaken for g's. Any comparison/logical
        # operator in the matched span means it's a condition, not a
        # signature - bail instead of reporting garbage.
        if m and not re.search(r"!=|==|&&|\|\||<=|>=", m.group(0)):
            fname = m.group(2)
            if not check_function(fname):
                findings.append((lineno, f"function '{fname}' is not Train_Case"))
    return findings


def main() -> int:
    targets = sys.argv[1:] or ["src"]
    total = 0
    for target in targets:
        base = ROOT / target
        paths = [base] if base.is_file() else base.rglob("*")
        for path in paths:
            if path.is_file() and path.suffix in SRC_EXTS:
                for lineno, msg in scan_file(path):
                    print(f"{path.relative_to(ROOT)}:{lineno}: {msg}")
                    total += 1
    if total:
        print(f"\n{total} possible naming issue(s) - see docs/CODING_STYLE.md")
    return 1 if total else 0


if __name__ == "__main__":
    raise SystemExit(main())
