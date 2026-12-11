#!/usr/bin/env python3
"""Static sanity checks for invariants that do not need a Windows build.

This is a fallback for hosts without MSVC/WDK: it will not compile the
driver, but it catches the structural mistakes that made the tree fail to
compile at HEAD 71b6ad8 (backend class in an anonymous namespace, exit body
defined before the class, IRQL raised/lowered inside the body).

Usage:
    python3 scripts/check_structure.py [--root REPO_ROOT]
"""

import argparse
import re
import sys
from pathlib import Path

BACKENDS = {
    "src/arch/intel/vmx/vmx_backend.cpp": ("VmxBackend", "Vmx_Exit"),
    "src/arch/amd/svm/svm_backend.cpp": ("SvmBackend", "Svm_Exit"),
}


def strip_comments(text):
    """Remove comments but keep string literals (needed for extern "C")."""
    text = re.sub(r"/\*.*?\*/", lambda m: "\n" * m.group().count("\n"),
                  text, flags=re.S)
    return re.sub(r"//[^\n]*", "", text)


def strip_non_code(text):
    """Blank out comments and literals so brace counting sees only code."""
    return re.sub(r"'(?:\\.|[^'\\\n])*'", "''",
                  re.sub(r'"(?:\\.|[^"\\\n])*"', '""', strip_comments(text)))


def check_balance(root, failures):
    for path in sorted((root / "src").rglob("*")):
        if path.suffix not in {".cpp", ".hpp", ".h"}:
            continue
        code = strip_non_code(path.read_text(encoding="utf-8"))
        brace = paren = 0
        for ch in code:
            if ch == "{":
                brace += 1
            elif ch == "}":
                brace -= 1
            elif ch == "(":
                paren += 1
            elif ch == ")":
                paren -= 1
            if brace < 0 or paren < 0:
                failures.append(f"{path.relative_to(root)}: unbalanced closing delimiter")
                break
        if brace or paren:
            failures.append(
                f"{path.relative_to(root)}: brace delta {brace}, paren delta {paren}")


def check_backend(path, cls, exit_name, failures):
    original = path.read_text(encoding="utf-8")
    text = strip_comments(original)  # literals kept: extern "C" must be visible
    rel = path.name

    class_re = re.compile(r"^class " + cls + r" final : public IVirtualization \{", re.M)
    m = class_re.search(text)
    if not m:
        failures.append(f"{rel}: namespace-scope definition of {cls} not found")
        return

    # Count unnamed-namespace opens in comment-stripped code (so comments
    # mentioning `namespace {` do not count) against `} // namespace`
    # markers in the original text (those markers ARE comments). An
    # unmatched open before the class means the class is in the unnamed
    # namespace - a different type from the forward declaration in Vcpu's
    # vendor state, with a friend naming the wrong function.
    origin_m = class_re.search(original)
    if not origin_m:
        failures.append(f"{rel}: cannot locate {cls} in the source text")
        return
    opens = text[:m.start()].count("namespace {")
    closes = original[:origin_m.start()].count("} // namespace")
    if opens > closes:
        failures.append(f"{rel}: {cls} is inside an anonymous namespace")

    # First column-0 `};` after the class header closes the class.
    close = text.find("\n};\n", m.end())
    if close < 0:
        failures.append(f"{rel}: cannot find the end of {cls}")
        return

    body_re = re.compile(r"^static bool Handle_" + exit_name + r"_Body\(", re.M)
    body = body_re.search(text, close)
    if not body:
        failures.append(f"{rel}: exit body not defined after {cls}")
        return

    # Single-line match: a forward declaration ends in `;` and must not be
    # counted as the wrapper definition.
    wrapper_re = re.compile(r'^extern "C" bool Handle_' + exit_name + r"\(.*\)\s*\{$", re.M)
    wrappers = list(wrapper_re.finditer(text))
    if len(wrappers) != 1:
        failures.append(f"{rel}: expected exactly one extern C Handle_{exit_name}, found {len(wrappers)}")
        return
    wrapper = wrappers[0]
    if wrapper.start() < body.start():
        failures.append(f"{rel}: IRQL wrapper precedes the exit body")

    wrapper_text = text[wrapper.start():]
    # Bounded to the wrapper function, not the whole remainder of the file.
    end = wrapper_text.find("\n}\n")
    wrapper_text = wrapper_text[:end if end > 0 else len(wrapper_text)]
    for needed in ("KeRaiseIrqlToDpcLevel()", "KeLowerIrql(",
                   f"Handle_{exit_name}_Body("):
        if needed not in wrapper_text:
            failures.append(f"{rel}: IRQL wrapper is missing {needed}")

    if f"friend bool Handle_{exit_name}_Body(" not in text[m.start():close]:
        failures.append(f"{rel}: friend declaration does not name the exit body")


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1])
    args = ap.parse_args()
    root = args.root.resolve()

    failures = []
    check_balance(root, failures)
    for rel, (cls, exit_name) in BACKENDS.items():
        path = root / rel
        if not path.exists():
            failures.append(f"{rel}: file not found")
            continue
        check_backend(path, cls, exit_name, failures)

    if failures:
        for f in failures:
            print(f"FAIL  {f}")
        print(f"{len(failures)} structural check(s) failed")
        return 1
    print("OK: delimiters balanced; backend class/body/wrapper ordering sound")
    return 0


if __name__ == "__main__":
    sys.exit(main())
