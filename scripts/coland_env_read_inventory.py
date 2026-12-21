#!/usr/bin/env python3
"""Inventory Station runtime environment reads. Run with --check to enforce one gateway."""
import argparse
import os
import re
import sys
import tomllib
from collections import defaultdict
from pathlib import Path

CRATES = Path(__file__).resolve().parents[1] / "crates"

SKIP_DIRS = {"target", ".git", "node_modules"}
TEST_PATH = re.compile(r"(^|/)tests?/|(^|/)tests?\.rs$|_tests?\.rs$")

TEST_ATTR = re.compile(
    r"#\[(cfg\(test\)|cfg\(all\([^)]*test[^)]*\)\)|test\]|tokio::test|rstest|test_case)"
)

# Configuration now has exactly one process-facing gateway, so "reads the
# environment" means "mentions std::env", full stop. Parsing explicit values
# inside `http::config` is deliberately NOT counted.
ANY_ENV = re.compile(
    r"\b(?:std\s*::\s*)?env\s*::\s*(?:var|var_os|vars|vars_os)\b"
    r"|\buse\s+std::env\s+as\b|\buse\s+std::env::\{[^}]*(?:var|\*)"
    r"|\buse\s+std::env::\*"
)
DIRECT = re.compile(r'std::env::var(?:_os)?\s*\(\s*"([A-Z_][A-Z0-9_]*)"')
CONST_ARG = re.compile(
    r'std::env::var(?:_os)?\s*\(\s*([A-Z_][A-Z0-9_]{3,})\s*\)'
)
CONST_DEF = re.compile(r'const\s+([A-Z_][A-Z0-9_]*)\s*:\s*&str\s*=\s*"([^"]+)"')
OPAQUE = re.compile(r'std::env::var(?:_os)?\s*\(\s*(?!["A-Z])')

ALLOWED_READERS = {"server/src/process_config.rs"}


def test_boundaries(crates: Path) -> list[str]:
    """Check the two test facilities before omitting their process reads."""
    errors = []
    pg = (crates / "storage-postgres/src/lib.rs").read_text(encoding="utf-8")
    if not re.search(r'#\[cfg\(any\(test, feature = "test-support"\)\)\]\s*pub mod test_database;', pg):
        errors.append("test_database must remain gated by test/test-support")
    for manifest in crates.glob("*/Cargo.toml"):
        data = tomllib.loads(manifest.read_text(encoding="utf-8"))
        for table in [data, *data.get("target", {}).values()]:
            for section in ("dependencies", "build-dependencies"):
                for name, spec in table.get(section, {}).items():
                    package = spec.get("package", name) if isinstance(spec, dict) else name
                    if package == "coland-test-support":
                        errors.append(f"{manifest}: test support can only be a dev dependency")
    return errors


def strip_test_code(src: str) -> str:
    out = list(src)
    n = len(src)
    i = 0
    while True:
        m = TEST_ATTR.search(src, i)
        if not m:
            break
        j = m.end()
        brace = -1
        while j < n:
            if src[j] == "{":
                brace = j
                break
            if src[j] == ";":
                break
            j += 1
        if brace < 0:
            i = m.end()
            continue
        k = brace
        depth = 0
        in_str = in_chr = in_line = in_block = esc = False
        while k < n:
            c = src[k]
            nxt = src[k + 1] if k + 1 < n else ""
            if in_line:
                if c == "\n":
                    in_line = False
            elif in_block:
                if c == "*" and nxt == "/":
                    in_block = False
                    k += 1
            elif in_str:
                if esc:
                    esc = False
                elif c == "\\":
                    esc = True
                elif c == '"':
                    in_str = False
            elif in_chr:
                if esc:
                    esc = False
                elif c == "\\":
                    esc = True
                elif c == "'":
                    in_chr = False
            else:
                if c == "/" and nxt == "/":
                    in_line = True
                    k += 1
                elif c == "/" and nxt == "*":
                    in_block = True
                    k += 1
                elif c == '"':
                    in_str = True
                elif c == "{":
                    depth += 1
                elif c == "}":
                    depth -= 1
                    if depth == 0:
                        break
            k += 1
        end = min(k + 1, n)
        for x in range(m.start(), end):
            if out[x] != "\n":
                out[x] = " "
        i = end
    return "".join(out)


def blank_comments_and_strings(src: str) -> str:
    """Blank comments and string literals, preserving offsets.

    The const-identifier pass runs on this. Without it a doc comment naming
    `COLAND_SOVEREIGN_ENCLAVE`, or an error message quoting it, counts as a
    reader -- which is exactly the kind of inflated number this tool exists to
    replace.
    """
    out = list(src)
    n = len(src)
    i = 0
    in_str = in_chr = in_line = in_block = esc = False
    while i < n:
        c = src[i]
        nxt = src[i + 1] if i + 1 < n else ""
        if in_line:
            if c == "\n":
                in_line = False
            else:
                out[i] = " "
        elif in_block:
            if c == "*" and nxt == "/":
                in_block = False
                out[i] = out[i + 1] = " "
                i += 2
                continue
            if c != "\n":
                out[i] = " "
        elif in_str:
            if esc:
                esc = False
            elif c == "\\":
                esc = True
            elif c == '"':
                in_str = False
            if c != "\n":
                out[i] = " "
        elif in_chr:
            if esc:
                esc = False
            elif c == "\\":
                esc = True
            elif c == "'":
                in_chr = False
            out[i] = " "
        else:
            if c == "/" and nxt == "/":
                in_line = True
                out[i] = " "
            elif c == "/" and nxt == "*":
                in_block = True
                out[i] = out[i + 1] = " "
                i += 2
                continue
            elif c == '"':
                in_str = True
                out[i] = " "
        i += 1
    return "".join(out)


def scan() -> tuple[dict[str, set[str]], dict[str, set[str]], dict[str, int]]:
    consts: dict[str, str] = {}
    sources: list[tuple[str, str]] = []
    for dirpath, dirnames, filenames in os.walk(CRATES):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for fn in filenames:
            if not fn.endswith(".rs"):
                continue
            fp = os.path.join(dirpath, fn)
            rel = os.path.relpath(fp, CRATES).replace("\\", "/")
            if (
                TEST_PATH.search(rel)
                or rel.startswith("test-support/")
                or rel == "storage-postgres/src/test_database.rs"
                or rel.endswith("/build.rs")
            ):
                continue
            src = Path(fp).read_text(encoding="utf-8")
            for m in CONST_DEF.finditer(src):
                consts[m.group(1)] = m.group(2)
            sources.append((rel, strip_test_code(src)))

    per_file: dict[str, set[str]] = defaultdict(set)
    per_var: dict[str, set[str]] = defaultdict(set)
    opaque: dict[str, int] = {}
    for rel, prod in sources:
        if "env" not in prod or not ANY_ENV.search(blank_comments_and_strings(prod)):
            continue
        names: set[str] = set()
        names.update(m.group(1) for m in DIRECT.finditer(prod))
        for m in CONST_ARG.finditer(prod):
            value = consts.get(m.group(1))
            if value:
                names.add(value)
        count = len(OPAQUE.findall(prod))
        if count:
            opaque[rel] = count
        # A file that touches std::env is listed even when every call takes a
        # runtime name, so the allowed-reader gate still sees it.
        per_file[rel].update(names)
        for name in names:
            per_var[name].add(rel)
    return per_file, per_var, opaque


def report(per_file, per_var, opaque) -> None:
    print("=== production environment reads, by file ===")
    for rel in sorted(per_file, key=lambda r: (-len(per_file[r]), r)):
        print(f"\n{rel}  [{len(per_file[rel])}]")
        for name in sorted(per_file[rel]):
            mark = "   <-- read from other files too" if len(per_var[name]) > 1 else ""
            print(f"    {name}{mark}")
    print("\n=== variables with more than one reader (one parser each) ===")
    for name in sorted(per_var):
        if len(per_var[name]) > 1:
            print(f"{name}  [{len(per_var[name])}]")
            for rel in sorted(per_var[name]):
                print(f"    {rel}")
    print("\n=== reads whose variable name is a parameter (wrapper bodies) ===")
    for rel, count in sorted(opaque.items()):
        print(f"{count:>3}  {rel}")
    pairs = sum(len(v) for v in per_file.values())
    print(
        f"\ntotals: {pairs} (file, variable) pairs; "
        f"{len(per_var)} distinct variables; {len(per_file)} files"
    )


def check(per_file, per_var) -> int:
    failures = test_boundaries(CRATES)
    for rel in sorted(per_file):
        if rel not in ALLOWED_READERS:
            failures.append(
                f"{rel} reads the environment but is not an allowed reader: "
                + ", ".join(sorted(per_file[rel]))
            )
    for name in sorted(per_var):
        if len(per_var[name]) > 1:
            failures.append(
                f"{name} is read from {len(per_var[name])} files, so it has "
                f"{len(per_var[name])} parsers: " + ", ".join(sorted(per_var[name]))
            )
    stale = ALLOWED_READERS - set(per_file)
    for rel in sorted(stale):
        failures.append(f"{rel} is listed as an allowed reader but reads nothing; drop it")
    if failures:
        print("coland_env_read_inventory: FAIL", file=sys.stderr)
        for line in failures:
            print(f"  {line}", file=sys.stderr)
        print(
            "\nOne configuration key gets one parser. A second reader needs a "
            "parameter, not another std::env::var.",
            file=sys.stderr,
        )
        return 1
    print("coland_env_read_inventory: OK")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    per_file, per_var, opaque = scan()
    if args.check:
        return check(per_file, per_var)
    report(per_file, per_var, opaque)
    return 0


if __name__ == "__main__":
    sys.exit(main())
