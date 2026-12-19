#!/usr/bin/env python3
"""proxycheck: the upgradeability mistakes that are visible in source.

Reads Solidity sources and reports the four things that go wrong in upgradeable
contracts often enough to be worth a linter:

  1. an implementation that can be initialised by anyone
  2. an initializer that can be called more than once
  3. upgrade authority held by a single key with no delay
  4. no storage gap, so the next upgrade collides

It is a source reader. It cannot see a multisig, a timelock at an address, or a
deployment, and it says so on every run.
"""

import argparse
import json
import os
import re
import sys

CONTRACT_RE = re.compile(r"\b(?:abstract\s+)?contract\s+([A-Za-z_$][\w$]*)([^{]*)\{")
INIT_FN_RE = re.compile(r"function\s+(initialize\w*|init\w*)\s*\(([^)]*)\)([^{;]*)\{", re.S)
UPGRADE_AUTH_RE = re.compile(r"function\s+_authorizeUpgrade\s*\(([^)]*)\)([^{;]*)\{", re.S)
UPGRADE_TO_RE = re.compile(r"function\s+(upgradeTo\w*)\s*\(([^)]*)\)([^{;]*)\{", re.S)
STATE_VAR_RE = re.compile(
    r"^\s*(?!function|event|modifier|constructor|using|struct|enum|error|return|if|for|while|emit|require|assert)"
    r"(?:mapping\s*\([^;]*\)|(?:uint|int|address|bool|bytes|string)\w*(?:\s*\[\s*\w*\s*\])*|[A-Z]\w*)"
    r"(?:\s+(?:public|private|internal|constant|immutable|override)(?=[\s;]))*\s+([A-Za-z_$][\w$]*)\s*(?:=|;)",
    re.M,
)
TIMELOCK_RE = re.compile(r"\b(timelock|TimelockController|delay|Delay|MIN_DELAY|minDelay)\b")
MULTISIG_RE = re.compile(r"\b(multisig|MultiSig|Safe|GnosisSafe|threshold|guardian)\b")
SELFDESTRUCT_RE = re.compile(r"\b(selfdestruct)\s*\(")

UPGRADEABLE_HINT_RE = re.compile(r"\b(UUPSUpgradeable|Initializable|ERC1967|Upgradeable|__gap|initializer)\b")


def strip_comments(src):
    out, i, n = [], 0, len(src)
    in_line = in_block = in_str = False
    quote = ""
    while i < n:
        c = src[i]
        nxt = src[i + 1] if i + 1 < n else ""
        if in_line:
            if c == "\n":
                in_line = False
                out.append(c)
            else:
                out.append(" ")
            i += 1
            continue
        if in_block:
            if c == "*" and nxt == "/":
                in_block = False
                out.append("  ")
                i += 2
                continue
            out.append("\n" if c == "\n" else " ")
            i += 1
            continue
        if in_str:
            out.append(c)
            if c == "\\" and nxt:
                out.append(nxt)
                i += 2
                continue
            if c == quote:
                in_str = False
            i += 1
            continue
        if c == "/" and nxt == "/":
            in_line = True
            out.append("  ")
            i += 2
            continue
        if c == "/" and nxt == "*":
            in_block = True
            out.append("  ")
            i += 2
            continue
        if c in "\"'":
            in_str = True
            quote = c
        out.append(c)
        i += 1
    return "".join(out)


def line_of(src, idx):
    return src.count("\n", 0, idx) + 1


def block_at(src, brace_index):
    depth, i = 0, brace_index
    while i < len(src):
        if src[i] == "{":
            depth += 1
        elif src[i] == "}":
            depth -= 1
            if depth == 0:
                return src[brace_index:i + 1], i
        i += 1
    return src[brace_index:], len(src) - 1


def contracts(src):
    for m in CONTRACT_RE.finditer(src):
        body, end = block_at(src, src.index("{", m.start()))
        yield m.group(1), m.group(2), body, m.start()


def analyse(src):
    clean = strip_comments(src)
    findings = []

    def add(line, rule, severity, message, evidence=""):
        findings.append({
            "line": line, "rule": rule, "severity": severity,
            "message": message, "evidence": evidence.strip(),
        })

    for name, header, body, start in contracts(clean):
        upgradeable = bool(UPGRADEABLE_HINT_RE.search(header)) or bool(INIT_FN_RE.search(body))
        has_gap = bool(re.search(r"\b__gap\b", body))
        init_fns = list(INIT_FN_RE.finditer(body))
        ctor = re.search(r"constructor\s*\([^)]*\)[^{]*\{", body, re.S)
        ctor_body = ""
        if ctor:
            ctor_body, _ = block_at(body, body.index("{", ctor.start()))

        if upgradeable:
            for m in init_fns:
                fn_name, params, modifiers = m.group(1), m.group(2), m.group(3)
                guarded = re.search(r"\b(initializer|reinitializer)\b", modifiers)
                line = line_of(clean, start + body.index(m.group(0)[:20]))
                if not guarded:
                    add(line, "initializer-unguarded", "HIGH",
                        f"{name}.{fn_name}() has no initializer modifier, so anyone can call it again and take the contract over",
                        m.group(0).split("{")[0])
            if init_fns and "_disableInitializers" not in ctor_body:
                add(line_of(clean, start + (ctor.start() if ctor else 0)), "implementation-initialisable", "HIGH",
                    f"{name} has an initializer but its constructor does not call _disableInitializers(), so the implementation contract itself can be initialised by anyone",
                    "constructor" if ctor else "no constructor")

            auth = UPGRADE_AUTH_RE.search(body)
            if auth:
                mods = auth.group(2)
                if "onlyOwner" in mods or re.search(r"msg\.sender\s*==\s*\w*owner", auth.group(0)):
                    delayed = TIMELOCK_RE.search(clean) or MULTISIG_RE.search(clean)
                    if not delayed:
                        add(line_of(clean, start + body.index(auth.group(0)[:20])), "upgrade-single-key", "MEDIUM",
                            f"{name}._authorizeUpgrade is gated on a single owner with no delay or multisig named in this file, so one key can replace the implementation",
                            auth.group(0).split("{")[0])

            for m in UPGRADE_TO_RE.finditer(body):
                mods = m.group(3)
                if not re.search(r"\b(onlyOwner|onlyProxy|onlyAdmin|onlyRole|require)\b", mods) and "onlyOwner" not in mods:
                    add(line_of(clean, start + body.index(m.group(0)[:20])), "upgrade-unauthenticated", "HIGH",
                        f"{name}.{m.group(1)}() is public and has no access control in its signature",
                        m.group(0).split("{")[0])

            state_vars = [v for v in STATE_VAR_RE.finditer(body)]
            if state_vars and not has_gap:
                add(line_of(clean, start + state_vars[0].start()), "storage-gap-missing", "MEDIUM",
                    f"{name} is upgradeable, declares {len(state_vars)} state variable(s) and has no __gap, so a variable added to a base contract will collide with this one",
                    state_vars[0].group(0).strip())

        for m in SELFDESTRUCT_RE.finditer(body):
            if upgradeable:
                add(line_of(clean, start + m.start()), "selfdestruct-in-upgradeable", "MEDIUM",
                    f"{name} calls selfdestruct; in an upgradeable contract that destroys the logic contract behind every proxy pointing at it",
                    "selfdestruct(...)")

    return findings


def scan(paths):
    files = []
    for p in paths:
        if os.path.isdir(p):
            for root, _, names in os.walk(p):
                for n in sorted(names):
                    if n.endswith(".sol"):
                        files.append(os.path.join(root, n))
        elif p.endswith(".sol"):
            files.append(p)
    return files


def main(argv=None):
    ap = argparse.ArgumentParser(
        prog="proxycheck",
        description="Report upgradeability mistakes in Solidity sources: uninitialised implementations, unguarded initializers, single-key upgrades, missing storage gaps.")
    ap.add_argument("paths", nargs="+")
    ap.add_argument("--strict", action="store_true", help="exit 1 if any HIGH finding")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--quiet", action="store_true")
    args = ap.parse_args(argv)

    files = scan(args.paths)
    if not files:
        print("proxycheck: no .sol files found", file=sys.stderr)
        return 2

    results, high = [], 0
    for path in files:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            src = fh.read()
        for f in analyse(src):
            f["file"] = path
            results.append(f)
            if f["severity"] == "HIGH":
                high += 1

    if args.json:
        print(json.dumps({"findings": results, "high": high, "files": len(files)}, indent=2))
    else:
        for f in results:
            print(f"{f['file']}:{f['line']}  {f['severity']}  {f['rule']}")
            print(f"  {f['message']}")
            if f["evidence"]:
                print(f"  at: {f['evidence'][:120]}")
            print()
        if not results:
            print(f"proxycheck: {len(files)} file(s), no upgradeability findings")
        if not args.quiet:
            print("What this checked: source text only. Whether a contract is upgradeable, whether its")
            print("initializer is guarded, whether _authorizeUpgrade is gated on one owner, whether a")
            print("__gap is declared, and whether a public upgradeTo has access control. It cannot see:")
            print("a multisig or timelock deployed at an address, a guard in a base contract it did not")
            print("parse, an owner set by a script, or whether the proxy admin is an EOA. A finding is a")
            print("question about the contract, not a proven bug.")
            print(f"{len(files)} file(s), {len(results)} finding(s), {high} HIGH")
    return 1 if (args.strict and high) else 0


if __name__ == "__main__":
    sys.exit(main())
