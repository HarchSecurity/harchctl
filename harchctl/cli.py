"""harchctl CLI — analyze / audit / scan / cvss / scope / guard / triage / bench / index."""
from __future__ import annotations

import argparse
import json
import sys

from . import __version__, engines, report


def _print_findings(findings: list, verbose: bool = False) -> None:
    for f in report.rank(report.dedupe(findings)):
        cvss = f" cvss={f.cvss:.1f}" if f.cvss else ""
        print(f"[{f.severity:<8}] {f.path}:{f.line}  {f.title}"
              f"  ({f.cwe}{cvss})")
        if verbose:
            if f.explanation:
                print(f"            why: {f.explanation[:120]}")
            if f.fix:
                print(f"            fix: {f.fix[:120]}")


def cmd_analyze(args) -> int:
    """Full pipeline: whitebox + IaC + secrets, deduped, one report."""
    engines_used, findings = [], []
    if args.engines == "all":
        args.engines = ",".join(engines.ALL_ENGINES)
    for name in [e.strip() for e in args.engines.split(",") if e.strip()]:
        try:
            if name == "sca":
                findings.extend(engines.sca_scan(args.target))
            else:
                fn_name = f"{name}_scan" if name in ("iac", "secrets") \
                    else f"{name}_audit"
                findings.extend(getattr(engines, fn_name)(args.target))
            engines_used.append(name)
        except engines.EngineUnavailable as e:
            print(f"[skip] engine {name} unavailable: {e}", file=sys.stderr)
    # test/demo fixtures are expected findings, not incidents: tag + suppress
    fixtures = [f for f in findings if engines.is_test_path(f.path)]
    real = [f for f in findings if not engines.is_test_path(f.path)]
    for f in fixtures:
        f.tags.append("test-fixture")
    real = engines.auto_verify(real)
    shown = findings if args.include_tests else real
    tail = ", shown)" if args.include_tests else ")"
    print(f"analyzed {args.target} with {len(engines_used)} engines: "
          f"{len(findings)} raw findings "
          f"({len(real)} real, {len(fixtures)} test-fixture suppressed{tail})")
    _print_findings(shown, verbose=args.verbose)
    if args.out:
        p = report.write_report(shown, args.target, engines_used, args.out)
        print(f"\nreport written: {p}")
    return 0


def cmd_cvss(args) -> int:
    score, sev = engines.cvss(args.vector)
    print(f"{score:.1f}  {sev}")
    return 0


def cmd_scope(args) -> int:
    ok, msg = engines.scope_check(args.target, args.scope_file)
    print(("ALLOW " if ok else "DENY  ") + msg)
    return 0 if ok else 1


def cmd_guard(args) -> int:
    if args.diff == "-":
        diff_text = sys.stdin.read()
    else:
        with open(args.diff, encoding="utf-8") as fh:
            diff_text = fh.read()
    findings = engines.guard_diff(diff_text)
    if not findings:
        print("diff clean — no hidden channels, no risky patterns")
        return 0
    _print_findings(findings, verbose=True)
    return 2


def cmd_triage(args) -> int:
    with open(args.record, encoding="utf-8") as fh:
        record = json.load(fh)
    result = engines.triage_cve(record)
    print(json.dumps(result, indent=2))
    return 0


def cmd_bench(args) -> int:
    summary = engines.bench_run(args.suite, args.out)
    overall = summary.get("overall", {})
    print(f"bench complete: weighted_total="
          f"{overall.get('weighted_total', 'n/a')}")
    for cat, s in summary.items():
        if cat == "overall":
            continue
        print(f"  {cat:<20} {s.get('score', 0):.2f}  (n={s.get('n')})")
    return 0


def cmd_index(args) -> int:
    """Leviathan Harch Index: 16 domains x 6 tiers from a bench summary."""
    text, result = engines.index_run(args.summary)
    print(text)
    if args.out:
        with open(args.out, "w", encoding="utf-8") as fh:
            json.dump(result, fh, indent=2)
        print(f"\nwritten: {args.out}")
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        prog="harchctl",
        description="Harch Security unified command center")
    ap.add_argument("--version", action="version",
                    version=f"harchctl {__version__}")
    sub = ap.add_subparsers(dest="cmd", required=True)

    a = sub.add_parser("analyze", help="full analysis: all engines, one report")
    a.add_argument("target")
    a.add_argument("--engines", default="all",
                   help="comma list: whitebox,iac,secrets (default all)")
    a.add_argument("--out", default="", help="write .md or .json report")
    a.add_argument("-v", "--verbose", action="store_true")
    a.add_argument("--include-tests", action="store_true",
                   help="show findings inside test/demo fixtures too")
    a.set_defaults(fn=cmd_analyze)

    c = sub.add_parser("cvss", help="CVSS v3.1 calculator")
    c.add_argument("vector")
    c.set_defaults(fn=cmd_cvss)

    s = sub.add_parser("scope", help="engagement scope check")
    s.add_argument("target")
    s.add_argument("scope_file")
    s.set_defaults(fn=cmd_scope)

    g = sub.add_parser("guard", help="guard a diff/PR (hidden channels, risk)")
    g.add_argument("diff", help="diff file or - for stdin")
    g.set_defaults(fn=cmd_guard)

    t = sub.add_parser("triage", help="triage an NVD/CVE record (JSON)")
    t.add_argument("record")
    t.set_defaults(fn=cmd_triage)

    b = sub.add_parser("bench", help="run HarchSecBench (offline stub mode)")
    b.add_argument("--suite", default="all")
    b.add_argument("--out", default="results")
    b.set_defaults(fn=cmd_bench)

    i = sub.add_parser("index",
                       help="Leviathan Harch Index from a bench summary")
    i.add_argument("summary", help="path to a harchbench summary.json")
    i.add_argument("--out", default="", help="write structured result JSON")
    i.set_defaults(fn=cmd_index)

    args = ap.parse_args(argv)
    return args.fn(args)


if __name__ == "__main__":
    raise SystemExit(main())
