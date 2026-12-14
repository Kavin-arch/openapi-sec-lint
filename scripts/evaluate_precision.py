"""Summarize completed true/false/uncertain labels from a review CSV."""

from __future__ import annotations

import argparse
import csv
import sys
from collections import defaultdict
from pathlib import Path


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("annotations", type=Path)
    parser.add_argument("--output", type=Path, help="write the per-rule summary CSV")
    parser.add_argument("--check", type=Path, help="fail if this tracked summary CSV is stale")
    args = parser.parse_args()
    if args.output and args.check:
        parser.error("choose either --output or --check")
    totals: dict[str, dict[str, int]] = defaultdict(lambda: defaultdict(int))
    incomplete: list[int] = []
    with args.annotations.open(newline="", encoding="utf-8") as handle:
        for line_number, row in enumerate(csv.DictReader(handle), start=2):
            label = row.get("label", "").strip().lower()
            if label not in {"true", "false", "uncertain"}:
                incomplete.append(line_number)
                continue
            totals[row.get("rule_id", "UNKNOWN")][label] += 1
    if incomplete:
        print(f"Unreviewed or invalid labels on CSV lines: {', '.join(map(str, incomplete))}")
        return 2
    output_rows = []
    for rule in sorted(totals):
        counts = totals[rule]
        denominator = counts["true"] + counts["false"]
        precision = f"{counts['true'] / denominator:.3f}" if denominator else "n/a"
        output_rows.append({
            "rule_id": rule,
            "true": counts["true"],
            "false": counts["false"],
            "uncertain": counts["uncertain"],
            "reviewed": denominator + counts["uncertain"],
            "precision": precision,
        })
    fieldnames = ["rule_id", "true", "false", "uncertain", "reviewed", "precision"]
    if args.check:
        if not args.check.exists():
            print(f"Tracked precision summary not found: {args.check}")
            return 1
        with args.check.open(newline="", encoding="utf-8") as handle:
            tracked_rows = list(csv.DictReader(handle))
        expected_rows = [{key: str(row[key]) for key in fieldnames} for row in output_rows]
        if tracked_rows != expected_rows:
            print(f"{args.check} is stale; regenerate it with --output {args.check}")
            return 1
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        with args.output.open("w", newline="", encoding="utf-8") as handle:
            writer = csv.DictWriter(handle, fieldnames=fieldnames)
            writer.writeheader()
            writer.writerows(output_rows)
    writer = csv.DictWriter(sys.stdout, fieldnames=fieldnames)
    writer.writeheader()
    writer.writerows(output_rows)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
