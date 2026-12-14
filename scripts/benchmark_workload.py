"""Measure elapsed time and sampled peak RSS for a CLI file or directory scan."""

from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import psutil


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", type=Path, help="OpenAPI file or directory of files")
    parser.add_argument("--interval", type=float, default=0.05, help="RSS sampling interval in seconds")
    parser.add_argument("--repeat", type=int, default=1, help="repeat one input file into an isolated workload")
    args = parser.parse_args()
    if args.interval <= 0:
        parser.error("--interval must be positive")
    if args.repeat < 1:
        parser.error("--repeat must be positive")
    input_path = args.input.resolve()
    if not input_path.exists():
        parser.error(f"input does not exist: {input_path}")

    with tempfile.TemporaryDirectory(prefix="openapi-sec-lint-benchmark-") as temp_dir:
        benchmark_input = input_path
        if args.repeat > 1:
            if not input_path.is_file():
                parser.error("--repeat can only be used with a single input file")
            benchmark_input = Path(temp_dir) / "inputs"
            benchmark_input.mkdir()
            for index in range(args.repeat):
                shutil.copyfile(input_path, benchmark_input / f"spec-{index:04d}{input_path.suffix}")
        report_path = Path(temp_dir) / "report.json"
        command = [
            sys.executable,
            "-m",
            "api_checker.cli",
            "scan",
            str(benchmark_input),
            "--output",
            str(report_path),
        ]
        process = subprocess.Popen(command)
        root = psutil.Process(process.pid)
        started = time.perf_counter()
        peak_rss = 0
        while process.poll() is None:
            total_rss = 0
            processes = [root]
            try:
                processes.extend(root.children(recursive=True))
            except psutil.Error:
                pass
            for child in processes:
                try:
                    total_rss += child.memory_info().rss
                except psutil.Error:
                    continue
            peak_rss = max(peak_rss, total_rss)
            time.sleep(args.interval)
        elapsed = time.perf_counter() - started
        if process.returncode != 0:
            return process.returncode
        report = json.loads(report_path.read_text(encoding="utf-8"))
        scans = report.get("scans", [report]) if isinstance(report, dict) else report
        print(json.dumps({
            "input": str(benchmark_input),
            "elapsed_seconds": round(elapsed, 3),
            "sample_interval_seconds": args.interval,
            "peak_sampled_rss_mib": round(peak_rss / (1024 * 1024), 1),
            "scans": len(scans) if isinstance(scans, list) else 1,
            "operations": sum(item.get("summary", {}).get("operations", 0) for item in scans if isinstance(item, dict)),
            "findings": sum(item.get("summary", {}).get("findings", 0) for item in scans if isinstance(item, dict)),
            "python": sys.version.split()[0],
            "platform": sys.platform,
        }, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
