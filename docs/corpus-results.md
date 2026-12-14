# Real specification corpus

These local snapshots form a regression corpus for parsing and scan performance.
The manifest records the upstream URL, upstream license, retrieval date, and
SHA-256 for every exact input. Recompute the expected finding totals with:

```sh
python -m api_checker.cli scan corpus/specs --output corpus-report.json
python scripts/verify_corpus.py corpus-report.json
```

Most findings are unique specification locations after shared component
references are coalesced; `CONTRACT-001` groups related gaps into one finding
per operation. `affected_operations` lists operations that use each location.
They remain heuristic contract signals, not confirmed live vulnerabilities.

| Snapshot | Operations | Findings | Critical | High | Medium | Low |
|---|---:|---:|---:|---:|---:|---:|
| Petstore | 19 | 71 | 0 | 0 | 12 | 59 |
| GitHub REST | 1,259 | 5,415 | 0 | 0 | 1,312 | 4,103 |
| Stripe | 612 | 9,732 | 0 | 0 | 49 | 9,683 |

The updated conditional response checks reduced low-severity contract findings
on these snapshots. None reached the 10,000-finding output cap in this run.

The GitHub and Stripe snapshots each contain thousands of low-severity
resource-bound signals. Review the rule reference and configure `--disable`
for checks that are not useful to a particular API. Upstream specifications
change over time; update the snapshots and manifest together when refreshing
the corpus.
