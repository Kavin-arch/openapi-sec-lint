# Evaluation and regression evidence

The first 100-case, rule-stratified review is complete. Each row has a
contract-only label and an evidence note in
[precision-review.csv](precision-review.csv); per-rule counts and precision
are tracked in [precision-results.csv](precision-results.csv). Reproduce the
sample from a current corpus scan with:

```powershell
openapi-sec-lint scan corpus/specs --output corpus-report.json
python scripts/sample_findings.py corpus-report.json precision-review.csv --count 100
```

Review labels are `true` when the finding is a relevant review prompt in the
contract, `false` when the contract context makes the prompt irrelevant, and
`uncertain` when contract text cannot resolve relevance. This does not measure
whether the live implementation is vulnerable. `uncertain` cases are excluded
from precision (`true / (true + false)`). The sheet contains 100 sampled cases
from two snapshots, with 99 rows from GitHub REST and one from Petstore; these
are preliminary rule-level signals, not a representative estimate across all
APIs.

```powershell
python scripts/evaluate_precision.py docs/evaluation/precision-review.csv --output docs/evaluation/precision-results.csv
python scripts/evaluate_precision.py docs/evaluation/precision-review.csv --check docs/evaluation/precision-results.csv
```

CI uses `--check` to ensure the tracked per-rule summary matches the reviewed
labels.

After tightening `CONSUME-001`, `DATA-001`, and `SSRF-001`, the refreshed sample
has no `false` labels among determinate cases. Per-rule denominators remain
small: `CONSUME-001` is 8/8; `DATA-001` is 5/5 with four uncertain; `SSRF-001`
is 1/1 with one uncertain. `BOLA-001` (10 cases) and `MASS-001` (9 cases) have
no determinate precision because this contract-only review cannot assess
object-level enforcement or handler behavior. This is preliminary evidence,
not a quality guarantee; broaden the corpus and collect independent reviews
before relying on the percentages. Do not treat any rule as a confirmed
vulnerability.

## Known-issue and competitor comparisons

The regression corpus includes pinned OpenAPI snapshots from OWASP crAPI and
VAmPI with source URLs, hashes, licenses, and expected rule IDs in
`corpus/vulnerable-manifest.json`. CI verifies those rule signals offline.
The current static overlap is 8/8 mapped challenge categories for crAPI and
4/5 mapped categories for VAmPI. This is not “vulnerabilities caught”: the
upstream challenge lists include runtime flaws that an OpenAPI contract cannot
prove, and the category-to-rule mapping is explicitly limited to issues with a
matching contract signal. SQL injection, enumeration, weak JWT signing, and
RegexDOS are outside the scanner's scope. The snapshots are not sent to a live
API.

A one-spec comparison and larger local workload measurements are recorded in
[benchmark.md](benchmark.md). The third-party tool rulesets differ and Vacuum's
Node engine warning limits that timing result. Do not treat those timings as a
precision, recall, or broad speed comparison.

## Parser and worker robustness

Regression tests exercise the YAML alias limit, a 524,288-property input shape,
the schema-node budget, output truncation at 10,000 findings, subprocess
timeout/cancel handling, and Hypothesis-generated arbitrary text and structured
OpenAPI documents. `truncated_findings: 1` means the cap was reached; it does
not claim an exact count of omitted findings. The scan child is capped at 1 GiB
resident memory.
GitHub Actions runs on Windows, macOS, and Linux with Python 3.11 through 3.13;
the coverage gate is 85%.

The large-input regression verifies safe rejection at the 250,000-document-node
limit before rules run; it does not construct half a million serialized
findings in memory.

Gateway route/middleware drift checks and deployment-backed dynamic tests are
described in [runtime-validation.md](runtime-validation.md). They cannot run
from this linter-only repository because the Gin gateway and test deployment
are not present here.
