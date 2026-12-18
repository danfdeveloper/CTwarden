# ctwarden

A Certificate Transparency log monitor (CSE 4402): it follows every usable
CT log, matches new certificates against watched domains (exact,
subdomain, wildcard and lookalike matches), and flags CA certificates, CAA
violations and DNAME conflicts.

| Folder     | What                                                                                                        |
| ---------- | ----------------------------------------------------------------------------------------------------------- |
| `py/`      | Python library `ctwarden`, and the `python -m ctwarden` tool (record / replay / compare / lookalike-recall) |
| `service/` | FastAPI + SQLAlchemy service, and `python -m ctwarden_service.experiment` (the experiment's reports)        |
| `cpp/`     | C++17 library with the same modules, `ctwarden-replay`, `ctwarden-monitor`, and GTest tests                 |
| `ops/`     | Scripts for the unattended run: start (cron, every 5 min), stop, health check, nightly backup               |

The two libraries are meant to agree exactly. On 419,038 real log entries
(with CAA and DNAME checks from a test zone) their replays had no
differences. The C++ replay ran about 3.5× faster without DNS checks and
about 7× faster with them.

Build and test:

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -e 'py[test]' -e 'service[test]'
(cd py && pytest -q) && (cd service && pytest -q)
cmake -S cpp -B cpp/build && cmake --build cpp/build -j8 && cpp/build/ctwarden_tests
```

The C++ library reads `cpp/data/` (the confusables table and the Public
Suffix List, the same files the Python library uses); set
`CTWARDEN_DATA_DIR` to move them. `cpp/tools/gen_unicode_tables.py`
regenerates the Unicode tables from Python's `unicodedata`, so both
libraries normalize text identically.

To run the experiment, see [RUNBOOK.md](RUNBOOK.md).

## Results

ctwarden ran for a week (7 to 14 December 2026) against all 80 usable CT
logs. It recorded 99.2% of the time, read 2.48 billion entries, and found
half of the matching entries within 14 seconds of their logging. It caught all 4
test certificates within 11 seconds and raised the DNAME warnings set up
for it. The two libraries agreed on all 1,287,108 replayed entries, with
C++ 3.1× faster. Lookalike recall was 82.1%. Precision was high for
homoglyphs (95%) and subdomain embeds (90%) but low for typos, TLD swaps
and added words (0 to 2%).

The data, the per-log figures and the report are in [results/](results/).

## Use of AI

Parts of this project were written with the help of an AI coding assistant
(Claude Code by Anthropic). I organized the project, reviewed, ran, and tested
all code in this repository.
