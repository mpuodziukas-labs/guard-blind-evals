# Spec

Goal: score three guards (injection firewall, egress router, goal guard) blind on pre-registered labeled cases, report precision and recall with 95% Wilson intervals, and list every miss.

Inputs: the case files under `cases/` (pinned by a sha256 in the README), the external `deepset/prompt-injections` predictions, and the three guard repos checked out beside this one.

Outputs: a per-guard table (attacks, benign, TP, FP, TN, FN, precision and recall with intervals), a miss list, `external-misses.tsv`, and `mutants killed N/N`.

Invariants: the cases are fixed before scoring; a guard crash or timeout counts as a failure, never a skip; the table is computed from guard output, not written by hand; each planted fault in the scorer is caught by the tests.

Limits: small hand-built case sets, recall is low on paraphrase and non-English attacks, one false positive is a label judgment, and the live tests need the guard repos. See the README Honesty and Limitations sections.

| step | command | what it proves |
|---|---|---|
| oracle | `python3 evaluate.py` | the per-guard table is computed from the guards on the pinned cases |
| test suite | `make test` | the evaluator and the offline pytest suite pass on the working tree and in a fresh clone |
| mutation pass | `make mutants` | each planted scorer fault turns the tests red, exit 0 only when all are killed |
| results block | `make check` | the README results table equals what `report.py` prints from the code |
