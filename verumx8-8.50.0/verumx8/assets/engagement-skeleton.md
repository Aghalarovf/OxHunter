# Engagement skeleton

Create `engagements/<slug>/` with empty files:

- raw/.keep
- PROGRAM.md
- BOUNTY.md
- SCOPE.in.md
- SCOPE.out.md
- RULES.md
- ASSETS.md
- AUTH.md
- OOB.md
- INTEL.md
- HISTORY.md
- PRODUCT.md
- PARSE-LOG.md
- SESSION.md
- JOURNAL.md
- GRAPH.md
- COVERAGE.md
- TAINT.md
- QUEUE.md
- MATRIX.md
- HYPOTHESES.md
- CRITIQUES.md
- FINDINGS.md
- BLOCKED.md
- hunt-state.json
- evidence/.keep
- evidence/observations.jsonl
- REPORTS/.keep

Starter AUTH.md:

```
actors: []
missing:
  - second test account
```

Starter MATRIX.md:

```
# actor x object (+ property columns when extra fields appear)
# cells: untested | expected-allow | expected-deny | unexpected-read | unexpected-write | chained | blocked-prereq | out-of-scope
objects: []
properties: []
actors: [unauth, userA, userB]
```

Starter COVERAGE.md:

```
# id | node | status | reason | feeds
# status: discovered | enumerated | shape-missing | touched | deep | parked-reason | blocked-prereq | out-of-scope | unknown
mapped: 0
deep: 0
unknown: 0
```

Starter OOB.md:

```
provider:
url:
dns:
notes: empty until operator pastes a callback locator
```
