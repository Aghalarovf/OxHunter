# Chains and graph

Money is rarely a single commodity class. Step 1 must keep low-looking primitives alive if they feed a joint.

## GRAPH.md

Append-only edges. Not a Python library. The model is the path-finder.

```
node: N-14
kind: route | param | actor | tenant | object | primitive | joint
id_label: /oauth/authorize
notes: from JS span raw/js-....txt:440

edge: E-03
from: N-10
to: N-14
rel: LEAKS_TOKEN | CAN_READ | CAN_WRITE | REDIRECTS_TO | INVITES | EXPORTS | CHAINS_TO
via_hypothesis: H-012
```

## Hypothesis chain fields

A card may list `chain: H-010 -> H-011 -> H-012`.
Each hop is its own card with its own falsifier.
`CONFIRMED` on a chain requires every hop SURVIVES and a dataflow note (what value moved).

## Brain job

Ask, for every primitive:

- What token, redirect, file, or object id does this produce?
- Which joint in `PRODUCT.md` consumes that?
- Is the consumer in-scope?

Write the path even if hop 1 alone is $0. EV uses the chain bonus.
Do not invent hops with no node in GRAPH or raw.

## What this is not

A hardcoded recipe book. If a path is not in the graph, do not stamp `oauth-secret-redirect-to-ato` as fact.
