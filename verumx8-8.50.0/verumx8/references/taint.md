# Taint and dataflow

Step 1 maximizes taint paths. Step 2 asks whether a path still looks real.

Taint here is bookkeeping: where an operator-controlled value can enter, travel, and leave. It is not a payload pack.

## TAINT.md rows

```
id: T-014
source: route + param + actor   (must exist on GRAPH or ASSETS)
marker: vx8_<hyp>_<short>
sinks_guess: [export pdf, admin notify, webhook]
observed_at:
status: GUESSED | SEEN | DEAD
feeds_hypotheses: [H-021]
```

`marker` is a unique boring token for *your test accounts only*. Never a real user value.

## Step 1

For every interesting input (id, email, name, url, file metadata, redirect, webhook):

1. Name the source node
2. Guess sinks from `PRODUCT.md` joints (export, preview, email, admin queue, search, PDF)
3. Write a TAINT row even if the sink is unproven
4. Link edges `source -TAINTS-> sink` in `GRAPH.md`

Do not drop a path because the first hop is not a CVE-shaped bug.
Second-order (store now, emit later) is the point.

A field that appeared in a response you did not ask for is a source, not a finished report. Guess its sinks the same turn.

## Step 2

A taint path becomes reportable when:

- the marker or a clear mutation of it is **seen** at a sink you do not own, or
- actor B receives actor A’s marker across a tenant/user joint

Messy-but-seen can stay in play (low FP, not zero FP).
Never-seen stays `GUESSED` / hypothesis. Do not title it P1.
`SEEN` or joint-bound `GUESSED` may enter `QUEUE.md`. Never-seen `GUESSED` does not.

## What the model does vs scripts

The model owns source/sink *meaning*.
If the host has a small parser in PATH, use it to list strings from a JS bundle so the model is not eating a 2 MB minify in one gulp. If not, sample the bundle: routes, `/api`, GraphQL names, then stop. Do not pretend you AST-decompiled Webpack by eye.
