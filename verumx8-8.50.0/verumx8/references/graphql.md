# GraphQL

In-scope GraphQL is a product joint, not a scanner class.

## Map

- If `/graphql` or similar is in assets, fetch the schema via `graphql-probe.py`.
- If introspection is disabled:
  - Extract operations directly from client JS bundles: `python3 scripts/graphql-probe.py --url <url> --js-file <bundle.js>`
  - Leverage field suggestion leaks (Clairvoyance recovery from Apollo / GraphQL-Java / Hasura error cues) automatically integrated into `graphql-probe.py`.
- Record ops in `ASSETS.md` and likely objects in `PRODUCT.md`.

## Hunt questions

- Can actor B run actor A’s query with A’s id?
- Can B pass a list (`nodes(ids:)`, aliases of A’s ids) when a single id was denied?
- Can a field reserved for admin be requested by a user?
- Does batching exist? If program forbids automation, do not flood batches.

Introspection or field suggestions are mapping. They are not a finding.

## Step 2

Same as REST: two sessions, negative control, no story-only P1.
Field-level claim needs actor B receiving an admin/other-user field plus A-B-A or owner witness. Schema dump alone stays hypothesis.
