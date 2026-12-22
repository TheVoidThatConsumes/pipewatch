# Vendored suite schema

Pinned copies of gossamer-suite's `schema/finding-envelope.schema.json` and
`schema/categories.json`, so envelope and taxonomy validation runs in CI
even without a gossamer-suite checkout.

Refresh from a sibling checkout:

```
cp ../gossamer-suite/schema/finding-envelope.schema.json \
   ../gossamer-suite/schema/categories.json tests/suite_schema/
```

`tests/test_schema.py` validates against these copies and, when a live
checkout is available, fails if the vendored copy has drifted from it.
