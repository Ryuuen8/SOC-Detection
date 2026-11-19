# Adding a detection

- Check that ingestion and `decode_event()` provide the normalized fields your rule needs. Add a decoder if they do not.
- Add the rule under `rules/` using supported selectors and correlation options; this engine is not a general Sigma compiler.
- Choose grouping, timeframe, threshold, severity, ATT&CK metadata, and false-positive notes to fit the behavior and expected traffic.
- Keep rule IDs unique. Sigma-shaped rules also need a unique UUIDv4, log source, references, false positives, and ATT&CK tags.
- Confirm alerts include useful evidence, then validate with representative matching and non-matching events. Invalid YAML or metadata is rejected, leaving the previous rule snapshot active.
