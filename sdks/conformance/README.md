# Cross-SDK conformance suite

`fixtures.json` holds shared test vectors (synthetic only) that every
SDK test suite loads and asserts through its own public API:

- Rust: `cargo test --locked -p vault-sdk` (`tests/conformance_tests.rs`)
- Go: `go test ./...` in `sdks/go` (`TestConformanceFixtures`)
- TypeScript: `npm test` in `sdks/typescript`
- Python: `python -m unittest discover -s tests` in `sdks/python`

Sections cover pseudonyms, blind indexes, masking, synthetic records,
text scanning, field-name classification, JSON Schema validation, and
token parsing. When a shared behavior changes, update the fixture and
all four suites in the same change; a suite that cannot assert a
section must say so in its test report rather than skip silently.
