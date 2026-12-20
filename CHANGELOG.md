# Changelog

## Unreleased

- Added loopback-only ephemeral evaluator mode and an authenticated identity endpoint.
- Changed Portal token sign-in to verify identity independently of key-list permissions.
- Added trusted IPv4 and IPv6 proxy networks for REST and gRPC. Audit client addresses now contain an IP without the ephemeral port.
- Documented REST operations in OpenAPI 3.1 and added route coverage checks.
- Added single-node Helm packaging, release signing, provenance, SPDX inventories and security workflows.
