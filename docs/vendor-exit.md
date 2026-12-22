# Vendor exit and migration compatibility

How to move protected data out of TiroCrypt (or into it from
Vault/OpenBao Transit) without assuming ciphertext interoperability.
The method throughout is **authorized decrypt, then re-encrypt under
the target** — never format conversion.

## Compatibility limits

- `tc:v1:` envelopes, `tcsdk:v1:` SDK envelopes, and `tctok:v1:` /
  `tctokexp:v1:` tokens are TiroCrypt formats. Another system cannot
  decrypt them, and TiroCrypt cannot decrypt Vault `vault:v1:` or any
  other vendor ciphertext. Migrate values, not ciphertext bytes.
- Wrapped DEKs and key material are not exportable, by design. There
  is no raw-key export path; exit always goes through authorized
  decrypt operations under a scoped identity, and every decrypt is
  audited.
- Context binding is part of the data. Envelopes are bound to tenant,
  purpose, key, and AAD/context supplied at encryption time. Decrypt
  with exactly the context used originally, or decryption fails; an
  inventory that loses context metadata loses the data.
- FF1 values are raw formatted ciphertext with no envelope. Migration
  needs the key version and the original tweak (8–64 bytes) for every
  value, and no other FPE implementation should be assumed to
  interoperate even with the same key: format, tweak handling, and
  domain definitions differ. Treat FF1 exit as decrypt/re-encrypt
  with recorded tweak metadata, and remember FF1 is experimental
  (G3 gate open).
- `min_decryption_version` and key state can make old versions
  undecryptable. Inventory key versions before planning an exit.

## Exit procedure (TiroCrypt to a target system)

1. **Inventory.** Per namespace: `tirocrypt-cli key list`,
   `tirocrypt-cli key posture`, policy list, and a data inventory of
   which fields hold which formats (`scan_json` / `data_lineage` in
   the SDKs classify fields without returning values).
2. **Stage the decrypt.** In a controlled environment with a
   decrypt-scoped token, run
   `tirocrypt-cli transform json --decrypt` (or `transform csv`) over
   exported records. The transform fails closed on any record missing
   the field, writes output atomically, and prints counts only — but
   its output at this stage is plaintext. Keep it on encrypted,
   access-controlled staging media and delete it as soon as step 3
   completes.
3. **Re-encrypt under the target.** For another TiroCrypt deployment,
   point the CLI at it (`--addr`/`--token`) and run the same transform
   without `--decrypt`, under the target key. For a foreign system,
   feed the staged records to that system's authorized import or
   encrypt path.
4. **Verify before retiring.** Reconcile record counts (inventory vs.
   transformed vs. imported), sample-decrypt under the target, and
   confirm the target audit trail shows the imports. Only then rotate
   or schedule deletion of the source keys, and keep source backups
   until the target has passed its own backup cycle.

## Entry procedure (Vault/OpenBao Transit to TiroCrypt)

The `/v1/transit/*` compatibility layer lets Transit-shaped clients
encrypt and decrypt against TiroCrypt keys, which is the low-risk
first step: point a copy of the workload at TiroCrypt and confirm
behavior before migrating stored ciphertext. Stored `vault:v1:`
values still belong to the source: decrypt them with the source's
authorized API, then re-encrypt under TiroCrypt (the transform
commands above handle the TiroCrypt side for JSON/CSV records).
Source keys remain source-owned; create new key specs in TiroCrypt
and retire source keys only after the same verification as step 4.
