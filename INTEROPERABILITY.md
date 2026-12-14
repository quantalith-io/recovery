# Cross-implementation checklist

Use only the deliberately public [vectors](vectors.json). Never enter personal recovery material. See [the complete derivation profile](TECHNICAL.md) for byte order, algorithms, paths and labels.

| Check | Expected observation |
|---|---|
| Conventional 12-word profile | Match all four fixture addresses including Bitcoin change |
| Independent 24-word profile | Match the owner, standard public-key SHA256 and expanded key commitment in each of five domains |
| Invalid length or checksum | Stop before deriving any identity |
| Solana successor | Accept the synthetic guardian in its current generation and reject the stale generation |
| Existing legacy identity | Preserve the original format and addresses. Do not invent a mnemonic for an unrelated key |

A correct vector cannot establish live asset discovery. Verify factory logs and runtime, migration links, emergency authorities and finalized policy independently. Keep an incomplete scan explicit and never reuse a stateful signer from a snapshot alone.
