# Unified Seed Recovery v1 | portable profile

## Two independent roots

The conventional profile uses 128 independent entropy bits and twelve English BIP39 words. The emergency profile uses 256 fresh bits and twenty-four words from the same dictionary. Never derive one from the other. Production entropy must come from an operating-system CSPRNG that fails closed. Validate count, dictionary and checksum after NFKD normalization and whitespace canonicalization. Apply BIP39 seed derivation with an empty passphrase. The test vectors intentionally use zero entropy for both lengths. They are public, predictable and unsafe for funds.

## Conventional derivation

| Family | Path | Public output |
|---|---|---|
| EVM | m/44'/60'/0'/0/i | secp256k1, Ethereum address, shared path on Ethereum, Base, Polygon and Arbitrum |
| Bitcoin | m/84'/0'/a'/b/i | BIP32 compressed key, native P2WPKH, b=0 receive or b=1 change |
| Solana | m/44'/501'/a'/0' | SLIP-0010 Ed25519, base58 public key |

Indices start at zero and must be below 2^31 before hardening. Reject silent child index substitution. Search used accounts and both Bitcoin branches beyond the last observed spend or receipt. Record coverage and resume at gaps. A finite gap cannot prove that a later address is empty. Enumerate transactions, token balances, collectible ownership and historical migration predecessors independently. A failed indexer is unknown coverage.

## Emergency identity on EVM

Use the BIP39 seed as HKDF input with SHA-256, ASCII salt `quantalith/seed24/v1` and 32-byte output per label. The UTF-8 info is `evm/<chainId>/recovery/<activeOwner>/<algorithm>`. Use decimal chain ID, lowercase 0x-prefixed owner and either `ecdsa-secp256k1` or `ml-dsa-65`. Interpret the former as a big-endian scalar and reject invalid values. The latter is the FIPS 204 generation seed. Never infer a seed from an arbitrary expanded legacy key.

Compare the derived owner and the Keccak-256 commitment to the 38,112-byte verifier-specific public key expansion. The separate SHA256 in the vectors covers the standard 1,952-byte public key. These hashes are not interchangeable. The public encoding adapter explains the 36 polynomial records and transcript hash. RFC 9881 DER is a transport representation, not this commitment.

Start from authenticated chain and factory manifests, including deployment block, runtime, implementation and dependency hashes. Validate VaultCreated and CREATE2. Follow current and retired accounts at a common finalized anchor. For older factories, internal creations may require verified historical traces. Match both emergency components against the current active owner. A retired match is history only. Preserve predecessor addresses for late deposits. Historical coverage, finality and independent data sources cannot be supplied by a phrase alone.

## Solana QA/5

Validate a pinned program, genesis domain, ownership, PDA and the complete account view. For generation zero retain the original 32-byte domain. For a successor replace the derivation domain by SHA256 of the ASCII label `quantalith/solana/qa5/guardian`, original domain and unsigned 16-bit little-endian generation concatenated in that order. Never wrap. The account domain remains unchanged.

Use the same HKDF parameters with info `solana/qa4/recovery/<scope>/<program>/<vault>/<algorithm>`, lowercase 32-byte hex components without 0x, and algorithms `ed25519` and `ml-dsa-65`. The qa4 string is intentional for derivation. QA/5 signing uses a different domain. Compare both keys, inspect pending state and require the current destination authority. Reject missing links, repeated accounts and ambiguous routes. The example scans at most 4,096 rows and cannot prove provider completeness.

## What remains independent

Active keys are fresh device-generated pairs. Restoring the emergency root replaces the active pair via the contract procedure. It never restores the old daily signing state. Respect on-chain delays and pending changes. After an interruption re-read the installed pair, nonce, generation and finalized outcome. Never assume a pending phrase is active. A disclosed root compromises every derived generation. Replace it with a newly backed-up independent root through an authorized transition, confirm the new pair and retain strict separation of roles.

Legacy encrypted kits remain separate. Import with their original formats and verify public identities before any voluntary migration. There is no conversion from arbitrary pre-existing keys to these words. Never reconstruct one-time signing counters from a phrase. These fixtures do not implement a production scanner or signer. JavaScript buffer wiping cannot guarantee erasure of immutable strings, library copies or runtime memory.
