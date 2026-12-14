# Independent seed recovery

**QUANTALITH Open Research — First Edition** · v1.0.0

[Derivation](TECHNICAL.md) · [Identity vectors](vectors.json) · [Interoperability](INTEROPERABILITY.md) · [Discovery](seed5-discovery.mjs)

**Synthetic interoperability study**

Derive a public identity from fixed, deliberately unsafe test entropy and check it against an independent vector. The examples distinguish a conventional root from an emergency root that cannot regenerate a lost daily signer.

Read [the portable profile](TECHNICAL.md) and [known public outputs](vectors.json). Never fund these addresses.

## Reproduce

Use Node.js 22.18.0 and pnpm 10.19.0. Installation uses the public npm registry. The tests themselves run offline. Start in the repository root in an isolated directory without credentials.

```sh
pnpm install --frozen-lockfile --ignore-scripts
node verify.mjs
```

Four conventional addresses, five EVM domains and the Solana stale-generation check pass.

## Where the evidence ends

This is a fixed-vector exercise. It does not scan live accounts, store secrets, sign withdrawals or restore arbitrary legacy keys. This material has not received an independent security audit. Use synthetic data only. Do not send funds or enter a real recovery phrase.

## Review and reuse

[Technical notes](TECHNICAL.md) · [References](REFERENCES.md) · [Contributing](CONTRIBUTING.md) · [Security](SECURITY.md)

Original work is offered under [Apache-2.0](LICENSE). See [NOTICE](NOTICE) for scope and exceptions. Cite the collective author QUANTALITH Research, this title, the exact revision and the experiment or figure you used.

## Edition guide

[Methods](TECHNICAL.md) · [References](REFERENCES.md) · [Release notes](RELEASE.md) · [Contributing](CONTRIBUTING.md) · [Security](SECURITY.md) · [License](LICENSE) · [Notices](NOTICE)

[governance](https://github.com/quantalith-io/governance) · [research](https://github.com/quantalith-io/research) · [quantum-vault](https://github.com/quantalith-io/quantum-vault) · [benchmarks](https://github.com/quantalith-io/benchmarks) · [quantum-wallet-checker](https://github.com/quantalith-io/quantum-wallet-checker)

[QUANTALITH](https://quantalith.io) · [Organization](https://github.com/quantalith-io)
