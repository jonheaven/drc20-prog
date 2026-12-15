<h1 align="center">drc20-prog</h1>
<p align="center"><b>DRC2.0: smart contracts for DRC-20 tokens, on Dogecoin.</b></p>

This is the execution engine behind [DRC2.0](https://github.com/jonheaven/drc2.0). It is a
Dogecoin port of Best in Slot's [BRC2.0 programmable module](https://github.com/bestinslot-xyz/brc20-programmable-module)
(Apache-2.0): a deterministic EVM ([`revm`](https://github.com/bluealloy/revm)) that an indexer
runs beside its DRC-20 ledger. Contracts are deployed and called by inscriptions, DRC-20
tokens move in and out of the EVM with deposits and withdrawals, and every node that follows
the rules computes the same state.

The engine, its database and its JSON-RPC surface are upstream's. What changed for Dogecoin:

| Piece | BRC2.0 (Bitcoin) | DRC2.0 (Dogecoin) |
|---|---|---|
| Chain ID | `0x4252433230` ("BRC20") | `0x4452433230` ("DRC20"), testnet `0x445243323074` |
| EVM spec | Cancun, then Prague at a height | Prague from genesis |
| Tx hash | changes at a height | RLP hash from genesis |
| `0x…fe` precompile | BIP-322 verify | Dogecoin signed message verify (`"Dogecoin Signed Message:\n"`, P2PKH and P2PK) |
| `0x…fb` precompile | Taproot CSV lock script | CLTV P2SH lock script (CSV never activated on Dogecoin) |
| Reorg window | 10 blocks | 120 blocks |
| Block size cap | 4 MB weight | 1 MB |
| Bitcoin data | Bitcoin Core | Dogecoin Core 1.14 (or the indexer's own source) |

The rest of the Bitcoin precompiles (`0xfd` tx details, `0xfc` last sat location,
`0xfa` current txid) are unchanged: Dogecoin transactions serialize the same way.

## Use it

* **Embedded** (what [dogex](https://github.com/jonheaven/dogex) does): open the engine with
  `Brc20Prog::open_with_bitcoin_rpc` and drive it from your block loop through
  [`embed::Embedded`](src/embed.rs), a synchronous facade with plain Rust types.
* **As a server**: `cargo run --release` starts the JSON-RPC server. See
  [docs/configuration.md](docs/configuration.md) and [env.sample](env.sample).

The rules an indexer must follow (what counts as an operation, sender scripts, the
Express lane, activation) live in the [DRC2.0 spec](https://github.com/jonheaven/drc2.0).
Upstream's integration guide still applies where the spec does not say otherwise:
[docs/indexer-integration.md](docs/indexer-integration.md).

## Credit

Built on the work of [Best in Slot](https://bestinslot.xyz). Upstream's README is kept at
[docs/UPSTREAM-README.md](docs/UPSTREAM-README.md). Licensed Apache-2.0, see
[LICENSE](LICENSE) and [NOTICE](NOTICE).
