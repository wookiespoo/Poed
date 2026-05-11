# PoED — Proof-of-Existence Decay

A Solana protocol for tokenizing real-world assets that must continuously prove they still exist or their tokens decay back to an insurance treasury.

## Mechanism

Every tokenized asset has a decay rate and a heartbeat window. The authorized oracle (NFC chip, IoT sensor, or custodian) signs a `(asset_id, timestamp, nonce)` message and submits it on-chain within the window. Miss it, and tokens stream from the program-controlled vault into an insurance pool, claimable by any keeper.

## Architecture

- `initialize_pool` — singleton insurance treasury
- `register_asset` — mint supply into a program-controlled vault
- `submit_heartbeat` — verify ed25519 signature, reset timer
- `claim_decay` — burn tokens proportional to missed windows
- `redeem` — owner withdraws from vault, only while heartbeat is fresh

## Status

- Program complete (Anchor 1.0.2)
- 9/9 end-to-end tests passing
- Devnet deploy in progress

## License

MIT
