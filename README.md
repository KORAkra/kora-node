# KORA (KRA) — Decentralized Layer-1 Blockchain

**KORA** is an open-source, sovereign Layer-1 Proof-of-Work blockchain built in Node.js with zero centralized custody, native ECDSA P-256 cryptography, BIP-39 12-word wallets, Web Worker mining, and real-time P2P WebSocket synchronization.

## Protocol Specifications (`KORA-MAINNET-V4`)

| Parameter | Value |
| :--- | :--- |
| **Network ID** | `KORA-MAINNET-V4` |
| **Consensus** | Proof-of-Work (`SHA-256`) |
| **Max Supply** | `10,500,000 KRA` (`100,000,000` atomic units per KRA) |
| **Block Time Target** | `5 minutes` (`300,000 ms`) |
| **Initial Block Reward** | `50 KRA` |
| **Halving Schedule** | Every `105,000 blocks` (~1 year) |
| **Difficulty Adjustment** | Every `1,008 blocks` (~3.5 days, capped at `+2x` / `-34.5%`) |
| **Wallet & Signatures** | `ECDSA P-256` (`IEEE P1363`) + `BIP-39` (2,048 English words) |
| **Transaction Fee** | `0.5%` (minimum `0.00001 KRA`) |

## Quick Start (PC, Linux, macOS, or Android Termux)

1. **Clone the repository and install dependencies:**
   ```bash
   git clone https://github.com
   cd kora-node
   npm install
   ```

2. **Start your full node:**
   ```bash
   node nodo.js
   ```

3. **Open your wallet & KoraScan in the browser:**
   Visit `http://localhost:3000` to generate your 12-word BIP-39 seed phrase, copy your `KORA_...` address, and send P2P transactions.

4. **Start the high-speed terminal miner (optional):**
   ```bash
   node bin/miner.js YOUR_KORA_ADDRESS_HERE
   ```

## Architecture & Security

- **Append-Only Ledger (`blocks.ndjson`):** Atomic writes with automatic backup snapshots and `BigInt` precision.
- **Anti-Spam & Fork Protection:** Incremental `O(1)` block validation, Median-Time-Past (`MTP`) timestamps, strict nonce ordering, per-IP rate limiting, and automatic orphan-transaction recovery during chain reorganizations.
- **Zero-Custody Design:** Private keys are derived locally in the client and never leave the user's device.

## Disclaimer

KORA is an experimental open-source software protocol. Users are solely responsible for securing their 12-word recovery phrases.
