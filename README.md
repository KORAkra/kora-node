# KORA (KRA) — Decentralized Layer 1 P2P Blockchain

**KORA (KRA)** is a lightweight, open-source, decentralized Layer 1 blockchain designed for inclusive SHA-256 browser and node mining, asymmetric **ECDSA P-256** cryptography, and block-by-block reactive difficulty adjustment.

---

## Core Protocol Specifications

| Parameter | Value |
| :--- | :--- |
| **Coin Name / Ticker** | **KORA (`KRA`)** |
| **Maximum Supply** | **10,500,000 KRA** |
| **Initial Block Reward** | **50 KRA** |
| **Target Block Time** | **5 minutes** (`300,000 ms`) |
| **Halving Interval** | Every **105,000 blocks** (~1 year) |
| **Difficulty Adjustment** | Asymmetric block-by-block dynamic `Target` |
| **Network Transaction Fee** | **0.5%** (routed directly to the next miner's block reward pool) |
| **Wallet & Cryptography** | 12-word mnemonic seed + **ECDSA P-256** digital signatures (`KORA_` addresses) |
| **Chain Security** | `prevHash` chaining, `Merkle Root` verification, and P2P Gossip sync |

---

## Quick Start (Run Your Own Node)

### Requirements
* **Node.js** (v18 or higher)

### Installation & Launch
```bash
git clone https://github.com/KORAkra/kora-node.git
cd kora-node
npm install
node nodo.js
```

Once running, open **`http://localhost:3000`** in your browser to generate your 12-word wallet, start mining blocks, send signed P2P transfers, and inspect transactions in **KoraScan**.

### Connect to an Existing Peer Node
```bash
node nodo.js ws://PEER_IP_OR_DOMAIN:3000
```

---

## Architecture
* **`nodo.js`**: Full P2P node server, consensus validator (`prevHash`, Proof-of-Work `Target`, ECDSA P-256 signature verification, balance accounting), and Gossip WebSocket synchronization.
* **`index.html`**: Non-custodial web wallet, continuous SHA-256 miner, and live **KoraScan** block explorer.
* **`package.json`**: Node.js dependencies (`ws`) and startup configuration.

---

## License
Open-source software released for decentralized peer-to-peer experimentation and community adoption.
