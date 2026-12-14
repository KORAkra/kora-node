KORA Layer-1 Blockchain (kora-node)

A lightweight, zero-dependency Proof-of-Work Layer-1 blockchain built in pure Node.js. Designed to run and mine smoothly across desktop servers and mobile environments (Android/Termux), featuring native ECDSA P-256 cryptography, P2P gossip networking, and an integrated block explorer (KoraScan).

Key Features

• Proof-of-Work Consensus: SHA-256 PoW with dynamic difficulty adjustment (~5-minute target block time) and strict chain-weight reorganization rules.
• Native Cryptography: Zero-dependency ECDSA prime256v1 (P-256) digital signatures and deterministic 12-word BIP-39 / hex wallet generation.
• High-Throughput Blocks: Supports up to 2,000 transactions per block (5,000 mempool capacity) with paginated explorer history (Load More) and exact block/transaction timestamps.
• Peer-to-Peer Sync: Automatic peer discovery (MAX_PEERS = 25), block propagation, and chain synchronization across public and local nodes.
• Optional Cloud Persistence: Built-in REST synchronization support for Supabase/PostgreSQL (SUPABASE_URL / SUPABASE_KEY) alongside local NDJSON storage.

Quick Start (Run a Full Node)

Requirements: Node.js v18+ (no npm install required).
bash
git clone https://github.com/KORAkra/kora-node.git
cd kora-node
node nodo.js
Usa el código con precaución.
Once running, open http://localhost:3000 in your browser to access the web wallet, send transactions, and inspect blocks on KoraScan.

Connect to a Seed Node (Optional)

To sync directly with an existing public node on startup:
bash
SEED_NODE=https://kora-node.onrender.com node nodo.js
Usa el código con precaución.

Run the CLI Miner

Open a second terminal inside the kora-node directory and run:
bash
node bin/miner.js
Usa el código con precaución.
Follow the prompt to enter your KORA_... mining reward address.

Public API Endpoints

• GET /api/estado — Returns current chain height, mempool count, peer list, and the latest 100 blocks/transactions.
• GET /api/bloques?before=<height>&limit=100 — Paginated historical block lookup.
• GET /api/saldo/<address> — Returns confirmed balance and account nonce for a KORA_... address.
• POST /api/tx — Broadcasts a signed ECDSA P-256 transaction to the mempool.
