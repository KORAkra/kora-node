# KORA (KRA) — Decentralized Layer 1 P2P Blockchain

**KORA (KRA)** es una blockchain de Capa 1 descentralizada, ligera y de código abierto (`KORA-MAINNET-V4`) que cuenta con minería SHA-256 Proof-of-Work inclusiva (vía terminal o navegador), criptografía asimétrica **ECDSA P-256** y ajuste de dificultad reactivo bloque a bloque.

## Especificaciones Clave del Protocolo

| Parámetro | Valor |
| :--- | :--- |
| **Nombre / Ticker** | **KORA (KRA)** |
| **Chain ID** | `KORA-MAINNET-V4` |
| **Suministro Máximo** | **10,500,000 KRA** |
| **Recompensa Inicial de Bloque** | **50 KRA** |
| **Tiempo de Bloque Objetivo** | **5 minutos** (`300,000 ms`) |
| **Intervalo de Halving** | Cada **105,000 bloques** (~1 año) |
| **Ajuste de Dificultad** | Objetivo dinámico bloque a bloque (`-15%` máx. / `+3%` máx.) |
| **Tarifa de Transacción** | **0.5%** (mín. `0.00001 KRA`, directo al siguiente minero) |
| **Monedero y Criptografía** | Frase semilla de 12 palabras + firmas digitales **ECDSA P-256** (direcciones `KORA_`) |
| **Seguridad** | Hashing canónico SHA-256, `Median-Time-Past`, Merkle Root y sincronización P2P Gossip |

## Inicio Rápido (Ejecuta tu propio nodo)

### Requisitos
- **Node.js** (v18 o superior) — compatible con **Windows, macOS, Linux y Android (Termux)**

### 1. Instalación y Lanzamiento
```bash
git clone https://github.com/KORAkra/kora-node.git

cd kora-node
npm install
node nodo.js
```

Abre **http://localhost:3000** en tu navegador para generar tu monedero de 12 palabras, copiar tu dirección `KORA_`, realizar transferencias P2P e inspeccionar bloques en **KoraScan**.

### 2. Minería en Terminal a Alta Velocidad (Recomendado)
Para minar a máxima velocidad de CPU sin restricciones en segundo plano:
```bash
node bin/miner.js KORA_TU_DIRECCION_AQUI
```
*(También puedes minar directamente desde la interfaz web en `http://localhost:3000`).*

### 3. Configuración Opcional de Pares
Para añadir pares personalizados o probar en una red Wi-Fi local (LAN):
```bash
KORA_ALLOW_PRIVATE_PEERS=1 node nodo.js ws://IP_LOCAL_DEL_PAR:3000
```

## Arquitectura y Licencia
- **`nodo.js`**: Servidor de nodo P2P, validador `KORA-MAINNET-V4`, reconciliador de Mempool y sincronización WebSocket Gossip.
- **`bin/miner.js`**: Minero SHA-256 Proof-of-Work para Node.js con telemetría de hashrate (`H/s`).
- **`index.html`**: Monedero web no custodio, minero en navegador y explorador **KoraScan**.
- **Licencia**: Bajo **MIT License** (consulta [LICENSE](LICENSE) para más detalles).
