# KORA (KRA) — Decentralized Layer-1 Blockchain

**KORA** es una cadena de bloques Layer-1 de código abierto basada en Proof-of-Work, desarrollada en Node.js, que ofrece criptografía nativa ECDSA P-256, carteras BIP-39 de 12 palabras, minería con Web Workers y sincronización P2P por WebSockets en tiempo real.

## Especificaciones del Protocolo (`KORA-MAINNET-V4`)

* **Consensus:** Proof-of-Work (`SHA-256`)
* **Suministro Máximo:** `10,500,000 KRA` (unidades atómicas)
* **Tiempo de Bloque:** `5 minutos` (recompensa inicial de `50 KRA`)
* **Seguridad y Criptografía:** `ECDSA P-256` con frases semilla `BIP-39` (2048 palabras en inglés)
* **Comisión por Transacción:** `0.5%` (mínimo `0.00001 KRA`)

## Inicio Rápido

1. **Clonar e instalar dependencias:**
   ```bash
   git clone https://github.com
   cd kora-node
   npm install
   ```
2. **Iniciar el nodo:**
   ```bash
   node nodo.js
   ```
3. **Acceder a la interfaz:** Entra a `http://localhost:3000` para generar tu cartera y gestionar transacciones.
4. **Minar (opcional):**
   ```bash
   node bin/miner.js TU_DIRECCION_KORA
   ```

*Nota: Para ver el código completo de la arquitectura, el sistema de protección contra spam y los avisos legales, puedes consultar el repositorio oficial en [GitHub](https://github.com).*
