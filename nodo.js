const http = require("http"), fs = require("fs"), crypto = require("crypto"), WS = require("ws");
process.on("uncaughtException", e => console.error("[GUARD]", e.message));
process.on("unhandledRejection", e => console.error("[GUARD]", e));
const CHAIN_ID = "KORA-MAINNET-V3", UNIT = 100000000n, MAX = 10500000n * UNIT, MIN_FEE = 1000n;
const HALV = 105000, OBJ = 300000, DB = "./cadena.json";
const TBASE = BigInt("0x00003fffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"), MAX256 = 1n << 256n;
const RE_DIR = /^KORA_[0-9A-F]{38}$/, RE_HEX64 = /^[0-9a-f]{64}$/;
const MAX_TXS = 200, MAX_POOL = 500, MAX_PEERS = 25, MAX_BODY = 131072;
let cadena = fs.existsSync(DB) ? JSON.parse(fs.readFileSync(DB, "utf8")) : [];
let mempool = [], peers = new Set(), cacheEst = null;
const hsh = x => crypto.createHash("sha256").update(String(x)).digest("hex");
const txId = tx => hsh(`${CHAIN_ID}|TX|${tx.e}|${tx.r}|${tx.c}|${tx.f}|${tx.nonce}|${tx.sig}`);
const merkle = txs => txs.length ? hsh(`${CHAIN_ID}|MRK|` + txs.map(txId).join("|")) : hsh(`${CHAIN_ID}|EMPTY`);
const hashBloque = (i, prev, mrk, r, c, ts, nonce) => hsh(`${CHAIN_ID}|BLK|${i}|${prev}|${mrk}|${r}|${c}|${ts}|${nonce}`);
function guardar() {
  fs.writeFileSync(DB + ".tmp", JSON.stringify(cadena));
  fs.renameSync(DB + ".tmp", DB);
  try { fs.copyFileSync(DB, "/sdcard/Documents/KORA_BACKUP/cadena_v3_respaldo.json"); } catch (e) {}
}
function verSig(pub, msg, sig) {
  try {
    if (typeof pub !== "string" || typeof sig !== "string" || pub.length > 300 || sig.length > 200) return false;
    const key = crypto.createPublicKey({ key: Buffer.from(pub, "hex"), format: "der", type: "spki" });
    return crypto.verify("sha256", Buffer.from(msg), { key, dsaEncoding: "ieee-p1363" }, Buffer.from(sig, "hex"));
  } catch (e) { return false; }
}
function validarTxObj(tx, s, nonces) {
  if (!tx || typeof tx !== "object" || !RE_DIR.test(tx.e) || !RE_DIR.test(tx.r) || tx.e === tx.r) return null;
  if (!/^\d+$/.test(String(tx.c)) || !/^\d+$/.test(String(tx.f)) || !Number.isInteger(tx.nonce) || tx.nonce < 0) return null;
  const c = BigInt(tx.c), f = BigInt(tx.f), nc = tx.nonce, dir = "KORA_" + hsh(tx.pub).toUpperCase().slice(0, 38);
  const fCalc = (c * 5n) / 1000n, fMin = fCalc > MIN_FEE ? fCalc : MIN_FEE;
  if (tx.e !== dir || c <= 0n || f !== fMin || nc !== (nonces[tx.e] || 0) || (s[tx.e] || 0n) < c + f) return null;
  if (!verSig(tx.pub, `${CHAIN_ID}:${tx.e}:${tx.r}:${c}:${f}:${nc}`, tx.sig)) return null;
  const id = txId(tx);
  if (tx.id && tx.id !== id) return null;
  return { id, e: tx.e, pub: tx.pub, r: tx.r, c, f, nonce: nc, sig: tx.sig };
}
function validar(cad) {
  if (!Array.isArray(cad)) return null;
  let t = TBASE, work = 0n, tm = [], em = 0n, s = {}, nonces = {}, prev = "0".repeat(64);
  for (let i = 0; i < cad.length; i++) {
    const b = cad[i], txs = b && Array.isArray(b.txs) ? b.txs : null;
    if (!txs || b.i !== i + 1 || !RE_DIR.test(b.r) || txs.length > MAX_TXS || b.prev !== prev) return null;
    const med = tm.length ? [...tm.slice(-11)].sort((a, z) => a - z)[Math.floor(Math.min(tm.length, 11) / 2)] : 0;
    if (typeof b.ts !== "number" || !Number.isInteger(b.ts) || b.ts <= med || b.ts > Date.now() + 120000) return null;
    if (!RE_HEX64.test(b.mrk) || b.mrk !== merkle(txs) || !RE_HEX64.test(b.h)) return null;
    let fees = 0n; const vistos = new Set();
    for (const rawTx of txs) {
      const vt = validarTxObj(rawTx, s, nonces);
      if (!vt || vistos.has(vt.id)) return null;
      vistos.add(vt.id); s[vt.e] -= (vt.c + vt.f); s[vt.r] = (s[vt.r] || 0n) + vt.c; nonces[vt.e] = vt.nonce + 1; fees += vt.f;
    }
    const hv = Math.floor(i / HALV);
    let p = (hv >= 64 || em >= MAX) ? 0n : ((50n * UNIT) >> BigInt(hv));
    if (em + p > MAX) p = MAX - em;
    if (!/^\d+$/.test(String(b.c)) || BigInt(b.c) !== p + fees) return null;
    const h = hashBloque(b.i, prev, b.mrk, b.r, b.c, b.ts, b.nonce);
    if (BigInt("0x" + h) > t || h !== b.h) return null;
    s[b.r] = (s[b.r] || 0n) + p + fees; em += p; prev = b.h; work += MAX256 / (t + 1n); tm.push(b.ts);
    if (tm.length >= 2) {
      const v = tm.slice(Math.max(0, tm.length - 10)), n = v.length - 1;
      let r = BigInt(Math.max(500, v[n] - v[0])), esp = BigInt(OBJ * n);
      if (r < (esp * 85n) / 100n) r = (esp * 85n) / 100n;
      if (r > (esp * 103n) / 100n) r = (esp * 103n) / 100n;
      t = (t * r) / esp; if (t > TBASE) t = TBASE;
    }
  }
  const sNum = {}, sBig = {}, txFlat = [];
  for (const k in s) { sBig[k] = s[k]; sNum[k] = Number(s[k]) / 1e8; }
  cad.forEach(b => {
    txFlat.push({ i: b.i, t: "M", r: b.r, c: Number(b.c) / 1e8, h: b.h, mrk: b.mrk });
    b.txs.forEach(tx => txFlat.push({ i: b.i, t: "E", r: tx.r, c: Number(tx.c) / 1e8, h: tx.id, mrk: b.mrk }));
  });
  return { chainId: CHAIN_ID, bloques: cad.length, target: "0x" + t.toString(16), dif: (Number((TBASE * 100n) / t) / 100).toFixed(2), bote: 0, emitidas: Number(em) / 1e8, saldos: sNum, saldosBig: sBig, nonces, mempool: [], work: work.toString(), cadena: txFlat.slice(-100), raw: cad };
}
const reconciliar = st => {
  const c = new Set();
  st.raw.forEach(b => b.txs.forEach(t => c.add(t.id)));
  mempool = mempool.filter(m => !c.has(m.id) && validarTxObj(m, st.saldosBig, st.nonces));
};
const estado = () => {
  if (!cacheEst) cacheEst = validar(cadena) || { chainId: CHAIN_ID, bloques: 0, target: "0x" + TBASE.toString(16), dif: "1.00", bote: 0, emitidas: 0, saldos: {}, saldosBig: {}, nonces: {}, mempool: [], work: "0", cadena: [], raw: [] };
  const pub = { ...cacheEst, mempool, bote: Number(mempool.reduce((a, x) => a + BigInt(x.f), 0n)) / 1e8 };
  delete pub.saldosBig; return pub;
};
const leerBody = (req, cb) => {
  let bd = "", len = 0;
  req.on("data", c => { len += c.length; if (len > MAX_BODY) return req.destroy(); bd += c; });
  req.on("end", () => { try { cb(JSON.parse(bd)); } catch (e) { cb(null); } });
};
const srv = http.createServer((q, r) => {
  r.setHeader("Access-Control-Allow-Origin", "*");
  if (q.method === "GET" && q.url === "/") { r.writeHead(200, { "Content-Type": "text/html;charset=utf-8" }); return r.end(fs.readFileSync("./index.html", "utf8")); }
  if (q.method === "GET" && q.url === "/health") { r.writeHead(200, { "Content-Type": "application/json" }); return r.end(JSON.stringify({ ok: true, chainId: CHAIN_ID, bloques: estado().bloques })); }
  if (q.method === "GET" && q.url === "/api/estado") { r.writeHead(200, { "Content-Type": "application/json" }); return r.end(JSON.stringify(estado())); }
  if (q.method === "POST" && q.url === "/api/tx") return leerBody(q, tx => {
    estado();
    if (!tx || mempool.length >= MAX_POOL || mempool.some(x => x.e === tx.e)) { r.writeHead(400); return r.end("err"); }
    const vt = validarTxObj(tx, cacheEst.saldosBig, cacheEst.nonces);
    if (!vt) { r.writeHead(400); return r.end("err"); }
    const clean = { id: vt.id, e: vt.e, pub: vt.pub, r: vt.r, c: vt.c.toString(), f: vt.f.toString(), nonce: vt.nonce, sig: vt.sig };
    mempool.push(clean); bc({ tipo: "TX", chainId: CHAIN_ID, tx: clean });
    r.writeHead(200, { "Content-Type": "application/json" }); r.end(JSON.stringify({ ok: true }));
  });
  if (q.method === "POST" && q.url === "/api/bloque") return leerBody(q, b => {
    if (!b || !RE_DIR.test(b.r) || !Number.isInteger(b.ts)) { r.writeHead(400); return r.end("err"); }
    const st = estado(), idx = st.bloques + 1, prev = cadena.length ? cadena[cadena.length - 1].h : "0".repeat(64);
    const txs = Array.isArray(b.txs) ? b.txs.slice(0, MAX_TXS) : [], mrk = merkle(txs);
    const hv = Math.floor(st.bloques / HALV), em = BigInt(Math.round(st.emitidas * 1e8));
    let p = (hv >= 64 || em >= MAX) ? 0n : ((50n * UNIT) >> BigInt(hv)); if (em + p > MAX) p = MAX - em;
    const fees = txs.reduce((a, x) => a + (/^\d+$/.test(String(x.f)) ? BigInt(x.f) : 0n), 0n);
    const cStr = (p + fees).toString(), h = hashBloque(idx, prev, mrk, b.r, cStr, b.ts, b.nonce);
    const nb = { i: idx, r: b.r, c: cStr, nonce: b.nonce, prev, mrk, txs, ts: b.ts, h };
    const v = validar([...cadena, nb]);
    if (v) { cadena.push(nb); cacheEst = v; reconciliar(v); guardar(); bc({ tipo: "SYNC", chainId: CHAIN_ID, data: estado(), peers: [...peers] }); r.writeHead(200, { "Content-Type": "application/json" }); r.end(JSON.stringify({ ok: true, bloque: { i: nb.i, c: Number(nb.c) / 1e8 } })); }
    else { r.writeHead(400); r.end("err"); }
  });
  r.writeHead(404); r.end("Not found");
});
const wss = new WS.Server({ server: srv, maxPayload: MAX_BODY });
const bc = m => { const s = JSON.stringify(m); wss.clients.forEach(c => { if (c.readyState === 1) c.send(s); }); };
function peerSeguro(u) {
  try {
    if (typeof u !== "string" || peers.size >= MAX_PEERS) return false;
    const p = new URL(u);
    if (p.protocol !== "ws:" && p.protocol !== "wss:") return false;
    const h = p.hostname;
    return !(h === "localhost" || h.startsWith("127.") || h.startsWith("10.") || h.startsWith("192.168.") || h.startsWith("169.254.") || h === "0.0.0.0" || h === "::1");
  } catch (e) { return false; }
}
function syncRemoto(d) {
  if (!d || typeof d !== "object" || (d.chainId && d.chainId !== CHAIN_ID)) return;
  if (Array.isArray(d.peers)) d.peers.slice(0, 10).forEach(u => { if (peerSeguro(u)) conectarPeer(u); });
  if (d.tipo === "TX" && d.tx) {
    estado();
    if (mempool.length >= MAX_POOL || mempool.some(x => x.e === d.tx.e || x.id === d.tx.id)) return;
    const vt = validarTxObj(d.tx, cacheEst.saldosBig, cacheEst.nonces);
    if (vt) { const clean = { id: vt.id, e: vt.e, pub: vt.pub, r: vt.r, c: vt.c.toString(), f: vt.f.toString(), nonce: vt.nonce, sig: vt.sig }; mempool.push(clean); bc({ tipo: "TX", chainId: CHAIN_ID, tx: clean }); }
  }
  if (d.tipo === "SYNC" && d.data && Array.isArray(d.data.raw)) {
    const v = validar(d.data.raw), st = estado();
    if (v && BigInt(v.work) > BigInt(st.work)) { cadena = v.raw; cacheEst = v; reconciliar(v); guardar(); bc({ tipo: "SYNC", chainId: CHAIN_ID, data: estado(), peers: [...peers] }); }
  }
}
function conectarPeer(u, f = false) {
  if (!u || peers.has(u) || (!f && !peerSeguro(u))) return;
  peers.add(u);
  const c = () => {
    const p = new WS(u, { maxPayload: MAX_BODY });
    p.on("open", () => p.send(JSON.stringify({ tipo: "SYNC", chainId: CHAIN_ID, data: estado(), peers: [...peers] })));
    p.on("message", m => { try { syncRemoto(JSON.parse(m)); } catch (e) {} });
    p.on("close", () => setTimeout(c, 5000));
    p.on("error", () => {});
  };
  c();
}
wss.on("connection", w => {
  w.send(JSON.stringify({ tipo: "SYNC", chainId: CHAIN_ID, data: estado(), peers: [...peers] }));
  w.on("message", m => { try { syncRemoto(JSON.parse(m)); } catch (e) {} });
});
process.argv.slice(2).forEach(u => conectarPeer(u, true));
srv.listen(process.env.PORT || 3000, "0.0.0.0", () => console.log("KORA v3.0 CONSENSUS HARDENED NODE ACTIVE"));
