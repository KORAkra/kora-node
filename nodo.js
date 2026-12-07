const http = require("http"), fs = require("fs"), crypto = require("crypto"), WS = require("ws");
const UNIT = 100000000n, MAX = 10500000n * UNIT, HALV = 105000, OBJ = 300000, DB = "./cadena.json";
const TBASE = BigInt("0x00007fffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"), MAX256 = 1n << 256n;
let cadena = fs.existsSync(DB) ? JSON.parse(fs.readFileSync(DB, "utf8")) : [];
let mempool = [], peers = new Set(process.argv.slice(2)), cacheEst = null;
const guardar = () => fs.writeFileSync(DB, JSON.stringify(cadena));
const hsh = x => crypto.createHash("sha256").update(String(x)).digest("hex");
const merkle = txs => txs.length ? hsh(txs.map(t => t.id).join(":")) : hsh("EMPTY");

function verSig(pubHex, msg, sigHex) {
  try {
    const k = crypto.createPublicKey({ key: Buffer.from(pubHex, "hex"), format: "der", type: "spki" });
    return crypto.verify("sha256", Buffer.from(msg), { key: k, dsaEncoding: "ieee-p1363" }, Buffer.from(sigHex, "hex"));
  } catch (e) { return false; }
}
function validar(cad) {
  if (!Array.isArray(cad)) return null;
  let t = TBASE, work = 0n, tm = [], em = 0n, s = {}, nonces = {}, prev = "0".repeat(64), lastTs = 0;
  for (let i = 0; i < cad.length; i++) {
    const b = cad[i], txs = Array.isArray(b.txs) ? b.txs : [];
    if (b.prev !== prev || typeof b.ts !== "number" || b.ts <= lastTs || b.ts > Date.now() + 120000) return null;
    if (b.mrk !== merkle(txs)) return null;
    const h = hsh(prev + b.mrk + b.r + b.nonce);
    if (BigInt("0x" + h) > t || h !== b.h) return null;
    let fees = 0n;
    for (const tx of txs) {
      const c = BigInt(tx.c || 0), f = BigInt(tx.f || 0), nc = Number(tx.nonce), expNc = nonces[tx.e] || 0;
      const dir = "KORA_" + hsh(tx.pub).toUpperCase().slice(0, 38);
      if (tx.e !== dir || c <= 0n || f !== (c * 5n) / 1000n || nc !== expNc) return null;
      if ((s[tx.e] || 0n) < c + f) return null;
      if (!verSig(tx.pub, `${tx.e}:${tx.r}:${c}:${f}:${nc}`, tx.sig)) return null;
      s[tx.e] -= (c + f); s[tx.r] = (s[tx.r] || 0n) + c; nonces[tx.e] = expNc + 1; fees += f;
    }
    const hv = Math.floor(i / HALV);
    let p = (hv >= 64 || em >= MAX) ? 0n : ((50n * UNIT) >> BigInt(hv));
    if (em + p > MAX) p = MAX - em;
    if (BigInt(b.c || 0) !== p + fees) return null;
    s[b.r] = (s[b.r] || 0n) + p + fees; em += p; prev = b.h; lastTs = b.ts; work += MAX256 / (t + 1n); tm.push(b.ts);
    if (tm.length >= 2) {
      const v = tm.slice(Math.max(0, tm.length - 10)), n = v.length - 1;
      let r = BigInt(Math.max(500, v[n] - v[0])), esp = BigInt(OBJ * n);
      if (r < (esp * 85n) / 100n) r = (esp * 85n) / 100n;
      if (r > (esp * 103n) / 100n) r = (esp * 103n) / 100n;
      t = (t * r) / esp; if (t > TBASE) t = TBASE;
    }
  }
  const sNum = {}, txFlat = [];
  for (const k in s) sNum[k] = Number(s[k]) / 1e8;
  cad.forEach(b => { txFlat.push({ i: b.i, t: "M", r: b.r, c: Number(b.c) / 1e8, h: b.h, mrk: b.mrk }); (b.txs || []).forEach(tx => txFlat.push({ i: b.i, t: "E", r: tx.r, c: Number(tx.c) / 1e8, h: tx.id, mrk: b.mrk })); });
  return { bloques: cad.length, target: "0x" + t.toString(16), dif: (Number((TBASE * 100n) / t) / 100).toFixed(2), bote: Number(mempool.reduce((a, x) => a + BigInt(x.f), 0n)) / 1e8, emitidas: Number(em) / 1e8, saldos: sNum, nonces, mempool, work: work.toString(), cadena: txFlat, raw: cad };
}
const estado = () => { if (!cacheEst) cacheEst = validar(cadena) || { bloques: 0, target: "0x" + TBASE.toString(16), dif: "1.00", bote: 0, emitidas: 0, saldos: {}, nonces: {}, mempool: [], work: "0", cadena: [], raw: [] }; cacheEst.mempool = mempool; cacheEst.bote = Number(mempool.reduce((a, x) => a + BigInt(x.f), 0n)) / 1e8; return cacheEst; };
const srv = http.createServer((q, r) => {
  r.setHeader("Access-Control-Allow-Origin", "*");
  if (q.url === "/") { r.writeHead(200, { "Content-Type": "text/html;charset=utf-8" }); r.end(fs.readFileSync("./index.html", "utf8")); }
  else if (q.url === "/api/estado") { r.writeHead(200, { "Content-Type": "application/json" }); r.end(JSON.stringify(estado())); }
  else if (q.url === "/api/tx" && q.method === "POST") {
    let bd = ""; q.on("data", c => bd += c);
    q.on("end", () => {
      try {
        const tx = JSON.parse(bd), st = estado(), c = BigInt(tx.c || 0), f = (c * 5n) / 1000n, nc = st.nonces[tx.e] || 0;
        const dir = "KORA_" + hsh(tx.pub).toUpperCase().slice(0, 38);
        const sal = BigInt(Math.round((st.saldos[tx.e] || 0) * 1e8));
        if (tx.e !== dir || c <= 0n || Number(tx.nonce) !== nc || sal < c + f || mempool.some(x => x.e === tx.e)) { r.writeHead(400); return r.end("err"); }
        if (!verSig(tx.pub, `${tx.e}:${tx.r}:${c}:${f}:${nc}`, tx.sig)) { r.writeHead(400); return r.end("err"); }
        const clean = { id: hsh(tx.sig), e: tx.e, pub: tx.pub, r: tx.r, c: c.toString(), f: f.toString(), nonce: nc, sig: tx.sig };
        mempool.push(clean); bc({ tipo: "TX", tx: clean });
        r.writeHead(200, { "Content-Type": "application/json" }); r.end(JSON.stringify({ ok: true }));
      } catch (e) { if (!r.headersSent) { r.writeHead(400); r.end("err"); } }
    });
  } else if (q.url === "/api/bloque" && q.method === "POST") {
    let bd = ""; q.on("data", c => bd += c);
    q.on("end", () => {
      try {
        const b = JSON.parse(bd), st = estado(), prev = cadena.length ? cadena[cadena.length - 1].h : "0".repeat(64);
        const txs = Array.isArray(b.txs) ? b.txs : [], mrk = merkle(txs), h = hsh(prev + mrk + b.r + b.nonce);
        const hv = Math.floor(st.bloques / HALV), em = BigInt(Math.round(st.emitidas * 1e8));
        let p = (hv >= 64 || em >= MAX) ? 0n : ((50n * UNIT) >> BigInt(hv)); if (em + p > MAX) p = MAX - em;
        const fees = txs.reduce((a, x) => a + BigInt(x.f || 0), 0n);
        const nb = { i: st.bloques + 1, r: b.r, c: (p + fees).toString(), nonce: b.nonce, prev, mrk, txs, ts: Number(b.ts) || Date.now(), h };
        const v = validar([...cadena, nb]);
        if (v) { cadena.push(nb); cacheEst = v; mempool = mempool.filter(m => !txs.some(x => x.id === m.id)); guardar(); bc({ tipo: "SYNC", data: estado(), peers: [...peers] }); r.writeHead(200, { "Content-Type": "application/json" }); r.end(JSON.stringify({ ok: true, bloque: { i: nb.i, c: Number(nb.c) / 1e8 } })); }
        else { r.writeHead(400); r.end("err"); }
      } catch (e) { if (!r.headersSent) { r.writeHead(400); r.end("err"); } }
    });
  }
});
const wss = new WS.Server({ server: srv }), bc = m => { const s = JSON.stringify(m); wss.clients.forEach(c => { if (c.readyState === 1) c.send(s); }); };
function syncRemoto(d) {
  if (Array.isArray(d.peers)) d.peers.forEach(conectarPeer);
  if (d.tipo === "TX" && d.tx && !mempool.some(x => x.id === d.tx.id)) { mempool.push(d.tx); bc(d); }
  if (d.tipo === "SYNC" && d.data && Array.isArray(d.data.raw)) {
    const v = validar(d.data.raw), st = estado();
    if (v && BigInt(v.work) > BigInt(st.work)) { cadena = v.raw; cacheEst = v; guardar(); bc({ tipo: "SYNC", data: estado(), peers: [...peers] }); }
  }
}
function conectarPeer(u) {
  if (!u || peers.has(u)) return; peers.add(u);
  const c = () => { const p = new WS(u); p.on("open", () => p.send(JSON.stringify({ tipo: "SYNC", data: estado(), peers: [...peers] }))); p.on("message", m => { try { syncRemoto(JSON.parse(m)); } catch (e) {} }); p.on("close", () => setTimeout(c, 5000)); p.on("error", () => {}); }; c();
}
wss.on("connection", w => { w.send(JSON.stringify({ tipo: "SYNC", data: estado(), peers: [...peers] })); w.on("message", m => { try { syncRemoto(JSON.parse(m)); } catch (e) {} }); });
[...peers].forEach(u => { peers.delete(u); conectarPeer(u); });
srv.listen(process.env.PORT || 3000, "0.0.0.0", () => console.log("KORA v2.0 HARDENED NODE ACTIVE"));
