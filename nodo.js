const http = require("http"), fs = require("fs"), crypto = require("crypto"), WS = require("ws");
const MAX = 10500000, HALV = 105000, OBJ = 300000, DB = "./cadena.json";
const TBASE = BigInt("0x00007fffffffffffffffffffffffffffffffffffffffffffffffffffffffffff");
let cadena = fs.existsSync(DB) ? JSON.parse(fs.readFileSync(DB, "utf8")) : [];
let peers = new Set(process.argv.slice(2));
const guardar = () => fs.writeFileSync(DB, JSON.stringify(cadena));
const hsh = x => crypto.createHash("sha256").update(String(x)).digest("hex");

function verSig(pubHex, msg, sigHex) {
  try {
    const k = crypto.createPublicKey({ key: Buffer.from(pubHex, "hex"), format: "der", type: "spki" });
    return crypto.verify("sha256", Buffer.from(msg), { key: k, dsaEncoding: "ieee-p1363" }, Buffer.from(sigHex, "hex"));
  } catch (e) { return false; }
}
function validar(cad) {
  if (!Array.isArray(cad)) return null;
  let t = TBASE, tm = [], bt = 0, em = 0, s = {}, prev = "0".repeat(64);
  for (let i = 0; i < cad.length; i++) {
    const b = cad[i], c = Number(b.c) || 0, f = Number(b.f) || 0;
    if (b.prev !== prev) return null;
    if (b.t === "M") {
      const mrk = hsh(b.r + ":" + i), h = hsh(prev + mrk + b.r + b.nonce);
      if (BigInt("0x" + h) > t || h !== b.h) return null;
      const hv = Math.floor(i / HALV);
      let p = (hv >= 64 || em >= MAX) ? 0 : (50 / Math.pow(2, hv));
      if (em + p > MAX) p = MAX - em;
      if (Math.abs(c - (p + bt)) > 0.01) return null;
      s[b.r] = (s[b.r] || 0) + c; em += p; bt = 0; prev = b.h;
      if (b.ts) tm.push(b.ts);
      if (tm.length >= 2) {
        const v = tm.slice(Math.max(0, tm.length - 10)), n = v.length - 1;
        if (n >= 1) {
          let r = BigInt(Math.max(500, v[n] - v[0])), esp = BigInt(OBJ * n);
          if (r < (esp * 85n) / 100n) r = (esp * 85n) / 100n;
          if (r > (esp * 103n) / 100n) r = (esp * 103n) / 100n;
          t = (t * r) / esp; if (t > TBASE) t = TBASE;
        }
      }
    } else if (b.t === "E") {
      const se = s[b.e] || 0, dir = "KORA_" + hsh(b.pub).toUpperCase().slice(0, 38);
      if (b.e !== dir || c <= 0 || c + f > se || !verSig(b.pub, b.e + b.r + c, b.sig)) return null;
      s[b.e] = se - (c + f); s[b.r] = (s[b.r] || 0) + c; bt += f; prev = b.h;
    } else return null;
  }
  return { bloques: cad.length, target: "0x" + t.toString(16), dif: (Number((TBASE * 100n) / t) / 100).toFixed(2), bote: bt, emitidas: em, saldos: s, cadena: cad };
}
const estado = () => validar(cadena) || { bloques: 0, target: "0x" + TBASE.toString(16), dif: "1.00", bote: 0, emitidas: 0, saldos: {}, cadena: [] };
const srv = http.createServer((q, r) => {
  r.setHeader("Access-Control-Allow-Origin", "*");
  if (q.url === "/") { r.writeHead(200, { "Content-Type": "text/html;charset=utf-8" }); r.end(fs.readFileSync("./index.html", "utf8")); }
  else if (q.url === "/api/estado") { r.writeHead(200, { "Content-Type": "application/json" }); r.end(JSON.stringify(estado())); }
  else if (q.url === "/api/bloque" && q.method === "POST") {
    let bd = ""; q.on("data", c => bd += c);
    q.on("end", () => {
      try {
        const b = JSON.parse(bd), st = estado(), prev = cadena.length ? cadena[cadena.length - 1].h : "0".repeat(64);
        let nb = null;
        if (b.t === "M") {
          const mrk = hsh(b.r + ":" + st.bloques), h = hsh(prev + mrk + b.r + b.nonce);
          const hv = Math.floor(st.bloques / HALV);
          let p = (hv >= 64 || st.emitidas >= MAX) ? 0 : (50 / Math.pow(2, hv));
          if (st.emitidas + p > MAX) p = MAX - st.emitidas;
          nb = { id: "b" + Date.now(), i: st.bloques + 1, t: "M", e: "SYS", r: b.r, c: p + st.bote, f: 0, bc: st.bote, nonce: b.nonce, prev, mrk, ts: Date.now(), h };
        } else if (b.t === "E") {
          const m = Number(b.c), f = Number((m * 0.005).toFixed(4));
          nb = { id: "t" + Date.now(), i: st.bloques + 1, t: "E", e: b.e, pub: b.pub, r: b.r, c: m, f, sig: b.sig, prev, mrk: hsh(b.e + b.r + m + b.sig), h: hsh(prev + b.sig + Date.now()), ts: Date.now() };
        }
        const v = nb ? validar([...cadena, nb]) : null;
        if (v) { cadena.push(nb); guardar(); bc({ tipo: "SYNC", data: v, peers: [...peers] }); r.writeHead(200, { "Content-Type": "application/json" }); r.end(JSON.stringify({ ok: true, bloque: nb })); }
        else { r.writeHead(400); r.end("err"); }
      } catch (e) { if (!r.headersSent) { r.writeHead(400); r.end("err"); } }
    });
  }
});
const wss = new WS.Server({ server: srv }), bc = m => { const s = JSON.stringify(m); wss.clients.forEach(c => { if (c.readyState === 1) c.send(s); }); };
function conectarPeer(u) {
  if (!u || peers.has(u)) return; peers.add(u);
  const c = () => {
    const p = new WS(u);
    p.on("open", () => p.send(JSON.stringify({ tipo: "SYNC", data: estado(), peers: [...peers] })));
    p.on("message", m => { try { const d = JSON.parse(m); if (Array.isArray(d.peers)) d.peers.forEach(conectarPeer); if (d.tipo === "SYNC" && d.data && Array.isArray(d.data.cadena) && d.data.cadena.length > cadena.length) { const v = validar(d.data.cadena); if (v) { cadena = v.cadena; guardar(); bc({ tipo: "SYNC", data: v, peers: [...peers] }); } } } catch (e) {} });
    p.on("close", () => setTimeout(c, 5000)); p.on("error", () => {});
  }; c();
}
wss.on("connection", w => {
  w.send(JSON.stringify({ tipo: "SYNC", data: estado(), peers: [...peers] }));
  w.on("message", m => { try { const d = JSON.parse(m); if (Array.isArray(d.peers)) d.peers.forEach(conectarPeer); if (d.tipo === "SYNC" && d.data && Array.isArray(d.data.cadena) && d.data.cadena.length > cadena.length) { const v = validar(d.data.cadena); if (v) { cadena = v.cadena; guardar(); bc({ tipo: "SYNC", data: v, peers: [...peers] }); } } } catch (e) {} });
});
[...peers].forEach(u => { peers.delete(u); conectarPeer(u); });
srv.listen(process.env.PORT || 3000, "0.0.0.0", () => console.log("NODO KORA BLINDADO ACTIVO"));
