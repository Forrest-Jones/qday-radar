"use strict";
const $ = (s) => document.querySelector(s);
const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const pct = (x) => (100 * x).toFixed(1) + "%";
const D = {};

/* ---------------- radar animation ---------------- */
(function radar() {
  const c = $("#radar"), g = c.getContext("2d"), W = c.width, R = W / 2 - 8;
  const blips = Array.from({ length: 14 }, () => ({ a: Math.random() * 6.283, r: 0.2 + Math.random() * 0.75, pq: Math.random() < 0.55, t: 0 }));
  let ang = 0;
  function frame() {
    g.fillStyle = "rgba(5,7,13,0.18)"; g.fillRect(0, 0, W, W);
    g.save(); g.translate(W / 2, W / 2);
    g.strokeStyle = "#13305a"; g.lineWidth = 1;
    for (let i = 1; i <= 4; i++) { g.beginPath(); g.arc(0, 0, (R * i) / 4, 0, 6.283); g.stroke(); }
    g.beginPath(); g.moveTo(-R, 0); g.lineTo(R, 0); g.moveTo(0, -R); g.lineTo(0, R); g.stroke();
    const grad = g.createLinearGradient(0, 0, R * Math.cos(ang), R * Math.sin(ang));
    grad.addColorStop(0, "rgba(0,229,255,0)"); grad.addColorStop(1, "rgba(0,229,255,.9)");
    g.strokeStyle = grad; g.lineWidth = 3; g.beginPath(); g.moveTo(0, 0); g.lineTo(R * Math.cos(ang), R * Math.sin(ang)); g.stroke();
    for (const b of blips) {
      const d = ((ang - b.a) % 6.283 + 6.283) % 6.283;
      if (d < 0.05) b.t = 1;
      if (b.t > 0) {
        g.fillStyle = b.pq ? `rgba(56,245,154,${b.t})` : `rgba(255,84,112,${b.t})`;
        g.beginPath(); g.arc(R * b.r * Math.cos(b.a), R * b.r * Math.sin(b.a), 5, 0, 6.283); g.fill();
        b.t -= 0.006;
      }
    }
    g.fillStyle = "#ff3df2"; g.beginPath(); g.arc(0, 0, 5, 0, 6.283); g.fill();
    g.restore();
    ang += 0.025;
    requestAnimationFrame(frame);
  }
  frame();
})();

/* ---------------- data loading ---------------- */
async function loadAll() {
  const m = await (await fetch("data/manifest.json")).json();
  await Promise.all(m.files.map(async (f) => { D[f.replace(".json", "")] = await (await fetch("data/" + f)).json(); }));
}

function badges() {
  const hw = ["shor_ibm", "grover_ibm", "qrng_ibm"].filter((k) => D[k]);
  const b = [];
  b.push(`<span class="ok">Qiskit ${esc("2.x")}</span>`);
  b.push(`<span class="ok">SamplerV2 · ISA-transpiled</span>`);
  b.push(hw.length ? `<span class="safe">REAL IBM HARDWARE: ${esc(D[hw[0]].run.backend)}</span>` : `<span class="shor">Hardware results pending: simulator data shown</span>`);
  $("#badges").innerHTML = b.join("");
}

/* ---------------- scanner cards ---------------- */
function card(r) {
  if (r.error) return `<div class="card"><h4>${esc(r.target)}</h4><p class="bad">${esc(r.error)}</p></div>`;
  const f = r.findings;
  const row = (k, label) => `<div class="st"><span class="tag ${esc(f[k].status)}">${esc(f[k].status)}</span><span><b>${label}</b> ${esc(k === "kex" ? (f.kex.name || "?") : k === "key" ? (r.certificate ? r.certificate.key_type + (r.certificate.key_bits ? "-" + r.certificate.key_bits : "") : "") : (f[k].detail.split(":")[0]))}</span></div>`;
  return `<div class="card"><div class="g g${esc(r.grade)}">${esc(r.grade)}</div><h4>${esc(r.target)}</h4>
    <div class="hint">${esc(f.protocol)} · score ${esc(r.score)}/100</div>
    ${row("kex", "Key exchange")}${row("key", "Cert key")}${row("cipher", "Cipher")}
    <p class="hint" style="margin:.5rem 0 0">${esc(f.kex.status === "safe" ? "Recorded traffic is protected by ML-KEM." : "Recorded traffic is harvest-now-decrypt-later exposed.")}</p></div>`;
}
function scans() {
  const s = D.scans || [];
  $("#scan-cards").innerHTML = s.map(card).join("");
  if (s[0]) $("#scan-date").textContent = "scanned " + s[0].scanned_at.slice(0, 10) + " with " + s[0].tool;
}

/* ---------------- DER / PEM parsing ---------------- */
function der(bytes, pos = 0) {
  const tag = bytes[pos]; let len = bytes[pos + 1], off = 2;
  if (len & 0x80) { const n = len & 0x7f; len = 0; for (let i = 0; i < n; i++) len = len * 256 + bytes[pos + 2 + i]; off = 2 + n; }
  return { tag, start: pos + off, len, end: pos + off + len };
}
function children(bytes, node) { const out = []; let p = node.start; while (p < node.end) { const c = der(bytes, p); out.push(c); p = c.end; } return out; }
function oid(bytes, node) {
  const b = bytes.slice(node.start, node.end); const parts = [Math.floor(b[0] / 40), b[0] % 40]; let v = 0;
  for (let i = 1; i < b.length; i++) { v = v * 128 + (b[i] & 0x7f); if (!(b[i] & 0x80)) { parts.push(v); v = 0; } }
  return parts.join(".");
}
const OIDS = {
  "1.2.840.113549.1.1.1": "RSA", "1.2.840.10045.2.1": "EC", "1.3.101.112": "Ed25519", "1.3.101.113": "Ed448",
  "1.2.840.10045.3.1.7": "P-256", "1.3.132.0.34": "P-384", "1.3.132.0.35": "P-521",
  "2.16.840.1.101.3.4.3.17": "ML-DSA-44", "2.16.840.1.101.3.4.3.18": "ML-DSA-65", "2.16.840.1.101.3.4.3.19": "ML-DSA-87",
  "1.2.840.113549.1.1.11": "sha256WithRSA", "1.2.840.113549.1.1.12": "sha384WithRSA", "1.2.840.113549.1.1.13": "sha512WithRSA",
  "1.2.840.10045.4.3.2": "ecdsa-with-SHA256", "1.2.840.10045.4.3.3": "ecdsa-with-SHA384", "1.2.840.113549.1.1.10": "RSASSA-PSS",
};
for (let i = 20; i <= 31; i++) OIDS["2.16.840.1.101.3.4.3." + i] = "SLH-DSA";
function analysePem(text) {
  const m = text.match(/-----BEGIN CERTIFICATE-----([\s\S]+?)-----END CERTIFICATE-----/);
  if (!m) throw new Error("No PEM certificate found.");
  const bin = atob(m[1].replace(/\s+/g, "")); const b = Uint8Array.from(bin, (c) => c.charCodeAt(0));
  const certN = der(b, 0), [tbs, sigAlg] = children(b, certN), t = children(b, tbs);
  let i = t[0].tag === 0xa0 ? 1 : 0; const sigOid = oid(b, children(b, t[i + 1])[0]);
  const spki = t[i + 5], [alg, bits] = children(b, spki), ac = children(b, alg); const kOid = oid(b, ac[0]);
  let kind = OIDS[kOid] || kOid, size = null;
  if (kind === "RSA") { const seq = der(b, bits.start + 1); const mod = children(b, seq)[0]; size = (mod.len - (b[mod.start] === 0 ? 1 : 0)) * 8; }
  if (kind === "EC" && ac[1]) kind = "ECDSA " + (OIDS[oid(b, ac[1])] || oid(b, ac[1]));
  return { key: kind, bits: size, sig: OIDS[sigOid] || sigOid };
}
function verdictKey(k, bits) {
  if (/ML-DSA|SLH-DSA/.test(k)) return ["safe", "Post-quantum signature (FIPS 204/205). Quantum-safe authentication."];
  if (k === "RSA" && bits && bits < 2048) return ["weak", `RSA-${bits} is weak even classically. Replace now.`];
  return ["shor", `${k}${bits ? "-" + bits : ""} is breakable by Shor's algorithm. The risk is forgery after Q-day, not retroactive, so plan an ML-DSA migration with short-lived certificates.`];
}
$("#pem-go").onclick = () => {
  try {
    const r = analysePem($("#pem").value); const [st, msg] = verdictKey(r.key, r.bits);
    $("#pem-out").innerHTML = `<p><span class="tag ${st}">${st}</span> <b>${esc(r.key)}${r.bits ? "-" + r.bits : ""}</b>, signed with ${esc(r.sig)}</p><p class="hint">${esc(msg)}</p>`;
  } catch (e) { $("#pem-out").innerHTML = `<p class="bad">${esc(e.message)}</p>`; }
};
document.querySelectorAll("[data-sample]").forEach((btn) => btn.onclick = async () => { $("#pem").value = await (await fetch("data/" + btn.dataset.sample)).text(); $("#pem-go").click(); });

const PQ = /mlkem|kyber|sntrup|ml-kem/i;
$("#hs-go").onclick = () => {
  const t = $("#hs").value; const out = [];
  const grp = t.match(/(?:Negotiated TLS1\.3 group|Server Temp Key|Peer Temp Key):\s*([^,\n]+)/i);
  if (grp) out.push(PQ.test(grp[1]) ? ["safe", `TLS key exchange ${grp[1]}: hybrid ML-KEM. Protected against harvest-now-decrypt-later.`] : ["exposed", `TLS key exchange ${grp[1]}: classical. Traffic recorded today is decryptable after Q-day. Enable X25519MLKEM768.`]);
  const proto = t.match(/Protocol(?: version)?\s*:\s*(TLSv[\d.]+)/i);
  if (proto && proto[1] !== "TLSv1.3") out.push(["weak", `${proto[1]}: move to TLS 1.3. Post-quantum groups need it.`]);
  const kex = (t.match(/[a-z0-9@.\-]+(?:sha\d+|@libssh\.org|@openssh\.com)/gi) || []).filter((x) => /curve|diffie|ecdh|mlkem|sntrup|kyber/i.test(x));
  if (kex.length) { const pq = kex.filter((x) => PQ.test(x)); out.push(pq.length ? ["safe", `SSH offers post-quantum key exchange: ${[...new Set(pq)].join(", ")}`] : ["exposed", `SSH key exchange is classical only (${[...new Set(kex)].slice(0, 4).join(", ")}). Upgrade to OpenSSH 9.9 or later and prefer mlkem768x25519-sha256.`]); }
  $("#hs-out").innerHTML = out.length ? out.map(([s, m]) => `<p><span class="tag ${s}">${s}</span> ${esc(m)}</p>`).join("") : `<p class="hint">Nothing recognisable. Paste openssl s_client output or an SSH KexAlgorithms list.</p>`;
};

/* ---------------- Mosca ---------------- */
function mosca() {
  const x = +$("#x").value, y = +$("#y").value, z = +$("#z").value, max = 45, w = (v) => (100 * v) / max + "%";
  $("#xv").textContent = x + " yr"; $("#yv").textContent = y + " yr"; $("#zv").textContent = z + " yr";
  $("#mosca-bar").innerHTML = `<div style="left:0;width:${w(x)};background:var(--cy)">x ${x}</div><div style="left:${w(x)};width:${w(y)};background:var(--mg)">y ${y}</div><span class="zl" style="left:${w(z)}"></span>`;
  const late = x + y - z;
  $("#mosca-out").innerHTML = late > 0 ? `<span class="exposed">At risk: you are ${late} year${late === 1 ? "" : "s"} late.</span> Data encrypted today with classical key exchange could still matter when it becomes decryptable. Deploy hybrid ML-KEM now.` : `<span class="safe">Inside the window, with ${-late} year${late === -1 ? "" : "s"} to spare</span>, if your estimate of z holds. Start the inventory anyway.`;
}
["#x", "#y", "#z"].forEach((s) => $(s).addEventListener("input", mosca));

/* ---------------- charts ---------------- */
function bars(counts, nbits, highlight, color) {
  const keys = Array.from({ length: 2 ** nbits }, (_, i) => i.toString(2).padStart(nbits, "0"));
  const tot = Object.values(counts).reduce((a, b) => a + b, 0) || 1, W = 320, H = 160, bw = W / keys.length;
  const mx = Math.max(...keys.map((k) => (counts[k] || 0) / tot), 0.01);
  let s = `<svg viewBox="0 0 ${W} ${H + 34}" width="100%" role="img">`;
  keys.forEach((k, i) => {
    const p = (counts[k] || 0) / tot, h = (H - 14) * (p / mx), hl = highlight.includes(k);
    s += `<rect x="${i * bw + 3}" y="${H - h}" width="${bw - 6}" height="${h}" rx="3" fill="${hl ? color : "#2a3a5c"}"/>`;
    s += `<text x="${i * bw + bw / 2}" y="${H - h - 3}" fill="#8aa0c8" font-size="9" text-anchor="middle">${(100 * p).toFixed(0)}%</text>`;
    s += `<text x="${i * bw + bw / 2}" y="${H + 14}" fill="#dfe8ff" font-size="${nbits > 3 ? 7 : 10}" font-family="monospace" text-anchor="middle">${k}</text>`;
  });
  return s + "</svg>";
}
function chartBox(d, title, body, extra) {
  const hw = d.label && d.label.startsWith("REAL");
  return `<div class="chart"><div class="lbl ${hw ? "hw" : "sim"}">${esc(d.label || "")}</div><h4>${esc(title)}</h4>${body}
  <div class="meta">${esc(d.run.backend)} · ${esc(d.run.shots)} shots · depth ${esc(d.run.transpiled_depth[0])} · ${esc(d.run.two_qubit_gates[0])} multi-qubit gates${d.run.job_id ? " · job " + esc(d.run.job_id) : ""}${extra ? " · " + extra : ""}</div></div>`;
}
const MODES = [["ideal", "Ideal simulator"], ["fake", "Noisy IBM device model"], ["ibm", "IBM quantum processor"]];
function shor() {
  let html = "";
  for (const [m, t] of MODES) { const d = D["shor_" + m]; if (!d) continue; html += chartBox(d, t, bars(d.run.counts[0], d.n_count, d.ideal_peaks, "#00e5ff"), `factored ${pct(d.success_rate)} of shots`); }
  if (!D.shor_ibm) html += `<div class="chart"><div class="lbl hw">REAL HARDWARE: PENDING</div><h4>IBM quantum processor</h4><p class="hint">Add an IBM Quantum API key (section 07) and run <code>qday demo --backend ibm</code>. Real results with job IDs appear here.</p></div>`;
  $("#shor-charts").innerHTML = html;
  const best = D.shor_ibm || D.shor_fake || D.shor_ideal;
  $("#shor-table").innerHTML = `<table><tr><th>Measured</th><th>Phase s/2ⁿ</th><th>Shots</th><th>Period r</th><th>Factors</th></tr>${best.outcomes.map((o) => `<tr><td class="mono">${o.bits}</td><td>${o.phase.toFixed(3)}</td><td>${o.count}</td><td>${o.period ?? "–"}</td><td>${o.factors ? o.factors.join(" × ") : "–"}</td></tr>`).join("")}</table><p class="hint">Source: ${esc(best.label)}. Highlighted bars are the ideal peaks k·2ⁿ/r. Peak mass ${pct(best.ideal_peak_mass)}.</p>`;
  const rows = [["This demo (N = 15)", 7], ["IBM Condor processor (2023)", 1121], ["RSA-2048, Gidney 2025 (noisy qubits)", 1e6], ["RSA-2048, Gidney–Ekerå 2019", 2e7]];
  $("#cmp").innerHTML = rows.map(([l, v]) => `<div class="r"><span>${l}<br><b>${v.toLocaleString()}</b> qubits</span><div class="b" style="width:${(100 * Math.log10(v)) / Math.log10(2e7)}%"></div></div>`).join("") + `<p class="hint">Log scale. RSA-2048 needs error-corrected logical qubits running for days. Today's machines are noisy and far smaller. The danger is data recorded <em>now</em>.</p>`;
}
function grover() {
  let html = "";
  for (const [m, t] of MODES) { const d = D["grover_" + m]; if (!d) continue; html += chartBox(d, t, bars(d.counts, d.marked.length, [d.marked], "#ff3df2"), `found ${d.marked} in ${pct(d.success_rate)} of shots (random: 12.5%)`); }
  $("#grover-charts").innerHTML = html;
}
function qrng() {
  const d = D.qrng_ibm || D.qrng_fake || D.qrng_ideal; if (!d) return;
  $("#qrng-src").textContent = d.label + " · " + d.run.backend;
  const c = $("#bits"), g = c.getContext("2d"), bits = d.raw_sample, cols = 32, cell = c.width / cols;
  [...bits].forEach((b, i) => { g.fillStyle = b === "1" ? "#00e5ff" : "#14213a"; g.fillRect((i % cols) * cell, Math.floor(i / cols) * cell, cell - 1, cell - 1); });
  $("#bias").innerHTML = `<p class="hint">P(1) per qubit: ${d.per_qubit_p1.map((p, i) => `q${i} ${p.toFixed(3)}`).join(" · ")}</p>`;
  const T = (name, r, raw) => `<tr><td>${name}</td><td>${raw}</td><td><span class="tag ${r.pass ? "safe" : "exposed"}">${r.pass ? "pass" : "fail"}</span></td></tr>`;
  const rw = d.raw, db = d.debiased;
  $("#qrng-tests").innerHTML = `<table><tr><th>Test (raw ${rw.n_bits} bits)</th><th>Value</th><th></th></tr>
    ${T("Monobit frequency", rw.monobit, "p = " + rw.monobit.p_value.toFixed(3))}
    ${T("Runs", rw.runs, "p = " + rw.runs.p_value.toFixed(3))}
    ${T("SP 800-90B repetition count", rw.repetition_count, "longest " + rw.repetition_count.longest_run + " < " + rw.repetition_count.cutoff)}
    ${T("SP 800-90B adaptive proportion", rw.adaptive_proportion, rw.adaptive_proportion.worst_count + " < " + rw.adaptive_proportion.cutoff)}
    </table><p class="hint">Min-entropy ${rw.min_entropy_per_bit.toFixed(4)} bits/bit raw, then ${db.min_entropy_per_bit.toFixed(4)} after von Neumann (${db.n_bits} bits kept).</p>`;
  $("#seed").textContent = d.seed_sha256;
}
function qml() {
  const d = D.qml; if (!d) return;
  $("#qml-bars").innerHTML = d.results.map((r) => `<div class="hbar"><span>${esc(r.model)}</span><div class="t"><div style="width:${100 * r.accuracy}%;background:${r.kind === "quantum" ? "linear-gradient(90deg,#ff3df2,#00e5ff)" : "#3b5b8f"}"></div></div><b>${pct(r.accuracy)}</b></div>`).join("") + `<p class="hint">${d.n_train} train / ${d.n_test} test · ${esc(d.feature_map)} · PCA keeps ${pct(d.pca_explained_variance)} of variance · ${esc(d.label)}</p>`;
  $("#qml-verdict").textContent = d.verdict;
  $("#qml-sweep").innerHTML = d.bandwidth_sweep.map((s) => `<div class="hbar"><span>bandwidth ${s.bandwidth}${s.bandwidth === d.chosen_bandwidth ? " (chosen)" : ""}</span><div class="t"><div style="width:${100 * s.cv_accuracy}%;background:#00b8d4"></div></div><b>${pct(s.cv_accuracy)}</b></div>`).join("");
  const K = d.kernel_sample, c = $("#kernel"), g = c.getContext("2d"), n = K.length, s = c.width / n;
  K.forEach((row, i) => row.forEach((v, j) => { g.fillStyle = `hsl(${290 - 105 * v},90%,${12 + 45 * v}%)`; g.fillRect(j * s, i * s, s, s); }));
}
function hw() {
  const runs = ["shor_ibm", "grover_ibm", "qrng_ibm"].filter((k) => D[k]);
  $("#hw-status").innerHTML = runs.length
    ? `<h3>Real hardware runs</h3><table><tr><th>Experiment</th><th>Backend</th><th>Job ID</th><th>When (UTC)</th></tr>${runs.map((k) => `<tr><td>${k.split("_")[0]}</td><td>${esc(D[k].run.backend)}</td><td class="mono">${esc(D[k].run.job_id)}</td><td>${esc(D[k].generated_at)}</td></tr>`).join("")}</table>`
    : `<h3>Status: simulator results shown</h3><p class="hint">No hardware run has been committed yet. Every chart above is labelled SIMULATOR, using either the noiseless Aer simulator or the calibrated noise model of IBM's 127-qubit Brisbane device. One <code>qday demo --backend ibm</code> run uses about 30 s of the free 10-minute monthly allowance.</p>`;
}

loadAll().then(() => { badges(); scans(); shor(); grover(); qrng(); qml(); hw(); mosca(); }).catch((e) => { document.body.insertAdjacentHTML("afterbegin", `<p style="color:#f57;padding:1rem">Could not load data: ${esc(e.message)}</p>`); });
mosca();
