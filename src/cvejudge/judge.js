// The same sums as judge.py, so that the page can judge any text without a server.
const EMPTY = new Set(`0 a an and are as at be been before by can could for from has have in into is it its may of on or prior
 such that the their this through to up use used uses using via was were when which will with within`.split(/\s+/));
const COMMON = 0.2, LEAST_TERMS = 8;

function unpack(raw) {
  const words = raw.words.split("\n"), where = new Map(words.map((w, i) => [w, i])), parts = {};
  for (const [p, m] of Object.entries(raw.parts)) {
    const w = Int8Array.from(atob(m.weights), c => c.charCodeAt(0)), rows = [];
    for (let i = 0; i < w.length; i += words.length) rows.push(w.subarray(i, i + words.length));
    if (rows.length === 1) rows.unshift(rows[0].map(x => -x));
    parts[p] = { ...m, rows };
  }
  return { where, parts, argue: raw.argue, vectors: Object.entries(raw.vectors).map(([v, lean]) => [v.split("/"), lean]) };
}

function spans(text) {
  const low = text.split("").map(c => c.toLowerCase().length === 1 ? c.toLowerCase() : c).join(""), out = [];
  const letters = (from, to) => { for (const m of low.slice(from, to).matchAll(/[a-z][a-z'\-]+|0/g)) out.push([m[0], from + m.index, from + m.index + m[0].length]); };
  let at = 0;
  for (const m of low.matchAll(/(?<![\p{L}\p{N}_])(?=[\p{L}\p{N}_]*\p{Nd})[\p{L}\p{N}_.\-\/]+/gu)) {
    letters(at, m.index);
    out.push(["0", m.index, m.index + m[0].length]);
    at = m.index + m[0].length;
  }
  letters(at, low.length);
  return out;
}

function known(text, model) {
  const ws = spans(text), found = new Map(), add = (t, a, b) => { if (model.where.has(t) && !found.has(t)) found.set(t, [a, b]); };
  ws.forEach(([w, a, b]) => add(w, a, b));
  for (let i = 1; i < ws.length; i++) if (/^ *$/.test(text.slice(ws[i - 1][2], ws[i][1]))) add(ws[i - 1][0] + " " + ws[i][0], ws[i - 1][1], ws[i][2]);
  return found;
}

function score(v) {
  const cia = { H: .56, L: .22, N: 0 }, wide = v.S === "C";
  const iss = 1 - (1 - cia[v.C]) * (1 - cia[v.I]) * (1 - cia[v.A]);
  const impact = wide ? 7.52 * (iss - .029) - 3.25 * (iss - .02) ** 15 : 6.42 * iss;
  if (impact <= 0) return 0;
  const ease = 8.22 * { N: .85, A: .62, L: .55, P: .2 }[v.AV] * { L: .77, H: .44 }[v.AC] *
    { N: .85, L: wide ? .68 : .62, H: wide ? .5 : .27 }[v.PR] * { N: .85, R: .62 }[v.UI];
  const n = Math.round(Math.min((wide ? 1.08 : 1) * (impact + ease), 10) * 100000);
  return n % 10000 === 0 ? n / 100000 : (Math.floor(n / 10000) + 1) / 10;
}

function judge(text, model) {
  const found = known(text, model);
  if (found.size < LEAST_TERMS) return null;
  const size = Math.sqrt(found.size), ids = [...found.keys()].map(t => model.where.get(t)), chance = {}, keys = Object.keys(model.parts);
  for (const p of keys) {
    const m = model.parts[p], fits = m.rows.map((row, k) => 1 / (1 + Math.exp(-(ids.reduce((s, i) => s + row[i], 0) * m.scale / size + m.bias[k]))));
    const all = fits.reduce((a, b) => a + b);
    chance[p] = Object.fromEntries(m.values.map((v, k) => [v, Math.max(fits[k] / all, 1e-9)]));
  }
  let best = null, top = -Infinity;
  for (const [v, lean] of model.vectors) {
    const s = keys.reduce((a, p, j) => a + Math.log(chance[p][v[j]]), COMMON * lean);
    if (s > top) { top = s; best = v; }
  }
  const pick = Object.fromEntries(keys.map((p, j) => [p, best[j]])), points = score(pick);
  let low = points, high = points;
  const parts = keys.map(p => {
    const m = model.parts[p], other = m.values.filter(v => v !== pick[p] && score({ ...pick, [p]: v }) > 0).reduce((a, b) => chance[p][b] > chance[p][a] ? b : a);
    const sure = Math.max(...Object.values(chance[p])), [base, slope] = model.argue.parts[p];
    const dispute = 1 / (1 + Math.exp(-(base + slope * Math.log((1 - sure + 1e-4) / (sure + 1e-4)))));
    const up = m.rows[m.values.indexOf(pick[p])], down = m.rows[m.values.indexOf(other)], why = [];
    const push = [...found].filter(([t]) => !t.split(" ").some(w => EMPTY.has(w))).map(([t, at]) => [up[model.where.get(t)] - down[model.where.get(t)], t, at]);
    push.sort((a, b) => b[0] - a[0] || (a[1] < b[1] ? 1 : -1));
    for (const [gain, , [a, b]] of push) {
      if (gain <= 0 || why.length === 3) break;
      if (why.every(x => b <= x[0] || a >= x[1])) why.push([a, b]);
    }
    const swapped = score({ ...pick, [p]: other }), argued = dispute >= model.argue.cut;
    if (argued) { low = Math.min(low, swapped); high = Math.max(high, swapped); }
    return { part: p, pick: pick[p], chance: chance[p][pick[p]], other, other_chance: chance[p][other], score_if_other: swapped, dispute, argued, why };
  });
  return { vector: "CVSS:3.1/" + keys.map(p => p + ":" + pick[p]).join("/"), score: points, low, high, parts };
}
