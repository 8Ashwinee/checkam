// A first-pass "looks risky" hint for when the phone cannot reach CheckAm. It is a port of the JavaScript reference in
// api/checkam/offline_model.py (JS_REFERENCE) and must give the same scores as the Python model: scripts/offline-selftest.mjs
// runs the vectors stored in the model file through this code. It reads one message's words only, so it is never a verdict.

export type OfflineModel = { version: number; dim: number; ngrams: number[]; bias: number; weights: number[]; threshold: number; selftest?: { text: string; p: number }[] };

export function offlineNorm(t: string): string {
  t = t.normalize("NFKC").toLowerCase();
  t = t.replace(/\[[a-z_]+(?::[^\]]*)?\]/g, "§").replace(/\+?[0-9][0-9 .\-]{6,}[0-9]/g, "§").replace(/[0-9]/g, "0");
  return " " + t.replace(/\s+/g, " ").trim() + " ";
}

export function fnv1a(s: string): number {
  const b = new TextEncoder().encode(s);
  let h = 2166136261;
  for (let i = 0; i < b.length; i++) { h ^= b[i]; h = Math.imul(h, 16777619) >>> 0; }
  return h >>> 0;
}

export function offlineScore(model: OfflineModel, text: string): number {
  const cp = Array.from(offlineNorm(text));
  const x: Record<number, number> = {};
  model.ngrams.forEach((n) => {
    for (let i = 0; i + n <= cp.length; i++) { const k = fnv1a(cp.slice(i, i + n).join("")) % model.dim; x[k] = (x[k] || 0) + 1; }
  });
  let z = model.bias;
  let sq = 0;
  for (const k in x) { const v = 1 + Math.log(x[k]); x[k] = v; sq += v * v; }
  sq = Math.sqrt(sq) || 1;
  for (const k in x) z += (model.weights[k as unknown as number] * x[k]) / sq;
  return 1 / (1 + Math.exp(-z));
}

export const looksRisky = (model: OfflineModel, text: string): boolean => offlineScore(model, text) >= model.threshold;

// fetched once; the service worker keeps the file so the next visit has it with no signal
let loading: Promise<OfflineModel | null> | null = null;
let model: OfflineModel | null = null;

export function loadOfflineModel(): Promise<OfflineModel | null> {
  if (model) return Promise.resolve(model);
  if (!loading) {
    loading = fetch("/offline-model.json")
      .then((r) => (r.ok ? r.json() : null))
      .then((m) => (m && Array.isArray(m.weights) && m.dim === m.weights.length ? (model = m as OfflineModel) : null))
      .catch(() => null)
      .finally(() => { loading = null; });  // a failed try is made again on the next call
  }
  return loading;
}

export const offlineModel = (): OfflineModel | null => model;
