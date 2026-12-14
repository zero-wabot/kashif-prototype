// Kashif — verdict engine: rules + trained classifier + nearest-neighbour explanation.
import { normalize, extractEntities, urlRisk } from './normalize.mjs';
import { featuresFor } from './features.mjs';
import { runRules } from './rules.mjs';
import { FAMILY_INFO } from './lexicon.mjs';

function softmax(logits) {
  const m = Math.max(...logits);
  const ex = logits.map((v) => Math.exp(v - m));
  const s = ex.reduce((a, b) => a + b, 0);
  return ex.map((v) => v / s);
}

export function predict(model, feats) {
  const idx = model.vocab_index;
  const x = [];
  const names = [];
  for (const k in feats) {
    const i = idx[k];
    if (i !== undefined) { x.push(i); names.push(k); }
  }
  const logits = model.classes.map((_, ci) => {
    let z = model.b[ci];
    const row = model.W[ci];
    for (const i of x) z += row[i];
    return z;
  });
  const probs = softmax(logits);
  let best = 0;
  for (let i = 1; i < probs.length; i++) if (probs[i] > probs[best]) best = i;
  return { probs, family: model.classes[best], confidence: probs[best], active: names };
}

function charSet(s) {
  const set = new Set();
  const t = '^' + s.replace(/\s+/g, ' ') + '$';
  for (let i = 0; i + 3 <= t.length; i++) set.add(t.slice(i, i + 3));
  return set;
}

export function nearest(model, norm, k = 3) {
  if (!model.examples || !model.examples.length) return [];
  const a = charSet(norm);
  const scored = model.examples.map((ex) => {
    const b = charSet(ex.n);
    let inter = 0;
    for (const g of a) if (b.has(g)) inter++;
    const sim = inter / Math.sqrt((a.size || 1) * (b.size || 1));
    return { sim, y: ex.y, t: ex.t };
  });
  scored.sort((p, q) => q.sim - p.sim);
  return scored.slice(0, k).filter((s) => s.sim > 0.12);
}

export function analyze(model, rawText) {
  const raw = String(rawText || '').trim();
  const norm = normalize(raw);
  const entities = extractEntities(raw);
  const { feats } = featuresFor(raw);
  const rules = runRules(raw, norm, entities);
  const ml = predict(model, feats);
  const pHam = ml.probs[model.classes.indexOf('ham')] ?? 0;
  const pMl = 1 - pHam;

  let score = 0.58 * pMl + 0.42 * rules.ruleScore;
  if (rules.critical) score = Math.max(score, 0.86);
  const wordCount = norm ? norm.split(' ').length : 0;
  if (!rules.signals.length && !entities.urls.length && wordCount <= 8) score = Math.min(score, 0.3);
  if (rules.ruleScore < 0.12 && pMl < 0.35) score = Math.min(score, 0.3);
  // a strong scam-shaped signal with nothing normal in the message should never read as safe
  const strong = rules.signals.some((s) => s.weight >= 0.55);
  const legit = rules.signals.some((s) => s.code.indexOf('legit_') === 0);
  if (strong && !legit) score = Math.max(score, 0.52);
  score = Math.max(0, Math.min(1, score));

  const label = score >= 0.65 ? 'scam' : score >= 0.35 ? 'suspicious' : 'safe';
  let family = ml.family;
  if (family === 'ham' && rules.signals.length) {
    // when the model says ham but rules fired hard, fall back to the strongest signal family
    const map = { otp_request: 'otp_phishing', credential_request: 'bank_impersonation', seed_phrase: 'crypto_giveaway',
                  blackmail: 'romance_sextortion', upfront_fee: 'delivery_scam', wallet_payment: 'loan_investment',
                  prize_bait: 'fake_prize', job_bait: 'job_scam', investment_bait: 'loan_investment',
                  impersonation: 'bank_impersonation', credential_page: 'bank_impersonation', threat: 'gov_fine' };
    const strongest = rules.signals.filter((s) => s.weight > 0).sort((a, b) => b.weight - a.weight)[0];
    if (strongest && map[strongest.code]) family = map[strongest.code];
  }
  const info = FAMILY_INFO[family] || FAMILY_INFO.unknown;

  const urls = entities.urls.map((u) => ({ url: u, ...urlRisk(u) }));
  return {
    label, score, family, familyAr: info.ar, advice: info.advice,
    rulesScore: rules.ruleScore, mlScore: pMl, mlFamily: ml.family,
    reasons: rules.reasons, signals: rules.signals.map((s) => s.code),
    entities: { urls, phones: entities.phones, money: entities.money },
    similar: nearest(model, norm),
    words: wordCount
  };
}
