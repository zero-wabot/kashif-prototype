// Kashif — feature builder. Must stay byte-for-byte equivalent to features_for() in model/train.py.
import { normalize, extractEntities, urlRisk } from './normalize.mjs';
import { SIGNALS } from './lexicon.mjs';
import { compilePattern } from './regex.mjs';

// Unicode-safe boundaries (see regex.mjs)
const SIGNALS_U = SIGNALS.map((s) => ({ ...s, patterns: s.patterns.map((r) => compilePattern(r.source)) }));

export function detectSignals(raw, norm, entities) {
  const out = [];
  for (const sig of SIGNALS_U) {
    for (const re of sig.patterns) {
      if (re.test(raw) || re.test(norm)) { out.push(sig); break; }
    }
  }
  return out;
}

export function featuresFor(raw) {
  const norm = normalize(raw);
  const entities = extractEntities(raw);
  const signals = detectSignals(raw, norm, entities);
  const feats = Object.create(null);

  // drop urls from the n-gram text so long domains don't drown the signal
  let text = norm;
  for (const u of entities.urls) text = text.split(u).join(' ');
  text = text.replace(/https?:\/\/\S+/g, ' ');

  for (const w of text.split(' ')) {
    if (!w) continue;
    if (w.length >= 2) {
      const padded = '^' + w + '$';
      for (let n = 3; n <= 5; n++) {
        for (let i = 0; i + n <= padded.length; i++) feats['c:' + padded.slice(i, i + n)] = 1;
      }
    }
    if (w.length >= 3) feats['w:' + w] = 1;
  }
  for (const s of signals) feats['n:' + s.code] = 1;

  if (entities.urls.length) feats['n:has_url'] = 1;
  if (entities.phones.length) feats['n:has_phone'] = 1;
  if (entities.money.length) feats['n:has_money'] = 1;
  let high = 0, medium = 0;
  for (const u of entities.urls) {
    const r = urlRisk(u);
    if (r.risk === 'high') high++;
    else if (r.risk === 'medium') medium++;
  }
  if (high) feats['n:url_high'] = 1;
  if (medium) feats['n:url_medium'] = 1;
  const words = text.split(' ').filter(Boolean).length;
  if (words <= 6) feats['n:very_short'] = 1;

  return { feats, norm, entities, signals };
}
