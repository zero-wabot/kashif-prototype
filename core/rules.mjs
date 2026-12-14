// Kashif — deterministic rules layer. Sits in front of the model and can override it.
import { extractEntities, urlRisk } from './normalize.mjs';
import { detectSignals } from './features.mjs';
import { FAMILY_INFO } from './lexicon.mjs';

export function runRules(raw, norm, entities) {
  const signals = detectSignals(raw, norm, entities);
  const reasons = [];
  let score = 0;
  let critical = false;
  for (const s of signals) {
    if (s.weight > 0) score += s.weight;
    else score += s.weight * 0.6; // a soft negative nudge, never a full pass
    if (s.critical) critical = true;
    reasons.push({ code: s.code, label: s.label, weight: s.weight, critical: !!s.critical });
  }
  for (const u of entities.urls) {
    const r = urlRisk(u);
    if (r.risk === 'high') { score += 0.55; critical = critical || false; }
    else if (r.risk === 'medium') score += 0.25;
    for (const why of r.reasons) reasons.push({ code: 'url', label: why + ' (' + r.host + ')', weight: r.risk === 'high' ? 0.55 : 0.25, critical: false });
  }
  const ruleScore = 1 / (1 + Math.exp(-(score - 0.55) * 2.1));
  return { signals, reasons, ruleScore, critical, score };
}
