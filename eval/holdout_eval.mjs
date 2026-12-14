// Runs the shipped engine (core/engine.mjs) over messages that were never used for training.
import fs from 'node:fs';
import path from 'node:path';
import { analyze } from '../core/engine.mjs';

const root = path.resolve(import.meta.dirname, '..');
const model = JSON.parse(fs.readFileSync(path.join(root, 'model/model.json'), 'utf8'));
const file = process.argv[2] || 'eval/holdout.jsonl';
const rows = fs.readFileSync(path.join(root, file), 'utf8')
  .split('\n').filter(Boolean).map((l) => JSON.parse(l));

let tp = 0, fp = 0, fn = 0, tn = 0;
const out = [];
for (const r of rows) {
  const res = analyze(model, r.t);
  const predScam = res.label !== 'safe';
  const truthScam = r.y !== 'ham';
  if (truthScam && predScam) tp++;
  else if (!truthScam && predScam) fp++;
  else if (truthScam && !predScam) fn++;
  else tn++;
  out.push({ text: r.t, truth: r.y, label: res.label, score: +res.score.toFixed(3), family: res.family });
  console.log(`${res.label.padEnd(10)} ${res.score.toFixed(2)}  truth=${r.y.padEnd(20)} ${r.t.slice(0, 42)}`);
}
const prec = tp / (tp + fp || 1), rec = tp / (tp + fn || 1);
const report = { n: rows.length, tp, fp, fn, tn,
  precision: +prec.toFixed(3), recall: +rec.toFixed(3),
  f1: +(2 * prec * rec / (prec + rec || 1)).toFixed(3),
  accuracy: +((tp + tn) / rows.length).toFixed(3), items: out };
const outName = file.includes('holdout2') ? 'eval/holdout2_report.json' : 'eval/holdout_report.json';
fs.writeFileSync(path.join(root, outName), JSON.stringify(report, null, 2));
console.log('\nholdout:', { tp, fp, fn, tn, precision: report.precision, recall: report.recall, f1: report.f1, accuracy: report.accuracy });
