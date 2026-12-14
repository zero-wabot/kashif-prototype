// Smoke tests over the shipped engine. Run: node tests/engine.test.mjs
import fs from 'node:fs';
import assert from 'node:assert';
import { analyze } from '../core/engine.mjs';
import { normalize, urlRisk } from '../core/normalize.mjs';

const model = JSON.parse(fs.readFileSync(new URL('../model/model.json', import.meta.url), 'utf8'));
let pass = 0;
function check(name, fn) { fn(); pass++; console.log('ok  ', name); }

check('normalises alef/ta-marbuta/digits', () => {
  assert.equal(normalize('إِنَّ الحَالةُ ٥٠٠'), 'ان الحاله 500');
});
check('flags a lookalike domain', () => {
  assert.equal(urlRisk('https://misr-bank-secure.top/verify').risk, 'high');
});
check('clean domain stays low', () => {
  assert.equal(urlRisk('https://www.wikipedia.org/').risk, 'low');
});
check('OTP request is a scam', () => {
  const r = analyze(model, 'البنك: ابعتلي كود التحقق اللي وصلك على الموبايل حالا https://bank-eg.top');
  assert.equal(r.label, 'scam');
});
check('ordinary work message is safe', () => {
  const r = analyze(model, 'تمام يا باشا، الشغل هيتسلم بكره الصبح. لو محتاج حاجه كلمني على نفس الرقم');
  assert.equal(r.label, 'safe');
});
check('prize bait is not safe', () => {
  const r = analyze(model, 'مبروك انت الفائز بجايزه ٥٠ الف جنيه، ابعت بياناتك على الرابط');
  assert.notEqual(r.label, 'safe');
});
check('arabizi is handled without crashing', () => {
  const r = analyze(model, 'ya basha el shoghl bokra, kallemny 3ala nafs el raqm');
  assert.ok(['safe', 'suspicious', 'scam'].includes(r.label));
});
console.log('\n' + pass + ' checks passed');
