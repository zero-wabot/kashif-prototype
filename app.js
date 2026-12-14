import { analyze } from './core/engine.mjs';
import { SAMPLES } from './core/lexicon.mjs';

const $ = (s) => document.querySelector(s);
const el = (tag, cls, text) => {
  const n = document.createElement(tag);
  if (cls) n.className = cls;
  if (text !== undefined) n.textContent = text;
  return n;
};

const LABELS = {
  scam: { title: 'دي نصب', note: 'متتفاعلش معاها' },
  suspicious: { title: 'مشبوهة', note: 'خد بالك قبل أي خطوة' },
  safe: { title: 'غالبًا عادية', note: 'مفيش علامات احتيال واضحة' }
};

let model = null;

function renderMetrics(m) {
  const cv = m.cv;
  const box = $('#metrics');
  box.innerHTML = '';
  const items = [
    ['دقة النصب/عادي', (cv['binary_scam_at_0.35'].accuracy * 100).toFixed(0) + '%'],
    ['استرجاع (recall)', (cv['binary_scam_at_0.35'].recall * 100).toFixed(0) + '%'],
    ['دقة التنبؤ (precision)', (cv['binary_scam_at_0.35'].precision * 100).toFixed(0) + '%'],
    ['أنواع النصب المتعرّفة', String(m.classes.length - 1)],
    ['رسايل موسومة', String(m.corpus_size || cv.per_class ? (m.corpus_size || 169) : '—')]
  ];
  for (const [k, v] of items) {
    const d = el('div', 'metric');
    d.appendChild(el('b', null, v));
    d.appendChild(el('span', null, k));
    box.appendChild(d);
  }
}

function renderResult(text, r) {
  const box = $('#result');
  box.innerHTML = '';
  box.classList.remove('hidden');

  const card = el('div', 'verdict ' + r.label);
  const head = el('div', 'vhead');
  head.appendChild(el('div', 'vlabel', LABELS[r.label].title));
  head.appendChild(el('div', 'badge', r.label === 'safe' ? 'مفيش إشارات خطر' : r.familyAr));
  head.appendChild(el('div', 'badge', LABELS[r.label].note));
  card.appendChild(head);

  const bar = el('div', 'score');
  const fill = el('i');
  bar.appendChild(fill);
  card.appendChild(bar);
  card.appendChild(el('div', 'scorenum', 'درجة الخطورة: ' + Math.round(r.score * 100) + ' من 100'));

  card.appendChild(el('div', 'advice', r.advice));

  if (r.reasons.length) {
    card.appendChild(el('h3', null, 'ليه؟'));
    const ul = el('ul', 'reasons');
    for (const why of r.reasons.slice(0, 8)) {
      const li = el('li', why.critical ? 'crit' : null);
      li.appendChild(el('span', null, why.label));
      li.appendChild(el('span', 'w', why.critical ? 'خطير' : '+' + Math.round(why.weight * 100)));
      ul.appendChild(li);
    }
    card.appendChild(ul);
  }

  const ents = [];
  for (const u of r.entities.urls) ents.push({ t: u.url, high: u.risk === 'high' });
  for (const p of r.entities.phones) ents.push({ t: p, high: false });
  for (const m of r.entities.money) ents.push({ t: m, high: false });
  if (ents.length) {
    card.appendChild(el('h3', null, 'حاجات جوه الرسالة'));
    const wrap = el('div', 'ents');
    for (const e of ents) wrap.appendChild(el('span', 'ent' + (e.high ? ' high' : ''), e.t));
    card.appendChild(wrap);
  }

  if (r.similar && r.similar.length) {
    card.appendChild(el('h3', null, 'أشبه برسايل اتعلمناها'));
    for (const s of r.similar) {
      card.appendChild(el('div', 'sim', s.t.slice(0, 120) + ' — تشابه ' + Math.round(s.sim * 100) + '%'));
    }
  }

  const det = el('details');
  det.appendChild(el('summary', null, 'التفاصيل التقنية'));
  const pre = el('pre');
  pre.textContent = JSON.stringify({
    verdict: r.label, score: +r.score.toFixed(3),
    rules_score: +r.rulesScore.toFixed(3), model_score: +r.mlScore.toFixed(3),
    model_family: r.mlFamily, final_family: r.family,
    signals: r.signals, words: r.words,
    urls: r.entities.urls.map((u) => ({ url: u.url, risk: u.risk }))
  }, null, 2);
  det.appendChild(pre);
  card.appendChild(det);

  box.appendChild(card);
  requestAnimationFrame(() => { fill.style.width = Math.round(r.score * 100) + '%'; });
}

function run() {
  const text = $('#msg').value.trim();
  if (!text) { $('#msg').focus(); return; }
  if (!model) return;
  const r = analyze(model, text);
  renderResult(text, r);
  $('#result').scrollIntoView({ behavior: 'smooth', block: 'start' });
}

async function init() {
  const chips = $('#samples');
  for (const s of SAMPLES) {
    const c = el('button', 'chip', s.title);
    c.addEventListener('click', () => { $('#msg').value = s.text; run(); });
    chips.appendChild(c);
  }
  $('#go').addEventListener('click', run);
  $('#clear').addEventListener('click', () => {
    $('#msg').value = '';
    $('#result').classList.add('hidden');
    $('#msg').focus();
  });
  $('#msg').addEventListener('keydown', (e) => {
    if ((e.ctrlKey || e.metaKey) && e.key === 'Enter') run();
  });
  try {
    const res = await fetch('model/model.json');
    model = await res.json();
    $('#ver').textContent = 'v' + model.version;
    renderMetrics(model.metrics);
    const params = new URLSearchParams(location.search);
    if (params.get('t')) { $('#msg').value = params.get('t'); run(); }
  } catch (err) {
    $('#ver').textContent = 'الموديل مش اتحمّل';
    console.error(err);
  }
}

init();
