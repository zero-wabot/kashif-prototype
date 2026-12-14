// Kashif — text normalisation and entity extraction (Egyptian Arabic + Arabizi).
// Pure functions, no dependencies, identical logic to model/train.py.

const DIACRITICS = /[\u0610-\u061A\u064B-\u065F\u0670\u06D6-\u06ED\u0640]/g;

export function normalize(input) {
  if (!input) return '';
  let t = String(input).normalize('NFKC');
  // Arabic-Indic and Persian digits -> ASCII
  t = t.replace(/[\u0660-\u0669]/g, (d) => String(d.charCodeAt(0) - 0x0660));
  t = t.replace(/[\u06F0-\u06F9]/g, (d) => String(d.charCodeAt(0) - 0x06F0));
  t = t.replace(DIACRITICS, '');
  // letter folding: alef forms, alef maqsura, ta marbuta, hamza carriers
  t = t.replace(/[\u0622\u0623\u0625\u0671]/g, '\u0627')
       .replace(/\u0649/g, '\u064A')
       .replace(/\u0629/g, '\u0647')
       .replace(/\u0624/g, '\u0648')
       .replace(/\u0626/g, '\u064A');
  t = t.toLowerCase();
  // collapse repeated characters (هههههه -> هه) but keep doubles that carry meaning
  t = t.replace(/(.)\1{2,}/gu, '$1$1');
  // keep letters, digits, spaces and the few separators that matter
  t = t.replace(/[^\p{L}\p{N}\s:@._\/-]+/gu, ' ');
  t = t.replace(/\s+/g, ' ').trim();
  return t;
}

const TLD_RE = '(?:com|net|org|top|xyz|site|online|club|info|click|shop|live|app|link|icu|buzz|cyou|rest|store|pro|vip|cc|me|io|co|eg)';
const URL_RE = new RegExp(
  '(?:https?:\\/\\/[^\\s<>"\\u0600-\\u06FF]+|www\\.[^\\s<>"\\u0600-\\u06FF]+|\\b[a-z0-9][a-z0-9-]{1,40}(?:\\.[a-z0-9-]{1,20})*\\.' + TLD_RE + '\\b(?:\\/[^\\s<>"\\u0600-\\u06FF]*)?)',
  'gi'
);
const PHONE_RE = /(?:\+?20|0)?1[0125]\d{8}/g;
const MONEY_RE = /(\d[\d.,]*)\s*(?:جنيه|ج\.م|جنية|egp|دولار|usd|\$|يورو|ريال)/gi;

export function extractEntities(raw) {
  let text = String(raw || '');
  // fold Arabic-Indic digits so \d and amount matching behave like Python's
  text = text.replace(/[\u0660-\u0669]/g, (d) => String(d.charCodeAt(0) - 0x0660))
             .replace(/[\u06F0-\u06F9]/g, (d) => String(d.charCodeAt(0) - 0x06F0));
  const lower = text.toLowerCase();
  const urls = [...new Set((lower.match(URL_RE) || []).map((u) => u.replace(/[).,;]+$/, '')))];
  const phones = [...new Set(text.match(PHONE_RE) || [])];
  const money = [...new Set((text.match(MONEY_RE) || []).map((m) => m.trim()))];
  return { urls, phones, money };
}

const SUSPICIOUS_TLDS = new Set(['top','xyz','site','online','club','info','click','shop','live','icu','buzz','cyou','rest','store','vip','cc','pro']);
const SHORTENERS = new Set(['bit.ly','t.co','tinyurl.com','goo.gl','cutt.ly','is.gd','shorturl.at','rb.gy','tiny.cc','ow.ly','rebrand.ly']);
const BRAND_HINTS = ['bank','misr','nbe','cib','instapay','vodafone','aramex','bosta','post','egypt','eg','secure','verify','update','pay','claim','prize','win','gift','loan','crypto','wallet','customs','tax','gov','support','delivery','refund','bonus'];
const PATH_HINTS = ['verify','login','update','claim','secure','pay','reset','confirm','activate','validate','unlock','refund'];

export function urlRisk(url) {
  // returns {risk: 'high'|'medium'|'low', reasons: []}
  const reasons = [];
  let risk = 'low';
  const host = (url.replace(/^https?:\/\//, '').split('/')[0] || '').toLowerCase();
  const bare = host.replace(/^www\./, '');
  const tld = bare.split('.').pop();
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(bare)) { reasons.push('عنوان IP بدل اسم موقع'); risk = 'high'; }
  if (bare.includes('xn--')) { reasons.push('دومين بحروف مش عربية (punycode)'); risk = 'high'; }
  if (SHORTENERS.has(bare)) { reasons.push('لينك مختصر بيخفي الوجهة الحقيقية'); risk = 'high'; }
  if (SUSPICIOUS_TLDS.has(tld)) { reasons.push('امتداد دومين مستخدم كتير في الاحتيال (.' + tld + ')'); risk = risk === 'high' ? 'high' : 'medium'; }
  const hy = bare.split('.')[0] || '';
  const brandHits = BRAND_HINTS.filter((b) => hy.includes(b));
  if (brandHits.length && /[-]/.test(hy)) { reasons.push('اسم بيلبس اسم جهة معروفة: ' + bare); risk = 'high'; }
  if (brandHits.length >= 2) { reasons.push('اسم الدومين فيه كلمات اغراء (' + brandHits.slice(0, 3).join(', ') + ')'); risk = risk === 'high' ? 'high' : 'medium'; }
  const path = (url.split('/').slice(1).join('/') || '').toLowerCase();
  if (PATH_HINTS.some((p) => path.includes(p))) { reasons.push('مسار اللينك بيطلب تأكيد او دفع'); risk = risk === 'high' ? 'high' : 'medium'; }
  if (bare.split('.').length >= 4) { reasons.push('دومين متفرع بشكل غير معتاد'); risk = risk === 'high' ? 'high' : 'medium'; }
  return { risk, reasons, host: bare };
}
