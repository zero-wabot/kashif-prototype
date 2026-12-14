#!/usr/bin/env python3
"""Kashif - training + evaluation for the Egyptian-Arabic scam classifier.

Pure numpy: chi2 feature selection, multinomial logistic regression,
5-fold stratified cross-validation, rules-only baseline, export model.json
that the browser and the Node service both load.
Feature extraction here is a port of core/features.mjs.
"""
import json, math, re, os, unicodedata
import numpy as np

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DIACRITICS = re.compile('[\u0610-\u061A\u064B-\u065F\u0670\u06D6-\u06ED\u0640]')

def normalize(s):
    if not s: return ''
    t = unicodedata.normalize('NFKC', s)
    t = re.sub('[\u0660-\u0669]', lambda m: str(ord(m.group(0)) - 0x0660), t)
    t = re.sub('[\u06F0-\u06F9]', lambda m: str(ord(m.group(0)) - 0x06F0), t)
    t = DIACRITICS.sub('', t)
    for a, b in [('\u0622','\u0627'),('\u0623','\u0627'),('\u0625','\u0627'),('\u0671','\u0627'),
                 ('\u0649','\u064A'),('\u0629','\u0647'),('\u0624','\u0648'),('\u0626','\u064A')]:
        t = t.replace(a, b)
    t = t.lower()
    t = re.sub(r'(.)\1{2,}', r'\1\1', t)
    t = re.sub(r'[^\w\s:@./-]+', ' ', t, flags=re.UNICODE)
    return re.sub(r'\s+', ' ', t).strip()

TLD = 'com|net|org|top|xyz|site|online|club|info|click|shop|live|app|link|icu|buzz|cyou|rest|store|pro|vip|cc|me|io|co|eg'
URL_RE = re.compile(r'(?:https?://[^\s<>"\u0600-\u06FF]+|www\.[^\s<>"\u0600-\u06FF]+|\b[a-z0-9][a-z0-9-]{1,40}(?:\.[a-z0-9-]{1,20})*\.(?:' + TLD + r')\b(?:/[^\s<>"\u0600-\u06FF]*)?)', re.I)
PHONE_RE = re.compile(r'(?:\+?20|0)?1[0125]\d{8}')
MONEY_RE = re.compile(r'(\d[\d.,]*)\s*(?:جنيه|ج\.م|جنية|egp|دولار|usd|\$|يورو|ريال)', re.I)

def extract_entities(raw):
    text = raw or ''; low = text.lower()
    urls = []
    for u in URL_RE.findall(low):
        u = re.sub(r'[).,;]+$', '', u)
        if u not in urls: urls.append(u)
    phones = []
    for p in PHONE_RE.findall(text):
        if p not in phones: phones.append(p)
    money = []
    for m in MONEY_RE.findall(text):
        if m not in money: money.append(m)
    return {'urls': urls, 'phones': phones, 'money': money}

SUS_TLDS = {'top','xyz','site','online','club','info','click','shop','live','icu','buzz','cyou','rest','store','vip','cc','pro'}
SHORTENERS = {'bit.ly','t.co','tinyurl.com','goo.gl','cutt.ly','is.gd','shorturl.at','rb.gy','tiny.cc','ow.ly','rebrand.ly'}
BRAND_HINTS = ['bank','misr','nbe','cib','instapay','vodafone','aramex','bosta','post','egypt','eg','secure','verify','update','pay','claim','prize','win','gift','loan','crypto','wallet','customs','tax','gov','support','delivery','refund','bonus']
PATH_HINTS = ['verify','login','update','claim','secure','pay','reset','confirm','activate','validate','unlock','refund']

def url_risk(url):
    reasons, risk = [], 'low'
    host = re.sub(r'^https?://', '', url).split('/')[0].lower()
    bare = re.sub(r'^www\.', '', host)
    tld = bare.split('.')[-1]
    if re.match(r'^\d{1,3}(\.\d{1,3}){3}$', bare): reasons.append('ip'); risk = 'high'
    if 'xn--' in bare: reasons.append('punycode'); risk = 'high'
    if bare in SHORTENERS: reasons.append('shortener'); risk = 'high'
    if tld in SUS_TLDS:
        reasons.append('tld'); risk = risk if risk == 'high' else 'medium'
    hy = bare.split('.')[0]
    hits = [b for b in BRAND_HINTS if b in hy]
    if hits and '-' in hy: reasons.append('brand'); risk = 'high'
    if len(hits) >= 2: reasons.append('baitwords'); risk = risk if risk == 'high' else 'medium'
    path = '/'.join(url.split('/')[1:]).lower()
    if any(p in path for p in PATH_HINTS): reasons.append('path'); risk = risk if risk == 'high' else 'medium'
    if len(bare.split('.')) >= 4: reasons.append('deep'); risk = risk if risk == 'high' else 'medium'
    return {'risk': risk, 'reasons': reasons, 'host': bare}

SIGNALS = [
 ('otp_request', 0.95, True, [r'\b(?:otp|كود|الكود|رمز|كود التحقق|رمز التحقق|كود التفعيل)\b[^.]{0,25}\b(?:اللي وصلك|اللي جالك|وصل على|وصل علي|جالك على|في الرساله)\b[^.]{0,25}\b(?:ابعته|ابعت|قولي|بلغني|اكتب|زودني|هاته|هاتهولي)\b',
   r'\b(?:ابعته|ابعت|قولي|بلغني|زودني|هاته)\w*\b[^.]{0,20}\b(?:كود|الكود|رمز|otp)\b[^.]{0,25}\b(?:التحقق|التفعيل|التحويل|السحب|وصل|جالك)\b',
   r'\b(?:ابعتهولي|ابعته ليا|ابعتلي|قوليلي|بلغني)\b[^.]{0,25}\b(?:الكود|كود|الرقم السري|رمز)\b',
   r'\bكود\b[^.]{0,20}\b(?:الواتساب|واتساب|التحقق|التفعيل)\b',
   r'\b(?:verification code|code you received|send the code)\b']),
 ('credential_request', 1.0, True, [r'\b(?:cvv|الرقم السري|كود البطاقه|بيانات البطاقه|رقم البطاقه|تاريخ الانتهاء|pin)\b',
   r'\b(?:card number|expiry|security code)\b', r'\b(?:الرقم القومي|صوره البطاقه|صور البطاقه)\b']),
 ('seed_phrase', 1.0, True, [r'\b(?:seed phrase|كلمات الاستعاده|الكلمات السريه|عباره الاستعاده|private key)\b']),
 ('blackmail', 1.0, True, [r'\b(?:هبعت|هنشر|هفضح|هعمل فيديو|هنزل)[^.]{0,35}(?:الصور|صورك|فيديو|لاهلك|اصحابك|الفيسبوك)',
   r'\b(?:لو مش|لو مفيش)\b[^.]{0,25}\b(?:هتدفع|هتحول|دفعت|حولت)\b[^.]{0,30}\b(?:هبعت|هنشر|هفضح|هعمل)\b',
   r'\b(?:فاضح|فاضحه|تشهير|blackmail|sextortion)\b']),
 ('upfront_fee', 0.8, False, [r'\b(?:ادفع|سدد|حول|هتدفع|تحول)\b[^.]{0,30}\b(?:رسوم|مصاريف|شحن|تخليص|تأمين|اداريه|جمارك|تفعيل)\b',
   r'\b(?:رسوم|مصاريف)\b[^.]{0,25}\b(?:الشحن|التخليص|التعيين|الاستلام|الاداريه)\b']),
 ('wallet_payment', 0.7, False, [r'\b(?:فودافون كاش|انستاباي|instapay|محفظه|محفظتك|ويسترن يونيون|اكيوتي|فوري)\b',
   r'\b(?:حول|ابعت)\b[^.]{0,20}\b(?:على الرقم|على المحفظه|للرقم)\b']),
 ('prize_bait', 0.65, False, [r'\b(?:مبروك|تهانينا|فزت|كسبت|الفائز|جايزه|جائزه|سحب|مسابقه|هديه مجانيه|توزيع مجاني)\b',
   r'\b(?:you have won|congratulations|claim your prize)\b']),
 ('job_bait', 0.6, False, [r'\b(?:شغل|وظيفه|فرصه عمل|شريك|فرصه شغل)\b[^.]{0,45}\b(?:من البيت|من المنزل|اونلاين|بدون خبره|يومي|يوميا|دخل|بارت تايم)\b',
   r'\b(?:راتب|ارباح|مكسب)\b[^.]{0,20}\b(?:يومي|يوميا|بالساعه)\b', r'\b(?:work from home|earn daily|no experience)\b']),
 ('investment_bait', 0.7, False, [r'\b(?:ارباح|عائد|ربح|مضاعف|تضاعف|بيتضاعف|٪|%)\b[^.]{0,25}\b(?:مضمون|مضمونه|يومي|شهري|خلال|في شهر)\b',
   r'\b(?:استثمار|تداول|فوركس|عملات رقميه|بيتكوين|بتكوين|ذهب اونلاين)\b', r'\b(?:guaranteed profit|double your|roi)\b']),
 ('urgency', 0.4, False, [r'\b(?:فورا|حالا|بسرعه|بسرعة|دلوقتي|خلال 24 ساعه|خلال 48 ساعه|قبل بكره|اخر فرصه|العرض محدود|لفتره محدوده|بس النهارده)\b',
   r'\b(?:urgent|immediately|within 24 hours|last chance|limited time)\b']),
 ('threat', 0.5, False, [r'\b(?:هيتقفل|هتتقفل|ايقاف|موقوف|تعليق|تجميد|حجز|غرامه|مخالفه|اختراق|هتتقطع|الغاء)\b',
   r'\b(?:suspended|blocked|frozen|fine|penalty)\b']),
 ('impersonation', 0.45, False, [r'\b(?:بنك مصر|البنك الاهلي|nbe|cib|بنك|فودافون|اتصالات|اورنج|وي|انستاباي|instapay|فوري|ارامكس|aramex|بوسطه|bosta|البريد المصري|التموين|الضرائب|الجوازات|التأمينات|الكهرباء|التموين|وزاره|مصلحه|خدمه العملاء|الدعم الفني)\b']),
 ('credential_page', 0.5, False, [r'\b(?:اكد بياناتك|تحديث بياناتك|حدث بياناتك|ادخل بياناتك|سجل بياناتك|تحقق من حسابك|استعاده الحساب|تأكيد الهويه|فعل حسابك)\b',
   r'\b(?:verify your account|update your details|confirm your identity)\b']),
 ('arabizi', 0.2, False, [r'\b(?:[a-z]*[235679][a-z]*[a-z]{2,})\b']),
 ('legit_greeting', -0.25, False, [r'\b(?:السلام عليكم|صباح الخير|مساء الخير|ازيك|اخبارك|معلش|شكرا|تمام يا|يا باشا|يا فندم)\b']),
 ('legit_transaction', -0.35, False, [r'\b(?:تم استلام|تمت عمليه|رصيدك|فاتوره|فاتورة|حجز|تم الحجز|تم قبول|تم تفعيل|تم الشحن|رقم التتبع|التسليم|مواعيد العمل|الاجتماع|الملف|المشروع|الامتحان|المحاضره)\b']),
 ('legit_personal', -0.2, False, [r'\b(?:بكره|النهارده|الاسبوع الجاي|هجيلك|هبعتلك|كلمني على نفس الرقم|محتاج|عايز|ممكن|لو سمحت|اتأخرت|اسف)\b']),
]
SIGNALS = [(c, w, crit, [re.compile(p) for p in pats]) for c, w, crit, pats in SIGNALS]

def detect_signals(raw, norm):
    out = []
    for code, weight, crit, pats in SIGNALS:
        for r in pats:
            if r.search(raw) or r.search(norm):
                out.append((code, weight, crit)); break
    return out

def features_for(raw):
    norm = normalize(raw); ent = extract_entities(raw); sigs = detect_signals(raw, norm)
    feats = set(); text = norm
    for u in ent['urls']: text = text.replace(u, ' ')
    text = re.sub(r'https?://\S+', ' ', text)
    for w in text.split(' '):
        if not w: continue
        if len(w) >= 2:
            padded = '^' + w + '$'
            for n in (3, 4, 5):
                for i in range(len(padded) - n + 1):
                    feats.add('c:' + padded[i:i+n])
        if len(w) >= 3: feats.add('w:' + w)
    for code, _, _ in sigs: feats.add('n:' + code)
    if ent['urls']: feats.add('n:has_url')
    if ent['phones']: feats.add('n:has_phone')
    if ent['money']: feats.add('n:has_money')
    risks = [url_risk(u)['risk'] for u in ent['urls']]
    if 'high' in risks: feats.add('n:url_high')
    if 'medium' in risks: feats.add('n:url_medium')
    if len([w for w in text.split(' ') if w]) <= 6: feats.add('n:very_short')
    return feats, norm, ent, sigs

def rule_score(ent, sigs):
    s = 0.0
    for code, w, crit in sigs: s += w if w > 0 else w * 0.6
    for u in ent['urls']:
        r = url_risk(u)['risk']
        s += 0.55 if r == 'high' else (0.25 if r == 'medium' else 0)
    return 1 / (1 + math.exp(-(s - 0.55) * 2.1))

def load_data():
    rows = []
    with open(os.path.join(ROOT, 'data/labelled.jsonl'), encoding='utf-8') as f:
        for line in f:
            line = line.strip()
            if line: rows.append(json.loads(line))
    return rows

def chi2_select(docs, labels, max_features):
    feats = sorted({f for d in docs for f in d}); n = len(docs)
    n_scam = sum(1 for y in labels if y != 'ham'); n_ham = n - n_scam
    scores = {}
    for f in feats:
        a = sum(1 for d, y in zip(docs, labels) if y != 'ham' and f in d)
        b = sum(1 for d, y in zip(docs, labels) if y == 'ham' and f in d)
        c = n_scam - a; d_ = n_ham - b
        denom = (a+b)*(c+d_)*(a+c)*(b+d_)
        if denom <= 0: continue
        scores[f] = n * (a*d_ - b*c) ** 2 / denom
    forced = [f for f in feats if f.startswith('n:')]
    ranked = [f for f in sorted(scores, key=lambda x: -scores[x]) if f not in forced]
    return forced + ranked[:max(0, max_features - len(forced))]

def vectorize(docs, vocab):
    idx = {f: i for i, f in enumerate(vocab)}
    X = np.zeros((len(docs), len(vocab)), dtype=np.float32)
    for r, d in enumerate(docs):
        for f in d:
            j = idx.get(f)
            if j is not None: X[r, j] = 1.0
    return X, idx

def train_softmax(X, y, classes, iters=700, lr=0.25, l2=1e-3):
    n, d = X.shape; k = len(classes)
    Y = np.zeros((n, k), dtype=np.float32); ci = {c: i for i, c in enumerate(classes)}
    for r, lab in enumerate(y): Y[r, ci[lab]] = 1.0
    counts = Y.sum(axis=0) + 1e-6
    cw = n / (k * counts)
    sw = np.array([cw[ci[l]] for l in y], dtype=np.float32)
    W = np.zeros((k, d), dtype=np.float32); b = np.zeros(k, dtype=np.float32)
    mW = np.zeros_like(W); vW = np.zeros_like(W); mb = np.zeros_like(b); vb = np.zeros_like(b)
    b1, b2, eps = 0.9, 0.999, 1e-8
    for it in range(1, iters + 1):
        Z = X @ W.T + b; Z -= Z.max(axis=1, keepdims=True)
        E = np.exp(Z); P = E / E.sum(axis=1, keepdims=True)
        G = (P - Y) * sw[:, None] / sw.sum()
        gW = G.T @ X + l2 * W; gb = G.sum(axis=0)
        mW = b1*mW + (1-b1)*gW; vW = b2*vW + (1-b2)*gW**2
        mb = b1*mb + (1-b1)*gb; vb = b2*vb + (1-b2)*gb**2
        W -= lr * (mW/(1-b1**it)) / (np.sqrt(vW/(1-b2**it)) + eps)
        b -= lr * (mb/(1-b1**it)) / (np.sqrt(vb/(1-b2**it)) + eps)
    return W, b

def predict_proba(X, W, b):
    Z = X @ W.T + b; Z -= Z.max(axis=1, keepdims=True)
    E = np.exp(Z); return E / E.sum(axis=1, keepdims=True)

def metrics(y_true, y_pred, classes):
    out = {}
    for c in classes:
        tp = sum(1 for t, p in zip(y_true, y_pred) if t == c and p == c)
        fp = sum(1 for t, p in zip(y_true, y_pred) if t != c and p == c)
        fn = sum(1 for t, p in zip(y_true, y_pred) if t == c and p != c)
        prec = tp/(tp+fp) if tp+fp else 0.0; rec = tp/(tp+fn) if tp+fn else 0.0
        f1 = 2*prec*rec/(prec+rec) if prec+rec else 0.0
        out[c] = {'precision': round(prec,3), 'recall': round(rec,3), 'f1': round(f1,3), 'support': sum(1 for t in y_true if t == c)}
    return out

def binary_scores(y_true, prob, thr):
    tp = sum(1 for t, p in zip(y_true, prob) if t != 'ham' and p >= thr)
    fp = sum(1 for t, p in zip(y_true, prob) if t == 'ham' and p >= thr)
    fn = sum(1 for t, p in zip(y_true, prob) if t != 'ham' and p < thr)
    tn = sum(1 for t, p in zip(y_true, prob) if t == 'ham' and p < thr)
    prec = tp/(tp+fp) if tp+fp else 0.0; rec = tp/(tp+fn) if tp+fn else 0.0
    f1 = 2*prec*rec/(prec+rec) if prec+rec else 0.0
    acc = (tp+tn)/max(1, tp+tn+fp+fn)
    return {'precision': round(prec,3), 'recall': round(rec,3), 'f1': round(f1,3), 'accuracy': round(acc,3), 'tp': tp, 'fp': fp, 'fn': fn, 'tn': tn}

def main():
    rows = load_data(); texts = [r['t'] for r in rows]; labels = [r['y'] for r in rows]
    classes = sorted(set(labels))
    print('corpus:', len(rows), 'classes:', classes)
    docs, norms, ents, sig_list = [], [], [], []
    for t in texts:
        f, n, e, s = features_for(t); docs.append(f); norms.append(n); ents.append(e); sig_list.append(s)

    rng = np.random.RandomState(42); folds = [[] for _ in range(5)]
    for c in classes:
        idx = [i for i, y in enumerate(labels) if y == c]; rng.shuffle(idx)
        for j, i in enumerate(idx): folds[j % 5].append(i)

    ml_true, ml_pred, ml_prob, rule_prob = [], [], [], []
    for k in range(5):
        test = set(folds[k]); train = [i for i in range(len(rows)) if i not in test]
        vocab = chi2_select([docs[i] for i in train], [labels[i] for i in train], 1400)
        Xtr, _ = vectorize([docs[i] for i in train], vocab)
        W, b = train_softmax(Xtr, [labels[i] for i in train], classes)
        Xte, _ = vectorize([docs[i] for i in sorted(test)], vocab)
        P = predict_proba(Xte, W, b); ham_i = classes.index('ham')
        for r, i in enumerate(sorted(test)):
            ml_prob.append(1 - P[r, ham_i]); ml_pred.append(classes[int(np.argmax(P[r]))])
            ml_true.append(labels[i]); rule_prob.append(rule_score(ents[i], sig_list[i]))

    ml_bin = binary_scores(ml_true, ml_prob, 0.5)
    ml_bin_35 = binary_scores(ml_true, ml_prob, 0.35)
    rule_bin = binary_scores(ml_true, rule_prob, 0.5)
    per_class = metrics(ml_true, ml_pred, classes)
    macro_f1 = round(sum(v['f1'] for v in per_class.values())/len(classes), 3)
    acc = round(sum(1 for t, p in zip(ml_true, ml_pred) if t == p)/len(ml_true), 3)
    print('ML scam/ham @.50:', ml_bin)
    print('ML scam/ham @.35:', ml_bin_35)
    print('RULES baseline  :', rule_bin)
    print('family acc:', acc, 'macro-F1', macro_f1)

    vocab = chi2_select(docs, labels, 1400)
    X, idx = vectorize(docs, vocab)
    W, b = train_softmax(X, labels, classes)
    model = {
        'version': '1.0.0', 'created': '2026-12-14',
        'classes': classes, 'vocab': vocab, 'vocab_index': idx,
        'W': [[round(float(v),5) for v in row] for row in W],
        'b': [round(float(v),5) for v in b],
        'metrics': {'corpus_size': len(rows),
                    'cv': {'binary_scam_at_0.5': ml_bin, 'binary_scam_at_0.35': ml_bin_35,
                           'rules_only_baseline': rule_bin, 'family_accuracy': acc,
                           'family_macro_f1': macro_f1, 'per_class': per_class}},
        'examples': [{'t': texts[i][:220], 'n': norms[i], 'y': labels[i]} for i in range(len(rows)) if i % 2 == 0],
    }
    out = os.path.join(ROOT, 'model/model.json')
    with open(out, 'w', encoding='utf-8') as f:
        json.dump(model, f, ensure_ascii=False, separators=(',', ':'))
    print('wrote', out, os.path.getsize(out)//1024, 'KB,', len(vocab), 'features')
    with open(os.path.join(ROOT, 'eval/report.json'), 'w', encoding='utf-8') as f:
        json.dump(model['metrics'], f, ensure_ascii=False, indent=2)

if __name__ == '__main__':
    main()
