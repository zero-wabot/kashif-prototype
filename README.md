# كاشف · Kashif

**An Egyptian-Arabic scam detector you can forward a WhatsApp message to.** Paste a message, get a verdict in under a second: scam, suspicious, or probably fine, with the reasons and what to do about it. Everything runs on the device: no server, no API key, no message leaving the browser.

Built as a working prototype for **ForgeHacks December 2026** (track: **AI + Cybersecurity**).

> **Status, read this first.** This repository is the pre-hackathon prototype, written on 14 December 2026 to prove the pipeline works end to end. The ForgeHacks build window opens on 20 December 2026 at 7:00 PM Cairo and closes on 27 December 2026 at 7:00 PM Cairo, and the rules require a project to be substantially created inside that window. So the submission will be a fresh repository with the same idea and the work done in the window, and this one will be linked from it as prior art. Nothing here is submitted as hackathon work.

## Why

Egyptians get these messages on WhatsApp every day: a fake bank asking for the verification code, a fake courier asking for 75 pounds of customs, a "job from home" that wants your ID card, a "you won" that wants your card. Most advice about them is in English, about English messages, or is a generic "be careful". The messages themselves are in Egyptian dialect, often in Arabizi (`el shoghl, 3ayez, flous`), and often written to dodge the obvious keywords.

## What it does

1. **Normalises the text** the way Egyptians actually write: alef/ya/ta-marbuta folding, Arabic-Indic digits, tatweel and diacritics, and Arabizi detection.
2. **Runs explicit rules** for the patterns that repeat in real scams: asking for a verification code, asking for card data, an upfront fee, a prize, urgency, threats, and risky links (IP hosts, punycode, shorteners, `.top`/`.xyz`-style TLDs, brand words with a hyphen, "verify/claim/pay" paths).
3. **Runs a trained classifier**: a multinomial logistic-regression model over character n-grams plus the rule signals, trained on hand-labelled Egyptian messages, that returns a probability and a scam family (nine families).
4. **Blends the two** and lets a critical signal (code request, card data, blackmail, wallet seed phrase) override the model, then explains itself in Egyptian Arabic with the reasons and the next step.

## Results

Small, hand-labelled pilot corpus: **169 messages**, 9 scam families plus ordinary messages. Numbers come from `python3 model/train.py` (5-fold stratified cross-validation, threshold 0.35 for "not safe"):

| model | precision | recall | F1 | accuracy |
|---|---|---|---|---|
| rules only (baseline) | 0.987 | 0.773 | 0.867 | 0.864 |
| trained classifier | 0.908 | 0.918 | 0.913 | 0.899 |
| shipped blend (rules + classifier) | see `eval/` | | | |

Family classification accuracy is **0.675** (macro-F1 0.531) over 10 classes. Two small holdout sets written after training score 16/16 and 14/14 at the binary level (`node eval/holdout_eval.mjs`).

**Honest caveats.** The corpus is small and written by one author, so cross-validation flatters it: the rules baseline is nearly as good as the classifier on this data. The holdout sets were written by the same person, so they test phrasing, not real-world distribution. The interesting comparison is not "model beats rules" but "model catches messages the rules miss": on the holdout sets the classifier recovered paraphrases that carried no keywords. Growing the corpus with real forwarded messages, and measuring per-family recall, is the first job in the build window.

## Run it

```bash
# the site: any static server from the repo root
python3 -m http.server 8080      # then open http://localhost:8080

# or the Node service (also serves the site, adds JSON endpoints)
node server/server.js            # POST /api/analyze {"text": "..."}

# tests
node tests/engine.test.mjs

# retrain (numpy only)
python3 model/train.py
node eval/holdout_eval.mjs
```

Live demo: https://zero-wabot.github.io/kashif-prototype/

## Layout

```
index.html app.js style.css     the demo (static, GitHub Pages)
core/normalize.mjs              text normalisation, entity extraction, URL risk
core/lexicon.mjs                signal patterns, families, advice text
core/features.mjs               feature builder (mirrored exactly in Python)
core/rules.mjs                  deterministic rules layer
core/engine.mjs                 verdict: rules + model + nearest labelled cases
model/train.py                  chi2 selection + logistic regression + CV + export
model/model.json                trained weights the browser loads
data/labelled.jsonl             the labelled corpus
eval/holdout*.jsonl             holdouts written after training
server/server.js                zero-dependency API + WhatsApp webhook shape
tests/engine.test.mjs           smoke tests
```

## How it plugs into WhatsApp

`server/server.js` already answers in the shape a Baileys bridge needs: `POST /webhook/whatsapp {from, text}` returns `{reply}` as the message to send back. The planned bridge is the Baileys session plumbing from WaBot Pro: a user forwards a suspicious message to a number, the bot answers with the verdict, the reasons and what to do, and logs the anonymised text as new training data when the user confirms the label.

## Limits

- 169 labelled messages is a pilot, not a benchmark. Arabic dialect coverage is Egyptian only.
- The classifier is bag-of-character-n-grams: it does not understand negation or sarcasm.
- Link risk is lexical (host shape, TLD, path), not a live reputation feed. A domain-reputation lookup is the obvious next layer.
- No image or voice-note scams yet; both are common in Egypt.

## Licence

MIT.
