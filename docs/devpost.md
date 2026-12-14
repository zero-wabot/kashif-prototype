# Devpost submission draft — كاشف / Kashif

**Track:** AI + Cybersecurity

**Tagline:** Forward a suspicious WhatsApp message, get a verdict in Egyptian Arabic: scam, suspicious, or fine, with the reasons and what to do.

## Problem

Egyptians receive scam messages on WhatsApp daily: a "bank" asking for the verification code, a "courier" asking for 75 EGP of customs, a "work from home" job that wants your national ID, a "you won" that wants your card. The messages arrive in Egyptian dialect and Arabizi, and they are written to dodge keyword filters: no "bank", no "prize", just a friendly sentence and a link.

Existing tools are English-first, or generic warnings. They do not read `el shoghl dah byewafir 500 geneh yomiyan` and they do not know what InstaPay or Vodafone Cash are.

## Target users

Ordinary Egyptian WhatsApp users, especially people who are not technical: parents, small shop owners, drivers, students. Secondarily, the small businesses that run customer support on WhatsApp and get these messages aimed at their customers.

## Technical approach

Four layers, all of which run on the device:

1. **Normalisation.** Alef/ya/ta-marbuta folding, Arabic-Indic digits, tatweel and diacritics stripped, Arabizi detection, repeated-character collapsing. The same normaliser runs in the browser and in the Node service; the Python trainer mirrors it and the repo has a parity check.
2. **Deterministic rules.** 17 signals with explicit weights and Arabic explanations: verification-code requests (only when a possession cue like "the code that reached you" is present, to avoid false positives on ordinary sentences), card-data requests, wallet seed phrases, blackmail, upfront fees, wallet payments, prize bait, job bait, investment promises, urgency, threats, impersonation of Egyptian institutions, credential-harvesting pages, plus a URL risk scorer (IP host, punycode, shortener, suspicious TLD, brand word plus hyphen, "verify/claim/pay" path).
3. **A trained classifier.** Multinomial logistic regression over character 3-5 grams of the normalised text plus the rule signals, with chi-square feature selection (1,400 features). Trained with class-balanced weights in pure numpy. It outputs a probability plus one of nine scam families.
4. **Blending and explanation.** The rules and model are combined; a critical signal floors the verdict at scam; a strong scam-shaped signal with nothing ordinary in the message floors it at suspicious; a message with no signals and few words is capped at safe. The UI shows the verdict, the score, the reasons with weights, the entities found (links, phone numbers, amounts), and the nearest labelled cases by character-trigram cosine similarity.

The message never leaves the device: the model is a 182 KB JSON file loaded by the page.

## What was built during the event

(To fill in on submission day. This draft describes the prototype; the submission repository is created inside the build window and the submission must state exactly what was added there: expanded corpus, WhatsApp bridge, evaluation, video.)

## Impact

Scam detection for a population that is underserved by existing tools, in the language and script they actually use, with no account, no upload and no server cost. The same engine can be dropped into a WhatsApp bot for small businesses, which is the distribution plan: a number a shop can forward messages to, and a badge the shop can show its customers.

## Limitations

169 hand-labelled messages is a pilot. Link risk is lexical, not reputation-based. No image or voice-note scams yet. Family classification accuracy is 0.675 over 10 classes, so the family label is presented as a hint, not a fact.

## Built with

JavaScript (ES modules, no framework), Python + numpy (training), Node http (service), GitHub Pages (hosting).
