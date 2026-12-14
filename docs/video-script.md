# 3-minute demo script (ForgeHacks submission video)

Shot on a phone screen, vertical, Egyptian Arabic voice-over, no music bed.

**0:00-0:20 — the problem, with a real message.**
Show a forwarded WhatsApp message on screen: "بنك مصر: تم تسجيل دخول من جهاز جديد... ابعتلي كود التحقق". Say what happens to a normal person: he sends the code, and the account is gone in a minute.

**0:20-0:40 — the tool.**
Open https://zero-wabot.github.io/kashif-prototype/ . Paste the same message. The verdict appears: "دي نصب", score 98, family "سرقة كود التحقق", the reasons listed, and the advice: never send the code, the bank never asks.

**0:40-1:20 — three more messages, live.**
1. The fake courier: "شحنتك محتجزة، ادفع ٧٥ جنيه" → scam, with the link flagged: lookalike domain and a `.top` ending.
2. The fake job in Arabizi: "el shoghl mn el beit, 500 geneh yomiyan" → suspicious, job bait. Say the point out loud: no keyword would have caught this, the model did.
3. A real message from a friend about work tomorrow → "غالبًا عادية". Say why that matters: a detector that cries wolf is a detector nobody uses.

**1:20-2:00 — how it works, in one breath.**
Show the four layers as a simple diagram: normalise (dialect + Arabizi) → rules → trained classifier → blend and explain. Say the numbers honestly: 169 labelled messages, cross-validated F1 0.91, and that the corpus is small and the next job is growing it.

**2:00-2:30 — why it is built this way.**
It runs on the device: no server, no upload, no cost, works on a cheap phone. That is what makes it deployable to the people who need it.

**2:30-3:00 — the plan.**
A WhatsApp number you forward to, built on the same engine, plus the labelled Egyptian scam corpus as an open dataset. Show the repo URL and the live demo URL on screen.
