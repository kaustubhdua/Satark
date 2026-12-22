# SATARK model cards

SATARK currently ships seven local learned models: URL hostname, full URL, short-message, email wording, PDF
structure, static Windows executable (PE) and AI-generated image signal.
They are advisory triage signals, not calibrated probabilities, malware or authenticity verdicts, or proof of
compromise. The former `satark-image-v1` stays withdrawn; `satark-image-v2` replaces it with licence-checked data.

The browser and Python inference implementations use the same JSON artifacts and are checked for parity. Candidate
training is separate from production inference; no workflow promotes a candidate automatically.

## satark-url-host-v4 — hostname advisory

- **Task:** score the hostname only; URL path, query string and page content are not inspected by this model.
- **Why v4:** v3 learned that "has a subdomain" means phishing: only 4.3% of its legitimate training hosts had a
  subdomain, against 55.5% of phishing hosts. It flagged 5.7% of the 1,000 most popular sites at the high threshold,
  including `docs.google.com`, `play.google.com` and `support.microsoft.com`.
- **Training data:** phishing hosts from UCI PhiUSIIL (dataset ID 967, CC BY 4.0); legitimate hosts from PhiUSIIL and
  the Majestic Million (CC BY 3.0). Hosts labelled both ways (358) are dropped. Classes are balanced within each host
  label count, so host depth alone carries no signal: 61,813 hosts per class.
- **Split:** 80/10/10 by registered domain. Half of Majestic's registered domains are kept out of training entirely
  and used only to measure false alarms on popular sites.
- **Test metrics:** ROC-AUC 0.9261; high-threshold recall 0.6296 and FPR 0.0094; elevated-threshold recall 0.7203 and
  FPR 0.0487.
- **Against v3 on the same test split** (domain-disjoint for v4; v3 may have trained on some of it): ROC-AUC 0.9173 vs
  0.9261; high-threshold recall 0.6625 vs 0.6296; high-threshold FPR 0.0383 vs 0.0094.
- **False alarms on held-out popular domains, high threshold (v3 → v4):** ranks 1–1,000: 6.0% → 3.9%;
  1,001–10,000: 2.4% → 1.1%; 10,001–100,000: 5.0% → 1.1%; 100,001–1,000,000: 6.3% → 1.4%.
  Popular is not the same as safe, so these are estimates (`ml/evaluate_url_false_alarms.py`).
- **Thresholds:** elevated 1.156913; high 2.288635.
- **Limitations:** hostname text only; no path/query, page content or reputation feed. With depth no longer a cue the
  model leans more on hyphens: on the synthetic stress set it flags 47.5% of `shop.<word>-<word>.<tld>` hosts at the
  high threshold (v3: 20%). It is an uncalibrated logit score and must be combined with the deterministic URL checks,
  including the brand-impersonation check, and other evidence.

### satark-url-host-v6 (December 2026, in production; replaces v5)

- **Problem found in v4 and v5:** benign training hosts were almost all bare registered domains, while phishing hosts often have subdomains, so words such as `docs`, `help`, `login` or `auth` in a subdomain read as phishing. On 215,411 genuine subdomain hosts from the Chrome UX Report (evaluation-reserved half), the high band flagged 35.7% (v4) and 32.0% (v5).
- **Change:** benign hosts now also include the Chrome UX Report top-1M origins of November 2026 (CC BY 4.0, Google; via zakird/crux-top-lists), with every registered domain in the evaluation-reserved half removed. Phishing hosts as v5. 365,744 hosts per class after balancing (cap 400,000), 60,000 features.
- **Held-out results** (v6's registered-domain-disjoint test split: 46,973 phishing, 35,366 genuine hosts):

  | | ROC-AUC | Caught at 1% false alarms | Caught at 5% false alarms | Genuine CrUX subdomain hosts flagged high |
  |---|---|---|---|---|
  | v4 | 0.8544 | 32.4% | 54.0% | 35.7% |
  | v5 | 0.8960 | 48.2% | 63.2% | 32.0% |
  | v6 | 0.9128 | 56.0% | 67.8% | 0.81% |

  At its own high threshold v6 catches 57.3% at 1.2% false alarms on this split. High-band false alarms on reserved Majestic homepages: top 1,000 2.71% (v5 3.96%), ranks 1,001–1,000,000 0.71–1.14% (v5 0.65–1.08%).
- **Promoted** through the gate with no override on 2026-12-14.

**Product rule added with v6: two link models agreeing.** When the whole-link model and the hostname model both put a link in the high band, both signs count as serious, which takes a bare link to a score of 40+. Held out from both models' training (2026-12-14):

| Set | Score 40+ before | Score 40+ after |
|---|---|---|
| 15,000 live phishing links (Phishing.Database, domains in v6's test split) | 0.4% | 45.7% |
| 3,802 genuine deep and sign-in links (Common Crawl, reserved domains) | 0.0% | 0.03% |
| 40,000 genuine subdomain homepages (CrUX, reserved half) | — | 0.56% |
| 40,000 genuine popular homepages (Majestic, reserved half) | — | 0.14% |

### satark-url-host-v5 (December 2026, replaced by v6 the same day)

- **Change:** phishing hosts from PhiUSIIL plus 393,234 live phishing hostnames from Phishing.Database `phishing-domains-ACTIVE` (MIT, snapshot 2026-12-14); up to 400,000 hosts per class and 60,000 features (v4: 120,000 and 20,000). Benign data, split rule and balancing are unchanged.
- **Same held-out split for both models** (registered-domain disjoint from v5's training data; v4 may have trained on some of these hosts, which favours v4), `evaluation/url-host-v5-same-split.json`:

  | | ROC-AUC | High band recall | High band FPR | Elevated recall | Elevated FPR |
  |---|---|---|---|---|---|
  | v4 (previous) | 0.8775 | 35.6% | 1.16% | 53.5% | 5.34% |
  | v5 (production) | 0.9030 | 46.8% | 1.07% | 61.2% | 4.70% |

- **False alarms on held-out popular sites** (reserved half of Majestic Million, `evaluation/url-host-v5-popular-false-alarms.json`), high band: ranks 1,001–10,000 1.07% → 0.65%; 10,001–100,000 1.08% → 0.67%; 100,001–1,000,000 1.35% → 1.08%; top 1,000 unchanged (3.96%, and these get no learned score in the product).
- **Status:** promoted on 2026-12-14 with the owner's approval. The gate's regression check compares against v4's recorded metrics from v4's own, easier test split, so it was overridden with the same-split evidence above (recorded in `ml/models/promotions.jsonl`). v5's own test metrics (0.9030 / 46.8% / 1.07%) are lower than v4's recorded 0.9261 / 63.0% / 0.94% only because v5's test split includes live-feed hosts. The v4 section above is kept as history; v4 is archived in `ml/models/archive/` for rollback. Retrain with `python ml/train_url_model.py --phish <PhiUSIIL hosts + feed hosts> --benign <PhiUSIIL legitimate hosts> --extra-benign majestic_million.csv --balance-structure --per-class 400000 --max-features 60000`.

## satark-url-full-v3 — whole-link advisory (2026-12-15, in production; replaces v2)

- **Change:** 93,047 more genuine deep links and 31,778 sign-in/account pages from 19 further Common Crawl CDX shards (CC-MAIN-2026-43), now sampling domains from Majestic ranks up to 300,000 instead of 100,000, so less-popular genuine sites are represented. Split by registered domain with the same `reserved_for_evaluation` rule; reserved domains are only used to measure false alarms. 60,000 features (v2: 30,000). Phishing data, test split rule and model type unchanged. Retrain: `python ml/train_url_full_model.py --deeplinks <commoncrawl, commoncrawl2, commoncrawl3 train deep-link and sign-in files> --extra-phishing <Phishing.Database links, test-split domains removed> --exclude-hosts <reserved CrUX hosts> --max-features 60000`.
- **Own test split:** ROC-AUC 0.959, high band recall 70.7% at 1.24% false alarms.
- **Very-high rule cut-off for v3:** 6.7 (lowest score keeping each genuine set at or below 0.2% on the tuning half: 6.65, rounded up). v2 keeps its 7.0 for rollback.
- **Same held-out sets, each model with its own very-high rule** (tuning half / reporting half, split by registered domain):

  | Bare link reaching a clear alarm | v2 | v3 |
  |---|---|---|
  | Held-out live phishing (15,000) | 46.5% / 72.3% | 53.6% / 75.6% |
  | Genuine popular deep and sign-in links (12,569) | 0.21% / 0.15% | 0.12% / 0.27% |
  | Genuine CrUX subdomain homepages | 0.70% / 0.68% | 0.60% / 0.58% |
  | Genuine Majestic homepages | 0.22% / 0.19% | 0.32% / 0.30% |
  | 64,081 genuine links from less-popular reserved sites (never in training or tuning) | 0.42% | 0.22% |

- **Through the whole product** (all sets together): live phishing 40+ 61.7% → 66.2%; less-popular genuine links 0.71% → 0.21%; CrUX homepages 0.68% → 0.58%; popular deep links 0.22% → 0.23%; Majestic homepages 0.21% → 0.31%.
- **Promoted** through the gate with no override on 2026-12-15 (audit record in `ml/models/promotions.jsonl`); v2 archived for rollback.

## satark-url-full-v2 — whole-link advisory (December 2026, replaced by v3; replaced v1)

- **Change:** phishing URLs from PhiUSIIL plus 200,000 live phishing URLs from Phishing.Database `phishing-links-ACTIVE` (MIT, 2026-12-14), with every URL on a registered domain in the hostname model's test split removed so those stay held out; genuine deep links and sign-in pages from ten Common Crawl CDX shards (CC-MAIN-2026-43; 12,583 with a path after balancing, v1 about 3,700 in its latest re-collection). 70,123 URLs per class.
- **Same held-out sets for v1 and v2:**

  | | Genuine deep and sign-in links flagged high (12,569, reserved domains) | Elevated | Held-out live phishing links flagged high (15,000) | Elevated |
  |---|---|---|---|---|
  | v1 | 3.95% | 13.34% | 73.4% | 85.7% |
  | v2 | 2.23% | 7.57% | 80.5% | 90.5% |

  v2's own domain-disjoint test split: ROC-AUC 0.9551, high band recall 59.7% at FPR 0.63%.
- **Bare links in the product** (with hostname v6 and the two-model rule; before the very-high rule below): held-out live phishing scoring 40+ 48.2%; genuine deep links 0.05%, CrUX subdomain homepages 0.75%, Majestic homepages 0.13%.
- **Promoted** through the gate with no override on 2026-12-14. v1 below is kept as history and archived for rollback.

### Very-high whole-link rule (product change, 2026-12-15; model unchanged)

The whole-link model puts 80.5% of held-out live phishing links in its high band, but until now a bare link needed the hostname model to agree before it reached a clear alarm, because the whole-link high band alone also covers 9.5% of genuine subdomain homepages and 2.2% of genuine deep links. A second cut-off far above the high band (score 7.0 for satark-url-full-v2, `VERY_HIGH_WHOLE_LINK` in `web/src/lib/learned-models.mjs`) now counts as a strong sign on its own.

- **How the cut-off was chosen:** every held-out set was split by registered domain into a tuning half and a reporting half. The cut-off is the lowest score that kept false alarms at or below 0.2% on the tuning half of each genuine set (6.99, rounded up to 7.0). A weighted sum of both models' scores was also tried and rejected: it gained on one half and lost on the other.
- **Checked on genuine links never used in training or tuning:** 9,003 deep and sign-in links from less-popular sites (Common Crawl CC-MAIN-2026-43, Majestic ranks up to 300,000, collected 2026-12-15): the new rule adds at most 0.12 percentage points (0.48% both-high; 0.60% with the new rule, upper bound).
- **Through the whole product** (score 40+ for a bare link):

  | Set | Before | After |
  |---|---|---|
  | 15,000 held-out live phishing links | 48.2% | 61.7% |
  | 12,569 genuine deep and sign-in links (reserved popular domains) | 0.16% | 0.22% |
  | 43,083 genuine CrUX subdomain homepages (reserved half, 1 in 5) | 0.51% | 0.68% |
  | 41,749 genuine Majestic homepages (reserved half, 1 in 12) | 0.21% | 0.21% |
  | 8,163 genuine CEAS emails | 2.58% | 2.73% |
  | 12,030 genuine Enron emails | 0.09% | 0.09% |
  | Real SMS (Mishra & Soni 4,844 genuine; Bangladesh 213 genuine) | 0% | 0% |

- The cut-off belongs to this model version only; a new whole-link model gets no very-high rule until its own cut-off is measured the same way.

## satark-url-full-v1 — whole-link advisory (replaced by v2)

- **Task:** score a whole URL (host, path and query) for phishing-style wording. It never opens the link.
- **Training data:**
  - phishing: PhiUSIIL URLs (UCI, CC BY 4.0)
  - benign: PhiUSIIL legitimate homepages, Majestic Million hosts (CC BY 3.0), and real deep links and sign-in/account pages from popular domains, sampled from the Common Crawl URL index (`ml/collect_benign_urls.py`)
- **Split:** registered-domain disjoint 80/10/10, with half of all Majestic registered domains reserved for evaluation only. Classes are balanced within each (host label count, has path) stratum, so neither host depth nor the mere presence of a path predicts the label. Trailing slashes are ignored.
- **Test metrics** (domain-disjoint test split): ROC-AUC 0.8996; high band recall 0.3239, false-positive rate 0.0123.
- **Product rule:** the 1,037 most popular registered domains (Majestic top 1,000 plus brands' own domains from `link-identity.mjs`; user-content hosts such as github.io, blogspot and amazonaws excluded) get no learned link score. The impersonation check covers lookalikes of them. `url-host-v4` is kept for inputs that carry only a host.
- **False alarms on held-out real data** (`python ml/evaluate_url_full.py`, `evaluation/url-full-shipped.json`):

  | Held-out set | url-host-v4, high band | Shipped, high band |
  |---|---|---|
  | 12,689 real deep links | 15.6% | 2.3% |
  | 2,072 real sign-in/account pages | 17.6% | 1.6% |
  | 20,000 popular homepages | 1.1% | 0.6% |

  Of 100 URLs for 20 well-known sites, one (`zomato.com/login`) reaches the elevated band and none the high band.
- **Re-check on fresh real data (2026-12-14), worse than the table above:** a new Common Crawl sample (CC-MAIN-2026-43, shards 40, 120, 200 and 280; held-out domains only) puts 6.8% of 2,745 genuine deep links and 4.3% of 1,057 genuine sign-in/account pages in the high band. The figures above came from the model's own collection run and were optimistic; read about 4–7% as the current estimate. On 20,000 live phishing links from Phishing.Database (`phishing-links-ACTIVE`, 2026-12-14), 56.6% reach the high band and 18.2% the elevated band. In the product a high-band link alone is a medium sign, so a bare phishing link rarely reaches a score of 40; raising its weight waits for a model with fewer false alarms.
- **Candidate v2 (not shipped):** adding 200,000 live-feed phishing URLs gave ROC-AUC 0.9549 on its domain-disjoint test split, but 6.3% high-band false alarms on the fresh genuine links above, no better than v1. Too few genuine deep links (3,733 with a path after balancing) limit it; a larger Common Crawl collection is the next step.
- **Problems found and fixed during development:**
  - A trailing slash alone first scored as phishing, because training homepages had none.
  - "/login" on genuine sites first scored high, because real sign-in pages were missing from the benign data.
- **Limitations:** lexical signal only; it does not visit the page or check reputation, and a phishing page on a popular site is not scored by the model. It is a review signal, not a verdict.

## satark-message-v3 — withdrawn before release; message v4 not shipped

- **What happened:** v3 was trained partly on the dev half of an LLM-written Indian SMS set, and promoted with an
  owner-granted override. That breaks this project's rule that synthetic text is never used for training
  (`tests/test_synthetic_stress.py`). It was withdrawn before it reached `main`: its registry entry was removed,
  v2 was restored, and a withdrawal record was added to `ml/models/promotions.jsonl`. The trainer
  (`ml/train_message_v3.py`) no longer has a synthetic option.
- **What it showed:** on real messages neither model trained on (the Mishra & Soni half and the Bangladesh 2025
  set), v3 had ROC-AUC 0.963 against v2's 0.907, and flagged 0.9% of genuine messages at its high band against
  v2's 9.5%. Most of the gain came from the LLM-written training text. That points to the real gap: labelled,
  openly licensed Indian SMS.
- **Message v4 (real data only, not shipped):** UCI plus half of Mishra & Soni. On the same real messages it had
  ROC-AUC 0.926 against v2's 0.907, and caught 55.1% against 51.7% at 1% false alarms. But its high band flagged
  11.0% of genuine messages (Bangladesh: 22.5%), and through the whole product it raised Indian genuine messages
  with any warning from 48% to 65%. It was not promoted. Report: `evaluation/message-v4-same-test.json`.

## satark-message-v2 — short-message advisory (superseded by v3, archived)

- **Task:** score short English SMS-like text.
- **Training data:** UCI SMS Spam Collection, dataset ID 228, CC BY 4.0. The committed derivative redacts phone-like
  strings, email addresses and active URLs. No third-party Kaggle/Hugging Face phishing-email mirror is used.
- **Training size:** 5,145 deduplicated examples; 515 held-out test examples (78 spam).
- **Split:** seeded random 80/10/10 after exact-duplicate removal. It is not source-disjoint.
- **Test metrics:** ROC-AUC 0.9776; high-threshold recall 0.9359; high-threshold FPR 0.0046; elevated-threshold
  recall 0.9487 and FPR 0.0481.
- **Thresholds:** elevated -3.116363; high -0.692535.
- **Limitations:** historical English SMS benchmark, not modern smishing coverage; no calibration claim and no
  source-disjoint split. Treat as a triage signal, not a probability or verdict.

## satark-email-v2 — email wording advisory (superseded by v3, archived)

- **Task:** score the first 3,000 characters of English email body text.
- **Training data:** Apache SpamAssassin (Apache-2.0), Dizzzy0x00/LLMGen-Phishing-Email-Dataset (Apache-2.0) and
  darkknight25/phishing_benign_email_dataset (MIT).
- **Training size:** 6,160 deduplicated records.
- **Split:** five-fold stratified group evaluation with disjoint sender-domain/source groups.
- **Test metrics:** 1,256 held-out records; ROC-AUC 0.9715; high-threshold recall 0.8275; high-threshold FPR 0.0206.
- **Thresholds:** elevated -0.136931; high 2.611675.
- **External test (mail it never trained on):** "Phishing Email Curated Datasets" (Champa, Rabbi & Zibran; Zenodo
  10.5281/zenodo.8339691, CC BY 4.0). The SpamAssassin part is left out because v2 trained on it. Results come from
  `python ml/evaluate_email_external.py` and are in `evaluation/email-external-zenodo.json`:

  | Source | Emails | Elevated or high | High |
  |---|---|---|---|
  | Nazario phishing | 1,359 | 69.8% | 30.4% |
  | Nigerian advance-fee fraud | 3,278 | 85.7% | 54.1% |
  | Enron legitimate (false alarms) | 12,048 | 10.7% | 1.6% |
  | CEAS 2008 legitimate (false alarms) | 16,655 | 8.4% | 2.2% |

  ROC-AUC, phishing against legitimate mail: 0.938. False alarms match the internal test, but recall on unseen
  phishing is far below the internal 0.83. Treat a low email score as no signal, not as safe.
- **Retraining attempt (not promoted):** two candidates added CEAS 2008 and Nigerian fraud mail and were compared
  with v2 on Nazario and Enron, which none of them trained on (`evaluation/email-candidates-zenodo.json`). Both did
  worse: ROC-AUC 0.809 and 0.793 against v2's 0.884, with lower phishing recall at the high band. v2 stays live.
- **Limitations:** English wording signal only; does not validate sender identity, MIME structure, SPF, DKIM or DMARC.
  It is not a probability or verdict. Pair it with header and URL inspection.

## satark-email-v3 — email wording (live; replaces v2, which is archived)

- **Promotion:** passed `ml/promote.py`; because ROC-AUC is above 0.995 the gate required a written leakage review,
  recorded in `ml/models/promotions.jsonl` (the checks are the ones listed below). Metrics in the registry are on
  the external held-out test, not on a random split.
- **In the product:** its high band counts as a serious sign (25 points) on its own; a clear alarm (40+) still needs
  a second, different warning. On the held-out mail through `analyzeLocally`: Nigerian fraud 40+ 29.3%, 25+ 99.5%;
  Nazario 2019-2022 40+ 9.7%, 25+ 98.0% (the curated set had most links stripped, so link warnings rarely add);
  Enron genuine 40+ 0.07%, 25+ 1.45%; CEAS genuine 40+ 2.6%, 25+ 9.5%.

- **Trainer:** `python ml/extract_enron_users.py` then `python ml/train_email_v3.py`.
- **Training data:** from the Zenodo "Phishing Email Curated Datasets" (CC BY 4.0): SpamAssassin, TREC 2006, TREC
  2007, Ling, the lower sender-domain half of CEAS 2008, Nazario phishing from 2015-2018 and Nigerian fraud mail
  from before 2006. Also the LLMGen GPT file (Apache-2.0), darkknight25 (MIT), and 53,593 business emails from 144
  CMU Enron mailboxes (FERC release, SnowZeng/enron_mail mirror, Apache-2.0). The six Enron-Spam mailboxes are
  excluded. Spam is not used as phishing. 63,494 genuine and 4,558 phishing emails in the fit set.
- **Test (never used for training or thresholds):**
  - all of Enron-Spam (other people's mailboxes)
  - Nazario phishing from 2019-2022 (later years than training)
  - Nigerian fraud from 2006 onward
  - the upper sender-domain half of CEAS 2008

  TREC 2005 is excluded because its genuine mail is Enron mail. Training mail that copies a test email, or opens
  with the same 60 words, is dropped. Alarm levels are set on TREC 2006 genuine mail, which is kept out of
  training.
- **Corpus quirks removed:**
  - Tokens that describe how a collection was gathered are dropped from the model: the collector's address,
    years, encoding residue, mailing-list footers, the words "enron", "houston" and the 713 area code, and the
    link marker (several corpora had their links stripped).
  - MIME-encoded subject lines are decoded and email addresses removed before training.
- **Same test, live v2 against v3** (`evaluation/email-v3-same-test.json`):

  | | v2 (live) | v3 |
  |---|---|---|
  | ROC-AUC, phishing against genuine | 0.923 | 0.997 |
  | Phishing caught at 1% genuine false alarms | 31.5% | 98.2% |
  | Nazario 2019-2022, high band | 23.4% | 98.0% |
  | Nigerian fraud 2006+, high band | 49.5% | 99.3% |
  | Enron genuine, elevated or high / high | 10.6% / 1.6% | 7.1% / 1.2% |
  | CEAS genuine, elevated or high / high | 8.5% / 2.1% | 7.3% / 2.3% |

- **Copy check** (`ml/email_novelty_check.py`, `evaluation/email-v3-novelty.json`): test phishing with no similar
  training email (word-set similarity below 0.3) is still caught at the high band 97.3% (Nazario, 368 emails) and
  98.0% (Nigerian, 509 emails). v2 catches 21.7% and 38.3% of the same emails.
- **Limitations:**
  - The genuine mail is 2001-2008 business and mailing-list mail. Modern bank, delivery and shopping
    notifications are not in the test, and those are the likeliest false alarms.
  - The phishing test comes from one collector (Nazario) and one fraud family, so a modern targeted lure may
    score lower.
  - English only.

## Very-high email rule (product change, 2026-12-15; email model unchanged)

satark-email-v3 catches 98% of phishing at 1% genuine false alarms, but its high band alone adds 25 points, so most phishing emails stopped at "be careful" (25+) and only 13% (Nazario) and 30% (Nigerian) reached a clear alarm (40+). An email-model score far above the high band (0.75 for satark-email-v3, `VERY_HIGH_EMAIL` in `web/src/lib/learned-models.mjs`) now adds a second serious sign. Links are removed before scoring, exactly as the product does.

- **Cut-off:** held-out email split by a hash of the text into a tuning half and a reporting half; 0.734 was the lowest score that kept each genuine set at or below 0.2% on the tuning half; rounded up to 0.75.
- **Reporting half, through the whole product (score 40+):**

  | Set | Before | After |
  |---|---|---|
  | Nazario phishing 2019-2022 | 13.5% | 80.4% |
  | Nigerian fraud 2006+ | 30.4% | 97.5% |
  | CEAS genuine | 2.79% | 2.95% |
  | Enron genuine | 0.08% | 0.12% |

- **Independent genuine mail never used for training, testing or tuning:** 25,162 TREC 2005 genuine emails, 0.86% before and 0.88% after.
- Real SMS sets are unaffected (messages under 300 characters use the SMS model): Mishra & Soni and Bangladesh genuine stay at 0%.

## Indian SMS rules round 6, from real user-reported texts (2026-12-16)

- **Data (evaluation and rule writing only, never training):** the India-network subset of the IMC25 smishing dataset (github.com/reportsmishing/Smishing-Dataset-IMC25, also Mendeley znsk27yk3h; CC BY 4.0): 3,729 real scam texts reported by users, anonymised by replacing links, phone numbers and dates with tokens such as `<URL>`. It has no genuine messages. Because the tokens do not look like real messages, results are shown for the original rows and for rows with the tokens replaced by a short link and a ten-digit number.
- **Fair split:** rows were split in two halves by a hash of the text. Wording was read from half 0 only; both halves are reported, and half 1 was never looked at while writing rules (`web/scripts/evaluate-sms-halves.mjs`).
- **What was added:** a high-severity sign when a message threatens to block an account, net banking, card or SIM **and** asks you to update PAN, Aadhaar or KYC **and** carries a link or urgency; it stays quiet for branch advice, "never share", and success notices. A second sign for "electricity will be disconnected because your bill was not updated, call this officer/number", tolerant of the typos scammers use, and a third for "your card's reward points will expire, click to redeem them in cash". The first two families are 57% of the set. Without a link or urgency the PAN sign is medium instead of high. The rules read each message a second time with look-alike characters and separators folded away ("Y0N0", "A-C", "P.A.N", "dis-conected"), a trick scammers use to dodge keyword filters. Most of what is still missed in this set is truncated or heavily redacted in the dataset itself ("Please <NAMED_ENTITY> now visit the link"), so further rules from it would mostly overfit.
- **Scam texts reaching a clear alarm (score 40+), before to after:**

  | Rows | Half 0 | Half 1 (not used for writing) |
  |---|---|---|
  | Placeholders filled in | 41.6% to 68.6% | 43.4% to 72.1% |
  | Original rows with tokens | 11.4% to 54.4% | 11.5% to 58.3% |

  At 25+ (be careful) the held-out half went from 74.1% to 84.6% on filled rows; any warning stayed at about 95%.
- **False alarms, unchanged:** real genuine texts at a clear alarm and at 25+: Mishra and Soni 4,844 (0% / 0.27%), Bangladesh 213 (0% / 0.47%), Bangla ham 1,938 (0% / 0.05%), Arabic 25,105 (0% / 0.00%), Turkish real inbox 193 (2.59% / 23.83%, same as before). The AI-written Indian stress set is unchanged.
- **Limits:** the genuine sets contain few real Indian bank KYC or PAN reminders, so the false-alarm rate on genuine Indian bank texts that mention PAN or KYC with a link is **not measured**; a real bank wording could match. Loan offers (7% reach a clear alarm), Hindi- and Urdu-script scams (94% missed), Roman-Urdu government-aid and lottery wording, and government-impersonation texts from other countries remain mostly missed. Turkish genuine bank texts already raise a warning 78% of the time. Details and the other accepted sets are in `docs/SMS_EXTRA_DATA.md`.

## Indian SMS rules round 4

New rules, each from the dev half of the synthetic Indian set only:
- **OTP to stop a payment (high):** asks you to enter or use an OTP to cancel or stop a payment, or to enter an
  OTP "or else". An OTP approves a payment and never cancels one.
- **Regional power-cut threats (medium):** Marathi, Telugu and Hindi wording such as "supply band keli jail" and
  "connection todnyat". Planned-maintenance notices are excluded.
- **Prize claim moved to WhatsApp or Telegram (medium).**
- **Fee demands written in Hindi** ("₹1,199 का फ़ी भर दो").

No new false alarms at 40+ on 9,884 real genuine texts (UCI, Mishra & Soni, Bangladesh). Combined results with
round 5 are below.

## Indian SMS rules round 5, and model-plus-rule agreement

- **OTP typed on a link (high):** a message with a link that asks you to enter or confirm an OTP.
- **Broader OTP-to-stop-a-payment wording:** "type", "darj karein", "re-enter", "locked unless you verify your
  OTP", and the order "cancel karne ke liye OTP ... type karein".
- **Agreement (low):** added when a validated wording model is at its high band and a separate medium or high rule
  also fired. Generic urgency and "do not share your OTP" advice do not count as that rule. Only email v3 is
  validated for this. The live SMS model (v2) is not, so it does not apply to SMS.
- **Completed-action wording:** "safaltapoorvak", "poorn zale" and "ho gaya hai" no longer count as an account
  threat.

Whole product with the live models, score 40+:

| Messages | Before rounds 4-5 | After rounds 4-5 |
|---|---|---|
| Indian synthetic holdout, scams | 45.1% | 46.7% |
| Indian synthetic holdout, genuine | 1.0% | 1.0% |
| UCI, Mishra & Soni, Bangladesh genuine (real, 9,884 texts) | 0% | 0% |
| Bangladesh scams (real) | 4.5% | 4.8% |
| Enron genuine email | 0.07% | 0.09% |
| CEAS genuine email | 2.56% | 2.58% |
| Nazario 2019-2022 phishing email (links stripped in this corpus) | 9.7% | 11.7% |

## Scoring change: each kind of warning counts once

On the CEAS genuine test mail the whole product (`analyzeLocally`) raised a clear alarm (score 40+) on 14.8% of
emails. Almost all of these were mailing-list posts with several plain `http://` links, and each link added
"Link is not encrypted" again. The score now counts each kind of warning once, at its strongest. Results after
the change:

| Test | Before | After |
|---|---|---|
| CEAS genuine, score 40+ | 14.8% | 2.6% |
| Enron genuine, score 40+ | 0.14% | 0.07% |
| Indian SMS holdout scams, score 40+ | 45.9% | 45.1% |
| Indian SMS holdout genuine, score 40+ | 1.6% | 1.0% |

Bare-link results do not change.

## satark-pdf-v2 — PDF structural advisory

- **Task:** score 21 static PDF structural/action features extracted without executing JavaScript or unpacking embedded
  payloads.
- **Training data:** CIC-Evasive-PDFMal2022 feature-only dataset. CIC permits redistribution with dataset and paper
  citation; attribution is recorded in `NOTICE.md`.
- **Training size:** 10,025 labelled raw rows; 2,602 duplicate feature rows and four conflicting-label vectors
  removed, leaving 7,419 unique vectors.
- **Split:** deduplicated stratified 70/15/15 (train=5,193, validation=1,113, test=1,113).
- **Test metrics:** ROC-AUC 0.9965; PR-AUC 0.9960; Brier 0.0222; high-threshold recall 0.8874; high-threshold FPR
  0.0033.
- **Thresholds:** elevated -0.009901; high 2.025290.
- **Second dataset:** not yet tested on independently collected PDFs. EMBER2024's PDF split (Apache-2.0) was
  checked and cannot be used: its records hold byte histograms and generic string counts, not the object and action
  markers (`/JS`, `/OpenAction`, `/AA`, `/Launch`, `/ObjStm`, `/AcroForm`, `/XFA`, page and xref structure) this
  model reads. Fetching live malicious PDFs to extract features is out of scope for this repository.
- **Limitations:** static structural cues only; does not detonate files, execute JavaScript or inspect embedded payloads.
  It does not replace sandboxed analysis.

## satark-pe-static-v1 — static Windows executable advisory

- **Task:** score a Windows PE file (EXE/DLL/SYS) from 798 static features computed in the browser from its bytes:
  file size, entropy and first four bytes; byte histogram; EMBER windowed byte/entropy histogram (2048-byte windows,
  1024-byte step); printable-string statistics and 77 string-pattern counts; COFF/optional/DOS header fields
  (without the link timestamp); data-directory sizes and addresses. Imports, sections, Rich header, signatures and
  behaviour are not used. Files whose PE headers are incomplete get no score.
- **Feature parity:** definitions follow the EMBER2024 reference extractor (`thrember`, Apache-2.0), vendored as a
  test oracle in `ml/ember_reference.py`. `ml/pe_features.py` and `web/src/lib/pe-features.mjs` matched it on all
  798 values (relative 1e-6; integer groups exactly) for 175 System32/SysWOW64 files during development, and
  `tests/test_pe_feature_parity.py` re-checks 12 system files (Windows only) plus synthetic fixtures (everywhere).
- **Training data:** EMBER2024 Win32 + Win64 *test* archives (feature records only, Apache-2.0; Hugging Face
  `joyce8/EMBER2024` revision `8cc201a3…`, pinned SHA-256). 479,839 labelled PE records after filtering
  (239,859 benign / 239,980 malicious), SHA-256 deduplicated. Provenance:
  `ml/datasets/provenance/ember2024-pe-static.json`.
- **Split:** temporal by collection week. Train 2024-09-22..2024-11-03 (279,870), validation 2024-11-10..2024-11-17
  (79,993; thresholds chosen here), test 2024-11-24..2024-12-08 (119,976).
- **Models compared (test weeks):** L2 logistic regression on log-scaled features ROC-AUC 0.9818, high-band recall
  0.7984 at FPR 0.0143. LightGBM (400 trees, 48 leaves) ROC-AUC 0.9969, PR-AUC 0.9972; shipped.
- **Shipped model, test weeks:** high band (validation FPR 1%): recall 0.9625, FPR 0.0140, precision 0.9856;
  elevated band (validation FPR 5%): recall 0.9889, FPR 0.0662. FPR drifted above the 1% validation target on later
  weeks. Test classes are balanced, so precision is not what a real-world mix would see.
- **Local benign check:** 6,618 unique scoreable PE files (up to 16 MiB) from this machine's System32 and SysWOW64:
  4 high (0.06%), 27 elevated or high (0.41%). 124 of them also appear in the EMBER2024 training weeks.
- **Thresholds:** elevated -1.442636; high 0.496809 (raw logit). Report:
  `evaluation/pe_model/ember2024-pe-static-report.json`.
- **Limitations:** static statistics only; packed or signed installers, game engines and unusual compilers can look
  suspicious, and new malware can look ordinary. Trained on late-2024 data and will drift. A low band never means
  the file is safe; the UI labels it a static signal, not a verdict. Runs fully in the browser; nothing is uploaded.

## satark-image-v4 candidate — not shipped (2026-12-15)

- **Tried:** 3,360 more AI images from Rapidata/text-to-image-human-feedback-benchmark (CC BY 4.0, revision 1fbf36fb), adding about 12 generator families, plus 2,004 more CC-BY Flickr photos; benchmark images weighted 0.5, real photos 2x, three seeds averaged. 46 extra pixel features were also tested with leave-family-out validation and did not help, so the feature set is unchanged. Script: `ml/train_image_v4.py`; results: `evaluation/image-v4-same-test.json`, `evaluation/image-v4-ablations.json`.
- **Same held-out sets as v3** (Imagen, Seedream, Hunyuan never trained on):

  | Set | v3 caught at 1% real false alarms | v4 |
  |---|---|---|
  | Unseen families | 31.1% | 33.3% (within noise) |
  | Unseen families, rescaled + JPEG | 22.0% | 9.8% |
  | Newer unseen versions (Imagen 4, Seedream 4.5-5.5, HunyuanImage 3) | 49.7% | 68.5% (partly a same-source effect) |
  | External set | 38.5% | 25.3% |
  | Real photos in the high band | 1.33% | 1.46% |

- **Why not shipped:** worse on recompressed and external images and slightly more real-photo false alarms; the weighting was chosen after seeing held-out results, so v4's numbers are biased upward. Next step: make the new data robust to recompression before trying again.

## satark-image-v3 — AI-generated image signal (live; replaces v2, which is archived)

- **Promotion:** passed `ml/promote.py` with the `--allow-regression` override, granted by the owner and recorded
  in `ml/models/promotions.jsonl` with the reason below.

- **Trainer:** `python ml/datasets/fetch_rapidata_generators.py`, then `python ml/train_image_v3.py`. It uses the
  same 67 pixel features and tree format as v2: 300 trees of depth 4, 221 KB.
- **New data:** 5,116 AI images from Rapidata's per-model preference sets (CDLA-Permissive-2.0), each labelled
  with the model that made it. They cover 15 generator families, including GPT-4o and DALL-E, Midjourney, Flux,
  Ideogram, Recraft, HiDream, Lumina, Janus, Reve, Aurora, Runway, Imagen, Seedream and HunyuanImage. Real
  photos are 4,378 CommonCatalog CC-BY Flickr photos (v2 used 2,800). Each generator family has equal weight in
  training.
- **Test:**
  - AI images come from three generator families the model never saw: Imagen, Seedream and HunyuanImage.
  - Real photos come from Flickr users kept out of training.
  - The Rapidata sets share one prompt pool. Each prompt is assigned to the test side or the training side, so
    no prompt appears on both.
  - The older external set (PD12M against Rapidata mixed) is reported as for v2.
- **Same images, both models** (`evaluation/image-v3-same-test.json`):

  | | v2 (live) | v3 |
  |---|---|---|
  | Unseen generators: ROC-AUC | 0.833 | 0.930 |
  | Unseen generators caught at 1% real false alarms | 17.0% | 31.1% |
  | Unseen generators, high band | 6.0% | 43.1% (HunyuanImage 48%, Imagen 41%, Seedream 46%) |
  | Real photos (unseen users), high band | 0.27% | 1.33% |
  | Unseen generators after rescale + JPEG: ROC-AUC | 0.746 | 0.885 |
  | External: ROC-AUC | 0.906 | 0.907 |
  | External: AI caught at 1% real false alarms | 29.0% | 38.5% |
  | External: real high band | 0.50% | 0.67% |

- **Why the gate blocks it:** the gate compares v3 on unseen generator families (ROC-AUC 0.930) with v2 on its
  own FLUX.1-dev test (0.9845). v3 now trains on FLUX, so it cannot be tested on it. On the same images v3 is
  better on every row except real-photo false alarms at the high band, which rise to 1.3%.
- **Limitations:** this is still a weak signal. More than half of images from an unseen generator do not reach
  the high band, and resized or screenshotted real photos are flagged more often. It is not a verdict.

## satark-image-v2 — AI-generated image signal (superseded by v3, archived)

- **Task:** score whether an image looks AI-generated from 67 pixel statistics of a native-resolution
  centre crop (at most 512 x 512, origin on the 8-pixel grid, no resampling): co-occurrences of truncated first- and
  second-order pixel differences at full and half scale, residual moments, 2/4/8-pixel residual periodicity, chroma
  residuals, red/green/blue residual sign agreement, saturation and clipping. Images under 64 pixels on a side get no
  score. It does not detect edits, face swaps or splicing, and it is not a deepfake or authenticity verdict.
- **Runs in the browser:** `web/src/lib/image-provenance.mjs` (features) and `learned-models.mjs` (scoring); no network
  call at inference. Features are integer counts and sums followed by fixed divisions, so `ml/image_features.py` and
  the browser produce bit-identical features and scores for the same pixels (`tests/test_model_cross_platform.py`
  on raw pixel arrays, plus `web/tests/fixtures/model-parity.json`). Browser decoding (JPEG IDCT, EXIF rotation) can
  still differ slightly from Pillow on real files.
- **Model:** gradient-boosted trees, 150 trees of depth 3, learning rate 0.1 (`ml/train_image_model.py`).
  A logistic-regression baseline on the same features scored held-out ROC-AUC 0.9811 and external
  0.8270; the trees were kept for the better external result.
- **Data (all licence-checked; see NOTICE.md and `ml/datasets/provenance/image-v2-sources-2026-12-13.json`):**
  real = CommonCatalog CC-BY Flickr photos (YFCC100M, per-image CC BY; 2,800 photos from 1,274 users); AI-generated =
  Open Image Preferences v1 Stable Diffusion 3.5 Large (Apache-2.0; 1,500) and DiffusionDB Stable Diffusion 1.x
  (CC0-1.0; 450). Held-out generator = Open Image Preferences FLUX.1-dev (Apache-2.0; 1,000; prompts disjoint from
  the SD 3.5 sample). External = PD12M public-domain/CC0 images (600, photographs and scans of artworks) vs Rapidata
  text-2-image images (Apache-2.0; 400, mixed commercial generators). AI-generated images are labelled as such and
  never presented as real.
- **Rejected sources:** Zitacron/real-vs-ai-corpus (its "real" side is the LAION-2B URL stream, whose images carry no
  CC BY grant, and it mislabels CC BY-NC-SA ScienceQA as CC BY), TheKernel01/AIGC-Detection-Benchmark (Apache-2.0 tag
  over ImageNet/LSUN/GenImage-derived images with non-commercial or unstated terms; not used even for evaluation),
  OwensLab/CommunityForensics (research-only), ComplexDataLab/OpenFake (CC BY-NC 4.0), elsaEU/ELSA_D3 (no licence),
  ProGamerGov DALL-E 3 1M (curator MIT over images collected from other people's posts), LuckyCow web images (web
  images under a CC0 card), Hemg/AI-vs-Real-images (no licence; the withdrawn v1 source).
- **Splits:** train 1794 real / 1614 AI images (each also added as a 50-100% rescaled,
  JPEG q60-95 copy); validation 507 / 336 (thresholds: elevated = 95th, high = 99th
  percentile of validation real scores); held-out test 496 real (unseen Flickr users) / 1000 FLUX.1-dev;
  external 600 PD12M / 400 Rapidata. The trainer fails if any Flickr user, prompt,
  DiffusionDB part or image hash crosses splits.
- **Validation:** ROC-AUC 0.9643; high recall 0.5714 at FPR 0.0118.
- **Held-out test (unseen generator):** ROC-AUC 0.9845, PR-AUC 0.9922. High band: recall
  0.6140, FPR 0.0040 (2 of 496 real photos).
  Elevated band: recall 0.9000, FPR 0.0282.
  The test set is two-thirds AI images, so its precision (0.9968) is not what a real-world mix would see.
- **External (different organisations and generators):** ROC-AUC 0.9055, PR-AUC 0.8696. High band: recall
  0.1925, FPR 0.0050. Elevated band: recall
  0.6150, FPR 0.0600. Most images from unseen
  commercial generators score only elevated or low.
- **After rescale + JPEG recompression:** held-out ROC-AUC 0.9303 (real photos: high 0.0202,
  elevated or high 0.1431); external ROC-AUC 0.8492. Resized or
  recompressed real photos are flagged elevated far more often (about 1 in 7).
- **Leave one generator out** (retrained without it, scored against held-out real photos): without SD 3.5 Large
  ROC-AUC 0.8748, recall 0.1033 at the 1% validation threshold; without DiffusionDB
  ROC-AUC 0.6929, recall 0.0200. Generalisation to a truly new generator family is weak.
- **Thresholds:** elevated 0.301775; high 1.927345 (raw logit). Report:
  `evaluation/image_model_report.json`.
- **Video:** the media page scores a centre crop of each of the six sampled frames and shows the highest and median
  frame score. The model was not trained or evaluated on video frames; video compression lowers reliability.
- **Limitations:** a few generators, about 2,800 real photos from 2014 Flickr, low-level statistics only. Screenshots,
  heavy edits, filters, upscaling and recompression move scores; a low band never means an image is genuine and a
  high band is not proof. The UI shows it as a signal, not a verdict.

## Withdrawn model history

- `satark-url-host-v1` used a benign list with no documented licence.
- `satark-url-host-v2` used a Tranco composite with mixed provider terms, including CC BY-NC 4.0 and CC BY-SA 4.0
  inputs, and no recorded list ID. It was replaced by the UCI-only hostname model.
- `satark-message-v1` combined UCI SMS with a short-email mirror whose exact upstream rights were not established.
  It was replaced by the UCI-only SMS model.

## Promotion and release policy

1. Dataset source, exact version/snapshot, licence, label semantics, acquisition method and checksum must be recorded.
2. Duplicate and near-duplicate grouping must happen before train/validation/test splitting; use source, campaign,
   sender-domain or registered-domain groups where those identifiers exist.
3. Candidate evaluation must include a held-out test set untouched by threshold selection, plus an independent
   external benchmark where available.
4. Report ROC-AUC/PR-AUC, precision, recall, false-positive rate and calibration limitations at each operating
   threshold. Never describe a logit score as a probability.
5. Python and browser outputs must agree on the same seeded corpus and invalid-input cases.
6. Promotion is a reviewed code change with a matching registry entry, model card, licence notice and exact-SHA CI
   evidence. Candidate workflows only upload artifacts; they do not update production weights.


## Synthetic stress sets (not accuracy evidence)

`evaluation/synthetic/` holds maintainer-written, deterministic URL-host and SMS-style strings (see `generate.py`; results in `results.json`, reproduced by `python -m evaluation.synthetic.run`). They are templates, not real traffic, are never used for training, thresholds or any metric above, and must not be quoted as field accuracy. They are useful for naming behaviour. Current observations on the shipped models:

- `satark-message-v2` flagged every synthetic parcel-fee, KYC and prize scam text at the elevated band or above (high band for 30%-100% of the categories) and flagged none of the ordinary chat texts.
- `satark-url-host-v4` flags all synthetic typosquat and hyphen-stuffing hosts and 75% of subdomain-chain hosts at the high band. On benign-style hosts it flags 27.5% of `docs.<word>.<tld>` (v3: 52.5%), 47.5% of `shop.<word>-<word>.<tld>` (v3: 20%) and 2.5% of `www.<word>.<tld>` (v3: 0%) at the high band. Balancing host depth removed the subdomain shortcut but shifted weight onto hyphens. On real popular domains held out of training, false alarms fell in every rank band (see the v4 card). Treat a URL-model flag as weak evidence and rely on the other URL checks as well.

### Indian scam SMS (synthetic, audited)

`Ridham115/indian-scam-sms-synthetic-audited` (Hugging Face, revision 45e92c38, CC BY 4.0) has 1,580 short messages: 797 scams and 783 genuine look-alike bank, courier, bill and job messages, in Indian English, Hindi, Hinglish and Bengali/Marathi/Tamil/Telugu-English mixes. A language model wrote every message; the authors then audited the labels. No real licensed Indian SMS dataset was found, so this set is used only to measure the full in-browser analysis (rules plus models). It never trains or tunes anything. Reproduce with `node web/scripts/evaluate-indian-sms-stress.mjs <csv>`; results are in `evaluation/indian-sms-synthetic-stress.json`.

| | Scams with any warning | Scams scoring 40+ | Genuine with any warning | Genuine scoring 40+ |
|---|---|---|---|---|
| Before | 97.2% | 11.9% | 90.2% | 0.9% |
| After | 88.0% | 18.2% | 50.2% | 0.5% |

Two changes made the difference, and neither was fitted to this set:
- **Weaker wording model on its own:** the SMS and email wording models were trained on non-Indian messages, so alone they now count as a low sign, and their partial band shows only when a rule also fired.
- **New rules from public Indian advisories (CERT-In, RBI, cybercrime.gov.in):** task and job scams, electricity disconnection, parcel holds, Hinglish and Hindi account threats, prize wording, and requests for an OTP. Genuine "never share your OTP" advice is excluded.

**December 2026, second round (advance fee, personal numbers, task scams).** To avoid fitting the set, it was split by the first hex digit of `row_id`: 0–7 is the development half (418 scams, 400 genuine) used to read misses and tune rules; 8–f is the holdout half (379 scams, 383 genuine), read only for the final numbers below.

| Holdout half | Scams with any warning | Scams scoring 40+ | Genuine with any warning | Genuine scoring 40+ |
|---|---|---|---|---|
| Before | 90.2% | 17.7% | 49.6% | 0.8% |
| After round 2 | 91.6% | 33.8% | 48.3% | 0.8% |
| After round 3 | 92.6% | 45.9% | 48.6% | 1.6% |

New two-part rules, each from public RBI, CERT-In and cybercrime.gov.in advisories: a fee demanded before a loan, prize, refund or parcel is released (high); a ten-digit mobile number offered to fix a bank, power, parcel or KYC problem, skipped for toll-free 1800/1860 numbers and delivery agents (medium); Telegram or WhatsApp plus earnings (medium); no-document instant loans (medium); fixed daily earnings (medium); casual requests to forward a code (high). Noise from older rules was cut: an OTP given with its digits ("Delivery OTP: 834271") and "KYC updated successfully" no longer count as a request or a threat; offers saying "zero processing fee" and EMI or late-fee reminders are excluded from the fee rule. Whole set after: scams 40+ 36.0%, any 90.6%; genuine 40+ 0.5%, any 46.4%.

**Round 3 (same day).** Misses were again read only on the development half. New: install requests for `.apk` files (high); requests to send bank, card, PAN, Aadhaar or date-of-birth details (high, skipped in sentences with a negation); power-cut threats in Hinglish, Telugu and Marathi wording, excluding scheduled maintenance, and not counted twice with an account threat; fees written after the amount ("sirf Rs 1,650 fee") and deposits to start a job; "send the OTP" in Tamil, Telugu and Bengali; and one combination sign, *Pressure plus an unofficial way to act on it*, when a threat, deadline or prize appears with a personal number, fee, code request, app file, details request, Telegram/WhatsApp earnings or a suspect link. The holdout half was read a second time for this round, so it is now slightly less independent than a fresh set. Trade-off: 12 more points of scams reach 40+, and 3 more of the 383 genuine holdout messages do too (1.6%); in the development half two of these were recruiters asking for PAN, Aadhaar and bank details by SMS, a pattern also used for identity theft. Whole set after round 3: scams 40+ 47.1%, any 92.1%; genuine 40+ 1.0%, any 46.6%.

About half of the scams in this set now score 40+, so a missing warning on an Indian SMS is still not reassurance. The set is LLM-written; real messages will differ. Real accuracy needs real reports: Investigate's "Is this result wrong?" collects them with the person's consent.

### Lookalike-domain and SMS sender checks (rules, not models)

- **Lookalike domains** (`web/src/lib/lookalike-domain.mjs`): look-alike characters (Unicode confusables, rn/m, vv/w, 0/o, 1/l), one-letter typos (two for names of 8+ letters), added or dropped hyphens, brand name plus words, and the brand name on another ending. On the Majestic Million top 10,000 (December 2026) it flags 17 domains (0.17%), listed in `evaluation/lookalike-majestic-top10k.json`; most are genuine sites one letter from a brand (kodak.com, kotaku.com, pcloud.com) or a brand's own extra domains (google.org, amazon.jobs, media-amazon.com). Reproduce with `node web/scripts/evaluate-lookalike-false-alarms.mjs <majestic_million.csv> 10000`.
- **SMS sender** (`web/src/lib/sender-header.mjs`): reads TRAI headers (`AD-HDFCBK-S`) and phone numbers given in the optional Sender field. It warns when an account message comes from a mobile or foreign number, from a -P (promotional) header, or from a header that is not the named brand's. The known-ID table comes from TRAI's 2020 header list and is incomplete, so a header containing the brand's short name also counts as the brand's.
- On the Indian SMS stress set (no sender column, so only the link check applies) scams scoring 40+ moved from 18.9% to 19.1%; genuine messages were unchanged (48.0% any warning, 0.5% scoring 40+).
