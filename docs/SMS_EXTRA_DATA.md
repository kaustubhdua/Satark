# Extra real-SMS test data (untracked)

Data is under `ml/.datasets/sms-extra/<name>/<name>.csv` (not committed). Results and rejects: `evaluation/sms-extra-sets.json`.
Helpers: `.work/sms-extra/convert.py` (raw -> CSV), `missed.mjs` (signals and anonymised samples for missed scams), `bytype.mjs` (score bands by scam type / wording family).

Run: `node web/scripts/evaluate-sms-csv.mjs ml/.datasets/sms-extra/<name>/<name>.csv --text-col text --label-col label --scam scam`
Gaps: `node .work/sms-extra/missed.mjs <csv> --scam scam --threshold 40 --samples 15 [--where country=IND]`

| Set | Licence | Real? | Scam 40+ / 25+ / any | Genuine 40+ / 25+ / any |
|---|---|---|---|---|
| IMC25 India network (3,729) | CC BY 4.0 | user-reported | 11.5 / 60.5 / 92.4 | none in set |
| IMC25 India, placeholders filled | same | same | 42.5 / 74.4 / 94.0 | none |
| IMC25 South Asian languages (282) | same | same | 6.0 / 20.2 / 57.5 | none |
| IMC25 all (33,869) | same | same | 3.5 / 19.9 / 54.1 | none |
| Mendeley Bangla spam/ham (3,747) | CC BY 4.0 | spam looks real (promotions) | 0.1 / 0.9 / 19.4 | 0.0 / 0.05 / 1.0 |
| Turkish real inbox (322) | CC BY 4.0 | yes | 0.8 / 7.0 / 86.1 | 2.6 / 23.8 / 77.7 |
| Arabic Egypt (28,429) | CC BY 4.0 | yes | 1.4 / 9.0 / 34.3 | 0.0 / 0.0 / 0.04 |
| NCSU public gateways (68,029) | MIT | scraped | 5.0 / 6.7 / 93.1 | none |

Caveat: the IMC25 text uses `<URL>`, `<PHONE_NUMBER>`, `<DATE_TIME>` tokens, so link and phone rules cannot fire; use the "filled" CSV for a fairer number. Mendeley Bangla "spam" is mostly operator promotions, not scams.
