# SATARK sales kit

For anyone talking to a possible user or pilot team. Everything here is something the product does today or something the
published model cards measure. Where a number appears, it is on `/accuracy` and in `docs/MODEL_CARDS.md`.
There are no prices yet; say so plainly.

## One-page pitch

**SATARK helps people look twice before they trust a message, link, image or file.**

- **The problem.** Scam texts, phishing emails, fake payment QR codes and booby-trapped attachments reach everyone. Most
  people have no way to ask "is this wrong?" except guessing or sending the item to a stranger or an online service.
- **What SATARK does.** You paste a message or link, or drop an image, PDF, Windows program or QR code, and it lists each
  warning sign in plain words and gives a score. The score has two steps: *be careful* and *clear alarm*.
- **What makes it different.**
  - The checks run in the browser. What you check is not uploaded to SATARK or to any outside AI or reputation service. The one exception is the optional "Open and inspect the page" button, which sends the link to SATARK's server so it can visit it; say so whenever you demo it.
  - It shows its reasons, not just a verdict.
  - It publishes how often it is wrong, including where it is weak (`/accuracy`).
  - For teams: shared cases, FIRSTLIGHT incident investigation, an audit trail and sealed reports.
  - The code is open (AGPL-3.0), so a team can read it or run it themselves.
- **Who it is for.** Families and community groups who forward suspicious messages; small teams and schools running
  awareness training (Academy, Scam Challenge, Classroom); small security or IT teams who want a shared case record.
- **Plans.** Free (all browser checks), Team workspace (request access), Self-hosted (AGPL source). Prices for the team
  workspace will be announced.
- **Honest limit.** SATARK is a helper, not a promise. It can miss scams and it can flag genuine items.

## Five-minute demo script

Use the live site (`https://satark-rose.vercel.app` or your own deployment). Keep the browser tab open on the home page.

| Time | Do | Say |
|---|---|---|
| 0:00 | Open the home page and point at the example result on the right. | "This is a real result for a sample KYC scam text. Each line is a reason, not just a colour." |
| 0:45 | Go to **Check** (`/investigate`). Paste: *Dear customer, your SBI account will be blocked today. Update your KYC at sbi-kyc-update.top and share the OTP.* Run the check. | "Nothing you paste leaves this browser. Read out the reasons it lists." |
| 1:45 | Open **Link inspector** (`/url`) with a lookalike address. | "The page behind the link is never opened. It reads the address itself." |
| 2:30 | Open **Image check** (`/image-review`) with any photo. | "This is a weak signal for AI-generated pictures, not a deepfake verdict. It says so on screen." |
| 3:00 | Open **Evidence assistant** (`/evidence-assistant`) and press **Try a sample case**. | "The sample case is entirely fictional. Questions are answered from the case files with links back to the source, and it refuses when the files do not say." |
| 3:45 | Open **FIRSTLIGHT** (`/firstlight`) and **Cases** (`/cases`). | "For a team: imported logs and evidence, a timeline, case notes, and reports with a fingerprint checked each time they are opened. Response actions stay off until an admin enables them." |
| 4:30 | Open **How accurate is SATARK?** (`/accuracy`), then **Plans** (`/plans`). | "Here are the real numbers, including where we are weak. If you want the team workspace, you can request access; prices will be announced." |

Tips: run through it once beforehand on the same network. If a check shows a different score than the home page example,
say so and explain the reasons shown; do not edit the input to get a better-looking result.

## FAQ

**Is what I check uploaded anywhere?**
Message, link, QR, image, document and video checks run in your browser. The text and files are not uploaded to SATARK (except a link you choose to have opened with the optional "Open and inspect the page" button)
or sent to any outside AI or reputation service. Cases you keep without signing in stay in that browser. If you sign in
to the hosted service, your account, saved cases, evidence and an audit trail are stored for your workspace; see the
privacy policy (`/privacy`).

**How accurate is it?**
It depends on the check, and the answer is on `/accuracy`. In short: it is strong on older-style phishing and
advance-fee emails, reasonable on phishing links, weak on AI-image detection, and on real scam SMS from the Bangladesh
test set only 4.8% reached a clear alarm. Treat it as a second pair of eyes.

**Will it catch every scam?**
No. A missing warning is not reassurance. Check with the real organisation through a number or app you already trust.

**Will it wrongly flag real messages?**
Sometimes. The false-alarm rates are on `/accuracy`. Nearly half of genuine look-alike Indian test messages show some
warning, so people should read the reasons.

**What is the licence?**
GNU Affero General Public License v3 (AGPL-3.0-only). You may use and change it. If you run a modified version as a
service for other people, you must offer them your source. Datasets and third-party components keep their own licences
(`NOTICE.md`). There is no warranty.

**Can we run it ourselves?**
Yes. See the repository README and `docs/PRODUCTION_DEPLOYMENT.md`. You are responsible for updates, backups and
security.

**What does it cost?**
The browser checks are free. Team workspace prices have not been announced. Do not quote a number.

**Does it work in Hindi or other Indian languages?**
There are rules for Hindi, Hinglish and some other Indian-language scam wording, but the learned wording models are
trained on English text. Real Indian-language accuracy has not been measured on real messages.

**Does it send my text to an AI company?**
No. The checks use models that run inside the browser.

## Objection handling

| They say | Answer |
|---|---|
| "My phone or email already filters spam." | Filters hide mail; SATARK explains a specific message you doubt, and covers links, images, QR codes and files too. Use both. |
| "How do I know it is right?" | You do not have to take its word. It shows each reason, and `/accuracy` shows where it fails, with the numbers behind it. |
| "AI image detection is unreliable." | Agreed, and the page says so. It is labelled a weak signal. More than half of images from an unseen generator do not reach the high band. |
| "We cannot send data to a third party." | Browser checks upload nothing. For teams, the self-hosted option keeps data on your systems. |
| "AGPL scares our lawyers." | Using it internally unmodified does not oblige you to publish anything. Obligations start when you offer a modified version as a network service. Ask your lawyer; we do not give legal advice. |
| "What is the price?" | Free for the browser checks. Team pricing will be announced; we can put you on the list to hear first. |
| "Is it a replacement for antivirus or a SOC?" | No. It is a triage helper. It does not run files, and it is not a malware scanner. |
| "Do you have a customer list or certifications?" | Not to claim here. Do not make any up; offer the pilot instead. |

## Claims we do not make

Do not say, write or imply any of these.

- That SATARK catches all scams, or any stated percentage beyond what `/accuracy` shows.
- That a low score or missing warning means a message, link, file or image is safe.
- That the image check detects deepfakes, edits or face swaps, or proves a picture is real or fake.
- That it is a malware scanner or replaces antivirus, a sandbox or a security team.
- That it protects against SIM swap, account takeover, or anything it does not inspect.
- That the Indian SMS figures come from real messages. The Indian set was written by a language model.
- That it is certified, audited by a third party, or compliant with any named standard, unless you hold the document.
- That it has paying customers, a price, a service-level agreement or 24x7 support.
- That it is faster, cheaper or better than a named competitor.
- That the hosted service never stores anything. Signed-in workspaces store accounts, cases, evidence and an audit trail.

## Pilot checklist

Before the pilot
- [ ] Agree the goal in one sentence (for example: "staff forward fewer suspicious messages to IT unchecked").
- [ ] Choose 5 to 15 people and one owner on their side.
- [ ] Decide the route: free browser checks only, team workspace (request access), or self-hosted.
- [ ] Confirm which contact address is shown on the site (`NEXT_PUBLIC_SATARK_CONTACT_EMAIL`) and who answers it.
- [ ] Share `/accuracy` and `/privacy` before the first session. Agree that SATARK is advisory.
- [ ] For team workspace or self-hosted: confirm the deployment is ready (`docs/LAUNCH_CHECKLIST.md`) and accounts exist.

During the pilot
- [ ] Run the five-minute demo with the whole group.
- [ ] Ask people to use the check on real items they doubt, and to use "Is this result wrong?" when a result looks wrong.
- [ ] Keep a simple list: item type, what SATARK said, what the person decided, whether it was right.
- [ ] Check in weekly. Note every false alarm and every miss.

After the pilot
- [ ] Review the list together. Compare it with the rates on `/accuracy`.
- [ ] Record what to change: scope, wording, extra checks, training for the group.
- [ ] Decide continue, change or stop. Do not promise a price before one is announced.
