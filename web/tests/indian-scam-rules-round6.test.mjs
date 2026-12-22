import test from 'node:test';
import assert from 'node:assert/strict';
import { analyzeLocally } from '../src/lib/local-analysis.mjs';

const BLOCK_PAN = 'Threatens to block your account unless you update PAN or KYC';
const POWER_CALL = 'Threatens a power cut and sends you to a number to call';
const labels = (text) => analyzeLocally(text).deterministic_signals;

test('block threat plus a PAN or KYC update demand plus a link is a clear alarm (paraphrased public wording)', () => {
  for (const text of [
    'Dear customer your SBI YONO account will be blocked today. Please update your PAN card now, click here link',
    'DEAR HDFC USER your NetBanking will be suspended. Update PAN No. immediately, visit the link',
    'Dear user your A/C has been blocked, update your KYC immediately https://bit.ly/3xYzAbC',
    'Your bank account will be closed. Verify your Aadhaar and PAN details now: <URL>',
  ]) {
    const result = analyzeLocally(text);
    assert.ok(result.deterministic_signals.includes(BLOCK_PAN), text);
    assert.ok(result.risk_score >= 40, `${result.risk_score} ${text}`);
  }
});

test('genuine-looking bank wording stays quiet: branch advice, success notices, advice not to share, no threat', () => {
  for (const text of [
    'Your KYC has been updated successfully. Thank you for banking with us.',
    'Dear customer, to avoid account restrictions please visit your nearest branch with your PAN card to complete KYC.',
    'Never share your PAN or OTP with anyone. Your account will be blocked if you do not complete KYC at the branch.',
    'Reminder: your PAN is linked to your account. No action is needed.',
    'Your PAN update request is received. Reference 48392.',
  ]) {
    assert.ok(!labels(text).includes(BLOCK_PAN), text);
  }
});

test('a power cut tied to an unpaid bill and an officer to call is flagged, typos included', () => {
  for (const text of [
    'Dear consumer your electricity will be disconnected tonight because your previous bill was not updated. Contact electricity officer 9876543210',
    'Dear Consumer Your Elctricity power will be disconect today your bill was not update please contact elctricity office 9876543210 thanks.',
  ]) {
    assert.ok(analyzeLocally(text).deterministic_signals.includes(POWER_CALL), text);
  }
});

test('an ordinary electricity bill notice is not flagged', () => {
  for (const text of [
    'Your electricity bill of Rs 1,240 for November is generated. Pay by 20 Dec at the official app.',
    'Scheduled maintenance: power supply will be off in your area on Sunday 9 am to 1 pm.',
  ]) {
    assert.ok(!labels(text).includes(POWER_CALL), text);
  }
});

test('the PAN block threat without any link or urgency is still flagged, at medium severity', () => {
  const result = analyzeLocally('Dear customer your YONO SBI account will be blocked please update your PAN card');
  const sign = result.evidence.find(item => item.label === BLOCK_PAN);
  assert.ok(sign, 'the sign should be present');
  assert.equal(sign.severity, 'medium');
});

test('expiring reward points with a link to redeem them for cash is a clear alarm; a plain points balance is not', () => {
  const scam = 'Dear Customer your SBI credit card reward points Rs.5000 will expire today. Kindly redeem points in cash by clicking here https://bit.ly/3xYzAbC';
  assert.ok(analyzeLocally(scam).deterministic_signals.includes('Reward points about to expire and a link to redeem them'));
  for (const text of [
    'Your reward points balance is 4,520. Redeem them in the app anytime.',
    'Reward points worth Rs 500 will expire on 31 Dec. Visit your nearest branch or the official app to redeem.',
  ]) assert.ok(!analyzeLocally(text).deterministic_signals.includes('Reward points about to expire and a link to redeem them'), text);
});

test('look-alike characters and separators do not hide the PAN block threat or the power-cut scam', () => {
  const pan = 'Dear User Your SBI Y0N0 A-C will be suspended please update your P.A.N CARD IMMEDIATELY click here link';
  assert.ok(analyzeLocally(pan).deterministic_signals.includes(BLOCK_PAN), pan);
  const hdfc = 'Dear H.D.F.C User your Net Banking will be Freeze today please update your PAN card now visit the link';
  assert.ok(analyzeLocally(hdfc).deterministic_signals.includes(BLOCK_PAN), hdfc);
  const power = 'Dear Customer Your Electricity Power will dlsconnect at 9:30pm as your bll was not updated. Call us immediately';
  assert.ok(analyzeLocally(power).deterministic_signals.includes(POWER_CALL), power);
});

test('a genuine unpaid-bill notice is not read as the power-cut scam', () => {
  const genuine = 'Your electricity bill of Rs 2,310 is unpaid. Supply may be disconnected after 25 Dec. For queries call helpline 1912.';
  assert.ok(!analyzeLocally(genuine).deterministic_signals.includes(POWER_CALL));
});
