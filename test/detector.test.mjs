import test from 'node:test';
import assert from 'node:assert/strict';
import { inspectScamText, listPatterns } from '../src/detector.mjs';

test('flags high-risk USPS parcel fee + shortened link smishing', () => {
  const r = inspectScamText('USPS: Your package is held at warehouse due to incomplete address. Pay redelivery fee at http://bit.ly/fake123 within 24 hours.');
  assert.equal(r.risk_level, 'high');
  assert.ok(r.matches.some((m) => m.pattern_id === 'parcel_fee_smishing'));
  assert.ok(r.matches.some((m) => m.pattern_id === 'shortened_url_in_alert'));
});

test('flags grandparent new-number + gift card demand', () => {
  const r = inspectScamText("Hi Grandma, I broke my phone and this is my new number. Don't tell mom, please buy an Apple Pay card right now.");
  assert.equal(r.risk_level, 'high');
  assert.ok(r.matches.some((m) => m.pattern_id === 'grandparent_new_number'));
  assert.ok(r.matches.some((m) => m.pattern_id === 'gift_card_payment'));
});

test('flags bank fraud safe-account + secrecy coercion', () => {
  const r = inspectScamText('Bank security fraud department: move your money to a safe account now and do not tell your family or bank teller.');
  assert.equal(r.risk_level, 'high');
  assert.ok(r.matches.some((m) => m.pattern_id === 'bank_fraud_dept_move_money'));
  assert.ok(r.matches.some((m) => m.pattern_id === 'secrecy_instruction'));
});

test('benign everyday family message scores low with zero false positives', () => {
  const r = inspectScamText('Hi Mom, I landed safely and will call you around 7pm after dinner!');
  assert.equal(r.risk_level, 'low');
  assert.equal(r.score, 0);
  assert.equal(r.matches.length, 0);
});

test('exports 20 structured documented patterns', () => {
  const all = listPatterns();
  assert.equal(all.length, 20);
});
