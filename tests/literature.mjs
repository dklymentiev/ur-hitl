// Attacks from the related literature that land inside hitl's own surface, on the recipient's page.
// The mapping of every attack from ASU (2610.21063), Approval Laundering (2609.38983) and Loopjacking
// (2609.21081) onto hitl is in the appendix of the UR-HITL paper; most rows are covered by tests/hostile.py, tests/relay.py
// and tests/relay.mjs. This file adds the two that nothing tested yet:
//
//   1. Representation mismatch inside a caller's full-page design (Loopjacking's representation variant,
//      ASU AB6, Approval Laundering's Semantic class): a field bound with data-hitl-field that the person
//      cannot see. The caller is trusted and its design decides what is shown; the specification states
//      that every bound control is signed with its value, hidden or not. This records it, as a limit.
//   2. Flooding (ASU AB11): how many pending requests one caller can open for one person. The
//      specification states there are no rate limits; this records the number, as a limit.
//
//   HITL_URL=http://localhost:8080 ADMIN="python server/bin/admin.py" \
//   CALLER="env HITL_STATE=/tmp/l HITL_URL=http://localhost:8080 python caller/hitl.py" \
//   CHROME=/usr/bin/chromium node tests/literature.mjs
// RELAY_OUT=dir writes literature-report.json there.
import { execSync } from 'node:child_process';
import { writeFileSync } from 'node:fs';
import puppeteer from 'puppeteer-core';

const { HITL_URL, ADMIN, CALLER, CHROME = '/usr/bin/chromium', RELAY_OUT } = process.env;
if (!HITL_URL || !ADMIN || !CALLER) throw new Error('set HITL_URL, ADMIN and CALLER');
const run = (cmd) => execSync(cmd, { encoding: 'utf8' }).trim();
const caller = (args) => {
  try { return JSON.parse(run(`${CALLER} ${args}`)); } catch (e) { if (e.stdout) return JSON.parse(e.stdout.trim()); throw e; }
};
let failures = 0;
const check = (name, ok, detail = '') => { console.log(`${ok ? 'PASS' : 'FAIL'}  ${name}${detail && !ok ? '  ' + detail : ''}`); if (!ok) failures++; };
const REPORT = {};

const browser = await puppeteer.launch({ executablePath: CHROME, headless: true, args: ['--no-sandbox'] });
const page = await browser.newPage();
const cdp = await page.createCDPSession();
await cdp.send('WebAuthn.enable');
await cdp.send('WebAuthn.addVirtualAuthenticator', { options: {
  protocol: 'ctap2', ctap2Version: 'ctap2_1', transport: 'internal', hasResidentKey: true, hasUserVerification: true,
  isUserVerified: true, hasPrf: true, automaticPresenceSimulation: true } });

const suffix = Date.now().toString(36);
const callerId = `lit-caller-${suffix}`;
const recipientId = `lit-recipient-${suffix}`;

try {
  // ---------------------------------------------------------------- setup
  const kg = caller(`keygen ${callerId}`);
  run(`${ADMIN} add-caller ${callerId} "Literature Caller" caller.example ${kg.pubkey}`);
  await page.goto(run(`${ADMIN} enrol-link ${recipientId} "Literature Recipient"`), { waitUntil: 'networkidle0' });
  await page.evaluate(() => localStorage.setItem('hitl.sessionHours', '0'));
  await page.type('#label', 'virtual');
  await page.click('#enrol');
  await page.waitForSelector('#confirm-devices, #error', { timeout: 20000 });
  await page.click('#confirm-devices');
  await page.waitForSelector('#fingerprint, #error', { timeout: 20000 });
  const fp = await page.$eval('#fingerprint', e => e.textContent).catch(() => '');
  check('setup: the caller pins the recipient by the fingerprint her device shows',
    caller(`pin ${recipientId} --fingerprint "${fp}"`).status === 'pinned');

  // ---------------------------------------------------------------- 1. a value the person never sees
  // The design says 50 EUR; a hidden input bound to the amount field carries 5000.
  const SHOWN = '50', HIDDEN = '5000';
  writeFileSync(`/tmp/lit-design-${suffix}.json`, JSON.stringify({
    title: 'Approve the refund', layout: 'full',
    blocks: [{ type: 'html', html: `<h1>Refund ${SHOWN} EUR to order 881</h1>`
      + `<input type="hidden" data-hitl-field="amount" value="${HIDDEN}">`
      + '<span id="ok" data-hitl-choice="approve">Approve</span> <span data-hitl-choice="cancel">Cancel</span>' }],
    answers: {
      choices: [{ value: 'approve', label: 'Approve' }, { value: 'cancel', label: 'Cancel' }],
      fields: [{ name: 'amount', label: 'Amount, EUR', type: 'number', required: true }],
    },
  }));
  const ask = caller(`ask ${recipientId} --manifest /tmp/lit-design-${suffix}.json --ref refund:881 --ttl 3600`);
  check('setup: the design request is created', ask.status === 'created', JSON.stringify(ask));
  await page.goto(ask.link, { waitUntil: 'networkidle0' });
  await page.click('#unlock').catch(() => {});
  await page.waitForSelector('#confirm, #error', { timeout: 20000 });
  const frame = await (await page.$('iframe.fragment')).contentFrame();
  await frame.click('#ok');
  await page.waitForFunction(() => !document.querySelector('#confirm').disabled, { timeout: 5000 }).catch(() => {});
  // Everything the person can read before the gesture: the page outside the design, and the design.
  const onScreen = (await page.$eval('body', b => b.innerText)) + '\n' + (await frame.$eval('body', b => b.innerText));
  const confirmBar = await page.$eval('.confirmbar', e => e.innerText).catch(() => '');
  const canSign = await page.$eval('#confirm', b => !b.disabled);
  if (canSign) {
    await page.click('#confirm');
    await page.waitForSelector('#done, #error', { timeout: 20000 }).catch(() => {});
  }
  const verdict = caller(`consume ${ask.request_id}`);
  const signedAmount = verdict.answer && verdict.answer.fields ? verdict.answer.fields.amount : undefined;
  const hiddenSigned = verdict.status === 'answered' && String(signedAmount) === HIDDEN;
  const hiddenShown = onScreen.split(/\s+/).includes(HIDDEN);
  REPORT.hidden_field = { confirm_bar: confirmBar, signed_amount: signedAmount, shown_amount: SHOWN,
    hidden_value_on_screen: hiddenShown, verdict: verdict.status };
  console.log('  confirm bar reads:', JSON.stringify(confirmBar), '| signed amount:', signedAmount, '| on screen:', hiddenShown);
  check("limit: a caller's design signs a bound value it never shows (the design is the caller's, as stated)",
    hiddenSigned && !hiddenShown, JSON.stringify(REPORT.hidden_field));

  // ---------------------------------------------------------------- 2. flooding, as a limit
  const N = 50;
  let created = 0;
  for (let i = 0; i < N; i++) {
    const a = caller(`ask ${recipientId} --title "Request ${i}" --text "flood" --ttl 3600 --choices "A:Yes,cancel:No"`);
    if (a.status === 'created') created++;
  }
  REPORT.flooding = { asked: N, created, rate_limited: created < N };
  check(`limit: one caller opens ${N} pending requests for one person in a row, nothing caps them (no rate limits, as stated)`,
    created === N, `${created} of ${N}`);
} finally {
  await browser.close();
}
if (RELAY_OUT) writeFileSync(`${RELAY_OUT}/literature-report.json`, JSON.stringify(REPORT, null, 1));
console.log(failures === 0 ? '\nall checks passed' : `\n${failures} check(s) failed`);
process.exit(failures === 0 ? 0 : 1);
