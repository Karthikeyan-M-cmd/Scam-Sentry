import test from 'node:test';
import assert from 'node:assert/strict';
import {
  analyzeMessageDeterministic,
  extractUrlsFromText,
  inspectSingleUrl,
} from './scamDetector.ts';

test('detects typosquatted PayPal link and sender domain spoofing in email', () => {
  const result = analyzeMessageDeterministic({
    channel: 'email',
    sender: 'PayPal Support <alert@mail-verify.xyz>',
    subject: 'FINAL NOTICE: Account suspended',
    content:
      'Your account will be suspended within 24 hours. Verify your identity at http://paypa1-secure.xyz/login now.',
  });

  assert.equal(result.verdict, 'scam');
  assert.ok(result.score >= 75, `expected high score, got ${result.score}`);
  assert.equal(result.urls.length, 1);
  assert.equal(result.urls[0].verdict, 'scam');
  assert.ok(
    result.urls[0].flags.some((f) => f.code === 'TYPOSQUAT' || f.code === 'BRAND_SPOOF'),
    'should flag typosquatted brand domain'
  );
  assert.ok(
    result.signals.some((s) => s.category === 'sender_anomaly'),
    'should detect sender domain mismatch'
  );
});

test('detects WhatsApp OTP takeover scam', () => {
  const result = analyzeMessageDeterministic({
    channel: 'whatsapp',
    sender: '+44 7700 900412',
    content:
      'Sorry I accidentally sent you a 6-digit code by mistake. Please share the verification code immediately!',
  });

  assert.equal(result.verdict, 'scam');
  assert.ok(result.signals.some((s) => s.category === 'credential_harvest'));
  assert.ok(result.signals.some((s) => s.category === 'urgency_pressure'));
});

test('detects SMS parcel smishing with URL shortener', () => {
  const result = analyzeMessageDeterministic({
    channel: 'sms',
    sender: '+1 555 0199',
    content:
      'USPS: Package could not be delivered due to unpaid customs fee. Update at https://bit.ly/3fake-parcel within 12 hours.',
  });

  assert.equal(result.verdict, 'scam');
  assert.equal(result.urls.length, 1);
  assert.ok(result.urls[0].flags.some((f) => f.code === 'URL_SHORTENER'));
});

test('flags raw IP literal, punycode, and @ credential masking in URL forensics', () => {
  const ipUrl = inspectSingleUrl('http://192.168.1.55/bank/login');
  assert.equal(ipUrl.verdict, 'scam');
  assert.ok(ipUrl.flags.some((f) => f.code === 'IP_HOST'));

  const punyUrl = inspectSingleUrl('https://xn--pple-43d.com/signin');
  assert.equal(punyUrl.verdict, 'scam');
  assert.ok(punyUrl.flags.some((f) => f.code === 'PUNYCODE_IDN'));

  const atUrl = inspectSingleUrl('https://paypal.com@evil-domain.top/login');
  assert.equal(atUrl.verdict, 'scam');
  assert.ok(atUrl.flags.some((f) => f.code === 'CREDENTIAL_MASK'));
});

test('extracts URLs without falsely extracting email addresses', () => {
  const urls = extractUrlsFromText('Contact billing@apple.com or visit https://www.apple.com/billing.');
  assert.equal(urls.length, 1);
  assert.equal(urls[0].rawUrl, 'https://www.apple.com/billing');
  assert.equal(urls[0].verdict, 'safe');
});

test('classifies legitimate transactional email as safe', () => {
  const result = analyzeMessageDeterministic({
    channel: 'email',
    sender: 'Apple Billing <no_reply@email.apple.com>',
    subject: 'Your receipt from Apple',
    content:
      'Thank you for your iCloud+ subscription renewal. View your invoice at https://www.apple.com/billing.',
  });

  assert.equal(result.verdict, 'safe');
  assert.ok(result.score < 25);
});

test('detects fake tech support auto-renewal and remote desktop refund scam', () => {
  const result = analyzeMessageDeterministic({
    channel: 'email',
    sender: 'Geek Squad Billing <billing-desk@support-desk.cam>',
    subject: 'Auto-Renewal Notice: Action Required',
    content:
      'Your Norton auto-renewal charged $499.00 today. Call our toll-free cancellation desk immediately and install AnyDesk to receive your refund.',
  });

  assert.equal(result.verdict, 'scam');
  assert.ok(result.signals.some((s) => s.id.startsWith('tech-support-remote')));
  assert.ok(result.signals.some((s) => s.category === 'urgency_pressure'));
});

test('detects government arrest/tax coercion and extortion keywords', () => {
  const result = analyzeMessageDeterministic({
    channel: 'sms',
    sender: '+1 800 555 0144',
    content:
      'Immediate action required: An arrest warrant and IRS tax evasion notice has been issued. Respond without delay or pay via Bitcoin to avoid legal action.',
  });

  assert.equal(result.verdict, 'scam');
  assert.ok(result.signals.some((s) => s.id.startsWith('govt-legal-extortion')));
  assert.ok(result.signals.some((s) => s.category === 'financial_lure'));
});

test('detects crypto wallet drainer, task scam, and expanded shortener t.ly', () => {
  const result = analyzeMessageDeterministic({
    channel: 'whatsapp',
    sender: '+44 7911 123456',
    content:
      'Congratulations! You have been selected for our hotel booking optimization task. Earn $300 per day and synchronize your wallet at https://t.ly/claim-airdrop.',
  });

  assert.equal(result.verdict, 'scam');
  assert.ok(result.urls.some((u) => u.flags.some((f) => f.code === 'URL_SHORTENER')));
  assert.ok(result.signals.some((s) => s.category === 'financial_lure'));
  assert.ok(result.signals.some((s) => s.category === 'credential_harvest'));
});

test('detects SIM swap e-KYC suspension and utility/DMV penalty smishing words', () => {
  const simResult = analyzeMessageDeterministic({
    channel: 'sms',
    sender: '+91 98000 00001',
    content:
      'Urgent alert: Your SIM blocked soon due to e-KYC pending. Update your Aadhaar and share your MPIN right away at verify-sim.link/ekyc.',
  });

  assert.equal(simResult.verdict, 'scam');
  assert.ok(simResult.urls.some((u) => u.tld === 'link'));
  assert.ok(simResult.signals.some((s) => s.category === 'credential_harvest'));

  const dmvResult = analyzeMessageDeterministic({
    channel: 'sms',
    sender: '+1 555 0133',
    content:
      'DMV notice: Unpaid parking ticket & utility disconnection scheduled before midnight. Pay verification deposit at trib.al/dmv-pay.',
  });

  assert.equal(dmvResult.verdict, 'scam');
  assert.ok(dmvResult.signals.some((s) => s.category === 'brand_impersonation'));
  assert.ok(dmvResult.signals.some((s) => s.category === 'financial_lure'));
});

test('detects HR payroll/W-2 phishing and advance-fee loan scam words', () => {
  const hrResult = analyzeMessageDeterministic({
    channel: 'email',
    sender: 'CEO Desk <ceo-office@executive-mail.club>',
    subject: 'Confidential Request: Quick Favor',
    content:
      'Are you free right now? I need a quick favor from you. Reply only by email and send W-2 forms urgently.',
  });

  assert.equal(hrResult.verdict, 'scam');
  assert.ok(hrResult.signals.some((s) => s.id.startsWith('email-bec-executive')));
  assert.ok(hrResult.signals.some((s) => s.id === 'subject-urgency'));
});

test('detects pig-butchering wrong-number lure and crypto withdrawal fee scam', () => {
  const result = analyzeMessageDeterministic({
    channel: 'whatsapp',
    sender: '+1 646 555 0182',
    content:
      'Sorry wrong person, my assistant saved your number. Join our USDT mining liquidity pool with zero risk arbitrage, just pay the AML verification fee to unlock your withdrawal at short.link/pool-vip.',
  });

  assert.equal(result.verdict, 'scam');
  assert.ok(result.urls.some((u) => u.flags.some((f) => f.code === 'URL_SHORTENER')));
  assert.ok(result.signals.some((s) => s.id.startsWith('whatsapp-family-pretext')));
  assert.ok(result.signals.some((s) => s.id.startsWith('financial-wire-giftcard')));
  assert.ok(result.signals.some((s) => s.id.startsWith('financial-prize-job')));
});

test('detects Zelle business-account upgrade, MFA fatigue, and equipment check job scams', () => {
  const zelleResult = analyzeMessageDeterministic({
    channel: 'sms',
    sender: '+1 312 555 0177',
    content:
      'Buyer paid extra! Upgrade your Zelle to a business account and send back the difference immediately or approve the sign-in push prompt at zelle-verify.shop/docusign.',
  });

  assert.equal(zelleResult.verdict, 'scam');
  assert.ok(zelleResult.urls.some((u) => u.tld === 'shop'));
  assert.ok(zelleResult.signals.some((s) => s.category === 'financial_lure'));
  assert.ok(zelleResult.signals.some((s) => s.category === 'credential_harvest'));

  const jobResult = analyzeMessageDeterministic({
    channel: 'email',
    sender: 'HR Onboarding <jobs@careers-portal.online>',
    subject: 'Payroll Update & Equipment Check',
    content:
      'Congratulations! As a remote payroll clerk you will receive a mobile check deposit for home office equipment. Deposit this check and wire the shipping agent fee today.',
  });

  assert.equal(jobResult.verdict, 'scam');
  assert.ok(jobResult.signals.some((s) => s.id === 'subject-urgency'));
  assert.ok(jobResult.signals.some((s) => s.category === 'financial_lure'));
});

test('detects e-challan, FASTag blacklist, eSIM activation, and QR receive-money scams', () => {
  const result = analyzeMessageDeterministic({
    channel: 'sms',
    sender: '+91 98111 22334',
    content:
      'Pending e-challan notice and FASTag blacklisted alert: scan this QR code to receive your refund or enter your UPI PIN to receive cashback. Also complete eSIM activation required at pay-challan.live/fastag.',
  });

  assert.equal(result.verdict, 'scam');
  assert.ok(result.urls.some((u) => u.tld === 'live'));
  assert.ok(result.signals.some((s) => s.id.startsWith('govt-legal-extortion')));
  assert.ok(result.signals.some((s) => s.id.startsWith('sms-delivery-toll')));
  assert.ok(result.signals.some((s) => s.id.startsWith('credential-otp')));
});

test('keeps legitimate Stripe payout transactional email safe', () => {
  const result = analyzeMessageDeterministic({
    channel: 'email',
    sender: 'Stripe Payouts <notifications@stripe.com>',
    subject: 'Payout of $1,240.00 is on the way',
    content:
      'Your automatic payout of $1,240.00 has been initiated and should arrive within 2 business days. View details in your dashboard at https://stripe.com/docs/payouts.',
  });

  assert.equal(result.verdict, 'safe');
  assert.ok(result.score < 25, `expected safe score < 25, got ${result.score}`);
});

test('detects APP safe-account fraud, inheritance advance-fee, and UK/AU smishing keywords', () => {
  const safeAccountEmail = analyzeMessageDeterministic({
    channel: 'email',
    sender: 'Fraud Department <alerts@bank-security-desk.site>',
    subject: 'Fraud Alert: Move Funds to Safe Account',
    content:
      'Data breach alert: your account is flagged. Move your money to a safe account or open the attached invoice and enable macros at secure-portal.site/safe-account.',
  });
  assert.equal(safeAccountEmail.verdict, 'scam');
  assert.ok(safeAccountEmail.signals.some((s) => s.id === 'subject-urgency'));
  assert.ok(safeAccountEmail.signals.some((s) => s.category === 'credential_harvest'));

  const inheritanceMsg = analyzeMessageDeterministic({
    channel: 'email',
    sender: 'Barrister <claims@estate-trust.online>',
    subject: 'Inheritance & Unclaimed Estate Notice',
    content:
      'You are the next of kin for a deceased client with million dollars in trapped funds. Pay a small fee to release the diplomatic box via Western Union.',
  });
  assert.equal(inheritanceMsg.verdict, 'scam');
  assert.ok(inheritanceMsg.signals.some((s) => s.category === 'financial_lure'));

  const govSms = analyzeMessageDeterministic({
    channel: 'sms',
    sender: '+61 400 123 456',
    content:
      'MyGov: Your cost of living payment and Centrelink update is pending. Claim now or reply YES to confirm at mygov-rebate.online/mygov.',
  });
  assert.equal(govSms.verdict, 'scam');
  assert.ok(govSms.signals.some((s) => s.category === 'brand_impersonation'));
  assert.ok(govSms.signals.some((s) => s.category === 'financial_lure'));
});
