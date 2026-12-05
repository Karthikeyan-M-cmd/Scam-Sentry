import test from 'node:test';
import assert from 'node:assert/strict';
import {
  decodeBase64Url,
  extractBaileysMessageText,
  extractGmailBodyText,
  formatPairingCode,
  formatPhoneFromJid,
  formatPhoneNumberDisplay,
  normalizePhoneNumber,
  parseLiveSmsRelayEvent,
  parseSmsWebhookPayload,
  parseWhatsAppWebhookPayload,
} from './webhookParsers.ts';

test('normalizes and validates phone numbers across formats', () => {
  assert.equal(normalizePhoneNumber('+1 (555) 234-5678'), '+15552345678');
  assert.equal(normalizePhoneNumber('whatsapp:+44 7700 900412'), '+447700900412');
  assert.equal(normalizePhoneNumber('5552345678'), '+15552345678');
  assert.equal(normalizePhoneNumber('123'), null);
  assert.equal(normalizePhoneNumber('not-a-phone'), null);
  assert.equal(formatPhoneNumberDisplay('+15552345678'), '+1 (555) 234-5678');
  assert.equal(formatPhoneNumberDisplay('+447700900412'), '+447700900412');
});

test('formats pairing codes and WhatsApp JID phone numbers', () => {
  assert.equal(formatPairingCode('7yx3bwhx'), '7YX3-BWHX');
  assert.equal(formatPhoneFromJid('919600140465@s.whatsapp.net'), '+919600140465');
  assert.equal(formatPhoneFromJid('15552345678:12@s.whatsapp.net'), '+15552345678');
});

test('extracts text from Baileys conversation, extendedText, caption, and ephemeral wrappers', () => {
  assert.equal(
    extractBaileysMessageText({ conversation: 'Urgent! Verify at http://fake-wa.xyz/otp' }),
    'Urgent! Verify at http://fake-wa.xyz/otp'
  );
  assert.equal(
    extractBaileysMessageText({
      extendedTextMessage: { text: 'Tap https://bit.ly/free-prize now' },
    }),
    'Tap https://bit.ly/free-prize now'
  );
  assert.equal(
    extractBaileysMessageText({
      ephemeralMessage: {
        message: {
          imageMessage: { caption: 'Invoice attached: http://paypa1.top/bill' },
        },
      },
    }),
    'Invoice attached: http://paypa1.top/bill'
  );
});

test('parses Twilio WhatsApp Sandbox webhook payload with recipientPhone', () => {
  const payload = {
    MessageSid: 'SMwa123456789',
    From: 'whatsapp:+447700900412',
    To: 'whatsapp:+15552345678',
    ProfileName: 'Unknown Sender',
    Body: 'Please share your 6-digit verification code and tap http://wa-security-check.top/otp',
  };

  const parsed = parseWhatsAppWebhookPayload(payload);
  assert.equal(parsed.length, 1);
  assert.equal(parsed[0].externalId, 'SMwa123456789');
  assert.equal(parsed[0].channel, 'whatsapp');
  assert.equal(parsed[0].sender, 'Unknown Sender (+447700900412)');
  assert.equal(parsed[0].recipientPhone, '+15552345678');
  assert.ok(parsed[0].content.includes('wa-security-check.top/otp'));
});

test('parses direct JSON automation WhatsApp webhook payload', () => {
  const parsed = parseWhatsAppWebhookPayload({
    messageId: 'auto-wa-1',
    from: '+15550108844',
    to: '+1 (555) 234-5678',
    contactName: 'Unverified Contact',
    body: 'Hi mom, this is my new number. Urgent transfer needed.',
  });

  assert.equal(parsed.length, 1);
  assert.equal(parsed[0].externalId, 'auto-wa-1');
  assert.equal(parsed[0].sender, 'Unverified Contact (+15550108844)');
  assert.equal(parsed[0].recipientPhone, '+15552345678');
  assert.ok(parsed[0].content.includes('new number'));
});

test('parses Twilio SMS webhook form payload with recipientPhone', () => {
  const parsed = parseSmsWebhookPayload({
    MessageSid: 'SM123456789',
    From: '+15558420194',
    To: '+15559876543',
    Body: 'USPS unpaid customs fee: https://bit.ly/3usps-redelivery-fee',
  });

  assert.ok(parsed);
  assert.equal(parsed.externalId, 'SM123456789');
  assert.equal(parsed.channel, 'sms');
  assert.equal(parsed.sender, '+15558420194');
  assert.equal(parsed.recipientPhone, '+15559876543');
  assert.ok(parsed.content.includes('bit.ly/3usps-redelivery-fee'));
});

test('extracts plain text from nested Gmail MIME payload', () => {
  const text = Buffer.from('Urgent: Verify your account at http://paypa1-secure.xyz/login', 'utf8')
    .toString('base64')
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/, '');

  const extracted = extractGmailBodyText({
    mimeType: 'multipart/alternative',
    parts: [
      {
        mimeType: 'text/plain',
        body: { data: text },
      },
    ],
  });

  assert.equal(extracted, 'Urgent: Verify your account at http://paypa1-secure.xyz/login');
});

test('decodes base64url UTF-8 text in browser path without Buffer', () => {
  const encoded = Buffer.from('Alert — verify €2.99 charge', 'utf8')
    .toString('base64')
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/, '');

  const origBuffer = globalThis.Buffer;
  try {
    // @ts-expect-error simulating browser environment without Node Buffer
    globalThis.Buffer = undefined;
    assert.equal(decodeBase64Url(encoded), 'Alert — verify €2.99 charge');
  } finally {
    globalThis.Buffer = origBuffer;
  }
});

test('parses live SMS relay events from JSON and plain text with Title or From prefix', () => {
  const fromJson = parseLiveSmsRelayEvent(
    {
      id: 'evt123',
      time: 1733350000,
      message: JSON.stringify({
        from: '+15558420194',
        body: 'Urgent parcel fee at https://bit.ly/parcel-fee',
      }),
    },
    '+15552345678'
  );
  assert.ok(fromJson);
  assert.equal(fromJson.externalId, 'ntfy-evt123');
  assert.equal(fromJson.sender, '+15558420194');
  assert.equal(fromJson.recipientPhone, '+15552345678');
  assert.ok(fromJson.content.includes('bit.ly/parcel-fee'));

  const fromText = parseLiveSmsRelayEvent(
    {
      id: 'evt456',
      time: 1733350010,
      title: 'BankAlert',
      message: 'From: +447700900111\nYour card is locked. Verify at http://bank-fix.top',
    },
    '+15552345678'
  );
  assert.ok(fromText);
  assert.equal(fromText.sender, '+447700900111');
  assert.ok(fromText.content.includes('bank-fix.top'));
});
