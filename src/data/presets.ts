import type { SamplePreset, ScanRecord } from '../types/scam.ts';
import { analyzeMessageDeterministic } from '../utils/scamDetector.ts';

export const SAMPLE_PRESETS: SamplePreset[] = [
  {
    id: 'preset-email-paypal',
    label: 'PayPal Email',
    channel: 'email',
    sender: 'PayPal Resolution Center <security-notice@mail-verify.xyz>',
    subject: 'FINAL NOTICE: Your PayPal account has been restricted',
    content:
      'Dear Customer,\n\nUnusual login activity detected from an unrecognized device. Your account will be suspended within 24 hours unless you verify your identity and update your billing details.\n\nConfirm now at: http://paypa1-secure.xyz/login/verify-account\n\nFailure to complete verification will result in permanently closed access.',
    expectedHint: 'Typosquatted URL + sender domain mismatch + urgency',
  },
  {
    id: 'preset-whatsapp-otp',
    label: 'WhatsApp OTP',
    channel: 'whatsapp',
    sender: '+44 7700 900412',
    subject: 'WhatsApp Message',
    content:
      'Hey! Sorry to bother you, I accidentally sent you a 6-digit code by mistake when resetting my account. Can you share the verification code right away? Also if you get locked out tap http://wa-security-check.top/otp to restore.',
    expectedHint: 'Account takeover OTP lure + high-risk .top URL',
  },
  {
    id: 'preset-sms-parcel',
    label: 'SMS Customs',
    channel: 'sms',
    sender: '+1 (555) 842-0194',
    subject: 'USPS Delivery Alert',
    content:
      'USPS: Your package could not be delivered due to an incomplete address and unpaid customs fee ($2.99). Pay immediately within 12 hours or parcel is returned to warehouse: https://bit.ly/3usps-redelivery-fee',
    expectedHint: 'Parcel smishing + obfuscated URL shortener + urgent fee',
  },
  {
    id: 'preset-whatsapp-family',
    label: 'Family Pretext',
    channel: 'whatsapp',
    sender: '+1 (415) 902-3841',
    subject: 'Unknown Contact',
    content:
      'Hi Mom, this is my new number, I dropped my phone in water and it broke. Need you to pay a bill for me urgently via wire transfer or gift card before 5pm, keep this confidential.',
    expectedHint: 'Family impersonation + irreversible payment demand',
  },
  {
    id: 'preset-email-safe',
    label: 'Safe Receipt',
    channel: 'email',
    sender: 'Apple Billing <no_reply@email.apple.com>',
    subject: 'Your receipt from Apple',
    content:
      'Thank you for your iCloud+ subscription renewal on December 3, 2026 ($2.99/month). You can view your full invoice or manage storage preferences directly in your account settings at https://www.apple.com/billing.',
    expectedHint: 'Verified sender domain + official HTTPS URL + zero pressure tactics',
  },
];

export const INITIAL_SCAN_LEDGER: ScanRecord[] = [
  {
    id: 'scan-seed-1',
    channel: 'email',
    sender: 'Microsoft 365 Support <admin@auth-office-alert.click>',
    subject: 'Urgent: Password expires today',
    content:
      'Unusual sign-in detected. Your password expires today. Re-enter your password immediately at https://microsoft.com.login-check.click/auth to prevent restriction.',
    deterministic: analyzeMessageDeterministic({
      channel: 'email',
      sender: 'Microsoft 365 Support <admin@auth-office-alert.click>',
      subject: 'Urgent: Password expires today',
      content:
        'Unusual sign-in detected. Your password expires today. Re-enter your password immediately at https://microsoft.com.login-check.click/auth to prevent restriction.',
    }),
    createdAt: '2026-12-03T03:45:00.000Z',
    starred: true,
  },
  {
    id: 'scan-seed-2',
    channel: 'sms',
    sender: '+1 (833) 209-4810',
    subject: 'Toll Authority',
    content:
      'E-ZPass Final Reminder: You have an unpaid toll balance of $6.40. Settle within 24 hours to avoid late penalty: http://192.168.14.22/ezpass-pay',
    deterministic: analyzeMessageDeterministic({
      channel: 'sms',
      sender: '+1 (833) 209-4810',
      subject: 'Toll Authority',
      content:
        'E-ZPass Final Reminder: You have an unpaid toll balance of $6.40. Settle within 24 hours to avoid late penalty: http://192.168.14.22/ezpass-pay',
    }),
    createdAt: '2026-12-03T02:18:00.000Z',
  },
  {
    id: 'scan-seed-3',
    channel: 'whatsapp',
    sender: '+91 98201 44912',
    subject: 'Remote Task Offer',
    content:
      'Congratulations! Earn $350/day working part-time remote task just liking videos. Tap https://tinyurl.com/yt-task-bonus to claim your reward.',
    deterministic: analyzeMessageDeterministic({
      channel: 'whatsapp',
      sender: '+91 98201 44912',
      subject: 'Remote Task Offer',
      content:
        'Congratulations! Earn $350/day working part-time remote task just liking videos. Tap https://tinyurl.com/yt-task-bonus to claim your reward.',
    }),
    createdAt: '2026-12-02T19:40:00.000Z',
  },
  {
    id: 'scan-seed-4',
    channel: 'email',
    sender: 'Stripe Payouts <notifications@stripe.com>',
    subject: 'Payout of $1,240.00 is on the way',
    content:
      'Your automatic payout of $1,240.00 has been initiated and should arrive within 2 business days. View details in your dashboard at https://stripe.com/docs/payouts.',
    deterministic: analyzeMessageDeterministic({
      channel: 'email',
      sender: 'Stripe Payouts <notifications@stripe.com>',
      subject: 'Payout of $1,240.00 is on the way',
      content:
        'Your automatic payout of $1,240.00 has been initiated and should arrive within 2 business days. View details in your dashboard at https://stripe.com/docs/payouts.',
    }),
    createdAt: '2026-12-02T14:10:00.000Z',
  },
];
