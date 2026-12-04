import type { SamplePreset } from '../types/scam.ts';
import { SAMPLE_PRESETS } from '../data/presets.ts';
import { ArrowRight } from 'lucide-react';

interface RuleMatrixViewProps {
  onApplyPreset: (preset: SamplePreset) => void;
}

const DETECTION_VECTORS = [
  {
    name: 'Lookalike & Typosquatted Domains',
    channels: 'Email · WhatsApp · SMS',
    severity: 'Critical',
    mechanism:
      'Compares extracted URLs against 60+ banking, crypto, courier, telecom, and SaaS brands using homoglyph normalization (1->l, 0->o, rn->m) and edit-distance matching.',
  },
  {
    name: 'Punycode / IDN & Raw IP Hosts',
    channels: 'Email · WhatsApp · SMS',
    severity: 'Critical',
    mechanism:
      'Flags xn-- Internationalized Domain Names, "@" authority masking (paypal.com@evil.top), non-standard ports, and direct IPv4/hex hosts.',
  },
  {
    name: 'Obfuscated Link Shorteners & Disposable TLDs',
    channels: 'SMS · WhatsApp',
    severity: 'High',
    mechanism:
      'Detects 30+ redirect shorteners (bit.ly, tinyurl.com, rb.gy, t.ly) and 40+ disposable TLDs (.xyz, .top, .click, .tk, .icu, .cam) paired with sensitive paths.',
  },
  {
    name: 'WhatsApp OTP & Family Emergency Pretexts',
    channels: 'WhatsApp · SMS',
    severity: 'Critical',
    mechanism:
      'Identifies "I accidentally sent you a 6-digit code" OTP theft, "Hi Mom, this is my new number" emergency transfers, and stranded-abroad pretexts.',
  },
  {
    name: 'Fake Tech Support & Remote Access Lures',
    channels: 'Email · SMS',
    severity: 'High',
    mechanism:
      'Flags bogus Norton, McAfee, and Geek Squad auto-renewal invoices alongside prompts to install AnyDesk, TeamViewer, or QuickSupport for a refund.',
  },
  {
    name: 'Government, Tax & Extortion Coercion',
    channels: 'Email · WhatsApp · SMS',
    severity: 'Critical',
    mechanism:
      'Catches fake arrest warrants, IRS/tax liens, customs seizures, digital arrest threats, and spyware/webcam extortion payment demands.',
  },
  {
    name: 'Sender Domain vs Display Name Mismatch',
    channels: 'Email',
    severity: 'Critical',
    mechanism:
      'Cross-references claimed corporate names in the email From field or subject against the actual envelope domain, free webmail, and high-pressure subject triggers.',
  },
  {
    name: 'Parcel Customs & Toll Smishing Lures',
    channels: 'SMS · WhatsApp',
    severity: 'High',
    mechanism:
      'Matches fake carrier redelivery fees (USPS, FedEx, DHL, Royal Mail) and highway toll arrears (E-ZPass, SunPass, FasTrak) combined with tight payment deadlines.',
  },
];

export function RuleMatrixView({ onApplyPreset }: RuleMatrixViewProps) {
  return (
    <div className="space-y-6">
      <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-6">
        <h1 className="text-xl font-semibold tracking-tight text-slate-900 dark:text-slate-100">
          Detection Rule Matrix
        </h1>
        <p className="mt-1 text-sm text-slate-600 dark:text-slate-400 max-w-3xl">
          Scam Sentry combines a zero-latency deterministic rule engine with Gemini 4 Hydrogen semantic analysis to catch both structural link spoofing and conversational social engineering.
        </p>

        <div className="mt-6 grid grid-cols-1 md:grid-cols-2 gap-6">
          {DETECTION_VECTORS.map((vec) => (
            <div
              key={vec.name}
              className="pt-4 border-t border-slate-200 dark:border-slate-800"
            >
              <div className="flex items-baseline justify-between gap-2">
                <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                  {vec.name}
                </h2>
                <span
                  className={`text-xs font-semibold shrink-0 ${
                    vec.severity === 'Critical'
                      ? 'text-red-700 dark:text-red-400'
                      : 'text-amber-700 dark:text-amber-400'
                  }`}
                >
                  {vec.severity}
                </span>
              </div>
              <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">{vec.channels}</p>
              <p className="mt-2 text-xs leading-relaxed text-slate-600 dark:text-slate-300">
                {vec.mechanism}
              </p>
            </div>
          ))}
        </div>
      </div>

      <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-6">
        <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100 mb-3">
          Load Benchmark Test Cases
        </h2>
        <div className="divide-y divide-slate-200 dark:divide-slate-800">
          {SAMPLE_PRESETS.map((preset) => (
            <div
              key={preset.id}
              className="py-3 flex flex-col sm:flex-row sm:items-center justify-between gap-3"
            >
              <div className="min-w-0">
                <p className="text-sm font-medium text-slate-900 dark:text-slate-100">
                  {preset.label}
                </p>
                <p className="text-xs text-slate-500 dark:text-slate-400 truncate">
                  {preset.expectedHint}
                </p>
              </div>
              <button
                type="button"
                onClick={() => onApplyPreset(preset)}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-slate-200 dark:border-slate-700 text-xs font-medium text-slate-800 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 whitespace-nowrap shrink-0 cursor-pointer"
              >
                <span>Open in Inspector</span>
                <ArrowRight className="w-3.5 h-3.5" aria-hidden="true" />
              </button>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}
