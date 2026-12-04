import type { RiskVerdict } from '../types/scam.ts';
import { ShieldAlert, ShieldCheck, AlertTriangle } from 'lucide-react';

interface RiskGaugeProps {
  score: number;
  verdict: RiskVerdict;
  hasContent: boolean;
}

const VERDICT_META: Record<
  RiskVerdict,
  {
    label: string;
    subtitle: string;
    strokeClass: string;
    textClass: string;
    surfaceClass: string;
    Icon: typeof ShieldCheck;
  }
> = {
  safe: {
    label: 'Likely Safe',
    subtitle: 'No high-risk links or fraud triggers detected',
    strokeClass: 'stroke-emerald-600 dark:stroke-emerald-500',
    textClass: 'text-emerald-700 dark:text-emerald-400',
    surfaceClass: 'bg-emerald-50/80 dark:bg-emerald-950/30 border-emerald-200 dark:border-emerald-900/60',
    Icon: ShieldCheck,
  },
  suspicious: {
    label: 'Suspicious',
    subtitle: 'Unverified links or manipulation cues present',
    strokeClass: 'stroke-amber-600 dark:stroke-amber-500',
    textClass: 'text-amber-700 dark:text-amber-400',
    surfaceClass: 'bg-amber-50/80 dark:bg-amber-950/30 border-amber-200 dark:border-amber-900/60',
    Icon: AlertTriangle,
  },
  scam: {
    label: 'High-Risk Scam',
    subtitle: 'Strong indicators of phishing or fraud',
    strokeClass: 'stroke-red-600 dark:stroke-red-500',
    textClass: 'text-red-700 dark:text-red-400',
    surfaceClass: 'bg-red-50/80 dark:bg-red-950/30 border-red-200 dark:border-red-900/60',
    Icon: ShieldAlert,
  },
};

export function RiskGauge({ score, verdict, hasContent }: RiskGaugeProps) {
  const clamped = hasContent ? Math.max(0, Math.min(100, score)) : 0;
  const meta = VERDICT_META[verdict];
  const Icon = meta.Icon;

  // Semi-circle arc geometry
  const radius = 58;
  const circumference = Math.PI * radius;
  const strokeDashoffset = circumference - (clamped / 100) * circumference;

  return (
    <div className="flex flex-col gap-4">
      <div className="flex items-center justify-between gap-4">
        <div className="relative w-36 h-22 shrink-0 flex items-end justify-center">
          <svg
            viewBox="0 0 140 82"
            className="w-full h-full overflow-visible"
            aria-label={`Risk score ${clamped} out of 100`}
          >
            <path
              d="M 12 72 A 58 58 0 0 1 128 72"
              fill="none"
              strokeWidth="10"
              strokeLinecap="round"
              className="stroke-slate-200 dark:stroke-slate-800"
            />
            <path
              d="M 12 72 A 58 58 0 0 1 128 72"
              fill="none"
              strokeWidth="10"
              strokeLinecap="round"
              strokeDasharray={circumference}
              strokeDashoffset={strokeDashoffset}
              className={`${hasContent ? meta.strokeClass : 'stroke-slate-300 dark:stroke-slate-700'} transition-all duration-300 ease-out`}
            />
          </svg>
          <div className="absolute bottom-1 flex flex-col items-center">
            <span
              data-testid="risk-score-value"
              className="font-mono text-2xl font-semibold tracking-tight tabular-nums text-slate-900 dark:text-slate-100"
            >
              {hasContent ? clamped : '--'}
            </span>
            <span className="text-[11px] font-medium text-slate-500 dark:text-slate-400">
              Risk Index / 100
            </span>
          </div>
        </div>

        <div
          data-testid="verdict-banner"
          className={`flex-1 rounded-lg border px-4 py-3 ${
            hasContent
              ? meta.surfaceClass
              : 'bg-slate-50 dark:bg-slate-900 border-slate-200 dark:border-slate-800'
          }`}
        >
          <div className="flex items-center gap-2">
            <Icon
              className={`w-4 h-4 shrink-0 ${
                hasContent ? meta.textClass : 'text-slate-400 dark:text-slate-500'
              }`}
              aria-hidden="true"
            />
            <span
              className={`text-sm font-semibold ${
                hasContent ? meta.textClass : 'text-slate-600 dark:text-slate-400'
              }`}
            >
              {hasContent ? meta.label : 'Awaiting Input'}
            </span>
          </div>
          <p className="mt-1 text-xs leading-relaxed text-slate-600 dark:text-slate-400">
            {hasContent
              ? meta.subtitle
              : 'Paste or type a message on the left to inspect links and scam patterns live.'}
          </p>
        </div>
      </div>
    </div>
  );
}
