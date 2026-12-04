import type {
  AiDeepAnalysis,
  DeterministicAnalysis,
  SignalCategory,
  UrlFinding,
} from '../types/scam.ts';
import { RiskGauge } from './RiskGauge.tsx';
import {
  AlertCircle,
  CheckCircle2,
  ExternalLink,
  Link2,
  Shield,
  Sparkles,
} from 'lucide-react';

interface ForensicPanelProps {
  hasContent: boolean;
  deterministic: DeterministicAnalysis;
  aiAnalysis: AiDeepAnalysis | null;
  aiLoading: boolean;
  aiError: string | null;
  onInspectUrlInTab: (url: UrlFinding) => void;
}

const CATEGORY_LABELS: Record<SignalCategory, string> = {
  suspicious_link: 'Suspicious Links',
  urgency_pressure: 'Urgency & Threats',
  credential_harvest: 'Credential / OTP Lure',
  financial_lure: 'Financial / Prize Lure',
  brand_impersonation: 'Brand Spoofing',
  sender_anomaly: 'Sender Anomaly',
};

const SEVERITY_TEXT: Record<string, string> = {
  critical: 'text-red-700 dark:text-red-400',
  high: 'text-amber-700 dark:text-amber-400',
  medium: 'text-blue-700 dark:text-blue-400',
  low: 'text-slate-600 dark:text-slate-400',
};

export function ForensicPanel({
  hasContent,
  deterministic,
  aiAnalysis,
  aiLoading,
  aiError,
  onInspectUrlInTab,
}: ForensicPanelProps) {
  const categories = Object.entries(deterministic.categoryBreakdown) as Array<
    [SignalCategory, number]
  >;

  return (
    <div className="flex flex-col gap-6">
      {/* Gauge & Verdict */}
      <section className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-5">
        <div className="flex items-center justify-between gap-2 mb-4">
          <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
            Real-Time Threat Assessment
          </h2>
          <span className="text-xs text-slate-500 dark:text-slate-400 tabular-nums">
            {deterministic.signals.length} signals · {deterministic.urls.length} links
          </span>
        </div>

        <RiskGauge
          score={deterministic.score}
          verdict={deterministic.verdict}
          hasContent={hasContent}
        />

        {/* Category Intensity Bars */}
        <div className="mt-5 pt-4 border-t border-slate-200 dark:border-slate-800 grid grid-cols-2 gap-x-5 gap-y-3">
          {categories.map(([cat, value]) => (
            <div key={cat}>
              <div className="flex items-center justify-between text-xs mb-1">
                <span className="text-slate-600 dark:text-slate-400 truncate">
                  {CATEGORY_LABELS[cat]}
                </span>
                <span className="font-mono text-[11px] tabular-nums text-slate-700 dark:text-slate-300">
                  {hasContent ? `${value}%` : '0%'}
                </span>
              </div>
              <div className="h-1.5 w-full rounded-full bg-slate-100 dark:bg-slate-800 overflow-hidden">
                <div
                  className={`h-full rounded-full transition-all duration-300 ${
                    value >= 55
                      ? 'bg-red-600 dark:bg-red-500'
                      : value >= 25
                      ? 'bg-amber-500'
                      : value > 0
                      ? 'bg-blue-600'
                      : 'bg-transparent'
                  }`}
                  style={{ width: `${hasContent ? value : 0}%` }}
                />
              </div>
            </div>
          ))}
        </div>
      </section>

      {/* Extracted URL Forensics */}
      <section className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-5">
        <div className="flex items-center justify-between gap-2 mb-3">
          <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100 flex items-center gap-2">
            <Link2 className="w-4 h-4 text-slate-500" aria-hidden="true" />
            <span>Extracted Links</span>
          </h3>
          <span className="text-xs text-slate-500 dark:text-slate-400 tabular-nums">
            {deterministic.urls.length} detected
          </span>
        </div>

        {deterministic.urls.length === 0 ? (
          <p className="text-xs text-slate-500 dark:text-slate-400 py-2">
            No URLs or domain references detected in the current message.
          </p>
        ) : (
          <div className="divide-y divide-slate-200 dark:divide-slate-800">
            {deterministic.urls.map((url) => (
              <div key={url.id} className="py-3 first:pt-1 last:pb-0">
                <div className="flex items-start justify-between gap-3">
                  <div className="min-w-0">
                    <p className="font-mono text-xs font-medium text-slate-900 dark:text-slate-100 break-all">
                      {url.rawUrl}
                    </p>
                    <p className="mt-1 text-xs text-slate-500 dark:text-slate-400 tabular-nums">
                      Host: <span className="font-mono">{url.hostname}</span> · Risk {url.riskScore}/100
                    </p>
                  </div>
                  <button
                    type="button"
                    onClick={() => onInspectUrlInTab(url)}
                    className="inline-flex items-center gap-1 px-2.5 py-1 text-xs font-medium rounded-md border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 whitespace-nowrap shrink-0 cursor-pointer"
                  >
                    <span>Dissect</span>
                    <ExternalLink className="w-3 h-3" aria-hidden="true" />
                  </button>
                </div>

                {url.flags.length > 0 ? (
                  <ul className="mt-2 space-y-1">
                    {url.flags.map((flag) => (
                      <li
                        key={flag.code}
                        className={`text-xs ${SEVERITY_TEXT[flag.severity]}`}
                      >
                        <span className="font-semibold">{flag.label}</span>
                        <span className="text-slate-600 dark:text-slate-400"> — {flag.detail}</span>
                      </li>
                    ))}
                  </ul>
                ) : (
                  <p className="mt-1.5 text-xs text-emerald-700 dark:text-emerald-400">
                    No structural URL spoofing flags triggered on this link.
                  </p>
                )}
              </div>
            ))}
          </div>
        )}
      </section>

      {/* Fraud Pattern Matches */}
      <section className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-5">
        <div className="flex items-center justify-between gap-2 mb-3">
          <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100 flex items-center gap-2">
            <Shield className="w-4 h-4 text-slate-500" aria-hidden="true" />
            <span>Fraud Pattern Signals</span>
          </h3>
          <span className="text-xs text-slate-500 dark:text-slate-400 tabular-nums">
            {deterministic.signals.length} triggers
          </span>
        </div>

        {deterministic.signals.length === 0 ? (
          <p className="text-xs text-slate-500 dark:text-slate-400 py-2">
            {hasContent
              ? 'No deterministic fraud keywords or sender anomalies triggered.'
              : 'Signals will populate here as suspicious patterns are matched.'}
          </p>
        ) : (
          <div className="divide-y divide-slate-200 dark:divide-slate-800">
            {deterministic.signals.slice(0, 8).map((sig) => (
              <div key={sig.id} className="py-2.5 first:pt-1 last:pb-0">
                <div className="flex items-baseline justify-between gap-2">
                  <span className={`text-xs font-semibold ${SEVERITY_TEXT[sig.severity]}`}>
                    {sig.title}
                  </span>
                  <span className="font-mono text-[11px] tabular-nums text-slate-500 dark:text-slate-400 shrink-0">
                    +{sig.weight} pts
                  </span>
                </div>
                <p className="mt-0.5 text-xs text-slate-600 dark:text-slate-400">{sig.detail}</p>
                <p className="mt-1 font-mono text-[11px] text-slate-500 dark:text-slate-400 truncate">
                  Matched: "{sig.matchedText}"
                </p>
              </div>
            ))}
          </div>
        )}
      </section>

      {/* Deep AI Forensic Dossier */}
      <section
        data-testid="ai-forensic-panel"
        className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-5"
      >
        <div className="flex items-center justify-between gap-2 mb-3">
          <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100 flex items-center gap-2">
            <Sparkles className="w-4 h-4 text-blue-600 dark:text-blue-400" aria-hidden="true" />
            <span>Deep Semantic Analysis</span>
          </h3>
          {aiAnalysis && (
            <span className="text-xs text-slate-500 dark:text-slate-400 tabular-nums">
              {aiAnalysis.analyzedByModel} · {aiAnalysis.confidence}% confidence
            </span>
          )}
        </div>

        {aiLoading && (
          <div className="space-y-2.5 py-2" aria-live="polite">
            <div className="h-3.5 w-2/3 rounded bg-slate-200 dark:bg-slate-800 animate-pulse" />
            <div className="h-3 w-full rounded bg-slate-100 dark:bg-slate-800/70 animate-pulse" />
            <div className="h-3 w-5/6 rounded bg-slate-100 dark:bg-slate-800/70 animate-pulse" />
          </div>
        )}

        {!aiLoading && aiError && (
          <div
            role="alert"
            className="rounded-lg border border-red-200 dark:border-red-900/60 bg-red-50/70 dark:bg-red-950/30 p-3 flex items-start gap-2.5 text-xs text-red-800 dark:text-red-300"
          >
            <AlertCircle className="w-4 h-4 shrink-0 mt-0.5" aria-hidden="true" />
            <span>{aiError}</span>
          </div>
        )}

        {!aiLoading && !aiError && !aiAnalysis && (
          <p className="text-xs leading-relaxed text-slate-500 dark:text-slate-400">
            Click <strong>Run Deep AI Inspection</strong> to evaluate social engineering context, brand impersonation intent, and recommended verification steps.
          </p>
        )}

        {!aiLoading && aiAnalysis && (
          <div className="space-y-4">
            <div className="text-xs text-slate-600 dark:text-slate-400 flex flex-wrap items-center gap-x-2 gap-y-1">
              <span className="font-semibold text-slate-900 dark:text-slate-100">
                {aiAnalysis.scamType}
              </span>
              {aiAnalysis.impersonatedEntity && (
                <>
                  <span aria-hidden="true">·</span>
                  <span>Impersonates {aiAnalysis.impersonatedEntity}</span>
                </>
              )}
            </div>

            <p className="text-xs leading-relaxed text-slate-700 dark:text-slate-300">
              {aiAnalysis.summary}
            </p>

            {aiAnalysis.socialEngineeringTactics.length > 0 && (
              <div>
                <h4 className="text-xs font-semibold text-slate-900 dark:text-slate-100 mb-1.5">
                  Manipulation Tactics
                </h4>
                <ul className="space-y-1 text-xs text-slate-600 dark:text-slate-400">
                  {aiAnalysis.socialEngineeringTactics.map((tactic, idx) => (
                    <li key={idx} className="flex items-start gap-2">
                      <span className="text-slate-400 select-none">•</span>
                      <span>{tactic}</span>
                    </li>
                  ))}
                </ul>
              </div>
            )}

            <div>
              <h4 className="text-xs font-semibold text-slate-900 dark:text-slate-100 mb-1">
                Recommended Actions
              </h4>
              <ul className="space-y-1.5 text-xs text-slate-700 dark:text-slate-300">
                {aiAnalysis.recommendedActions.map((action, idx) => (
                  <li key={idx} className="flex items-start gap-2">
                    <CheckCircle2
                      className="w-3.5 h-3.5 text-blue-600 dark:text-blue-400 shrink-0 mt-0.5"
                      aria-hidden="true"
                    />
                    <span>{action}</span>
                  </li>
                ))}
              </ul>
            </div>

            <div className="pt-3 border-t border-slate-200 dark:border-slate-800 text-xs text-slate-600 dark:text-slate-400">
              <span className="font-semibold text-slate-900 dark:text-slate-100">
                Safe verification:{' '}
              </span>
              {aiAnalysis.safeVerificationTip}
            </div>
          </div>
        )}
      </section>
    </div>
  );
}
