import { useState, useMemo } from 'react';
import type { UrlFinding } from '../types/scam.ts';
import { inspectSingleUrl } from '../utils/scamDetector.ts';
import { Globe, Link2, ShieldAlert, ShieldCheck, AlertTriangle } from 'lucide-react';

interface UrlForensicsViewProps {
  initialUrl?: string;
}

const SAMPLE_URLS = [
  'http://paypa1-secure.xyz/login/verify-account',
  'https://microsoft.com.auth-verify.click/office365',
  'https://xn--pple-43d.com/signin',
  'https://bit.ly/3usps-redelivery-fee',
  'http://192.168.14.22/ezpass-pay',
  'https://www.apple.com/billing',
];

export function UrlForensicsView({ initialUrl = '' }: UrlForensicsViewProps) {
  const [urlInput, setUrlInput] = useState(initialUrl || SAMPLE_URLS[0]);
  const [validationError, setValidationError] = useState<string | null>(null);

  const trimmed = urlInput.trim();

  const finding: UrlFinding | null = useMemo(() => {
    if (!trimmed) return null;
    return inspectSingleUrl(trimmed);
  }, [trimmed]);

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (!urlInput.trim()) {
      setValidationError('Enter a URL or domain name to run structural dissection.');
      return;
    }
    setValidationError(null);
  };

  return (
    <div className="space-y-6">
      <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-6">
        <div className="max-w-3xl">
          <h1 className="text-xl font-semibold tracking-tight text-slate-900 dark:text-slate-100">
            URL &amp; Domain Forensics
          </h1>
          <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
            Dissect suspicious links in real time without visiting them. Inspects typosquatting, Punycode homographs, raw IP hosts, URL shorteners, and credential paths.
          </p>
        </div>

        <form onSubmit={handleSubmit} className="mt-5 flex flex-col sm:flex-row gap-3">
          <div className="flex-1">
            <label htmlFor="url-forensics-input" className="sr-only">
              URL or domain to inspect
            </label>
            <input
              id="url-forensics-input"
              type="text"
              value={urlInput}
              onChange={(e) => {
                setUrlInput(e.target.value);
                if (validationError) setValidationError(null);
              }}
              placeholder="Paste a suspicious URL (e.g. http://paypa1-secure.xyz/login)"
              className="w-full h-11 px-3.5 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono text-sm text-slate-900 dark:text-slate-100 placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-blue-600"
            />
          </div>
          <button
            type="submit"
            className="h-11 px-5 rounded-lg bg-slate-900 dark:bg-blue-600 text-white text-sm font-medium hover:bg-slate-800 dark:hover:bg-blue-500 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
          >
            Inspect Link
          </button>
        </form>

        {validationError && (
          <p role="alert" className="mt-2 text-xs text-red-600 dark:text-red-400">
            {validationError}
          </p>
        )}

        <div className="mt-4 flex flex-wrap items-center gap-2">
          <span className="text-xs font-medium text-slate-500 dark:text-slate-400">
            Test links:
          </span>
          {SAMPLE_URLS.map((sample) => (
            <button
              key={sample}
              type="button"
              onClick={() => {
                setUrlInput(sample);
                setValidationError(null);
              }}
              className={`px-2.5 py-1 rounded-md border text-xs font-mono transition-colors truncate max-w-xs cursor-pointer ${
                urlInput === sample
                  ? 'border-blue-600 bg-blue-50 dark:bg-blue-950/40 text-blue-700 dark:text-blue-300'
                  : 'border-slate-200 dark:border-slate-800 text-slate-600 dark:text-slate-400 hover:bg-slate-50 dark:hover:bg-slate-800'
              }`}
            >
              {sample.replace(/^https?:\/\//, '')}
            </button>
          ))}
        </div>
      </div>

      {!finding ? (
        <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-10 text-center">
          <Link2 className="w-8 h-8 mx-auto text-slate-400" aria-hidden="true" />
          <h2 className="mt-3 text-sm font-semibold text-slate-900 dark:text-slate-100">
            No link entered
          </h2>
          <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
            Paste a link above or choose one of the test links to view its domain anatomy.
          </p>
        </div>
      ) : (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
          {/* Anatomy Table */}
          <div className="lg:col-span-5 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-5">
            <div className="flex items-center justify-between gap-2 mb-4">
              <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100 flex items-center gap-2">
                <Globe className="w-4 h-4 text-slate-500" aria-hidden="true" />
                <span>Structural Anatomy</span>
              </h2>
              <span className="font-mono text-xs font-semibold tabular-nums text-slate-900 dark:text-slate-100">
                Score {finding.riskScore}/100
              </span>
            </div>

            <dl className="divide-y divide-slate-200 dark:divide-slate-800 text-xs">
              <div className="py-3 flex items-center justify-between gap-4">
                <dt className="text-slate-500 dark:text-slate-400">Verdict</dt>
                <dd className="font-semibold flex items-center gap-1.5">
                  {finding.verdict === 'scam' && (
                    <>
                      <ShieldAlert className="w-4 h-4 text-red-600 dark:text-red-400" aria-hidden="true" />
                      <span className="text-red-700 dark:text-red-400">High-Risk Phishing Link</span>
                    </>
                  )}
                  {finding.verdict === 'suspicious' && (
                    <>
                      <AlertTriangle className="w-4 h-4 text-amber-600 dark:text-amber-400" aria-hidden="true" />
                      <span className="text-amber-700 dark:text-amber-400">Suspicious Link</span>
                    </>
                  )}
                  {finding.verdict === 'safe' && (
                    <>
                      <ShieldCheck className="w-4 h-4 text-emerald-600 dark:text-emerald-400" aria-hidden="true" />
                      <span className="text-emerald-700 dark:text-emerald-400">No Anomalies Found</span>
                    </>
                  )}
                </dd>
              </div>
              <div className="py-3 flex items-center justify-between gap-4">
                <dt className="text-slate-500 dark:text-slate-400">Protocol</dt>
                <dd className="font-mono text-slate-900 dark:text-slate-100">{finding.protocol}</dd>
              </div>
              <div className="py-3 flex items-center justify-between gap-4">
                <dt className="text-slate-500 dark:text-slate-400">Full Hostname</dt>
                <dd className="font-mono text-slate-900 dark:text-slate-100 break-all text-right">
                  {finding.hostname || '—'}
                </dd>
              </div>
              <div className="py-3 flex items-center justify-between gap-4">
                <dt className="text-slate-500 dark:text-slate-400">Registered Domain</dt>
                <dd className="font-mono text-slate-900 dark:text-slate-100">
                  {finding.registeredDomain || '—'}
                </dd>
              </div>
              <div className="py-3 flex items-center justify-between gap-4">
                <dt className="text-slate-500 dark:text-slate-400">Top-Level Domain</dt>
                <dd className="font-mono text-slate-900 dark:text-slate-100">
                  .{finding.tld || '—'}
                </dd>
              </div>
              <div className="py-3 flex items-center justify-between gap-4">
                <dt className="text-slate-500 dark:text-slate-400">Path &amp; Query</dt>
                <dd className="font-mono text-slate-900 dark:text-slate-100 break-all text-right">
                  {finding.path}
                </dd>
              </div>
            </dl>
          </div>

          {/* Forensic Flags */}
          <div className="lg:col-span-7 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-5">
            <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100 mb-4">
              Link Risk Indicators ({finding.flags.length})
            </h2>

            {finding.flags.length === 0 ? (
              <div className="rounded-lg border border-emerald-200 dark:border-emerald-900/50 bg-emerald-50/70 dark:bg-emerald-950/30 p-4 text-xs text-emerald-800 dark:text-emerald-300">
                No structural spoofing indicators, disposable TLDs, or URL shorteners were flagged. Always confirm the sender identity before signing in.
              </div>
            ) : (
              <div className="divide-y divide-slate-200 dark:divide-slate-800">
                {finding.flags.map((flag) => (
                  <div key={flag.code} className="py-3.5 first:pt-0 last:pb-0">
                    <div className="flex items-center justify-between gap-3">
                      <span className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                        {flag.label}
                      </span>
                      <span
                        className={`text-xs font-medium capitalize ${
                          flag.severity === 'critical'
                            ? 'text-red-700 dark:text-red-400'
                            : flag.severity === 'high'
                            ? 'text-amber-700 dark:text-amber-400'
                            : 'text-blue-700 dark:text-blue-400'
                        }`}
                      >
                        {flag.severity} severity
                      </span>
                    </div>
                    <p className="mt-1 text-xs leading-relaxed text-slate-600 dark:text-slate-400">
                      {flag.detail}
                    </p>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
