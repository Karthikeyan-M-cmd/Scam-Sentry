import { useState, useMemo } from 'react';
import type { MessageChannel, RiskVerdict, ScanRecord } from '../types/scam.ts';
import { Search, Star, Trash2, ArrowUpRight, ShieldAlert, AlertTriangle, ShieldCheck } from 'lucide-react';

interface ScanLedgerViewProps {
  records: ScanRecord[];
  onLoadRecord: (record: ScanRecord) => void;
  onToggleStar: (id: string) => void;
  onDeleteRecord: (id: string) => void;
  onCreateNewScan: () => void;
}

const CHANNEL_LABEL: Record<MessageChannel, string> = {
  email: 'Email',
  whatsapp: 'WhatsApp',
  sms: 'SMS',
};

export function ScanLedgerView({
  records,
  onLoadRecord,
  onToggleStar,
  onDeleteRecord,
  onCreateNewScan,
}: ScanLedgerViewProps) {
  const [channelFilter, setChannelFilter] = useState<'all' | MessageChannel>('all');
  const [verdictFilter, setVerdictFilter] = useState<'all' | RiskVerdict>('all');
  const [searchQuery, setSearchQuery] = useState('');

  const filteredRecords = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return records.filter((rec) => {
      if (channelFilter !== 'all' && rec.channel !== channelFilter) return false;
      if (verdictFilter !== 'all' && rec.deterministic.verdict !== verdictFilter) return false;
      if (!q) return true;
      return (
        rec.sender.toLowerCase().includes(q) ||
        rec.subject.toLowerCase().includes(q) ||
        rec.content.toLowerCase().includes(q)
      );
    });
  }, [records, channelFilter, verdictFilter, searchQuery]);

  const counts = useMemo(() => {
    return {
      total: records.length,
      scam: records.filter((r) => r.deterministic.verdict === 'scam').length,
      suspicious: records.filter((r) => r.deterministic.verdict === 'suspicious').length,
      safe: records.filter((r) => r.deterministic.verdict === 'safe').length,
    };
  }, [records]);

  return (
    <div className="space-y-6">
      {/* Header & Metrics Strip */}
      <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-6">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div>
            <h1 className="text-xl font-semibold tracking-tight text-slate-900 dark:text-slate-100">
              Scan Ledger
            </h1>
            <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
              Search and reopen inspected emails, WhatsApp threads, and SMS messages.
            </p>
          </div>
          <div className="flex items-center gap-6 text-xs tabular-nums">
            <div>
              <span className="text-slate-500 dark:text-slate-400 block">Total Scans</span>
              <span className="font-mono text-base font-semibold text-slate-900 dark:text-slate-100">
                {counts.total}
              </span>
            </div>
            <div>
              <span className="text-slate-500 dark:text-slate-400 block">Scams Flagged</span>
              <span className="font-mono text-base font-semibold text-red-600 dark:text-red-400">
                {counts.scam}
              </span>
            </div>
            <div>
              <span className="text-slate-500 dark:text-slate-400 block">Suspicious</span>
              <span className="font-mono text-base font-semibold text-amber-600 dark:text-amber-400">
                {counts.suspicious}
              </span>
            </div>
            <div>
              <span className="text-slate-500 dark:text-slate-400 block">Verified Safe</span>
              <span className="font-mono text-base font-semibold text-emerald-600 dark:text-emerald-400">
                {counts.safe}
              </span>
            </div>
          </div>
        </div>

        {/* Filter & Search Bar */}
        <div className="mt-5 pt-5 border-t border-slate-200 dark:border-slate-800 flex flex-wrap items-center justify-between gap-3">
          <div className="flex flex-wrap items-center gap-3">
            <div
              className="flex items-center gap-1 p-1 rounded-lg bg-slate-100 dark:bg-slate-800/80"
              role="group"
              aria-label="Filter by channel"
            >
              {(['all', 'email', 'whatsapp', 'sms'] as const).map((ch) => (
                <button
                  key={ch}
                  type="button"
                  onClick={() => setChannelFilter(ch)}
                  className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                    channelFilter === ch
                      ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 shadow-xs'
                      : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                  }`}
                >
                  {ch === 'all' ? 'All Channels' : CHANNEL_LABEL[ch]}
                </button>
              ))}
            </div>

            <div
              className="flex items-center gap-1 p-1 rounded-lg bg-slate-100 dark:bg-slate-800/80"
              role="group"
              aria-label="Filter by verdict"
            >
              {(['all', 'scam', 'suspicious', 'safe'] as const).map((v) => (
                <button
                  key={v}
                  type="button"
                  onClick={() => setVerdictFilter(v)}
                  className={`px-3 py-1.5 text-xs font-medium rounded-md capitalize transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                    verdictFilter === v
                      ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 shadow-xs'
                      : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                  }`}
                >
                  {v === 'all' ? 'All Verdicts' : v}
                </button>
              ))}
            </div>
          </div>

          <div className="relative w-full sm:w-64">
            <Search
              className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none"
              aria-hidden="true"
            />
            <label htmlFor="ledger-search" className="sr-only">
              Search scan history
            </label>
            <input
              id="ledger-search"
              type="search"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder="Search sender or text..."
              className="w-full h-9 pl-9 pr-3 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-xs text-slate-900 dark:text-slate-100 placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-blue-600"
            />
          </div>
        </div>
      </div>

      {/* Table or Empty State */}
      {filteredRecords.length === 0 ? (
        <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-10 text-center">
          <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
            No matching scans found
          </h2>
          <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
            Adjust your filters or inspect a new Email, WhatsApp, or SMS message.
          </p>
          <button
            type="button"
            onClick={onCreateNewScan}
            className="mt-4 px-4 py-2 rounded-lg bg-slate-900 dark:bg-blue-600 text-white text-xs font-medium hover:bg-slate-800 dark:hover:bg-blue-500 transition-colors cursor-pointer"
          >
            Inspect New Message
          </button>
        </div>
      ) : (
        <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-slate-200 dark:border-slate-800 text-[11px] font-semibold text-slate-500 dark:text-slate-400">
                  <th className="py-3 px-4">Verdict</th>
                  <th className="py-3 px-4">Channel</th>
                  <th className="py-3 px-4">Sender &amp; Excerpt</th>
                  <th className="py-3 px-4 text-right">Links</th>
                  <th className="py-3 px-4 text-right">Score</th>
                  <th className="py-3 px-4 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 dark:divide-slate-800 text-xs">
                {filteredRecords.map((rec) => {
                  const v = rec.deterministic.verdict;
                  const shortTitle = rec.subject || rec.sender || rec.content.slice(0, 32);
                  return (
                    <tr
                      key={rec.id}
                      className="hover:bg-slate-50/80 dark:hover:bg-slate-800/40 transition-colors"
                    >
                      <td className="py-3 px-4 whitespace-nowrap">
                        <span className="inline-flex items-center gap-1.5 font-medium">
                          {v === 'scam' && (
                            <>
                              <ShieldAlert className="w-3.5 h-3.5 text-red-600 dark:text-red-400" aria-hidden="true" />
                              <span className="text-red-700 dark:text-red-400">Scam</span>
                            </>
                          )}
                          {v === 'suspicious' && (
                            <>
                              <AlertTriangle className="w-3.5 h-3.5 text-amber-600 dark:text-amber-400" aria-hidden="true" />
                              <span className="text-amber-700 dark:text-amber-400">Suspicious</span>
                            </>
                          )}
                          {v === 'safe' && (
                            <>
                              <ShieldCheck className="w-3.5 h-3.5 text-emerald-600 dark:text-emerald-400" aria-hidden="true" />
                              <span className="text-emerald-700 dark:text-emerald-400">Safe</span>
                            </>
                          )}
                        </span>
                      </td>
                      <td className="py-3 px-4 whitespace-nowrap text-slate-600 dark:text-slate-300">
                        {CHANNEL_LABEL[rec.channel]}
                      </td>
                      <td className="py-3 px-4 max-w-md">
                        <p className="font-medium text-slate-900 dark:text-slate-100 truncate">
                          {rec.sender || '(No sender)'}
                          {rec.subject ? ` · ${rec.subject}` : ''}
                        </p>
                        <p className="text-slate-500 dark:text-slate-400 truncate mt-0.5">
                          {rec.content}
                        </p>
                      </td>
                      <td className="py-3 px-4 text-right font-mono tabular-nums text-slate-600 dark:text-slate-300">
                        {rec.deterministic.urls.length}
                      </td>
                      <td className="py-3 px-4 text-right font-mono font-semibold tabular-nums text-slate-900 dark:text-slate-100">
                        {rec.deterministic.score}/100
                      </td>
                      <td className="py-3 px-4 text-right whitespace-nowrap">
                        <div className="inline-flex items-center gap-1.5">
                          <button
                            type="button"
                            onClick={() => onToggleStar(rec.id)}
                            aria-label={`${rec.starred ? 'Unstar' : 'Star'} scan '${shortTitle}'`}
                            className="p-1.5 rounded-md text-slate-400 hover:text-amber-500 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors cursor-pointer"
                          >
                            <Star
                              className={`w-3.5 h-3.5 ${
                                rec.starred ? 'fill-amber-400 text-amber-500' : ''
                              }`}
                              aria-hidden="true"
                            />
                          </button>
                          <button
                            type="button"
                            onClick={() => onLoadRecord(rec)}
                            aria-label={`Open scan '${shortTitle}' in inspector`}
                            className="inline-flex items-center gap-1 px-2.5 py-1 rounded-md border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 font-medium cursor-pointer"
                          >
                            <span>Inspect</span>
                            <ArrowUpRight className="w-3 h-3" aria-hidden="true" />
                          </button>
                          <button
                            type="button"
                            onClick={() => onDeleteRecord(rec.id)}
                            aria-label={`Delete scan '${shortTitle}'`}
                            className="p-1.5 rounded-md text-slate-400 hover:text-red-600 hover:bg-red-50 dark:hover:bg-red-950/40 transition-colors cursor-pointer"
                          >
                            <Trash2 className="w-3.5 h-3.5" aria-hidden="true" />
                          </button>
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
}
