import { useState } from 'react';
import type { HighlightSpan, MessageChannel } from '../types/scam.ts';
import { Mail, MessageCircle, MessageSquare, Eye, Smartphone } from 'lucide-react';

interface MessagePreviewProps {
  channel: MessageChannel;
  sender: string;
  subject: string;
  content: string;
  spans: HighlightSpan[];
  onSelectSpan?: (span: HighlightSpan) => void;
}

const SPAN_STYLES: Record<HighlightSpan['severity'], string> = {
  critical:
    'bg-red-100/90 text-red-900 border-b-2 border-red-600 dark:bg-red-950/70 dark:text-red-200 dark:border-red-500',
  high: 'bg-amber-100/90 text-amber-900 border-b-2 border-amber-600 dark:bg-amber-950/70 dark:text-amber-200 dark:border-amber-500',
  medium:
    'bg-blue-100/80 text-blue-900 border-b-2 border-blue-600 dark:bg-blue-950/60 dark:text-blue-200 dark:border-blue-400',
  low: 'bg-slate-100 text-slate-800 border-b border-slate-400 dark:bg-slate-800 dark:text-slate-200 dark:border-slate-600',
};

function renderAnnotatedText(
  content: string,
  spans: HighlightSpan[],
  onSelectSpan?: (span: HighlightSpan) => void
) {
  if (!content) {
    return (
      <span className="text-slate-400 dark:text-slate-500 italic">
        Highlighted threat phrases and suspicious URLs will appear here in real time as you type.
      </span>
    );
  }

  if (spans.length === 0) {
    return <span>{content}</span>;
  }

  const nodes: React.ReactNode[] = [];
  let cursor = 0;

  spans.forEach((span, idx) => {
    if (span.start > cursor) {
      nodes.push(<span key={`plain-${idx}`}>{content.slice(cursor, span.start)}</span>);
    }

    const slice = content.slice(span.start, span.end);
    nodes.push(
      <button
        key={`span-${idx}-${span.start}`}
        type="button"
        onClick={() => onSelectSpan?.(span)}
        title={`${span.label}: ${span.detail}`}
        className={`inline text-left px-1 py-0.5 rounded-sm font-medium transition-opacity hover:opacity-85 focus-visible:outline-2 focus-visible:outline-blue-600 cursor-pointer ${SPAN_STYLES[span.severity]}`}
      >
        {slice}
      </button>
    );

    cursor = span.end;
  });

  if (cursor < content.length) {
    nodes.push(<span key="plain-tail">{content.slice(cursor)}</span>);
  }

  return nodes;
}

export function MessagePreview({
  channel,
  sender,
  subject,
  content,
  spans,
  onSelectSpan,
}: MessagePreviewProps) {
  const [viewMode, setViewMode] = useState<'xray' | 'simulated'>('xray');
  const [selectedTip, setSelectedTip] = useState<HighlightSpan | null>(null);

  const handleSpanClick = (span: HighlightSpan) => {
    setSelectedTip(span);
    onSelectSpan?.(span);
  };

  return (
    <div className="pt-5 border-t border-slate-200 dark:border-slate-800">
      <div className="flex flex-wrap items-center justify-between gap-3 mb-3">
        <div>
          <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
            Live X-Ray Annotation
          </h3>
          <p className="text-xs text-slate-500 dark:text-slate-400">
            {spans.length > 0
              ? `${spans.length} flagged ${spans.length === 1 ? 'segment' : 'segments'} highlighted inline`
              : 'Click any highlighted link or phrase to inspect its risk rationale'}
          </p>
        </div>

        <div
          className="flex items-center gap-1 p-1 rounded-lg bg-slate-100 dark:bg-slate-800/80"
          role="group"
          aria-label="Preview display mode"
        >
          <button
            type="button"
            onClick={() => setViewMode('xray')}
            className={`inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
              viewMode === 'xray'
                ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 shadow-xs'
                : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
            }`}
          >
            <Eye className="w-3.5 h-3.5" aria-hidden="true" />
            <span>X-Ray View</span>
          </button>
          <button
            type="button"
            onClick={() => setViewMode('simulated')}
            className={`inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
              viewMode === 'simulated'
                ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 shadow-xs'
                : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
            }`}
          >
            <Smartphone className="w-3.5 h-3.5" aria-hidden="true" />
            <span>Channel Frame</span>
          </button>
        </div>
      </div>

      {viewMode === 'xray' ? (
        <div
          data-testid="xray-preview"
          className="rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/60 p-4 text-sm leading-7 text-slate-800 dark:text-slate-200 whitespace-pre-wrap break-words"
        >
          {renderAnnotatedText(content, spans, handleSpanClick)}
        </div>
      ) : (
        <div
          data-testid="channel-frame-preview"
          className="rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-100/70 dark:bg-slate-950 p-4"
        >
          {channel === 'email' && (
            <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 overflow-hidden">
              <div className="px-4 py-3 border-b border-slate-200 dark:border-slate-800 flex items-start justify-between gap-4">
                <div className="min-w-0">
                  <div className="flex items-center gap-2 text-xs text-slate-500 dark:text-slate-400">
                    <Mail className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
                    <span className="truncate font-medium text-slate-800 dark:text-slate-200">
                      {sender || 'Unknown Sender <unverified@example.com>'}
                    </span>
                  </div>
                  <p className="mt-1 text-sm font-semibold text-slate-900 dark:text-slate-100 truncate">
                    {subject || '(No subject)'}
                  </p>
                </div>
                <span className="text-xs text-slate-400 dark:text-slate-500 tabular-nums shrink-0">
                  Inbox Preview
                </span>
              </div>
              <div className="p-4 text-sm leading-6 text-slate-800 dark:text-slate-200 whitespace-pre-wrap break-words">
                {renderAnnotatedText(content, spans, handleSpanClick)}
              </div>
            </div>
          )}

          {channel === 'whatsapp' && (
            <div className="max-w-lg mx-auto rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-900 overflow-hidden">
              <div className="px-4 py-2.5 bg-slate-900 dark:bg-slate-800 text-white flex items-center gap-2.5">
                <MessageCircle className="w-4 h-4 text-emerald-400 shrink-0" aria-hidden="true" />
                <div className="min-w-0">
                  <p className="text-xs font-semibold truncate">
                    {sender || '+1 (555) 000-0000'}
                  </p>
                  <p className="text-[11px] text-slate-300">WhatsApp Thread Preview</p>
                </div>
              </div>
              <div className="p-4">
                <div className="inline-block max-w-full rounded-lg rounded-tl-none border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-800 px-3.5 py-2.5 text-sm leading-6 text-slate-800 dark:text-slate-100 whitespace-pre-wrap break-words">
                  {renderAnnotatedText(content, spans, handleSpanClick)}
                  <div className="mt-1.5 text-right text-[11px] text-slate-400 tabular-nums">
                    Received · Unverified Contact
                  </div>
                </div>
              </div>
            </div>
          )}

          {channel === 'sms' && (
            <div className="max-w-md mx-auto rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 overflow-hidden">
              <div className="px-4 py-2.5 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between">
                <div className="flex items-center gap-2 min-w-0">
                  <MessageSquare className="w-4 h-4 text-blue-600 dark:text-blue-400 shrink-0" aria-hidden="true" />
                  <span className="text-xs font-semibold text-slate-900 dark:text-slate-100 truncate">
                    {sender || 'Unknown SMS Sender'}
                  </span>
                </div>
                <span className="text-[11px] text-slate-400">SMS / MMS</span>
              </div>
              <div className="p-4">
                <div className="rounded-xl rounded-bl-sm bg-slate-100 dark:bg-slate-800 px-3.5 py-2.5 text-sm leading-6 text-slate-800 dark:text-slate-100 whitespace-pre-wrap break-words">
                  {renderAnnotatedText(content, spans, handleSpanClick)}
                </div>
              </div>
            </div>
          )}
        </div>
      )}

      {selectedTip && (
        <div className="mt-3 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 px-3.5 py-2.5 flex items-start justify-between gap-3">
          <div className="text-xs">
            <p className="font-semibold text-slate-900 dark:text-slate-100">
              {selectedTip.label}
            </p>
            <p className="mt-0.5 text-slate-600 dark:text-slate-400">{selectedTip.detail}</p>
          </div>
          <button
            type="button"
            onClick={() => setSelectedTip(null)}
            className="text-xs font-medium text-slate-500 hover:text-slate-900 dark:hover:text-slate-200 whitespace-nowrap shrink-0 cursor-pointer"
          >
            Dismiss
          </button>
        </div>
      )}
    </div>
  );
}
