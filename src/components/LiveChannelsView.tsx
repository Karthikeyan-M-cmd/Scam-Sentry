import { useState, type FormEvent } from 'react';
import type { ChannelWebhookStatus, LiveFeedItem } from '../types/scam.ts';
import { formatPhoneNumberDisplay } from '../utils/webhookParsers.ts';
import {
  MessageCircle,
  MessageSquare,
  Phone,
  RefreshCw,
  Copy,
  Check,
  ArrowUpRight,
  LogOut,
  Radio,
  ShieldAlert,
  AlertTriangle,
  ShieldCheck,
  Send,
} from 'lucide-react';

interface LiveChannelsViewProps {
  sseConnected: boolean;
  webhookStatus: ChannelWebhookStatus | null;
  onConnectPhone: (channel: 'whatsapp' | 'sms', phoneNumber: string) => Promise<boolean>;
  onDisconnectPhone: (channel: 'whatsapp' | 'sms') => Promise<void>;
  onForwardSms: (from: string, body: string) => Promise<boolean>;
  phoneActionBusy: 'whatsapp' | 'sms' | null;
  phoneErrors: { whatsapp: string | null; sms: string | null };
  liveFeed: LiveFeedItem[];
  onInspectLiveItem: (item: LiveFeedItem) => void;
  onSendTestWebhook: (channel: 'whatsapp' | 'sms') => Promise<void>;
  webhookTestBusy: 'whatsapp' | 'sms' | null;
  webhookTestNotice: string | null;
}

export function LiveChannelsView({
  sseConnected,
  webhookStatus,
  onConnectPhone,
  onDisconnectPhone,
  onForwardSms,
  phoneActionBusy,
  phoneErrors,
  liveFeed,
  onInspectLiveItem,
  onSendTestWebhook,
  webhookTestBusy,
  webhookTestNotice,
}: LiveChannelsViewProps) {
  const [copiedTarget, setCopiedTarget] = useState<'pairing' | 'sms' | null>(null);
  const [whatsappInput, setWhatsappInput] = useState('');
  const [smsInput, setSmsInput] = useState('');
  const [forwardSenderInput, setForwardSenderInput] = useState('');
  const [forwardBodyInput, setForwardBodyInput] = useState('');
  const [forwardBusy, setForwardBusy] = useState(false);

  const baseUrl =
    (typeof window !== 'undefined' && window.location.origin
      ? window.location.origin
      : webhookStatus?.appUrl) || '';
  const whatsappPhone = webhookStatus?.whatsappPhone ?? null;
  const whatsappState = webhookStatus?.whatsappState ?? 'disconnected';
  const whatsappPairingCode = webhookStatus?.whatsappPairingCode ?? null;
  const whatsappQrDataUrl = webhookStatus?.whatsappQrDataUrl ?? null;
  const whatsappStatusError = phoneErrors.whatsapp || webhookStatus?.whatsappError || null;

  const smsPhone = webhookStatus?.smsPhone ?? null;
  const smsStreamState = webhookStatus?.smsStreamState ?? (smsPhone ? 'connected' : 'disconnected');
  const smsQrDataUrl = webhookStatus?.smsQrDataUrl ?? null;
  const smsError = phoneErrors.sms || webhookStatus?.smsError || null;
  const smsRelayKey = webhookStatus?.smsRelayKey ?? null;

  const smsRelayParams = new URLSearchParams();
  if (smsPhone) smsRelayParams.set('number', smsPhone);
  if (smsRelayKey) smsRelayParams.set('key', smsRelayKey);
  const fallbackSmsUrl = `${baseUrl}${webhookStatus?.smsWebhookPath ?? '/api/webhooks/sms'}${
    smsRelayParams.toString() ? `?${smsRelayParams.toString()}` : ''
  }`;
  const smsUrl = webhookStatus?.smsRelayUrl || fallbackSmsUrl;

  const copyText = async (target: 'pairing' | 'sms', value: string) => {
    try {
      await navigator.clipboard.writeText(value);
      setCopiedTarget(target);
      setTimeout(() => setCopiedTarget(null), 1800);
    } catch {
      // Ignore clipboard errors in restricted frames
    }
  };

  const handlePhoneSubmit = async (
    e: FormEvent,
    channel: 'whatsapp' | 'sms',
    rawValue: string
  ) => {
    e.preventDefault();
    const ok = await onConnectPhone(channel, rawValue);
    if (ok) {
      if (channel === 'whatsapp') setWhatsappInput('');
      else setSmsInput('');
    }
  };

  const handleForwardSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setForwardBusy(true);
    try {
      const ok = await onForwardSms(forwardSenderInput, forwardBodyInput);
      if (ok) {
        setForwardSenderInput('');
        setForwardBodyInput('');
      }
    } finally {
      setForwardBusy(false);
    }
  };

  const handlePasteSms = async () => {
    try {
      const clip = await navigator.clipboard.readText();
      if (clip) {
        setForwardBodyInput(clip);
      }
    } catch {
      // Ignore clipboard read restrictions
    }
  };

  return (
    <div className="space-y-6">
      {/* Header Summary */}
      <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-6">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div>
            <h1 className="text-xl font-semibold tracking-tight text-slate-900 dark:text-slate-100">
              Real-Time Channel Connectivity
            </h1>
            <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
              Connect your WhatsApp phone number and SMS phone number to automatically scan incoming messages in real time.
            </p>
          </div>
          <div className="flex items-center gap-2 text-xs font-medium text-slate-600 dark:text-slate-300">
            <Radio
              className={`w-4 h-4 ${
                sseConnected ? 'text-emerald-500' : 'text-amber-500'
              }`}
              aria-hidden="true"
            />
            <span>{sseConnected ? 'Live Stream Connected' : 'Reconnecting Stream...'}</span>
          </div>
        </div>
      </div>

      {/* 2 Channel Cards */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* 1. WhatsApp Phone Number Card */}
        <section className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-5 flex flex-col justify-between gap-4">
          <form
            id="whatsapp-connect-form"
            onSubmit={(e) => void handlePhoneSubmit(e, 'whatsapp', whatsappInput)}
            className="flex-1 flex flex-col justify-between gap-4"
          >
            <div>
              <div className="flex items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <MessageCircle className="w-4 h-4 text-emerald-500" aria-hidden="true" />
                  <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                    WhatsApp
                  </h2>
                </div>
                <span
                  className={`text-xs font-medium ${
                    whatsappState === 'connected'
                      ? 'text-emerald-600 dark:text-emerald-400'
                      : whatsappState === 'pairing' || whatsappState === 'connecting'
                        ? 'text-amber-600 dark:text-amber-400'
                        : whatsappState === 'error'
                          ? 'text-red-600 dark:text-red-400'
                          : 'text-slate-500 dark:text-slate-400'
                  }`}
                >
                  {whatsappState === 'connected'
                    ? 'Connected'
                    : whatsappState === 'pairing'
                      ? 'Pairing Required'
                      : whatsappState === 'connecting'
                        ? 'Connecting...'
                        : whatsappState === 'error'
                          ? 'Needs Retry'
                          : 'Not Connected'}
                </span>
              </div>

              <p className="mt-2 text-xs leading-relaxed text-slate-600 dark:text-slate-400">
                Link your WhatsApp phone number via Linked Devices to stream and scan incoming messages in real time—no Meta app needed.
              </p>

              {!whatsappPhone || whatsappState === 'disconnected' ? (
                <div className="mt-3 space-y-2">
                  <label
                    htmlFor="whatsapp-phone-input"
                    className="block text-[11px] font-medium text-slate-500 dark:text-slate-400"
                  >
                    WhatsApp Phone Number
                  </label>
                  <input
                    id="whatsapp-phone-input"
                    type="tel"
                    inputMode="tel"
                    value={whatsappInput}
                    onChange={(e) => setWhatsappInput(e.target.value)}
                    placeholder="+91 96001 40465"
                    className="w-full h-10 px-3 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono text-xs text-slate-900 dark:text-slate-100 placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-blue-600"
                  />
                  <p className="text-[11px] text-slate-500 dark:text-slate-400">
                    Include country code (e.g. +91 or +1) so WhatsApp can generate your device link code.
                  </p>
                  {whatsappStatusError && (
                    <p role="alert" className="text-xs text-red-600 dark:text-red-400">
                      {whatsappStatusError}
                    </p>
                  )}
                </div>
              ) : (
                <div className="mt-3 space-y-2.5">
                  <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950/60 px-3 py-2 text-xs">
                    <p className="font-mono font-medium text-slate-900 dark:text-slate-100 truncate">
                      {formatPhoneNumberDisplay(whatsappPhone)}
                    </p>
                    <p className="text-slate-500 dark:text-slate-400 mt-0.5">
                      {whatsappState === 'connected'
                        ? 'Linked & listening for incoming messages'
                        : whatsappState === 'pairing'
                          ? 'Enter the code below in WhatsApp Linked Devices'
                          : whatsappState === 'connecting'
                            ? 'Requesting device pairing code...'
                            : 'Session interrupted — retry connection'}
                    </p>
                  </div>

                  {whatsappState === 'pairing' && whatsappPairingCode && (
                    <div className="rounded-lg border border-amber-200 dark:border-amber-900/50 bg-amber-50/70 dark:bg-amber-950/20 p-3 space-y-2">
                      <div className="flex items-center justify-between gap-2">
                        <span className="text-[11px] font-medium text-slate-700 dark:text-slate-300">
                          WhatsApp Pairing Code
                        </span>
                        <button
                          type="button"
                          onClick={() => void copyText('pairing', whatsappPairingCode)}
                          aria-label="Copy WhatsApp pairing code"
                          className="inline-flex items-center gap-1 px-2 py-1 rounded border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-[11px] text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer"
                        >
                          {copiedTarget === 'pairing' ? (
                            <Check className="w-3 h-3 text-emerald-500" aria-hidden="true" />
                          ) : (
                            <Copy className="w-3 h-3" aria-hidden="true" />
                          )}
                          <span>{copiedTarget === 'pairing' ? 'Copied' : 'Copy'}</span>
                        </button>
                      </div>
                      <p className="font-mono text-lg font-bold tracking-widest text-slate-900 dark:text-white">
                        {whatsappPairingCode}
                      </p>
                      <p className="text-[11px] leading-snug text-slate-600 dark:text-slate-400">
                        Open WhatsApp → Linked Devices → Link a Device → Link with phone number instead.
                      </p>
                      {whatsappQrDataUrl && (
                        <details className="text-[11px] text-slate-500 dark:text-slate-400">
                          <summary className="cursor-pointer hover:text-slate-700 dark:hover:text-slate-200 select-none">
                            Show QR code instead
                          </summary>
                          <div className="mt-2 inline-block rounded-md bg-white p-2">
                            <img
                              src={whatsappQrDataUrl}
                              alt="WhatsApp Linked Device QR code"
                              className="w-32 h-32"
                            />
                          </div>
                        </details>
                      )}
                    </div>
                  )}

                  {whatsappStatusError && (
                    <p role="alert" className="text-xs text-red-600 dark:text-red-400 break-words">
                      {whatsappStatusError}
                    </p>
                  )}
                </div>
              )}
            </div>

            <div className="pt-3 border-t border-slate-200 dark:border-slate-800 flex flex-wrap items-center gap-2">
              {!whatsappPhone || whatsappState === 'disconnected' ? (
                <button
                  type="submit"
                  disabled={phoneActionBusy === 'whatsapp'}
                  className="inline-flex items-center gap-1.5 h-10 px-4 rounded-lg bg-blue-600 text-white text-xs font-medium hover:bg-blue-700 disabled:opacity-60 transition-colors cursor-pointer"
                >
                  <Phone className="w-3.5 h-3.5" aria-hidden="true" />
                  <span>
                    {phoneActionBusy === 'whatsapp' ? 'Linking...' : 'Connect WhatsApp'}
                  </span>
                </button>
              ) : (
                <>
                  {whatsappState === 'error' ? (
                    <button
                      type="button"
                      onClick={() => void onConnectPhone('whatsapp', whatsappPhone)}
                      disabled={phoneActionBusy === 'whatsapp'}
                      className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg bg-blue-600 text-white text-xs font-medium hover:bg-blue-700 disabled:opacity-60 transition-colors cursor-pointer"
                    >
                      <RefreshCw className="w-3.5 h-3.5" aria-hidden="true" />
                      <span>Retry Link</span>
                    </button>
                  ) : (
                    <button
                      type="button"
                      onClick={() => void onSendTestWebhook('whatsapp')}
                      disabled={webhookTestBusy !== null}
                      className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg border border-slate-200 dark:border-slate-700 text-xs font-medium text-slate-800 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 disabled:opacity-50 transition-colors cursor-pointer"
                    >
                      <Send className="w-3.5 h-3.5" aria-hidden="true" />
                      <span>
                        {webhookTestBusy === 'whatsapp' ? 'Sending...' : 'Test WhatsApp'}
                      </span>
                    </button>
                  )}
                  <button
                    type="button"
                    onClick={() => void onDisconnectPhone('whatsapp')}
                    disabled={phoneActionBusy === 'whatsapp'}
                    aria-label="Disconnect WhatsApp"
                    className="ml-auto inline-flex items-center gap-1 px-2.5 py-2 rounded-lg text-xs text-slate-500 hover:text-red-500 transition-colors cursor-pointer"
                  >
                    <LogOut className="w-3.5 h-3.5" aria-hidden="true" />
                    <span>Disconnect</span>
                  </button>
                </>
              )}
            </div>
          </form>
        </section>

        {/* 2. SMS Phone Number Card */}
        <section className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-5 flex flex-col justify-between gap-4">
          {!smsPhone ? (
            <form
              id="sms-connect-form"
              onSubmit={(e) => void handlePhoneSubmit(e, 'sms', smsInput)}
              className="flex-1 flex flex-col justify-between gap-4"
            >
              <div>
                <div className="flex items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <MessageSquare className="w-4 h-4 text-blue-500" aria-hidden="true" />
                    <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                      SMS
                    </h2>
                  </div>
                  <span className="text-xs font-medium text-slate-500 dark:text-slate-400">
                    Not Connected
                  </span>
                </div>

                <p className="mt-2 text-xs leading-relaxed text-slate-600 dark:text-slate-400">
                  Link your mobile phone number to forward or paste incoming SMS messages and inspect them for smishing lures and spoofed links.
                </p>

                <div className="mt-3 space-y-2">
                  <label
                    htmlFor="sms-phone-input"
                    className="block text-[11px] font-medium text-slate-500 dark:text-slate-400"
                  >
                    SMS Phone Number
                  </label>
                  <input
                    id="sms-phone-input"
                    type="tel"
                    inputMode="tel"
                    value={smsInput}
                    onChange={(e) => setSmsInput(e.target.value)}
                    placeholder="+91 96001 40465"
                    className="w-full h-10 px-3 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono text-xs text-slate-900 dark:text-slate-100 placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-blue-600"
                  />
                  <p className="text-[11px] text-slate-500 dark:text-slate-400">
                    Include country code (e.g. +91 or +1) to connect your number for live SMS scanning.
                  </p>
                  {smsError && (
                    <p role="alert" className="text-xs text-red-600 dark:text-red-400 break-words">
                      {smsError}
                    </p>
                  )}
                </div>
              </div>

              <div className="pt-3 border-t border-slate-200 dark:border-slate-800 flex flex-wrap items-center gap-2">
                <button
                  type="submit"
                  disabled={phoneActionBusy === 'sms'}
                  className="inline-flex items-center gap-1.5 h-10 px-4 rounded-lg bg-blue-600 text-white text-xs font-medium hover:bg-blue-700 disabled:opacity-60 transition-colors cursor-pointer"
                >
                  <Phone className="w-3.5 h-3.5" aria-hidden="true" />
                  <span>{phoneActionBusy === 'sms' ? 'Connecting...' : 'Connect SMS'}</span>
                </button>
              </div>
            </form>
          ) : (
            <div className="flex-1 flex flex-col justify-between gap-4">
              <div>
                <div className="flex items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <MessageSquare className="w-4 h-4 text-blue-500" aria-hidden="true" />
                    <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                      SMS
                    </h2>
                  </div>
                  <span
                    className={`text-xs font-medium ${
                      smsStreamState === 'connected'
                        ? 'text-emerald-600 dark:text-emerald-400'
                        : 'text-amber-600 dark:text-amber-400'
                    }`}
                  >
                    {smsStreamState === 'connected'
                      ? 'Live'
                      : smsStreamState === 'error'
                        ? 'Reconnecting...'
                        : 'Connecting...'}
                  </span>
                </div>

                <p className="mt-2 text-xs leading-relaxed text-slate-600 dark:text-slate-400">
                  Real-time SMS stream is open. Point your phone&apos;s SMS forwarder or iPhone Shortcut to this live relay URL to inspect incoming texts automatically.
                </p>

                <div className="mt-3 space-y-2.5">
                  <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950/60 px-3 py-2 text-xs">
                    <p className="font-mono font-medium text-slate-900 dark:text-slate-100 truncate">
                      {formatPhoneNumberDisplay(smsPhone)}
                    </p>
                    <p className="text-slate-500 dark:text-slate-400 mt-0.5">
                      {smsStreamState === 'connected'
                        ? 'Live stream active — listening for incoming SMS'
                        : smsStreamState === 'error'
                          ? 'Stream interrupted — reconnecting automatically'
                          : 'Opening live SMS stream...'}
                    </p>
                  </div>

                  <div>
                    <span className="block text-[11px] font-medium text-slate-500 dark:text-slate-400 mb-1">
                      Live Phone Relay URL
                    </span>
                    <div className="flex items-center gap-1.5">
                      <code className="flex-1 px-2.5 py-1.5 rounded-md border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950 font-mono text-[11px] text-slate-800 dark:text-slate-200 truncate">
                        {smsUrl}
                      </code>
                      <button
                        type="button"
                        onClick={() => void copyText('sms', smsUrl)}
                        aria-label="Copy live SMS relay URL"
                        className="p-2 rounded-md border border-slate-200 dark:border-slate-800 text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer"
                      >
                        {copiedTarget === 'sms' ? (
                          <Check className="w-3.5 h-3.5 text-emerald-500" aria-hidden="true" />
                        ) : (
                          <Copy className="w-3.5 h-3.5" aria-hidden="true" />
                        )}
                      </button>
                    </div>
                    <p className="mt-1.5 text-[11px] leading-snug text-slate-500 dark:text-slate-400">
                      POST from iPhone Shortcuts (<span className="font-medium">When I get a message</span>) or Android SMS Forwarder. Send sender in <code className="font-mono">Title</code> or JSON <code className="font-mono">{'{ from, body }'}</code>.
                    </p>
                  </div>

                  {smsQrDataUrl && (
                    <details className="text-[11px] text-slate-500 dark:text-slate-400">
                      <summary className="cursor-pointer hover:text-slate-700 dark:hover:text-slate-200 select-none">
                        Show QR code for phone setup
                      </summary>
                      <div className="mt-2 inline-block rounded-md bg-white p-2">
                        <img
                          src={smsQrDataUrl}
                          alt="Live SMS relay QR code"
                          className="w-32 h-32"
                        />
                      </div>
                    </details>
                  )}

                  <details className="text-[11px] text-slate-500 dark:text-slate-400">
                    <summary className="cursor-pointer hover:text-slate-700 dark:hover:text-slate-200 select-none">
                      Forward / paste an SMS manually
                    </summary>
                    <form onSubmit={(e) => void handleForwardSubmit(e)} className="mt-2 space-y-2">
                      <div className="flex items-center justify-end">
                        <button
                          type="button"
                          onClick={() => void handlePasteSms()}
                          className="text-[11px] font-medium text-blue-600 dark:text-blue-400 hover:underline cursor-pointer"
                        >
                          Paste from clipboard
                        </button>
                      </div>
                      <input
                        type="text"
                        value={forwardSenderInput}
                        onChange={(e) => setForwardSenderInput(e.target.value)}
                        placeholder="Sender (e.g. +1 555-842-0194 or USPS)"
                        aria-label="SMS sender"
                        className="w-full h-8 px-2.5 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-xs text-slate-900 dark:text-slate-100 placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-blue-600"
                      />
                      <textarea
                        rows={2}
                        value={forwardBodyInput}
                        onChange={(e) => setForwardBodyInput(e.target.value)}
                        placeholder="Paste incoming text message to scan..."
                        aria-label="SMS message body"
                        className="w-full p-2.5 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-xs text-slate-900 dark:text-slate-100 placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-blue-600 resize-none"
                      />
                      <button
                        type="submit"
                        disabled={forwardBusy || !forwardBodyInput.trim()}
                        className="w-full inline-flex items-center justify-center gap-1.5 h-8 px-3 rounded-md bg-blue-600 text-white text-xs font-medium hover:bg-blue-700 disabled:opacity-50 transition-colors cursor-pointer"
                      >
                        <Send className="w-3 h-3" aria-hidden="true" />
                        <span>{forwardBusy ? 'Scanning...' : 'Scan & Stream SMS'}</span>
                      </button>
                    </form>
                  </details>

                  {smsError && (
                    <p role="alert" className="text-xs text-red-600 dark:text-red-400 break-words">
                      {smsError}
                    </p>
                  )}
                </div>
              </div>

              <div className="pt-3 border-t border-slate-200 dark:border-slate-800 flex flex-wrap items-center gap-2">
                <button
                  type="button"
                  onClick={() => void onSendTestWebhook('sms')}
                  disabled={webhookTestBusy !== null}
                  className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg border border-slate-200 dark:border-slate-700 text-xs font-medium text-slate-800 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 disabled:opacity-50 transition-colors cursor-pointer"
                >
                  <Send className="w-3.5 h-3.5" aria-hidden="true" />
                  <span>{webhookTestBusy === 'sms' ? 'Sending...' : 'Test SMS'}</span>
                </button>
                <button
                  type="button"
                  onClick={() => void onDisconnectPhone('sms')}
                  disabled={phoneActionBusy === 'sms'}
                  aria-label="Disconnect SMS"
                  className="ml-auto inline-flex items-center gap-1 px-2.5 py-2 rounded-lg text-xs text-slate-500 hover:text-red-500 transition-colors cursor-pointer"
                >
                  <LogOut className="w-3.5 h-3.5" aria-hidden="true" />
                  <span>Disconnect</span>
                </button>
              </div>
            </div>
          )}
        </section>
      </div>

      {webhookTestNotice && (
        <div
          role="status"
          className="rounded-lg border border-blue-200 dark:border-blue-900/60 bg-blue-50 dark:bg-blue-950/30 px-4 py-2.5 text-xs text-blue-800 dark:text-blue-200"
        >
          {webhookTestNotice}
        </div>
      )}

      {/* Live Incoming Stream Table */}
      <section className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 overflow-hidden">
        <div className="px-5 py-4 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between gap-3">
          <div>
            <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              Live Incoming Stream
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              Real-time events ingested from connected WhatsApp &amp; SMS phone numbers
            </p>
          </div>
          <span className="font-mono text-xs tabular-nums text-slate-500 dark:text-slate-400">
            {liveFeed.length} events
          </span>
        </div>

        {liveFeed.length === 0 ? (
          <div className="p-10 text-center">
            <p className="text-sm font-medium text-slate-900 dark:text-slate-100">
              Waiting for incoming messages
            </p>
            <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
              Connect your WhatsApp or SMS phone number above to monitor incoming alerts.
            </p>
          </div>
        ) : (
          <div className="divide-y divide-slate-200 dark:divide-slate-800">
            {liveFeed.map((item) => {
              const v = item.deterministic.verdict;
              const channelLabel =
                item.channel === 'sms'
                  ? 'SMS'
                  : item.channel === 'whatsapp'
                    ? 'WhatsApp'
                    : 'Email';
              return (
                <div
                  key={item.id}
                  className="px-5 py-3.5 flex flex-col sm:flex-row sm:items-center justify-between gap-4 hover:bg-slate-50/70 dark:hover:bg-slate-800/40 transition-colors"
                >
                  <div className="min-w-0 flex-1">
                    <div className="flex flex-wrap items-center gap-2 text-xs">
                      <span className="inline-flex items-center gap-1 font-semibold">
                        {v === 'scam' && (
                          <>
                            <ShieldAlert className="w-3.5 h-3.5 text-red-500" aria-hidden="true" />
                            <span className="text-red-600 dark:text-red-400">Scam</span>
                          </>
                        )}
                        {v === 'suspicious' && (
                          <>
                            <AlertTriangle className="w-3.5 h-3.5 text-amber-500" aria-hidden="true" />
                            <span className="text-amber-600 dark:text-amber-400">Suspicious</span>
                          </>
                        )}
                        {v === 'safe' && (
                          <>
                            <ShieldCheck className="w-3.5 h-3.5 text-emerald-500" aria-hidden="true" />
                            <span className="text-emerald-600 dark:text-emerald-400">Safe</span>
                          </>
                        )}
                      </span>
                      <span aria-hidden="true" className="text-slate-400">·</span>
                      <span className="text-slate-600 dark:text-slate-300">
                        {channelLabel}
                      </span>
                      <span aria-hidden="true" className="text-slate-400">·</span>
                      <span className="font-medium text-slate-900 dark:text-slate-100 truncate">
                        {item.sender}
                      </span>
                      {item.recipientPhone && (
                        <>
                          <span aria-hidden="true" className="text-slate-400">·</span>
                          <span className="font-mono text-[11px] text-slate-500 dark:text-slate-400">
                            To {formatPhoneNumberDisplay(item.recipientPhone)}
                          </span>
                        </>
                      )}
                    </div>
                    <p className="mt-1 text-xs text-slate-600 dark:text-slate-400 truncate">
                      {item.subject ? `${item.subject} — ` : ''}
                      {item.content}
                    </p>
                  </div>

                  <div className="flex items-center gap-4 shrink-0">
                    <span className="font-mono text-xs font-semibold tabular-nums text-slate-900 dark:text-slate-100">
                      {item.deterministic.score}/100
                    </span>
                    <button
                      type="button"
                      onClick={() => onInspectLiveItem(item)}
                      aria-label={`Inspect ${channelLabel} message from ${item.sender}`}
                      className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg border border-slate-200 dark:border-slate-700 text-xs font-medium text-slate-800 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors cursor-pointer"
                    >
                      <span>Inspect</span>
                      <ArrowUpRight className="w-3.5 h-3.5" aria-hidden="true" />
                    </button>
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </section>
    </div>
  );
}
