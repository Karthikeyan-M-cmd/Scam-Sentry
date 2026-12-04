import { useState, type FormEvent } from 'react';
import type { User } from 'firebase/auth';
import type { ChannelWebhookStatus, LiveFeedItem } from '../types/scam.ts';
import { formatPhoneNumberDisplay } from '../utils/webhookParsers.ts';
import {
  Mail,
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
  gmailUser: User | null;
  gmailNeedsAuth: boolean;
  gmailLoggingIn: boolean;
  gmailSyncing: boolean;
  gmailAutoSync: boolean;
  gmailError: string | null;
  onGmailSignIn: () => void;
  onGmailSignOut: () => void;
  onGmailSyncNow: () => void;
  onToggleGmailAutoSync: () => void;
  sseConnected: boolean;
  webhookStatus: ChannelWebhookStatus | null;
  onConnectPhone: (channel: 'whatsapp' | 'sms', phoneNumber: string) => Promise<boolean>;
  onDisconnectPhone: (channel: 'whatsapp' | 'sms') => Promise<void>;
  phoneActionBusy: 'whatsapp' | 'sms' | null;
  phoneErrors: { whatsapp: string | null; sms: string | null };
  liveFeed: LiveFeedItem[];
  onInspectLiveItem: (item: LiveFeedItem) => void;
  onSendTestWebhook: (channel: 'whatsapp' | 'sms') => Promise<void>;
  webhookTestBusy: 'whatsapp' | 'sms' | null;
  webhookTestNotice: string | null;
}

export function LiveChannelsView({
  gmailUser,
  gmailNeedsAuth,
  gmailLoggingIn,
  gmailSyncing,
  gmailAutoSync,
  gmailError,
  onGmailSignIn,
  onGmailSignOut,
  onGmailSyncNow,
  onToggleGmailAutoSync,
  sseConnected,
  webhookStatus,
  onConnectPhone,
  onDisconnectPhone,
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
  const smsRelayKey = webhookStatus?.smsRelayKey ?? null;
  const smsVerified = webhookStatus?.smsVerified ?? false;

  const smsRelayParams = new URLSearchParams();
  if (smsPhone) smsRelayParams.set('number', smsPhone);
  if (smsRelayKey) smsRelayParams.set('key', smsRelayKey);
  const smsUrl = `${baseUrl}${webhookStatus?.smsWebhookPath ?? '/api/webhooks/sms'}${
    smsRelayParams.toString() ? `?${smsRelayParams.toString()}` : ''
  }`;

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
              Connect your Gmail inbox, WhatsApp phone number, and SMS phone number to automatically scan incoming messages in real time.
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

      {/* 3 Channel Cards */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* 1. Gmail Card */}
        <section className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-5 flex flex-col justify-between gap-4">
          <div>
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <Mail className="w-4 h-4 text-blue-500" aria-hidden="true" />
                <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                  Gmail Inbox
                </h2>
              </div>
              <span
                className={`text-xs font-medium ${
                  gmailUser && !gmailNeedsAuth
                    ? 'text-emerald-600 dark:text-emerald-400'
                    : 'text-slate-500 dark:text-slate-400'
                }`}
              >
                {gmailUser && !gmailNeedsAuth ? 'Connected' : 'Not Connected'}
              </span>
            </div>

            <p className="mt-2 text-xs leading-relaxed text-slate-600 dark:text-slate-400">
              Reads recent inbox messages with your permission using read-only Google Workspace access and scans headers, links, and body text.
            </p>

            {gmailUser && !gmailNeedsAuth && (
              <div className="mt-3 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950/60 px-3 py-2 text-xs">
                <p className="font-medium text-slate-900 dark:text-slate-100 truncate">
                  {gmailUser.email || gmailUser.displayName}
                </p>
                <p className="text-slate-500 dark:text-slate-400 mt-0.5">
                  {gmailAutoSync ? 'Auto-sync active (every 15s)' : 'Manual sync enabled'}
                </p>
              </div>
            )}

            {gmailError && (() => {
              const match = gmailError.match(
                /https:\/\/console\.(?:developers|cloud)\.google\.com\/[^\s)]+/
              );
              const consoleUrl = match ? match[0] : null;
              return (
                <div role="alert" className="mt-3 space-y-1.5 text-xs text-red-600 dark:text-red-400">
                  <p className="break-words">{gmailError}</p>
                  {consoleUrl && (
                    <a
                      href={consoleUrl}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="inline-flex items-center gap-1 font-medium text-blue-600 dark:text-blue-400 underline hover:opacity-80"
                    >
                      <span>Enable Gmail API in Google Cloud Console</span>
                      <ArrowUpRight className="w-3.5 h-3.5" aria-hidden="true" />
                    </a>
                  )}
                </div>
              );
            })()}
          </div>

          <div className="pt-3 border-t border-slate-200 dark:border-slate-800 flex flex-wrap items-center gap-2">
            {!gmailUser || gmailNeedsAuth ? (
              <button
                type="button"
                onClick={onGmailSignIn}
                disabled={gmailLoggingIn}
                className="inline-flex items-center gap-2.5 h-10 px-4 rounded-lg border border-slate-300 dark:border-slate-700 bg-white text-slate-900 text-xs font-medium hover:bg-slate-100 disabled:opacity-60 transition-colors cursor-pointer"
              >
                <svg
                  xmlns="http://www.w3.org/2000/svg"
                  viewBox="0 0 48 48"
                  className="w-4 h-4 shrink-0"
                  aria-hidden="true"
                >
                  <path
                    fill="#EA4335"
                    d="M24 9.5c3.54 0 6.71 1.22 9.21 3.6l6.85-6.85C35.9 2.38 30.47 0 24 0 14.62 0 6.51 5.38 2.56 13.22l7.98 6.19C12.43 13.72 17.74 9.5 24 9.5z"
                  />
                  <path
                    fill="#4285F4"
                    d="M46.98 24.55c0-1.57-.15-3.09-.38-4.55H24v9.02h12.94c-.58 2.96-2.26 5.48-4.78 7.18l7.73 6c4.51-4.18 7.09-10.36 7.09-17.65z"
                  />
                  <path
                    fill="#FBBC05"
                    d="M10.53 28.59c-.48-1.45-.76-2.99-.76-4.59s.27-3.14.76-4.59l-7.98-6.19C.92 16.46 0 20.12 0 24c0 3.88.92 7.54 2.56 10.78l7.97-6.19z"
                  />
                  <path
                    fill="#34A853"
                    d="M24 48c6.48 0 11.93-2.13 15.89-5.81l-7.73-6c-2.15 1.45-4.92 2.3-8.16 2.3-6.26 0-11.57-4.22-13.47-9.91l-7.98 6.19C6.51 42.62 14.62 48 24 48z"
                  />
                </svg>
                <span>{gmailLoggingIn ? 'Signing in...' : 'Sign in with Google'}</span>
              </button>
            ) : (
              <>
                <button
                  type="button"
                  onClick={onGmailSyncNow}
                  disabled={gmailSyncing}
                  className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg bg-blue-600 text-white text-xs font-medium hover:bg-blue-700 disabled:opacity-60 transition-colors cursor-pointer"
                >
                  <RefreshCw
                    className={`w-3.5 h-3.5 ${gmailSyncing ? 'animate-spin' : ''}`}
                    aria-hidden="true"
                  />
                  <span>{gmailSyncing ? 'Syncing...' : 'Sync Inbox'}</span>
                </button>
                <button
                  type="button"
                  onClick={onToggleGmailAutoSync}
                  className={`px-3 py-2 rounded-lg border text-xs font-medium transition-colors cursor-pointer ${
                    gmailAutoSync
                      ? 'border-blue-600 bg-blue-50 dark:bg-blue-950/40 text-blue-700 dark:text-blue-300'
                      : 'border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-slate-800'
                  }`}
                >
                  {gmailAutoSync ? 'Auto-Sync On' : 'Auto-Sync Off'}
                </button>
                <button
                  type="button"
                  onClick={onGmailSignOut}
                  aria-label="Disconnect Gmail"
                  className="ml-auto inline-flex items-center gap-1 px-2.5 py-2 rounded-lg text-xs text-slate-500 hover:text-red-500 transition-colors cursor-pointer"
                >
                  <LogOut className="w-3.5 h-3.5" aria-hidden="true" />
                  <span>Disconnect</span>
                </button>
              </>
            )}
          </div>
        </section>

        {/* 2. WhatsApp Phone Number Card */}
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

        {/* 3. SMS Phone Number Card */}
        <section className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-5 flex flex-col justify-between gap-4">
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
                <span
                  className={`text-xs font-medium ${
                    smsPhone
                      ? 'text-emerald-600 dark:text-emerald-400'
                      : 'text-slate-500 dark:text-slate-400'
                  }`}
                >
                  {smsPhone ? (smsVerified ? 'Connected' : 'Listening') : 'Not Connected'}
                </span>
              </div>

              <p className="mt-2 text-xs leading-relaxed text-slate-600 dark:text-slate-400">
                Link your mobile phone number to forward and inspect incoming SMS messages for smishing lures and spoofed links.
              </p>

              {!smsPhone ? (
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
                    Include country code (e.g. +91 or +1) to generate your phone relay endpoint.
                  </p>
                  {phoneErrors.sms && (
                    <p role="alert" className="text-xs text-red-600 dark:text-red-400">
                      {phoneErrors.sms}
                    </p>
                  )}
                </div>
              ) : (
                <div className="mt-3 space-y-2.5">
                  <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950/60 px-3 py-2 text-xs">
                    <p className="font-mono font-medium text-slate-900 dark:text-slate-100 truncate">
                      {formatPhoneNumberDisplay(smsPhone)}
                    </p>
                    <p className="text-slate-500 dark:text-slate-400 mt-0.5">
                      {smsVerified
                        ? 'Live SMS relay verified & active'
                        : 'SMS relay ready — forward phone texts below'}
                    </p>
                  </div>

                  <div>
                    <span className="block text-[11px] font-medium text-slate-500 dark:text-slate-400 mb-1">
                      Phone SMS Relay URL
                    </span>
                    <div className="flex items-center gap-1.5">
                      <code className="flex-1 px-2.5 py-1.5 rounded-md border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950 font-mono text-[11px] text-slate-800 dark:text-slate-200 truncate">
                        {smsUrl}
                      </code>
                      <button
                        type="button"
                        onClick={() => void copyText('sms', smsUrl)}
                        aria-label="Copy SMS relay URL"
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
                      POST JSON <code className="font-mono">{'{ from, body }'}</code> from Android SMS Forwarder, iPhone Shortcuts, or Twilio.
                    </p>
                  </div>
                </div>
              )}
            </div>

            <div className="pt-3 border-t border-slate-200 dark:border-slate-800 flex flex-wrap items-center gap-2">
              {!smsPhone ? (
                <button
                  type="submit"
                  disabled={phoneActionBusy === 'sms'}
                  className="inline-flex items-center gap-1.5 h-10 px-4 rounded-lg bg-blue-600 text-white text-xs font-medium hover:bg-blue-700 disabled:opacity-60 transition-colors cursor-pointer"
                >
                  <Phone className="w-3.5 h-3.5" aria-hidden="true" />
                  <span>{phoneActionBusy === 'sms' ? 'Connecting...' : 'Connect SMS'}</span>
                </button>
              ) : (
                <>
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
                </>
              )}
            </div>
          </form>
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
              Real-time events ingested from Gmail sync and connected WhatsApp &amp; SMS phone numbers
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
              Sign in with Google to scan Gmail, or connect your WhatsApp / SMS phone number above to monitor incoming alerts.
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
