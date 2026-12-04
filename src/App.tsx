import { useCallback, useEffect, useMemo, useState } from 'react';
import { motion, AnimatePresence } from 'motion/react';
import type { User } from 'firebase/auth';
import {
  Mail,
  MessageCircle,
  MessageSquare,
  Moon,
  Sun,
  Sparkles,
  BookmarkPlus,
  Eraser,
  Check,
  AlertCircle,
  Radio,
} from 'lucide-react';
import type {
  AiDeepAnalysis,
  ChannelWebhookStatus,
  LiveFeedItem,
  MessageChannel,
  SamplePreset,
  ScanRecord,
  UrlFinding,
} from './types/scam.ts';
import { analyzeMessageDeterministic } from './utils/scamDetector.ts';
import {
  extractGmailBodyText,
  formatPhoneNumberDisplay,
  normalizePhoneNumber,
} from './utils/webhookParsers.ts';
import { INITIAL_SCAN_LEDGER, SAMPLE_PRESETS } from './data/presets.ts';
import {
  getGmailAccessToken,
  initGmailAuth,
  signInWithGmail,
  signOutGmail,
} from './lib/gmailAuth.ts';
import { MessagePreview } from './components/MessagePreview.tsx';
import { ForensicPanel } from './components/ForensicPanel.tsx';
import { UrlForensicsView } from './components/UrlForensicsView.tsx';
import { ScanLedgerView } from './components/ScanLedgerView.tsx';
import { RuleMatrixView } from './components/RuleMatrixView.tsx';
import { LiveChannelsView } from './components/LiveChannelsView.tsx';

type ActiveTab = 'inspector' | 'channels' | 'urls' | 'ledger' | 'rules';

const LEDGER_STORAGE_KEY = 'verifex_scan_ledger_v1';
const THEME_STORAGE_KEY = 'verifex_theme_v1';

async function safeParseJson<T>(res: Response): Promise<T | null> {
  try {
    const text = await res.text();
    if (!text.trim()) return null;
    return JSON.parse(text) as T;
  } catch {
    return null;
  }
}

export default function App() {
  const [activeTab, setActiveTab] = useState<ActiveTab>('inspector');
  const [isDark, setIsDark] = useState<boolean>(() => {
    if (typeof window === 'undefined') return true;
    const saved = window.localStorage.getItem(THEME_STORAGE_KEY);
    return saved !== 'light';
  });

  // Active inspector form state (starts with first realistic preset)
  const [channel, setChannel] = useState<MessageChannel>(SAMPLE_PRESETS[0].channel);
  const [sender, setSender] = useState<string>(SAMPLE_PRESETS[0].sender);
  const [subject, setSubject] = useState<string>(SAMPLE_PRESETS[0].subject);
  const [content, setContent] = useState<string>(SAMPLE_PRESETS[0].content);

  // Validation, AI deep scan, and ledger states
  const [formError, setFormError] = useState<string | null>(null);
  const [aiAnalysis, setAiAnalysis] = useState<AiDeepAnalysis | null>(null);
  const [aiLoading, setAiLoading] = useState(false);
  const [aiError, setAiError] = useState<string | null>(null);
  const [savedNotice, setSavedNotice] = useState(false);
  const [focusedUrl, setFocusedUrl] = useState<string>('');

  const [ledger, setLedger] = useState<ScanRecord[]>(() => {
    if (typeof window === 'undefined') return INITIAL_SCAN_LEDGER;
    try {
      const raw = window.localStorage.getItem(LEDGER_STORAGE_KEY);
      if (!raw) return INITIAL_SCAN_LEDGER;
      const parsed = JSON.parse(raw) as ScanRecord[];
      return Array.isArray(parsed) && parsed.length > 0 ? parsed : INITIAL_SCAN_LEDGER;
    } catch {
      return INITIAL_SCAN_LEDGER;
    }
  });

  // Live Channels (Gmail OAuth + WhatsApp/SMS SSE Webhooks)
  const [gmailUser, setGmailUser] = useState<User | null>(null);
  const [gmailNeedsAuth, setGmailNeedsAuth] = useState(true);
  const [gmailLoggingIn, setGmailLoggingIn] = useState(false);
  const [gmailSyncing, setGmailSyncing] = useState(false);
  const [gmailAutoSync, setGmailAutoSync] = useState(true);
  const [gmailError, setGmailError] = useState<string | null>(null);

  const [sseConnected, setSseConnected] = useState(false);
  const [webhookStatus, setWebhookStatus] = useState<ChannelWebhookStatus | null>(null);
  const [liveFeed, setLiveFeed] = useState<LiveFeedItem[]>([]);
  const [webhookTestBusy, setWebhookTestBusy] = useState<'whatsapp' | 'sms' | null>(null);
  const [webhookTestNotice, setWebhookTestNotice] = useState<string | null>(null);
  const [phoneActionBusy, setPhoneActionBusy] = useState<'whatsapp' | 'sms' | null>(null);
  const [phoneErrors, setPhoneErrors] = useState<{ whatsapp: string | null; sms: string | null }>({
    whatsapp: null,
    sms: null,
  });

  useEffect(() => {
    const root = document.documentElement;
    if (isDark) {
      root.classList.add('dark');
      window.localStorage.setItem(THEME_STORAGE_KEY, 'dark');
    } else {
      root.classList.remove('dark');
      window.localStorage.setItem(THEME_STORAGE_KEY, 'light');
    }
  }, [isDark]);

  useEffect(() => {
    try {
      window.localStorage.setItem(LEDGER_STORAGE_KEY, JSON.stringify(ledger));
    } catch {
      // Ignore storage quota errors
    }
  }, [ledger]);

  const mergeLiveItems = useCallback((incoming: LiveFeedItem[]) => {
    if (incoming.length === 0) return;
    setLiveFeed((prev) => {
      const seen = new Set(prev.map((item) => item.externalId));
      const fresh = incoming.filter((item) => !seen.has(item.externalId));
      if (fresh.length === 0) return prev;
      return [...fresh, ...prev].slice(0, 60);
    });
  }, []);

  const syncGmailInbox = useCallback(
    async (explicitToken?: string) => {
      const token = explicitToken ?? getGmailAccessToken();
      if (!token) {
        setGmailNeedsAuth(true);
        return;
      }

      setGmailSyncing(true);
      setGmailError(null);
      try {
        const listRes = await fetch(
          'https://gmail.googleapis.com/gmail/v1/users/me/messages?maxResults=10&q=in:inbox',
          { headers: { Authorization: `Bearer ${token}` } }
        );
        const listData = await safeParseJson<{
          messages?: Array<{ id: string; threadId: string }>;
          error?: { message?: string; status?: string };
        }>(listRes);

        if (!listRes.ok) {
          const apiMsg = listData?.error?.message ?? '';
          const isApiDisabled =
            apiMsg.includes('has not been used in project') ||
            apiMsg.includes('it is disabled');
          if (listRes.status === 401 || (listRes.status === 403 && !isApiDisabled)) {
            setGmailNeedsAuth(true);
          }
          setGmailError(
            apiMsg
              ? `Gmail API error (${listRes.status}): ${apiMsg}`
              : listRes.status === 401 || listRes.status === 403
                ? 'Gmail session expired or missing permission. Please sign in with Google again.'
                : `Failed to sync Gmail inbox (HTTP ${listRes.status}).`
          );
          return;
        }

        const stubs = Array.isArray(listData?.messages) ? listData.messages.slice(0, 10) : [];
        const fetched = await Promise.all(
          stubs.map(async (stub): Promise<LiveFeedItem | null> => {
            const msgRes = await fetch(
              `https://gmail.googleapis.com/gmail/v1/users/me/messages/${encodeURIComponent(
                stub.id
              )}?format=full`,
              { headers: { Authorization: `Bearer ${token}` } }
            );
            if (!msgRes.ok) return null;

            const msg = await safeParseJson<{
              id: string;
              snippet?: string;
              internalDate?: string;
              payload?: {
                headers?: Array<{ name?: string; value?: string }>;
                mimeType?: string;
                body?: { data?: string };
                parts?: Array<{ mimeType?: string; body?: { data?: string } }>;
              };
            }>(msgRes);
            if (!msg?.id) return null;

            const headers = msg.payload?.headers ?? [];
            const getHeader = (name: string) =>
              headers.find((h) => h.name?.toLowerCase() === name.toLowerCase())?.value ?? '';

            const sender = getHeader('From') || 'Unknown Sender';
            const subject = getHeader('Subject') || '(No subject)';
            const content = extractGmailBodyText(msg.payload, msg.snippet || '').slice(0, 8000);
            const receivedAt = msg.internalDate
              ? new Date(Number(msg.internalDate)).toISOString()
              : new Date().toISOString();

            const deterministic = analyzeMessageDeterministic({
              channel: 'email',
              sender,
              subject,
              content,
            });

            return {
              id: `gmail-${msg.id}`,
              externalId: `gmail:${msg.id}`,
              source: 'gmail',
              channel: 'email',
              sender,
              subject,
              content,
              receivedAt,
              deterministic,
            };
          })
        );

        const scannedItems = fetched
          .filter((item): item is LiveFeedItem => item !== null)
          .sort(
            (a, b) => new Date(b.receivedAt).getTime() - new Date(a.receivedAt).getTime()
          );

        if (scannedItems.length > 0) {
          mergeLiveItems(scannedItems);
          // Mirror scanned metadata to server SSE feed without sending OAuth tokens
          fetch('/api/events/ingest', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ items: scannedItems }),
          }).catch(() => {
            // Best-effort SSE broadcast sync
          });
        }
      } catch (err: unknown) {
        setGmailError(
          err instanceof Error ? `Gmail sync error: ${err.message}` : 'Gmail sync error.'
        );
      } finally {
        setGmailSyncing(false);
      }
    },
    [mergeLiveItems]
  );

  // Initialize Firebase Gmail auth listener
  useEffect(() => {
    const unsubscribe = initGmailAuth(
      (user, token) => {
        setGmailUser(user);
        setGmailNeedsAuth(false);
        void syncGmailInbox(token);
      },
      () => {
        setGmailNeedsAuth(true);
      }
    );
    return () => unsubscribe();
  }, [syncGmailInbox]);

  // Real-time Gmail inbox polling when signed in and Auto-Sync is enabled
  useEffect(() => {
    if (!gmailUser || gmailNeedsAuth || !gmailAutoSync) return;
    const intervalId = window.setInterval(() => {
      void syncGmailInbox();
    }, 15000);
    return () => window.clearInterval(intervalId);
  }, [gmailUser, gmailNeedsAuth, gmailAutoSync, syncGmailInbox]);

  // Fetch webhook configuration and subscribe to real-time SSE stream
  useEffect(() => {
    let active = true;
    fetch('/api/channels/status')
      .then((res) => (res.ok ? res.json() : null))
      .then((data: ChannelWebhookStatus | null) => {
        if (active && data) setWebhookStatus(data);
      })
      .catch(() => {
        // Ignore transient status fetch failure
      });

    const source = new EventSource('/api/events/stream');
    source.onopen = () => {
      if (active) setSseConnected(true);
    };
    source.onerror = () => {
      if (active) setSseConnected(false);
    };
    source.addEventListener('init', (event) => {
      if (!active) return;
      try {
        const parsed = JSON.parse((event as MessageEvent).data) as { items?: LiveFeedItem[] };
        if (Array.isArray(parsed.items)) {
          mergeLiveItems(parsed.items);
        }
      } catch {
        // Ignore malformed init payload
      }
    });
    source.addEventListener('message', (event) => {
      if (!active) return;
      try {
        const item = JSON.parse((event as MessageEvent).data) as LiveFeedItem;
        if (item?.externalId) {
          mergeLiveItems([item]);
        }
      } catch {
        // Ignore malformed message event
      }
    });
    source.addEventListener('channels', (event) => {
      if (!active) return;
      try {
        const status = JSON.parse((event as MessageEvent).data) as ChannelWebhookStatus;
        if (status && typeof status === 'object') {
          setWebhookStatus(status);
        }
      } catch {
        // Ignore malformed channel status event
      }
    });

    return () => {
      active = false;
      source.close();
    };
  }, [mergeLiveItems]);

  // Fallback status & feed sync while WhatsApp is pairing/connecting, SMS is listening, or SSE is disconnected
  const waState = webhookStatus?.whatsappState;
  const smsListening = Boolean(webhookStatus?.smsPhone && !webhookStatus?.smsVerified);
  useEffect(() => {
    const needsSync =
      !sseConnected ||
      waState === 'connecting' ||
      waState === 'pairing' ||
      (activeTab === 'channels' && smsListening);
    if (!needsSync) return;

    const syncNow = () => {
      fetch('/api/channels/status')
        .then((res) => (res.ok ? safeParseJson<ChannelWebhookStatus>(res) : null))
        .then((data) => {
          if (data) setWebhookStatus(data);
        })
        .catch(() => {
          // Ignore transient polling error
        });

      fetch('/api/events/feed')
        .then((res) => (res.ok ? safeParseJson<{ items?: LiveFeedItem[] }>(res) : null))
        .then((data) => {
          if (data && Array.isArray(data.items)) {
            mergeLiveItems(data.items);
          }
        })
        .catch(() => {
          // Ignore transient polling error
        });
    };

    const intervalId = window.setInterval(syncNow, 2500);
    return () => window.clearInterval(intervalId);
  }, [sseConnected, waState, smsListening, activeTab, mergeLiveItems]);

  // Zero-latency deterministic analysis on every keystroke
  const deterministic = useMemo(
    () =>
      analyzeMessageDeterministic({
        channel,
        sender,
        subject,
        content,
      }),
    [channel, sender, subject, content]
  );

  const hasContent = content.trim().length > 0;

  const resetComposer = () => {
    setActiveTab('inspector');
    setSender('');
    setSubject('');
    setContent('');
    setFormError(null);
    setAiAnalysis(null);
    setAiError(null);
    setSavedNotice(false);
  };

  const applyPreset = (preset: SamplePreset) => {
    setActiveTab('inspector');
    setChannel(preset.channel);
    setSender(preset.sender);
    setSubject(preset.subject);
    setContent(preset.content);
    setFormError(null);
    setAiAnalysis(null);
    setAiError(null);
    setSavedNotice(false);
  };

  const handleChannelChange = (nextChannel: MessageChannel) => {
    setChannel(nextChannel);
    setAiAnalysis(null);
    setAiError(null);
  };

  const saveCurrentToLedger = (attachedAi?: AiDeepAnalysis) => {
    const newRecord: ScanRecord = {
      id: `scan-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
      channel,
      sender: sender.trim(),
      subject: subject.trim(),
      content: content.trim(),
      deterministic,
      aiAnalysis: attachedAi ?? aiAnalysis ?? undefined,
      createdAt: new Date().toISOString(),
    };
    setLedger((prev) => [newRecord, ...prev]);
    setSavedNotice(true);
    setTimeout(() => setSavedNotice(false), 2200);
  };

  const handleSaveSnapshot = () => {
    if (!hasContent) {
      setFormError('Enter a message to analyze before saving it to the Scan Ledger.');
      return;
    }
    setFormError(null);
    saveCurrentToLedger();
  };

  const handleRunDeepAi = async () => {
    if (!hasContent) {
      setFormError('Enter a message body before running a Deep AI Inspection.');
      return;
    }

    setFormError(null);
    setAiLoading(true);
    setAiError(null);

    try {
      const response = await fetch('/api/analyze', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          channel,
          sender,
          subject,
          content,
        }),
      });

      const payload = await safeParseJson<{
        aiAnalysis?: AiDeepAnalysis;
        error?: string;
      }>(response);

      if (!response.ok || !payload?.aiAnalysis) {
        setAiAnalysis(null);
        setAiError(
          payload?.error ||
            `Deep AI inspection could not be completed (HTTP ${response.status}). Heuristic analysis remains active.`
        );
        return;
      }

      setAiAnalysis(payload.aiAnalysis);
      saveCurrentToLedger(payload.aiAnalysis);
    } catch (err: unknown) {
      setAiAnalysis(null);
      setAiError(
        err instanceof Error
          ? `Network error contacting inspection service: ${err.message}`
          : 'Network error contacting inspection service.'
      );
    } finally {
      setAiLoading(false);
    }
  };

  const handleInspectUrlInTab = (url: UrlFinding) => {
    setFocusedUrl(url.rawUrl);
    setActiveTab('urls');
  };

  const handleLoadRecord = (record: ScanRecord) => {
    setChannel(record.channel);
    setSender(record.sender);
    setSubject(record.subject);
    setContent(record.content);
    setAiAnalysis(record.aiAnalysis ?? null);
    setAiError(null);
    setFormError(null);
    setActiveTab('inspector');
  };

  const handleToggleStar = (id: string) => {
    setLedger((prev) =>
      prev.map((rec) => (rec.id === id ? { ...rec, starred: !rec.starred } : rec))
    );
  };

  const handleDeleteRecord = (id: string) => {
    setLedger((prev) => prev.filter((rec) => rec.id !== id));
  };

  const handleGmailSignIn = async () => {
    setGmailLoggingIn(true);
    setGmailError(null);
    try {
      const { user, accessToken } = await signInWithGmail();
      setGmailUser(user);
      setGmailNeedsAuth(false);
      await syncGmailInbox(accessToken);
    } catch (err: unknown) {
      setGmailError(
        err instanceof Error ? err.message : 'Unable to sign in with Google.'
      );
    } finally {
      setGmailLoggingIn(false);
    }
  };

  const handleGmailSignOut = async () => {
    await signOutGmail();
    setGmailUser(null);
    setGmailNeedsAuth(true);
    setGmailError(null);
  };

  const handleInspectLiveItem = (item: LiveFeedItem) => {
    setChannel(item.channel);
    setSender(item.sender);
    setSubject(item.subject);
    setContent(item.content);
    setAiAnalysis(null);
    setAiError(null);
    setFormError(null);
    setActiveTab('inspector');
  };

  const handleConnectPhone = async (
    target: 'whatsapp' | 'sms',
    phoneNumber: string
  ): Promise<boolean> => {
    const normalized = normalizePhoneNumber(phoneNumber);
    if (!normalized) {
      setPhoneErrors((prev) => ({
        ...prev,
        [target]:
          'Enter a valid phone number with country code (7–15 digits, e.g. +91 96001 40465 or +1 555 234 5678).',
      }));
      return false;
    }

    setPhoneActionBusy(target);
    setPhoneErrors((prev) => ({ ...prev, [target]: null }));
    setWebhookTestNotice(null);
    try {
      const res = await fetch('/api/channels/connect-phone', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ channel: target, phoneNumber: normalized }),
      });
      const data = await safeParseJson<{
        ok?: boolean;
        status?: ChannelWebhookStatus;
        error?: string;
      }>(res);
      if (data?.status) {
        setWebhookStatus(data.status);
      }
      if (!res.ok || data?.ok === false) {
        setPhoneErrors((prev) => ({
          ...prev,
          [target]: data?.error || `Could not connect ${target} phone number (HTTP ${res.status}).`,
        }));
        return false;
      }
      return true;
    } catch (err: unknown) {
      setPhoneErrors((prev) => ({
        ...prev,
        [target]:
          err instanceof Error ? err.message : 'Network error connecting phone number.',
      }));
      return false;
    } finally {
      setPhoneActionBusy(null);
    }
  };

  const handleDisconnectPhone = async (target: 'whatsapp' | 'sms') => {
    setPhoneActionBusy(target);
    setPhoneErrors((prev) => ({ ...prev, [target]: null }));
    try {
      const res = await fetch('/api/channels/disconnect-phone', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ channel: target }),
      });
      const data = await safeParseJson<{
        ok?: boolean;
        status?: ChannelWebhookStatus;
      }>(res);
      if (res.ok && data?.status) {
        setWebhookStatus(data.status);
      }
    } finally {
      setPhoneActionBusy(null);
    }
  };

  const handleSendTestWebhook = async (target: 'whatsapp' | 'sms') => {
    setWebhookTestBusy(target);
    setWebhookTestNotice(null);
    const activePhone =
      target === 'whatsapp' ? webhookStatus?.whatsappPhone : webhookStatus?.smsPhone;
    const formattedPhone = activePhone ? formatPhoneNumberDisplay(activePhone) : '';
    try {
      const res = await fetch('/api/channels/test-webhook', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ channel: target, phoneNumber: activePhone ?? undefined }),
      });
      const data = await safeParseJson<{ error?: string }>(res);
      if (!res.ok) {
        throw new Error(data?.error || `Test message failed (HTTP ${res.status}).`);
      }
      setWebhookTestNotice(
        target === 'whatsapp'
          ? `Incoming WhatsApp alert for ${formattedPhone} scanned and streamed live below.`
          : `Incoming SMS alert for ${formattedPhone} scanned and streamed live below.`
      );
    } catch (err: unknown) {
      setWebhookTestNotice(
        err instanceof Error ? err.message : 'Failed to test phone channel.'
      );
    } finally {
      setWebhookTestBusy(null);
    }
  };

  return (
    <div className="min-h-screen flex flex-col bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100">
      {/* Strict 3-Zone Top Bar Contract */}
      <header className="sticky top-0 z-30 border-b border-slate-200 dark:border-slate-800 bg-white/95 dark:bg-slate-900/95 backdrop-blur-sm">
        <div className="max-w-7xl mx-auto px-4 sm:px-6 h-16 flex items-center justify-between gap-8">
          {/* Zone 1: Single-element brand wordmark */}
          <a
            href="#top"
            onClick={(e) => {
              e.preventDefault();
              setActiveTab('inspector');
            }}
            className="font-display text-lg font-bold tracking-tight text-slate-900 dark:text-white whitespace-nowrap shrink-0"
          >
            Scam Sentry
          </a>

          {/* Zone 2: 5 concise single-line text nav links */}
          <nav
            aria-label="Primary sections"
            className="hidden md:flex items-center gap-7 text-sm font-medium"
          >
            {(
              [
                { id: 'inspector', label: 'Live Inspector' },
                { id: 'channels', label: 'Live Channels' },
                { id: 'urls', label: 'URL Forensics' },
                { id: 'ledger', label: 'Scan Ledger' },
                { id: 'rules', label: 'Rule Matrix' },
              ] as const
            ).map((item) => {
              const active = activeTab === item.id;
              return (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => setActiveTab(item.id)}
                  aria-current={active ? 'page' : undefined}
                  className={`py-1 border-b-2 transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                    active
                      ? 'border-blue-600 text-slate-900 dark:text-white font-semibold'
                      : 'border-transparent text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100'
                  }`}
                >
                  {item.label}
                </button>
              );
            })}
          </nav>

          {/* Zone 3: 1 primary action */}
          <div className="shrink-0">
            <button
              type="button"
              onClick={resetComposer}
              className="px-4 py-2 rounded-lg bg-slate-900 dark:bg-blue-600 text-white text-xs font-medium hover:bg-slate-800 dark:hover:bg-blue-500 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              New Scan
            </button>
          </div>
        </div>

        {/* Mobile navigation strip */}
        <nav
          aria-label="Mobile sections"
          className="md:hidden border-t border-slate-200 dark:border-slate-800 px-3 py-1.5 grid grid-cols-5 gap-1 text-[11px] font-medium"
        >
          {(
            [
              { id: 'inspector', label: 'Inspector' },
              { id: 'channels', label: 'Channels' },
              { id: 'urls', label: 'URLs' },
              { id: 'ledger', label: 'Ledger' },
              { id: 'rules', label: 'Rules' },
            ] as const
          ).map((item) => (
            <button
              key={item.id}
              type="button"
              onClick={() => setActiveTab(item.id)}
              className={`py-1.5 px-1 rounded-md text-center whitespace-nowrap truncate cursor-pointer ${
                activeTab === item.id
                  ? 'bg-slate-900 text-white dark:bg-blue-600'
                  : 'text-slate-600 dark:text-slate-400'
              }`}
            >
              {item.label}
            </button>
          ))}
        </nav>
      </header>

      <main className="flex-1 max-w-7xl w-full mx-auto px-4 sm:px-6 py-6">
        {/* Workspace Toolbar */}
        <div className="mb-6 flex flex-col lg:flex-row lg:items-center lg:justify-between gap-3 pb-5 border-b border-slate-200 dark:border-slate-800">
          <div className="flex flex-wrap items-center gap-3">
            {activeTab === 'inspector' ? (
              <>
                <div
                  className="flex items-center gap-1 p-1 rounded-lg bg-slate-200/70 dark:bg-slate-800 shrink-0"
                  role="group"
                  aria-label="Message channel"
                >
                  {(
                    [
                      { id: 'email', label: 'Email', Icon: Mail },
                      { id: 'whatsapp', label: 'WhatsApp', Icon: MessageCircle },
                      { id: 'sms', label: 'SMS', Icon: MessageSquare },
                    ] as const
                  ).map(({ id, label, Icon }) => (
                    <button
                      key={id}
                      type="button"
                      onClick={() => handleChannelChange(id)}
                      className={`inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                        channel === id
                          ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 shadow-xs'
                          : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100'
                      }`}
                    >
                      <Icon className="w-3.5 h-3.5" aria-hidden="true" />
                      <span>{label}</span>
                    </button>
                  ))}
                </div>

                <div className="flex flex-wrap items-center gap-1.5">
                  <span className="text-xs text-slate-500 dark:text-slate-400 mr-0.5">
                    Samples:
                  </span>
                  {SAMPLE_PRESETS.map((preset) => (
                    <button
                      key={preset.id}
                      type="button"
                      onClick={() => applyPreset(preset)}
                      className="px-2.5 py-1.5 rounded-md border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 text-xs font-medium text-slate-700 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
                    >
                      {preset.label}
                    </button>
                  ))}
                </div>
              </>
            ) : (
              <div className="text-xs text-slate-500 dark:text-slate-400">
                Real-Time Scam &amp; Phishing Forensics · {ledger.length} scans logged
              </div>
            )}
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={() => setActiveTab('channels')}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 text-xs font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              <Radio
                className={`w-3.5 h-3.5 ${
                  sseConnected ? 'text-emerald-500' : 'text-amber-500'
                }`}
                aria-hidden="true"
              />
              <span>
                {(() => {
                  const connectedCount = [
                    Boolean(gmailUser && !gmailNeedsAuth),
                    Boolean(
                      webhookStatus?.whatsappPhone &&
                        webhookStatus?.whatsappState === 'connected'
                    ),
                    Boolean(webhookStatus?.smsPhone),
                  ].filter(Boolean).length;
                  if (connectedCount === 3) return `3 Apps Live (${liveFeed.length})`;
                  if (connectedCount > 0) return `${connectedCount}/3 Connected (${liveFeed.length})`;
                  return `Live Channels (${liveFeed.length})`;
                })()}
              </span>
            </button>

            <button
              type="button"
              onClick={() => setIsDark((prev) => !prev)}
              aria-label={isDark ? 'Switch to light theme' : 'Switch to dark theme'}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 text-xs font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              {isDark ? (
                <>
                  <Sun className="w-3.5 h-3.5" aria-hidden="true" />
                  <span>Light Theme</span>
                </>
              ) : (
                <>
                  <Moon className="w-3.5 h-3.5" aria-hidden="true" />
                  <span>Dark Theme</span>
                </>
              )}
            </button>
          </div>
        </div>

        <AnimatePresence mode="wait">
          {activeTab === 'inspector' && (
            <motion.div
              key="inspector"
              initial={{ opacity: 0, y: 6 }}
              animate={{ opacity: 1, y: 0 }}
              exit={{ opacity: 0, y: -4 }}
              transition={{ duration: 0.18, ease: [0.16, 1, 0.3, 1] }}
              className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start"
            >
              {/* Left Column: Composer & Live X-Ray Preview */}
              <div className="lg:col-span-7 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-6 space-y-5">
                <div className="flex items-start justify-between gap-4">
                  <div className="min-w-0">
                    <h1 className="text-xl font-semibold tracking-tight text-slate-900 dark:text-slate-100 text-balance">
                      Message &amp; Link Inspector
                    </h1>
                    <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
                      Paste an email, WhatsApp message, or SMS below. Fraudulent cues and links are analyzed live as you type.
                    </p>
                  </div>
                  <button
                    type="button"
                    onClick={resetComposer}
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md border border-slate-200 dark:border-slate-700 text-xs font-medium text-slate-600 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-slate-800 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
                  >
                    <Eraser className="w-3.5 h-3.5" aria-hidden="true" />
                    <span>Clear</span>
                  </button>
                </div>

                <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                  <div>
                    <label
                      htmlFor="sender-input"
                      className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5"
                    >
                      {channel === 'email'
                        ? 'Sender Name & Email'
                        : channel === 'whatsapp'
                        ? 'Contact / Phone Number'
                        : 'Sender Number / Shortcode'}
                    </label>
                    <input
                      id="sender-input"
                      type="text"
                      value={sender}
                      onChange={(e) => setSender(e.target.value)}
                      placeholder={
                        channel === 'email'
                          ? 'Support <security@domain.com>'
                          : '+1 (555) 012-3456'
                      }
                      className="w-full h-10 px-3 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-xs text-slate-900 dark:text-slate-100 placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-blue-600"
                    />
                  </div>

                  <div>
                    <label
                      htmlFor="subject-input"
                      className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5"
                    >
                      {channel === 'email' ? 'Email Subject Line' : 'Context / Label (Optional)'}
                    </label>
                    <input
                      id="subject-input"
                      type="text"
                      value={subject}
                      onChange={(e) => setSubject(e.target.value)}
                      placeholder={
                        channel === 'email'
                          ? 'Urgent: Account verification required'
                          : 'Unknown contact alert'
                      }
                      className="w-full h-10 px-3 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-xs text-slate-900 dark:text-slate-100 placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-blue-600"
                    />
                  </div>
                </div>

                <div>
                  <div className="flex items-center justify-between mb-1.5">
                    <label
                      htmlFor="message-content-input"
                      className="block text-xs font-medium text-slate-700 dark:text-slate-300"
                    >
                      Message Body
                    </label>
                    <span className="font-mono text-[11px] tabular-nums text-slate-500 dark:text-slate-400">
                      {content.length} chars · {deterministic.urls.length} URLs
                    </span>
                  </div>
                  <textarea
                    id="message-content-input"
                    rows={6}
                    value={content}
                    onChange={(e) => {
                      setContent(e.target.value);
                      if (formError) setFormError(null);
                      setAiAnalysis(null);
                      setAiError(null);
                    }}
                    placeholder="Paste suspicious email body, WhatsApp chat text, or SMS message here..."
                    className="w-full p-3.5 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-sm leading-relaxed text-slate-900 dark:text-slate-100 placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-blue-600 resize-y"
                  />
                </div>

                {formError && (
                  <div
                    role="alert"
                    className="rounded-lg border border-red-200 dark:border-red-900/60 bg-red-50 dark:bg-red-950/30 px-3.5 py-2.5 flex items-center gap-2 text-xs text-red-700 dark:text-red-300"
                  >
                    <AlertCircle className="w-4 h-4 shrink-0" aria-hidden="true" />
                    <span>{formError}</span>
                  </div>
                )}

                <div className="flex flex-wrap items-center justify-between gap-3">
                  <div className="flex flex-wrap items-center gap-2.5">
                    <button
                      type="button"
                      onClick={handleRunDeepAi}
                      disabled={aiLoading}
                      className="inline-flex items-center gap-2 px-4 py-2.5 rounded-lg bg-blue-600 text-white text-xs font-semibold hover:bg-blue-700 disabled:opacity-60 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
                    >
                      <Sparkles className="w-4 h-4" aria-hidden="true" />
                      <span>
                        {aiLoading ? 'Running Deep AI Inspection...' : 'Run Deep AI Inspection'}
                      </span>
                    </button>

                    <button
                      type="button"
                      onClick={handleSaveSnapshot}
                      className="inline-flex items-center gap-1.5 px-4 py-2.5 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-xs font-medium text-slate-800 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
                    >
                      {savedNotice ? (
                        <>
                          <Check className="w-3.5 h-3.5 text-emerald-600" aria-hidden="true" />
                          <span>Saved to Ledger</span>
                        </>
                      ) : (
                        <>
                          <BookmarkPlus className="w-3.5 h-3.5" aria-hidden="true" />
                          <span>Save to Ledger</span>
                        </>
                      )}
                    </button>
                  </div>

                  <span className="text-xs text-slate-500 dark:text-slate-400">
                    Local heuristic runs continuously · 0ms latency
                  </span>
                </div>

                {/* Inline X-Ray & Simulated Channel Preview */}
                <MessagePreview
                  channel={channel}
                  sender={sender}
                  subject={subject}
                  content={content}
                  spans={deterministic.spans}
                />
              </div>

              {/* Right Column: Live Threat Gauge, Signals & Deep AI Forensic Dossier */}
              <div className="lg:col-span-5">
                <ForensicPanel
                  hasContent={hasContent}
                  deterministic={deterministic}
                  aiAnalysis={aiAnalysis}
                  aiLoading={aiLoading}
                  aiError={aiError}
                  onInspectUrlInTab={handleInspectUrlInTab}
                />
              </div>
            </motion.div>
          )}

          {activeTab === 'channels' && (
            <motion.div
              key="channels"
              initial={{ opacity: 0, y: 6 }}
              animate={{ opacity: 1, y: 0 }}
              exit={{ opacity: 0, y: -4 }}
              transition={{ duration: 0.18, ease: [0.16, 1, 0.3, 1] }}
            >
              <LiveChannelsView
                gmailUser={gmailUser}
                gmailNeedsAuth={gmailNeedsAuth}
                gmailLoggingIn={gmailLoggingIn}
                gmailSyncing={gmailSyncing}
                gmailAutoSync={gmailAutoSync}
                gmailError={gmailError}
                onGmailSignIn={handleGmailSignIn}
                onGmailSignOut={handleGmailSignOut}
                onGmailSyncNow={() => void syncGmailInbox()}
                onToggleGmailAutoSync={() => setGmailAutoSync((v) => !v)}
                sseConnected={sseConnected}
                webhookStatus={webhookStatus}
                onConnectPhone={handleConnectPhone}
                onDisconnectPhone={handleDisconnectPhone}
                phoneActionBusy={phoneActionBusy}
                phoneErrors={phoneErrors}
                liveFeed={liveFeed}
                onInspectLiveItem={handleInspectLiveItem}
                onSendTestWebhook={handleSendTestWebhook}
                webhookTestBusy={webhookTestBusy}
                webhookTestNotice={webhookTestNotice}
              />
            </motion.div>
          )}

          {activeTab === 'urls' && (
            <motion.div
              key="urls"
              initial={{ opacity: 0, y: 6 }}
              animate={{ opacity: 1, y: 0 }}
              exit={{ opacity: 0, y: -4 }}
              transition={{ duration: 0.18, ease: [0.16, 1, 0.3, 1] }}
            >
              <UrlForensicsView initialUrl={focusedUrl} />
            </motion.div>
          )}

          {activeTab === 'ledger' && (
            <motion.div
              key="ledger"
              initial={{ opacity: 0, y: 6 }}
              animate={{ opacity: 1, y: 0 }}
              exit={{ opacity: 0, y: -4 }}
              transition={{ duration: 0.18, ease: [0.16, 1, 0.3, 1] }}
            >
              <ScanLedgerView
                records={ledger}
                onLoadRecord={handleLoadRecord}
                onToggleStar={handleToggleStar}
                onDeleteRecord={handleDeleteRecord}
                onCreateNewScan={resetComposer}
              />
            </motion.div>
          )}

          {activeTab === 'rules' && (
            <motion.div
              key="rules"
              initial={{ opacity: 0, y: 6 }}
              animate={{ opacity: 1, y: 0 }}
              exit={{ opacity: 0, y: -4 }}
              transition={{ duration: 0.18, ease: [0.16, 1, 0.3, 1] }}
            >
              <RuleMatrixView onApplyPreset={applyPreset} />
            </motion.div>
          )}
        </AnimatePresence>
      </main>

      <footer className="border-t border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900">
        <div className="max-w-7xl mx-auto px-4 sm:px-6 py-4 flex flex-wrap items-center justify-between gap-4 text-xs text-slate-500 dark:text-slate-400">
          <span>Scam Sentry · Scam &amp; Phishing Forensics</span>
          <span>Inspects Email, WhatsApp, and SMS payloads locally before submitting optional deep AI review.</span>
        </div>
      </footer>
    </div>
  );
}
