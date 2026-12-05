import 'dotenv/config';
import crypto from 'crypto';
import fs from 'fs';
import express, { type Request, type Response } from 'express';
import path from 'path';
import { fileURLToPath } from 'url';
import { GoogleGenAI, ThinkingLevel, Type } from '@google/genai';
import { createServer as createViteServer } from 'vite';
import QRCode from 'qrcode';
import type {
  AiDeepAnalysis,
  LiveFeedItem,
  MessageChannel,
  SmsStreamState,
} from './src/types/scam.ts';
import { analyzeMessageDeterministic, inspectSingleUrl } from './src/utils/scamDetector.ts';
import {
  normalizePhoneNumber,
  parseLiveSmsRelayEvent,
  parseSmsWebhookPayload,
  parseWhatsAppWebhookPayload,
} from './src/utils/webhookParsers.ts';
import { WhatsAppSessionManager } from './src/lib/whatsappClient.ts';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const PORT = Number(process.env.PORT) || 3000;

interface RawBodyRequest extends Request {
  rawBody?: Buffer;
}

function getGeminiClient(): GoogleGenAI | null {
  const apiKey = process.env.GEMINI_API_KEY;
  if (!apiKey || apiKey === 'MY_GEMINI_API_KEY') {
    return null;
  }
  return new GoogleGenAI({
    apiKey,
    httpOptions: {
      headers: {
        'User-Agent': 'aistudio-build',
      },
    },
  });
}

function verifyTwilioSignature(
  fullUrl: string,
  params: Record<string, unknown>,
  signatureHeader: string | undefined,
  authToken: string
): boolean {
  if (!signatureHeader) return false;
  const sortedKeys = Object.keys(params).sort();
  let data = fullUrl;
  for (const key of sortedKeys) {
    data += key + String(params[key] ?? '');
  }
  const expected = crypto.createHmac('sha1', authToken).update(data).digest('base64');
  const a = Buffer.from(signatureHeader);
  const b = Buffer.from(expected);
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

async function startServer() {
  const app = express();

  // Capture raw body for webhook HMAC validation
  app.use(
    express.json({
      limit: '1mb',
      verify: (req, _res, buf) => {
        (req as RawBodyRequest).rawBody = buf;
      },
    })
  );
  app.use(
    express.urlencoded({
      extended: false,
      limit: '1mb',
      verify: (req, _res, buf) => {
        (req as RawBodyRequest).rawBody = buf;
      },
    })
  );
  app.use(
    express.text({
      type: 'text/*',
      limit: '1mb',
    })
  );

  const coerceWebhookBody = (req: Request): unknown => {
    if (typeof req.body === 'string') {
      const trimmed = req.body.trim();
      if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
        try {
          return JSON.parse(trimmed);
        } catch {
          return { body: trimmed };
        }
      }
      return trimmed ? { body: trimmed } : {};
    }
    if (req.body && typeof req.body === 'object' && Object.keys(req.body).length > 0) {
      return req.body;
    }
    const q = req.query;
    if (q && (typeof q.body === 'string' || typeof q.text === 'string' || typeof q.message === 'string')) {
      return {
        from: typeof q.from === 'string' ? q.from : typeof q.sender === 'string' ? q.sender : undefined,
        body: typeof q.body === 'string' ? q.body : typeof q.text === 'string' ? q.text : q.message,
        to: typeof q.number === 'string' ? q.number : typeof q.phone === 'string' ? q.phone : undefined,
      };
    }
    return req.body;
  };

  const CHANNEL_STATE_FILE = path.resolve('/tmp', 'verifex-channel-state.json');

  interface PersistedChannelState {
    whatsappPhone: string | null;
    smsPhone: string | null;
    smsRelayTopic: string | null;
    smsRelayKey: string | null;
    smsVerified: boolean;
  }

  const loadPersistedChannelState = (): PersistedChannelState => {
    try {
      if (fs.existsSync(CHANNEL_STATE_FILE)) {
        const parsed = JSON.parse(fs.readFileSync(CHANNEL_STATE_FILE, 'utf8')) as Partial<PersistedChannelState>;
        return {
          whatsappPhone: typeof parsed.whatsappPhone === 'string' ? parsed.whatsappPhone : null,
          smsPhone: typeof parsed.smsPhone === 'string' ? parsed.smsPhone : null,
          smsRelayTopic: typeof parsed.smsRelayTopic === 'string' ? parsed.smsRelayTopic : null,
          smsRelayKey: typeof parsed.smsRelayKey === 'string' ? parsed.smsRelayKey : null,
          smsVerified: Boolean(parsed.smsVerified),
        };
      }
    } catch {
      // Ignore corrupt persisted state
    }
    return {
      whatsappPhone: null,
      smsPhone: null,
      smsRelayTopic: null,
      smsRelayKey: null,
      smsVerified: false,
    };
  };

  // Authoritative server-side real-time event feed, connected phone numbers & SSE subscribers
  const liveFeed: LiveFeedItem[] = [];
  const sseClients = new Set<Response>();
  const channelState: PersistedChannelState = loadPersistedChannelState();

  const savePersistedChannelState = () => {
    try {
      fs.writeFileSync(CHANNEL_STATE_FILE, JSON.stringify(channelState), { mode: 0o600 });
    } catch {
      // Ignore transient write errors
    }
  };

  const broadcastLiveItem = (item: LiveFeedItem) => {
    // Idempotency: skip if externalId already ingested
    if (liveFeed.some((existing) => existing.externalId === item.externalId)) {
      return false;
    }
    liveFeed.unshift(item);
    if (liveFeed.length > 50) {
      liveFeed.length = 50;
    }

    const payload = `event: message\ndata: ${JSON.stringify(item)}\n\n`;
    for (const client of sseClients) {
      client.write(payload);
    }
    return true;
  };

  let broadcastChannelStatus = () => {};

  const waManager = new WhatsAppSessionManager({
    onStatusChange: (snap) => {
      if (snap.state === 'connected' && snap.phone) {
        channelState.whatsappPhone = snap.phone;
        savePersistedChannelState();
      } else if (snap.state === 'disconnected') {
        channelState.whatsappPhone = null;
        savePersistedChannelState();
      }
      broadcastChannelStatus();
    },
    onIncomingMessage: (incoming) => {
      const deterministic = analyzeMessageDeterministic({
        channel: 'whatsapp',
        sender: incoming.sender,
        subject: 'WhatsApp Live Message',
        content: incoming.content,
      });

      const item: LiveFeedItem = {
        id: `wa-live-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
        externalId: `wa:${incoming.externalId}`,
        source: 'whatsapp_webhook',
        channel: 'whatsapp',
        sender: incoming.sender,
        recipientPhone: waManager.getSnapshot().phone || channelState.whatsappPhone || undefined,
        subject: 'WhatsApp Live Message',
        content: incoming.content,
        receivedAt: incoming.receivedAt,
        deterministic,
      };
      broadcastLiveItem(item);
    },
  });

  if (channelState.whatsappPhone) {
    void waManager.restoreIfRegistered(channelState.whatsappPhone).then((restored) => {
      if (!restored && waManager.getSnapshot().state === 'disconnected') {
        channelState.whatsappPhone = null;
        savePersistedChannelState();
        broadcastChannelStatus();
      }
    });
  }

  let smsStreamState: SmsStreamState = 'disconnected';
  let smsQrDataUrl: string | null = null;
  let smsError: string | null = null;
  let smsStreamAbort: AbortController | null = null;
  let smsReconnectTimer: ReturnType<typeof setTimeout> | null = null;
  let smsStreamGen = 0;

  const stopSmsLiveStream = () => {
    smsStreamGen += 1;
    if (smsReconnectTimer) {
      clearTimeout(smsReconnectTimer);
      smsReconnectTimer = null;
    }
    if (smsStreamAbort) {
      smsStreamAbort.abort();
      smsStreamAbort = null;
    }
    smsStreamState = 'disconnected';
    smsQrDataUrl = null;
    smsError = null;
  };

  const startSmsLiveStream = async (topic: string, phone: string): Promise<void> => {
    const gen = ++smsStreamGen;
    if (smsReconnectTimer) {
      clearTimeout(smsReconnectTimer);
      smsReconnectTimer = null;
    }
    if (smsStreamAbort) {
      smsStreamAbort.abort();
      smsStreamAbort = null;
    }

    const relayUrl = `https://ntfy.sh/${encodeURIComponent(topic)}`;
    try {
      smsQrDataUrl = await QRCode.toDataURL(relayUrl, { margin: 1, width: 160 });
    } catch {
      smsQrDataUrl = null;
    }

    if (gen !== smsStreamGen) return;

    smsStreamState = 'connecting';
    smsError = null;
    broadcastChannelStatus();

    let lastSeenUnix = 0;

    const runStreamLoop = async (onOpen?: () => void) => {
      while (gen === smsStreamGen) {
        const controller = new AbortController();
        smsStreamAbort = controller;
        try {
          const streamUrl = lastSeenUnix > 0
            ? `${relayUrl}/json?since=${lastSeenUnix}`
            : `${relayUrl}/json`;
          const resp = await fetch(streamUrl, {
            signal: controller.signal,
            headers: { Accept: 'application/x-ndjson' },
          });

          if (!resp.ok || !resp.body) {
            throw new Error(`Live SMS relay returned HTTP ${resp.status}`);
          }

          const reader = resp.body.getReader();
          const decoder = new TextDecoder();
          let buffer = '';

          while (gen === smsStreamGen) {
            const { value, done } = await reader.read();
            if (done) break;
            buffer += decoder.decode(value, { stream: true });
            const lines = buffer.split('\n');
            buffer = lines.pop() ?? '';

            for (const rawLine of lines) {
              const line = rawLine.trim();
              if (!line) continue;
              let evt: {
                id?: unknown;
                time?: unknown;
                event?: unknown;
                title?: unknown;
                message?: unknown;
              };
              try {
                evt = JSON.parse(line) as typeof evt;
              } catch {
                continue;
              }

              if (typeof evt.time === 'number' && Number.isFinite(evt.time)) {
                lastSeenUnix = Math.max(lastSeenUnix, evt.time);
              }

              if (evt.event === 'open') {
                if (gen === smsStreamGen) {
                  smsStreamState = 'connected';
                  smsError = null;
                  broadcastChannelStatus();
                  onOpen?.();
                  onOpen = undefined;
                }
                continue;
              }

              if (evt.event === 'message') {
                const parsed = parseLiveSmsRelayEvent(evt, phone);
                if (!parsed) continue;

                if (channelState.smsPhone && !channelState.smsVerified) {
                  channelState.smsVerified = true;
                  savePersistedChannelState();
                  broadcastChannelStatus();
                }

                const deterministic = analyzeMessageDeterministic({
                  channel: 'sms',
                  sender: parsed.sender,
                  subject: parsed.subject,
                  content: parsed.content,
                });

                const item: LiveFeedItem = {
                  id: `sms-live-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
                  externalId: `sms:${parsed.externalId}`,
                  source: 'sms_webhook',
                  channel: 'sms',
                  sender: parsed.sender,
                  recipientPhone: parsed.recipientPhone || phone,
                  subject: parsed.subject,
                  content: parsed.content,
                  receivedAt: parsed.receivedAt,
                  deterministic,
                };
                broadcastLiveItem(item);
              }
            }
          }
        } catch (err: unknown) {
          if (gen !== smsStreamGen || controller.signal.aborted) {
            return;
          }
          smsStreamState = 'error';
          smsError =
            err instanceof Error
              ? `Reconnecting live SMS stream (${err.message})...`
              : 'Reconnecting live SMS stream...';
          broadcastChannelStatus();
        }

        if (gen !== smsStreamGen) return;
        await new Promise((resolve) => {
          smsReconnectTimer = setTimeout(resolve, 2500);
        });
      }
    };

    await new Promise<void>((resolve) => {
      const timeout = setTimeout(() => resolve(), 2500);
      void runStreamLoop(() => {
        clearTimeout(timeout);
        resolve();
      });
    });
  };

  if (channelState.smsPhone && channelState.smsRelayTopic) {
    void startSmsLiveStream(channelState.smsRelayTopic, channelState.smsPhone);
  }

  const getChannelStatusPayload = () => {
    const rawAppUrl = process.env.APP_URL;
    const appUrl =
      rawAppUrl && rawAppUrl !== 'MY_APP_URL' ? rawAppUrl.replace(/\/$/, '') : '';
    const waSnap = waManager.getSnapshot();

    return {
      appUrl,
      whatsappWebhookPath: '/api/webhooks/whatsapp',
      smsWebhookPath: '/api/webhooks/sms',
      whatsappPhone: waSnap.phone || channelState.whatsappPhone,
      whatsappState: waSnap.state,
      whatsappPairingCode: waSnap.pairingCode,
      whatsappQrDataUrl: waSnap.qrDataUrl,
      whatsappError: waSnap.error,
      smsPhone: channelState.smsPhone,
      smsStreamState: channelState.smsPhone ? smsStreamState : 'disconnected',
      smsRelayUrl:
        channelState.smsPhone && channelState.smsRelayTopic
          ? `https://ntfy.sh/${encodeURIComponent(channelState.smsRelayTopic)}`
          : null,
      smsQrDataUrl,
      smsError,
      smsRelayKey: channelState.smsRelayKey,
      smsVerified: channelState.smsVerified,
      whatsappSignatureRequired: Boolean(
        process.env.TWILIO_AUTH_TOKEN || process.env.WHATSAPP_WEBHOOK_TOKEN
      ),
      twilioSignatureRequired: Boolean(process.env.TWILIO_AUTH_TOKEN),
      aiConfigured: Boolean(
        process.env.GEMINI_API_KEY && process.env.GEMINI_API_KEY !== 'MY_GEMINI_API_KEY'
      ),
    };
  };

  broadcastChannelStatus = () => {
    const payload = `event: channels\ndata: ${JSON.stringify(getChannelStatusPayload())}\n\n`;
    for (const client of sseClients) {
      client.write(payload);
    }
  };

  app.get('/api/health', (_req, res) => {
    res.json({
      ok: true,
      aiConfigured: Boolean(
        process.env.GEMINI_API_KEY && process.env.GEMINI_API_KEY !== 'MY_GEMINI_API_KEY'
      ),
    });
  });

  app.get('/api/channels/status', (_req, res) => {
    res.json(getChannelStatusPayload());
  });

  app.post('/api/channels/connect-phone', async (req, res) => {
    const target = req.body?.channel === 'sms' ? 'sms' : req.body?.channel === 'whatsapp' ? 'whatsapp' : null;
    if (!target) {
      res.status(400).json({ error: 'Channel must be "whatsapp" or "sms".' });
      return;
    }
    const rawPhone = typeof req.body?.phoneNumber === 'string' ? req.body.phoneNumber : '';
    const normalized = normalizePhoneNumber(rawPhone);
    if (!normalized) {
      res.status(400).json({
        error: 'Enter a valid phone number with country code (7–15 digits, e.g. +91 96001 40465 or +1 555 234 5678).',
      });
      return;
    }

    if (target === 'whatsapp') {
      channelState.whatsappPhone = normalized;
      savePersistedChannelState();
      const snap = await waManager.connectPhone(normalized);
      const status = getChannelStatusPayload();
      broadcastChannelStatus();
      res.json({
        ok: snap.state !== 'error',
        channel: target,
        phoneNumber: normalized,
        status,
        ...(snap.error ? { error: snap.error } : {}),
      });
      return;
    }

    const sameNumber = channelState.smsPhone === normalized && channelState.smsRelayTopic;
    channelState.smsPhone = normalized;
    channelState.smsRelayTopic = sameNumber
      ? channelState.smsRelayTopic
      : `scamsentry-sms-${crypto.randomBytes(16).toString('hex')}`;
    channelState.smsRelayKey =
      sameNumber && channelState.smsRelayKey
        ? channelState.smsRelayKey
        : crypto.randomBytes(12).toString('hex');
    channelState.smsVerified = true;
    savePersistedChannelState();

    await startSmsLiveStream(channelState.smsRelayTopic!, normalized);

    broadcastChannelStatus();
    res.json({
      ok: true,
      channel: target,
      phoneNumber: normalized,
      status: getChannelStatusPayload(),
    });
  });

  app.post('/api/channels/disconnect-phone', async (req, res) => {
    const target = req.body?.channel === 'sms' ? 'sms' : req.body?.channel === 'whatsapp' ? 'whatsapp' : null;
    if (!target) {
      res.status(400).json({ error: 'Channel must be "whatsapp" or "sms".' });
      return;
    }
    if (target === 'whatsapp') {
      channelState.whatsappPhone = null;
      savePersistedChannelState();
      await waManager.disconnect();
    } else {
      stopSmsLiveStream();
      channelState.smsPhone = null;
      channelState.smsRelayTopic = null;
      channelState.smsRelayKey = null;
      channelState.smsVerified = false;
      savePersistedChannelState();
    }
    broadcastChannelStatus();
    res.json({
      ok: true,
      channel: target,
      status: getChannelStatusPayload(),
    });
  });

  app.post('/api/channels/sms/forward', (req, res) => {
    if (!channelState.smsPhone) {
      res.status(400).json({ error: 'Connect an SMS phone number first.' });
      return;
    }
    const rawSender = typeof req.body?.from === 'string' ? req.body.from.trim().slice(0, 120) : '';
    const rawBody = typeof req.body?.body === 'string' ? req.body.body.trim().slice(0, 8000) : '';
    if (!rawBody) {
      res.status(400).json({ error: 'Enter or paste the SMS message text to scan.' });
      return;
    }

    const sender = rawSender || 'Forwarded SMS';
    const deterministic = analyzeMessageDeterministic({
      channel: 'sms',
      sender,
      subject: 'SMS Live Message',
      content: rawBody,
    });

    const item: LiveFeedItem = {
      id: `sms-fwd-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
      externalId: `sms:fwd-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
      source: 'sms_webhook',
      channel: 'sms',
      sender,
      recipientPhone: channelState.smsPhone,
      subject: 'SMS Live Message',
      content: rawBody,
      receivedAt: new Date().toISOString(),
      deterministic,
    };

    if (!channelState.smsVerified) {
      channelState.smsVerified = true;
      savePersistedChannelState();
      broadcastChannelStatus();
    }

    broadcastLiveItem(item);
    res.status(200).json({ ok: true, item });
  });

  // Real-time Server-Sent Events stream for WhatsApp, SMS, and synced channel alerts
  app.get('/api/events/stream', (req, res) => {
    res.setHeader('Content-Type', 'text/event-stream');
    res.setHeader('Cache-Control', 'no-cache, no-transform');
    res.setHeader('Connection', 'keep-alive');
    res.setHeader('X-Accel-Buffering', 'no');
    res.flushHeaders?.();

    res.write(`event: init\ndata: ${JSON.stringify({ items: liveFeed })}\n\n`);
    res.write(`event: channels\ndata: ${JSON.stringify(getChannelStatusPayload())}\n\n`);
    sseClients.add(res);

    const heartbeat = setInterval(() => {
      res.write(': heartbeat\n\n');
    }, 25000);

    req.on('close', () => {
      clearInterval(heartbeat);
      sseClients.delete(res);
    });
  });

  app.get('/api/events/feed', (_req, res) => {
    res.json({ items: liveFeed });
  });

  // 1) Real Twilio WhatsApp Sandbox & Automation Webhook Ingestion
  app.get('/api/webhooks/whatsapp', (_req, res) => {
    res.status(200).json({
      ok: true,
      provider: 'Twilio WhatsApp & Automation Webhook',
      endpoint: 'WhatsApp webhook ready',
    });
  });

  app.post('/api/webhooks/whatsapp', (req, res) => {
    const webhookToken = process.env.WHATSAPP_WEBHOOK_TOKEN;
    const twilioAuthToken = process.env.TWILIO_AUTH_TOKEN;
    const providedToken = req.header('x-webhook-token');

    if (webhookToken && providedToken === webhookToken) {
      // Authorized via shared automation webhook token
    } else if (twilioAuthToken) {
      const sig = req.header('x-twilio-signature');
      const baseAppUrl =
        process.env.APP_URL && process.env.APP_URL !== 'MY_APP_URL'
          ? process.env.APP_URL.replace(/\/$/, '')
          : `${req.protocol}://${req.get('host')}`;
      const fullUrl = `${baseAppUrl}${req.originalUrl}`;
      if (
        !verifyTwilioSignature(
          fullUrl,
          (req.body ?? {}) as Record<string, unknown>,
          sig,
          twilioAuthToken
        )
      ) {
        res.status(401).json({
          error: 'Invalid X-Twilio-Signature or X-Webhook-Token for WhatsApp webhook.',
        });
        return;
      }
    } else if (webhookToken) {
      res.status(401).json({ error: 'Invalid or missing X-Webhook-Token header.' });
      return;
    }

    const parsedMessages = parseWhatsAppWebhookPayload(req.body);
    if (parsedMessages.length === 0) {
      res.status(400).json({
        error:
          'No WhatsApp message body found. Expected Twilio WhatsApp { From, Body, MessageSid } or JSON { from, body }.',
      });
      return;
    }

    const queryNumber =
      typeof req.query.number === 'string'
        ? normalizePhoneNumber(req.query.number) ?? undefined
        : typeof req.query.phone === 'string'
        ? normalizePhoneNumber(req.query.phone) ?? undefined
        : undefined;

    const ingested: LiveFeedItem[] = [];
    for (const msg of parsedMessages) {
      const targetPhone = msg.recipientPhone || queryNumber || channelState.whatsappPhone || undefined;
      if (
        channelState.whatsappPhone &&
        targetPhone &&
        targetPhone !== channelState.whatsappPhone
      ) {
        continue;
      }

      const deterministic = analyzeMessageDeterministic({
        channel: 'whatsapp',
        sender: msg.sender,
        subject: msg.subject,
        content: msg.content,
      });

      const item: LiveFeedItem = {
        id: `wa-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
        externalId: `wa:${msg.externalId}`,
        source: 'whatsapp_webhook',
        channel: 'whatsapp',
        sender: msg.sender,
        recipientPhone: targetPhone,
        subject: msg.subject,
        content: msg.content,
        receivedAt: msg.receivedAt,
        deterministic,
      };
      broadcastLiveItem(item);
      ingested.push(item);
    }

    // Return empty TwiML when Twilio WhatsApp form-encoded requests arrive, else JSON
    if (req.is('application/x-www-form-urlencoded')) {
      res.type('text/xml').status(200).send('<Response></Response>');
      return;
    }

    res.status(200).json({ received: ingested.length, items: ingested });
  });

  // 2) Real SMS Phone Relay & Twilio SMS Webhook Ingestion
  app.get('/api/webhooks/sms', (_req, res) => {
    res.status(200).json({
      ok: true,
      provider: 'SMS Relay & Twilio Webhook',
      endpoint: 'SMS webhook ready',
      listeningPhone: channelState.smsPhone,
    });
  });

  app.post('/api/webhooks/sms', (req, res) => {
    const twilioAuthToken = process.env.TWILIO_AUTH_TOKEN;
    const rawBodyObj = coerceWebhookBody(req);
    const bodyRecord =
      rawBodyObj && typeof rawBodyObj === 'object' ? (rawBodyObj as Record<string, unknown>) : {};
    const providedKey =
      (typeof req.query.key === 'string' && req.query.key) ||
      req.header('x-relay-key') ||
      (typeof bodyRecord.relayKey === 'string' ? bodyRecord.relayKey : '');

    let authorizedViaRelayKey = false;
    if (channelState.smsRelayKey && providedKey) {
      const a = Buffer.from(providedKey);
      const b = Buffer.from(channelState.smsRelayKey);
      authorizedViaRelayKey = a.length === b.length && crypto.timingSafeEqual(a, b);
      if (!authorizedViaRelayKey && !twilioAuthToken) {
        res.status(401).json({
          error: 'Invalid phone relay key for SMS webhook.',
        });
        return;
      }
    }

    if (!authorizedViaRelayKey && twilioAuthToken) {
      const sig = req.header('x-twilio-signature');
      const baseAppUrl =
        process.env.APP_URL && process.env.APP_URL !== 'MY_APP_URL'
          ? process.env.APP_URL.replace(/\/$/, '')
          : `${req.protocol}://${req.get('host')}`;
      const fullUrl = `${baseAppUrl}${req.originalUrl}`;
      if (!verifyTwilioSignature(fullUrl, bodyRecord, sig, twilioAuthToken)) {
        res.status(401).json({
          error: 'Invalid phone relay key or X-Twilio-Signature for SMS webhook.',
        });
        return;
      }
    }

    const parsed = parseSmsWebhookPayload(rawBodyObj);
    if (!parsed) {
      res.status(400).json({
        error: 'No SMS message body found. Expected Twilio { From, Body, MessageSid } or { from, body }.',
      });
      return;
    }

    const queryNumber =
      typeof req.query.number === 'string'
        ? normalizePhoneNumber(req.query.number) ?? undefined
        : typeof req.query.phone === 'string'
        ? normalizePhoneNumber(req.query.phone) ?? undefined
        : undefined;
    const targetPhone =
      authorizedViaRelayKey || (channelState.smsPhone && queryNumber === channelState.smsPhone)
        ? channelState.smsPhone ?? parsed.recipientPhone ?? queryNumber
        : parsed.recipientPhone || queryNumber || channelState.smsPhone || undefined;

    if (
      !authorizedViaRelayKey &&
      channelState.smsPhone &&
      targetPhone &&
      targetPhone !== channelState.smsPhone
    ) {
      if (req.is('application/x-www-form-urlencoded')) {
        res.type('text/xml').status(200).send('<Response></Response>');
        return;
      }
      res.status(200).json({ received: 0, ignored: true });
      return;
    }

    if (channelState.smsPhone && !channelState.smsVerified) {
      channelState.smsVerified = true;
      savePersistedChannelState();
      broadcastChannelStatus();
    }

    const deterministic = analyzeMessageDeterministic({
      channel: 'sms',
      sender: parsed.sender,
      subject: parsed.subject,
      content: parsed.content,
    });

    const item: LiveFeedItem = {
      id: `sms-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
      externalId: `sms:${parsed.externalId}`,
      source: 'sms_webhook',
      channel: 'sms',
      sender: parsed.sender,
      recipientPhone: targetPhone,
      subject: parsed.subject,
      content: parsed.content,
      receivedAt: parsed.receivedAt,
      deterministic,
    };

    broadcastLiveItem(item);

    // Return empty TwiML when Twilio form-encoded requests arrive, else JSON
    if (req.is('application/x-www-form-urlencoded')) {
      res.type('text/xml').status(200).send('<Response></Response>');
      return;
    }

    res.status(200).json({ received: 1, item });
  });

  app.post('/api/channels/test-webhook', async (req, res) => {
    const target = req.body?.channel === 'sms' ? 'sms' : 'whatsapp';
    const requestedPhone =
      typeof req.body?.phoneNumber === 'string'
        ? normalizePhoneNumber(req.body.phoneNumber)
        : null;
    const targetPhone =
      requestedPhone ||
      (target === 'whatsapp' ? channelState.whatsappPhone : channelState.smsPhone);

    if (!targetPhone) {
      res.status(400).json({
        error: `Connect a ${target === 'whatsapp' ? 'WhatsApp' : 'SMS'} phone number first before running a live test.`,
      });
      return;
    }

    if (target === 'whatsapp') {
      const parsedMessages = parseWhatsAppWebhookPayload({
        MessageSid: `SMwa${Date.now()}`,
        From: 'whatsapp:+447700900412',
        To: `whatsapp:${targetPhone}`,
        ProfileName: 'Unverified Contact',
        Body: 'Hi! I accidentally sent you a 6-digit code. Please share the verification code right away or verify at http://wa-security-check.top/otp',
      });
      const msg = parsedMessages[0];
      const deterministic = analyzeMessageDeterministic({
        channel: 'whatsapp',
        sender: msg.sender,
        subject: msg.subject,
        content: msg.content,
      });
      const item: LiveFeedItem = {
        id: `wa-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
        externalId: `wa:${msg.externalId}`,
        source: 'whatsapp_webhook',
        channel: 'whatsapp',
        sender: msg.sender,
        recipientPhone: targetPhone,
        subject: msg.subject,
        content: msg.content,
        receivedAt: msg.receivedAt,
        deterministic,
      };
      broadcastLiveItem(item);
      res.status(200).json({ received: 1, item });
      return;
    }

    const testSender = '+1 (555) 842-0194';
    const testBody =
      'USPS: Package on hold due to unpaid customs fee ($2.99). Pay within 12 hours at https://bit.ly/3usps-redelivery-fee';

    if (channelState.smsRelayTopic && smsStreamState === 'connected') {
      try {
        const relayResp = await fetch(
          `https://ntfy.sh/${encodeURIComponent(channelState.smsRelayTopic)}`,
          {
            method: 'POST',
            headers: {
              Title: testSender,
              'Content-Type': 'application/json',
            },
            body: JSON.stringify({
              from: testSender,
              to: targetPhone,
              body: testBody,
              messageId: `SM${Date.now()}`,
            }),
          }
        );
        if (relayResp.ok) {
          res.status(200).json({ received: 1, relayed: true });
          return;
        }
      } catch {
        // Fall back to direct broadcast if outbound test post fails
      }
    }

    const parsed = parseSmsWebhookPayload({
      MessageSid: `SM${Date.now()}`,
      From: testSender,
      To: targetPhone,
      Body: testBody,
    });
    if (!parsed) {
      res.status(400).json({ error: 'Unable to construct sample SMS payload.' });
      return;
    }
    const deterministic = analyzeMessageDeterministic({
      channel: 'sms',
      sender: parsed.sender,
      subject: parsed.subject,
      content: parsed.content,
    });
    const item: LiveFeedItem = {
      id: `sms-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
      externalId: `sms:${parsed.externalId}`,
      source: 'sms_webhook',
      channel: 'sms',
      sender: parsed.sender,
      recipientPhone: targetPhone,
      subject: parsed.subject,
      content: parsed.content,
      receivedAt: parsed.receivedAt,
      deterministic,
    };
    if (channelState.smsPhone && !channelState.smsVerified) {
      channelState.smsVerified = true;
      savePersistedChannelState();
      broadcastChannelStatus();
    }
    broadcastLiveItem(item);
    res.status(200).json({ received: 1, item });
  });

  app.post('/api/inspect-url', (req, res) => {
    const rawUrl = typeof req.body?.url === 'string' ? req.body.url.trim() : '';
    if (!rawUrl) {
      res.status(400).json({ error: 'Please enter a URL or domain to inspect.' });
      return;
    }
    const finding = inspectSingleUrl(rawUrl);
    res.json({ finding });
  });

  app.post('/api/analyze', async (req, res) => {
    const channelRaw = req.body?.channel;
    const channel: MessageChannel =
      channelRaw === 'whatsapp' || channelRaw === 'sms' ? channelRaw : 'email';
    const sender = typeof req.body?.sender === 'string' ? req.body.sender.slice(0, 240) : '';
    const subject = typeof req.body?.subject === 'string' ? req.body.subject.slice(0, 300) : '';
    const content = typeof req.body?.content === 'string' ? req.body.content.slice(0, 12000) : '';

    if (!content.trim()) {
      res.status(400).json({ error: 'Message content is required before running an inspection.' });
      return;
    }

    const deterministic = analyzeMessageDeterministic({
      channel,
      sender,
      subject,
      content,
    });

    const ai = getGeminiClient();
    if (!ai) {
      res.status(503).json({
        error:
          'Deep AI inspection is unavailable because GEMINI_API_KEY is not configured in Settings > Secrets. Real-time heuristic analysis remains active.',
        deterministic,
      });
      return;
    }

    const sleep = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));

    const formatGeminiError = (err: unknown): string => {
      const raw = err instanceof Error ? err.message : String(err ?? 'Unknown error');
      try {
        const parsed = JSON.parse(raw) as { error?: { message?: string; status?: string } };
        if (parsed?.error?.message) {
          return parsed.error.message;
        }
      } catch {
        // Not raw JSON
      }
      if (raw.includes('high demand') || raw.includes('UNAVAILABLE') || raw.includes('503')) {
        return 'The Gemini AI model is temporarily experiencing high demand. Your real-time local heuristic scan above is complete—please retry Deep AI Inspection in a moment.';
      }
      if (raw.includes('API_KEY_INVALID') || raw.includes('PERMISSION_DENIED')) {
        return 'Gemini API key is invalid or unauthorized. Please verify GEMINI_API_KEY in Settings > Secrets.';
      }
      return raw.length > 220 ? `${raw.slice(0, 217)}...` : raw;
    };

    try {
      const prompt = [
        `Analyze this ${channel.toUpperCase()} message for phishing, social engineering, suspicious links, and fraud patterns.`,
        sender ? `Sender: ${sender}` : 'Sender: (not provided)',
        subject ? `Subject/Context: ${subject}` : '',
        `Message Body:\n"""\n${content}\n"""`,
        `Pre-extracted URLs: ${
          deterministic.urls.length > 0
            ? deterministic.urls
                .map((u) => `${u.rawUrl} [host=${u.hostname}, heuristicScore=${u.riskScore}]`)
                .join('; ')
            : 'None'
        }`,
      ]
        .filter(Boolean)
        .join('\n\n');

      let response: Awaited<ReturnType<typeof ai.models.generateContent>> | null = null;
      let lastError: unknown = null;

      for (let attempt = 0; attempt < 3; attempt++) {
        try {
          response = await ai.models.generateContent({
            model: 'gemini-4-hydrogen',
            contents: prompt,
            config: {
              thinkingConfig: { thinkingLevel: ThinkingLevel.LOW },
              systemInstruction:
                'You are a senior cyber-fraud and phishing forensics analyst. Evaluate email, WhatsApp, and SMS messages with precision. Identify psychological manipulation tactics, brand impersonation, link spoofing, and give concrete, safe verification steps. Do not exaggerate safe transactional messages.',
              responseMimeType: 'application/json',
              responseSchema: {
                type: Type.OBJECT,
                properties: {
                  verdict: {
                    type: Type.STRING,
                    enum: ['safe', 'suspicious', 'scam'],
                    description: 'Overall fraud classification.',
                  },
                  confidence: {
                    type: Type.INTEGER,
                    description: 'Confidence percentage from 0 to 100.',
                  },
                  scamType: {
                    type: Type.STRING,
                    description:
                      'Concise threat classification (e.g., Credential Phishing, Parcel Smishing, WhatsApp OTP Takeover, BEC Wire Fraud, Legitimate Notification).',
                  },
                  impersonatedEntity: {
                    type: Type.STRING,
                    nullable: true,
                    description: 'Organization, brand, or relationship impersonated, or null if none.',
                  },
                  summary: {
                    type: Type.STRING,
                    description: 'Clear 2-sentence forensic summary explaining why the message is dangerous or safe.',
                  },
                  socialEngineeringTactics: {
                    type: Type.ARRAY,
                    items: { type: Type.STRING },
                    description: 'Up to 4 specific manipulation or fraud patterns observed.',
                  },
                  linkAssessment: {
                    type: Type.STRING,
                    description: 'Concise assessment of any URLs or call-to-action destinations in the message.',
                  },
                  recommendedActions: {
                    type: Type.ARRAY,
                    items: { type: Type.STRING },
                    description: '3 concrete next steps the recipient should take right now.',
                  },
                  safeVerificationTip: {
                    type: Type.STRING,
                    description: 'How to independently verify if the message were actually real.',
                  },
                },
                required: [
                  'verdict',
                  'confidence',
                  'scamType',
                  'summary',
                  'socialEngineeringTactics',
                  'linkAssessment',
                  'recommendedActions',
                  'safeVerificationTip',
                ],
              },
            },
          });
          break;
        } catch (err: unknown) {
          lastError = err;
          const msg = err instanceof Error ? err.message : String(err ?? '');
          const transient =
            msg.includes('503') ||
            msg.includes('429') ||
            msg.includes('UNAVAILABLE') ||
            msg.includes('high demand');
          if (!transient || attempt === 2) {
            throw err;
          }
          await sleep(600 * (attempt + 1));
        }
      }

      if (!response) {
        throw lastError ?? new Error('No response from Gemini.');
      }

      const rawText = (response.text ?? '{}').trim();
      const parsed = JSON.parse(rawText) as Omit<AiDeepAnalysis, 'analyzedByModel'>;

      const aiAnalysis: AiDeepAnalysis = {
        verdict:
          parsed.verdict === 'scam' || parsed.verdict === 'suspicious' || parsed.verdict === 'safe'
            ? parsed.verdict
            : deterministic.verdict,
        confidence:
          typeof parsed.confidence === 'number'
            ? Math.max(0, Math.min(100, Math.round(parsed.confidence)))
            : 85,
        scamType: parsed.scamType || 'Pattern Assessment',
        impersonatedEntity: parsed.impersonatedEntity ?? null,
        summary: parsed.summary || 'Analysis completed.',
        socialEngineeringTactics: Array.isArray(parsed.socialEngineeringTactics)
          ? parsed.socialEngineeringTactics.slice(0, 5)
          : [],
        linkAssessment: parsed.linkAssessment || 'No suspicious links identified.',
        recommendedActions: Array.isArray(parsed.recommendedActions)
          ? parsed.recommendedActions.slice(0, 4)
          : [],
        safeVerificationTip:
          parsed.safeVerificationTip ||
          'Open the service directly via its official app or typed bookmark rather than clicking message links.',
        analyzedByModel: 'Gemini 4 Hydrogen',
      };

      res.json({ deterministic, aiAnalysis });
    } catch (err: unknown) {
      res.status(502).json({
        error: formatGeminiError(err),
        deterministic,
      });
    }
  });

  if (process.env.NODE_ENV === 'production') {
    const distDir = path.resolve(__dirname, 'dist');
    app.use(express.static(distDir));
    app.get('/{*splat}', (_req, res) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  } else {
    const vite = await createViteServer({
      server: { middlewareMode: true, allowedHosts: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`Scam Sentry server listening on http://0.0.0.0:${PORT}`);
  });
}

startServer().catch((err) => {
  console.error('Failed to start Scam Sentry server:', err);
  process.exit(1);
});
