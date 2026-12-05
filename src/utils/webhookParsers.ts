export interface ParsedInboundMessage {
  externalId: string;
  channel: 'email' | 'whatsapp' | 'sms';
  source: 'gmail' | 'whatsapp_webhook' | 'sms_webhook';
  sender: string;
  recipientPhone?: string;
  subject: string;
  content: string;
  receivedAt: string;
}

export function normalizePhoneNumber(input: string): string | null {
  if (typeof input !== 'string') return null;
  const trimmed = input.replace(/^whatsapp:/i, '').trim();
  if (!trimmed) return null;

  // Allow only standard phone formatting characters
  if (!/^[+\d\s().-]+$/.test(trimmed)) {
    return null;
  }

  const digits = trimmed.replace(/\D/g, '');
  if (digits.length < 7 || digits.length > 15) {
    return null;
  }

  // If 10-digit number without leading '+', assume +1 country code; otherwise preserve '+' + digits
  if (!trimmed.startsWith('+') && digits.length === 10) {
    return `+1${digits}`;
  }
  return `+${digits}`;
}

export function formatPhoneNumberDisplay(phone: string): string {
  const normalized = normalizePhoneNumber(phone);
  if (!normalized) return phone;
  // Format standard US/CA +1XXXXXXXXXX nicely; otherwise group cleanly
  if (normalized.startsWith('+1') && normalized.length === 12) {
    const area = normalized.slice(2, 5);
    const prefix = normalized.slice(5, 8);
    const line = normalized.slice(8, 12);
    return `+1 (${area}) ${prefix}-${line}`;
  }
  return normalized;
}

export function parseWhatsAppWebhookPayload(body: unknown): ParsedInboundMessage[] {
  const results: ParsedInboundMessage[] = [];
  if (!body || typeof body !== 'object') return results;

  const payload = body as Record<string, unknown>;

  // 1) Twilio WhatsApp Sandbox / Messaging webhook: { From: "whatsapp:+...", Body, MessageSid, ProfileName? }
  const twilioBody =
    typeof payload.Body === 'string'
      ? payload.Body
      : '';
  if (
    twilioBody.trim() &&
    (typeof payload.From === 'string' ||
      typeof payload.MessageSid === 'string' ||
      typeof payload.SmsMessageSid === 'string')
  ) {
    const rawFrom = typeof payload.From === 'string' ? payload.From : 'WhatsApp Contact';
    const cleanPhone = rawFrom.replace(/^whatsapp:/i, '').trim();
    const profileName =
      typeof payload.ProfileName === 'string' ? payload.ProfileName.trim() : '';
    const sender =
      profileName && cleanPhone
        ? `${profileName} (${cleanPhone})`
        : cleanPhone || profileName || 'WhatsApp Contact';
    const sid =
      typeof payload.MessageSid === 'string'
        ? payload.MessageSid
        : typeof payload.SmsMessageSid === 'string'
        ? payload.SmsMessageSid
        : typeof payload.SmsSid === 'string'
        ? payload.SmsSid
        : `wa-twilio-${Date.now()}`;

    const rawTo =
      typeof payload.To === 'string'
        ? normalizePhoneNumber(payload.To) ?? undefined
        : typeof payload.to === 'string'
        ? normalizePhoneNumber(payload.to) ?? undefined
        : undefined;

    results.push({
      externalId: sid,
      channel: 'whatsapp',
      source: 'whatsapp_webhook',
      sender,
      recipientPhone: rawTo,
      subject: 'WhatsApp Live Message',
      content: twilioBody.trim(),
      receivedAt: new Date().toISOString(),
    });
    return results;
  }

  // 2) Direct automation / JSON webhook (Zapier, Make, n8n, forwarders): { from, body, messageId?, contactName? }
  const directBody =
    typeof payload.body === 'string'
      ? payload.body
      : typeof payload.text === 'string'
      ? payload.text
      : typeof payload.message === 'string'
      ? payload.message
      : '';
  const rawDirectFrom =
    typeof payload.from === 'string'
      ? payload.from.replace(/^whatsapp:/i, '').trim()
      : typeof payload.sender === 'string'
      ? payload.sender.replace(/^whatsapp:/i, '').trim()
      : '';
  const contactName =
    typeof payload.contactName === 'string'
      ? payload.contactName.trim()
      : typeof payload.name === 'string'
      ? payload.name.trim()
      : '';
  const directFrom =
    contactName && rawDirectFrom
      ? `${contactName} (${rawDirectFrom})`
      : rawDirectFrom || contactName || 'WhatsApp Webhook Sender';
  const directTo =
    typeof payload.to === 'string'
      ? normalizePhoneNumber(payload.to) ?? undefined
      : typeof payload.recipientPhone === 'string'
      ? normalizePhoneNumber(payload.recipientPhone) ?? undefined
      : undefined;

  if (directBody.trim()) {
    results.push({
      externalId:
        typeof payload.messageId === 'string'
          ? payload.messageId
          : `wa-direct-${Date.now()}`,
      channel: 'whatsapp',
      source: 'whatsapp_webhook',
      sender: directFrom,
      recipientPhone: directTo,
      subject: 'WhatsApp Live Message',
      content: directBody.trim(),
      receivedAt: new Date().toISOString(),
    });
    return results;
  }

  // 3) Fallback for nested webhook envelope payloads if forwarded via relay
  if (Array.isArray(payload.entry)) {
    for (const entry of payload.entry) {
      const changes = (entry as Record<string, unknown>)?.changes;
      if (!Array.isArray(changes)) continue;
      for (const change of changes) {
        const value = (change as Record<string, unknown>)?.value as Record<string, unknown> | undefined;
        if (!value || !Array.isArray(value.messages)) continue;

        const contacts = Array.isArray(value.contacts) ? value.contacts : [];
        const contactMap = new Map<string, string>();
        for (const c of contacts) {
          const rec = c as Record<string, unknown>;
          const waId = typeof rec.wa_id === 'string' ? rec.wa_id : '';
          const name =
            rec.profile && typeof (rec.profile as Record<string, unknown>).name === 'string'
              ? String((rec.profile as Record<string, unknown>).name)
              : '';
          if (waId && name) contactMap.set(waId, name);
        }

        for (const msg of value.messages) {
          const m = msg as Record<string, unknown>;
          const from = typeof m.from === 'string' ? m.from : 'Unknown WhatsApp Contact';
          const cname = contactMap.get(from);
          const sender = cname ? `${cname} (+${from.replace(/^\+/, '')})` : `+${from.replace(/^\+/, '')}`;
          const textBody =
            m.text && typeof (m.text as Record<string, unknown>).body === 'string'
              ? String((m.text as Record<string, unknown>).body)
              : typeof m.body === 'string'
              ? m.body
              : '';

          if (!textBody.trim()) continue;

          const tsRaw = typeof m.timestamp === 'string' || typeof m.timestamp === 'number'
            ? Number(m.timestamp) * 1000
            : Date.now();
          const receivedAt = Number.isFinite(tsRaw) && tsRaw > 1e11
            ? new Date(tsRaw).toISOString()
            : new Date().toISOString();

          results.push({
            externalId: typeof m.id === 'string' ? m.id : `wa-${Date.now()}-${results.length}`,
            channel: 'whatsapp',
            source: 'whatsapp_webhook',
            sender,
            subject: 'WhatsApp Live Message',
            content: textBody.trim(),
            receivedAt,
          });
        }
      }
    }
  }

  return results;
}

export function parseSmsWebhookPayload(body: unknown): ParsedInboundMessage | null {
  if (!body || typeof body !== 'object') return null;
  const payload = body as Record<string, unknown>;

  // Twilio standard webhook fields (Body, From, MessageSid) and common SMS forwarder apps (body, text, message, content, msg, sms)
  const rawBody =
    typeof payload.Body === 'string'
      ? payload.Body
      : typeof payload.body === 'string'
      ? payload.body
      : typeof payload.text === 'string'
      ? payload.text
      : typeof payload.message === 'string'
      ? payload.message
      : typeof payload.content === 'string'
      ? payload.content
      : typeof payload.msg === 'string'
      ? payload.msg
      : typeof payload.sms === 'string'
      ? payload.sms
      : '';

  if (!rawBody.trim()) return null;

  const rawFrom =
    typeof payload.From === 'string'
      ? payload.From
      : typeof payload.from === 'string'
      ? payload.from
      : typeof payload.sender === 'string'
      ? payload.sender
      : typeof payload.phone === 'string'
      ? payload.phone
      : typeof payload.phoneNumber === 'string'
      ? payload.phoneNumber
      : typeof payload.number === 'string'
      ? payload.number
      : typeof payload.contact === 'string'
      ? payload.contact
      : 'Unknown SMS Number';

  const sid =
    typeof payload.MessageSid === 'string'
      ? payload.MessageSid
      : typeof payload.SmsSid === 'string'
      ? payload.SmsSid
      : typeof payload.messageId === 'string'
      ? payload.messageId
      : typeof payload.id === 'string'
      ? payload.id
      : `sms-${Date.now()}`;

  const rawTo =
    typeof payload.To === 'string'
      ? normalizePhoneNumber(payload.To) ?? undefined
      : typeof payload.to === 'string'
      ? normalizePhoneNumber(payload.to) ?? undefined
      : typeof payload.recipientPhone === 'string'
      ? normalizePhoneNumber(payload.recipientPhone) ?? undefined
      : typeof payload.receiver === 'string'
      ? normalizePhoneNumber(payload.receiver) ?? undefined
      : undefined;

  return {
    externalId: sid,
    channel: 'sms',
    source: 'sms_webhook',
    sender: rawFrom,
    recipientPhone: rawTo,
    subject: 'SMS Live Message',
    content: rawBody.trim(),
    receivedAt: new Date().toISOString(),
  };
}

export function parseLiveSmsRelayEvent(
  event: {
    id?: unknown;
    time?: unknown;
    title?: unknown;
    message?: unknown;
  },
  recipientPhone?: string
): ParsedInboundMessage | null {
  const rawMessage = typeof event.message === 'string' ? event.message.trim() : '';
  if (!rawMessage) return null;

  const eventId =
    typeof event.id === 'string' && event.id.trim()
      ? event.id.trim()
      : `relay-${Date.now()}`;
  const receivedAt =
    typeof event.time === 'number' && Number.isFinite(event.time) && event.time > 1e9
      ? new Date(event.time * 1000).toISOString()
      : new Date().toISOString();
  const titleSender = typeof event.title === 'string' ? event.title.trim() : '';

  if (rawMessage.startsWith('{')) {
    try {
      const parsedJson = JSON.parse(rawMessage) as unknown;
      const fromPayload = parseSmsWebhookPayload(parsedJson);
      if (fromPayload) {
        return {
          ...fromPayload,
          externalId:
            fromPayload.externalId.startsWith('sms-') && eventId
              ? `ntfy-${eventId}`
              : fromPayload.externalId,
          sender:
            fromPayload.sender === 'Unknown SMS Number' && titleSender
              ? titleSender
              : fromPayload.sender,
          recipientPhone: fromPayload.recipientPhone || recipientPhone,
          receivedAt,
        };
      }
    } catch {
      // Fall back to plain-text parsing
    }
  }

  let sender = titleSender || 'SMS Contact';
  let content = rawMessage;

  const fromLineMatch = rawMessage.match(/^from\s*:\s*([^\n\r]+)\r?\n([\s\S]+)$/i);
  if (fromLineMatch) {
    sender = fromLineMatch[1].trim() || sender;
    content = fromLineMatch[2].trim();
  }

  if (!content) return null;

  return {
    externalId: `ntfy-${eventId}`,
    channel: 'sms',
    source: 'sms_webhook',
    sender,
    recipientPhone,
    subject: 'SMS Live Message',
    content,
    receivedAt,
  };
}

export function decodeBase64Url(input: string): string {
  const normalized = input.replace(/-/g, '+').replace(/_/g, '/');
  const padded = normalized + '='.repeat((4 - (normalized.length % 4)) % 4);
  try {
    if (typeof Buffer !== 'undefined') {
      return Buffer.from(padded, 'base64').toString('utf8');
    }
    const binary = atob(padded);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) {
      bytes[i] = binary.charCodeAt(i);
    }
    return new TextDecoder('utf-8', { fatal: false }).decode(bytes);
  } catch {
    return '';
  }
}

interface GmailPayloadPart {
  mimeType?: string;
  body?: { data?: string };
  parts?: GmailPayloadPart[];
}

export function extractGmailBodyText(payload?: GmailPayloadPart, fallbackSnippet = ''): string {
  if (!payload) return fallbackSnippet;

  if (payload.mimeType === 'text/plain' && payload.body?.data) {
    const decoded = decodeBase64Url(payload.body.data).trim();
    if (decoded) return decoded;
  }

  if (Array.isArray(payload.parts)) {
    // Prefer text/plain first
    for (const part of payload.parts) {
      if (part.mimeType === 'text/plain' && part.body?.data) {
        const decoded = decodeBase64Url(part.body.data).trim();
        if (decoded) return decoded;
      }
    }
    // Recurse into multipart containers
    for (const part of payload.parts) {
      const nested = extractGmailBodyText(part, '');
      if (nested) return nested;
    }
  }

  if (payload.body?.data) {
    const raw = decodeBase64Url(payload.body.data);
    const stripped = raw.replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ').trim();
    if (stripped) return stripped;
  }

  return fallbackSnippet;
}

export function formatPairingCode(code: string): string {
  const clean = code.replace(/[^A-Za-z0-9]/g, '').toUpperCase();
  if (clean.length === 8) {
    return `${clean.slice(0, 4)}-${clean.slice(4)}`;
  }
  return clean;
}

export function formatPhoneFromJid(jid: string | null | undefined): string {
  if (!jid || typeof jid !== 'string') return '';
  const local = jid.split('@')[0]?.split(':')[0] ?? '';
  const digits = local.replace(/\D/g, '');
  if (digits.length >= 7 && digits.length <= 15) {
    return `+${digits}`;
  }
  return local;
}

export function extractBaileysMessageText(message: unknown): string {
  if (!message || typeof message !== 'object') return '';
  const m = message as Record<string, unknown>;

  if (typeof m.conversation === 'string' && m.conversation.trim()) {
    return m.conversation.trim();
  }

  const ext = m.extendedTextMessage as Record<string, unknown> | undefined;
  if (ext && typeof ext.text === 'string' && ext.text.trim()) {
    return ext.text.trim();
  }

  const captionSources = [
    m.imageMessage,
    m.videoMessage,
    m.documentMessage,
    m.documentWithCaptionMessage,
  ];
  for (const src of captionSources) {
    if (!src || typeof src !== 'object') continue;
    const rec = src as Record<string, unknown>;
    if (typeof rec.caption === 'string' && rec.caption.trim()) {
      return rec.caption.trim();
    }
    if (rec.message) {
      const nested = extractBaileysMessageText(rec.message);
      if (nested) return nested;
    }
  }

  const wrappedSources = [
    m.ephemeralMessage,
    m.viewOnceMessage,
    m.viewOnceMessageV2,
    m.viewOnceMessageV2Extension,
    m.editedMessage,
  ];
  for (const wrapper of wrappedSources) {
    if (!wrapper || typeof wrapper !== 'object') continue;
    const nested = extractBaileysMessageText((wrapper as Record<string, unknown>).message);
    if (nested) return nested;
  }

  const btnReply = m.buttonsResponseMessage as Record<string, unknown> | undefined;
  if (btnReply && typeof btnReply.selectedDisplayText === 'string' && btnReply.selectedDisplayText.trim()) {
    return btnReply.selectedDisplayText.trim();
  }

  const tplReply = m.templateButtonReplyMessage as Record<string, unknown> | undefined;
  if (tplReply && typeof tplReply.selectedDisplayText === 'string' && tplReply.selectedDisplayText.trim()) {
    return tplReply.selectedDisplayText.trim();
  }

  return '';
}

