import fs from 'fs';
import path from 'path';
import pino from 'pino';
import QRCode from 'qrcode';
import makeWASocket, {
  Browsers,
  DisconnectReason,
  fetchLatestBaileysVersion,
  useMultiFileAuthState,
  type WASocket,
} from '@whiskeysockets/baileys';
import type { WhatsAppConnectionState } from '../types/scam.ts';
import {
  extractBaileysMessageText,
  formatPairingCode,
  formatPhoneFromJid,
} from '../utils/webhookParsers.ts';

const WA_AUTH_DIR = path.resolve('/tmp', 'verifex-wa-auth');

export interface WhatsAppSessionSnapshot {
  phone: string | null;
  state: WhatsAppConnectionState;
  pairingCode: string | null;
  qrDataUrl: string | null;
  error: string | null;
}

export interface WhatsAppIncomingEvent {
  externalId: string;
  sender: string;
  content: string;
  receivedAt: string;
}

export interface WhatsAppCallbacks {
  onStatusChange: (snapshot: WhatsAppSessionSnapshot) => void;
  onIncomingMessage: (event: WhatsAppIncomingEvent) => void;
}

export class WhatsAppSessionManager {
  private sock: WASocket | null = null;
  private sessionGen = 0;
  private snapshot: WhatsAppSessionSnapshot = {
    phone: null,
    state: 'disconnected',
    pairingCode: null,
    qrDataUrl: null,
    error: null,
  };
  private callbacks: WhatsAppCallbacks;

  constructor(callbacks: WhatsAppCallbacks) {
    this.callbacks = callbacks;
  }

  getSnapshot(): WhatsAppSessionSnapshot {
    return { ...this.snapshot };
  }

  private setSnapshot(partial: Partial<WhatsAppSessionSnapshot>) {
    this.snapshot = { ...this.snapshot, ...partial };
    this.callbacks.onStatusChange(this.getSnapshot());
  }

  async connectPhone(phoneE164: string, reuseExistingAuth = false): Promise<WhatsAppSessionSnapshot> {
    const digits = phoneE164.replace(/\D/g, '');
    if (digits.length < 7 || digits.length > 15) {
      this.setSnapshot({
        phone: null,
        state: 'error',
        pairingCode: null,
        qrDataUrl: null,
        error: 'Enter a valid phone number including country code (e.g. +91 96001 40465).',
      });
      return this.getSnapshot();
    }

    const gen = ++this.sessionGen;
    this.closeCurrentSocket();

    if (!reuseExistingAuth) {
      try {
        fs.rmSync(WA_AUTH_DIR, { recursive: true, force: true });
      } catch {
        // Ignore cleanup errors
      }
    }
    fs.mkdirSync(WA_AUTH_DIR, { recursive: true });

    this.setSnapshot({
      phone: phoneE164,
      state: 'connecting',
      pairingCode: null,
      qrDataUrl: null,
      error: null,
    });

    return await this.startSocket(gen, phoneE164, digits);
  }

  async restoreIfRegistered(phoneE164: string): Promise<void> {
    const credsFile = path.join(WA_AUTH_DIR, 'creds.json');
    if (!fs.existsSync(credsFile)) return;
    try {
      const parsed = JSON.parse(fs.readFileSync(credsFile, 'utf8')) as { registered?: boolean };
      if (parsed?.registered) {
        await this.connectPhone(phoneE164, true);
      }
    } catch {
      // Ignore corrupt auth cache
    }
  }

  async disconnect(): Promise<WhatsAppSessionSnapshot> {
    this.sessionGen++;
    const current = this.sock;
    this.sock = null;
    if (current) {
      try {
        await Promise.race([
          current.logout(),
          new Promise((resolve) => setTimeout(resolve, 1500)),
        ]);
      } catch {
        // Best effort logout
      }
      try {
        current.end(undefined);
      } catch {
        // Ignore close errors
      }
    }
    try {
      fs.rmSync(WA_AUTH_DIR, { recursive: true, force: true });
    } catch {
      // Ignore cleanup errors
    }
    this.setSnapshot({
      phone: null,
      state: 'disconnected',
      pairingCode: null,
      qrDataUrl: null,
      error: null,
    });
    return this.getSnapshot();
  }

  private closeCurrentSocket() {
    if (this.sock) {
      try {
        this.sock.end(undefined);
      } catch {
        // Ignore socket teardown errors
      }
      this.sock = null;
    }
  }

  private async startSocket(
    gen: number,
    phoneE164: string,
    digits: string
  ): Promise<WhatsAppSessionSnapshot> {
    const { state, saveCreds } = await useMultiFileAuthState(WA_AUTH_DIR);
    let version: [number, number, number] | undefined;
    try {
      const latest = await fetchLatestBaileysVersion();
      version = latest.version;
    } catch {
      // Use Baileys bundled fallback version if fetch fails
    }

    if (gen !== this.sessionGen) {
      return this.getSnapshot();
    }

    const sock = makeWASocket({
      ...(version ? { version } : {}),
      auth: state,
      logger: pino({ level: 'silent' }),
      browser: Browsers.macOS('Chrome'),
      printQRInTerminal: false,
      markOnlineOnConnect: false,
      syncFullHistory: false,
    });
    this.sock = sock;

    sock.ev.on('creds.update', saveCreds);

    sock.ev.on('messages.upsert', (upsert) => {
      if (gen !== this.sessionGen) return;
      if (upsert.type !== 'notify' && upsert.type !== 'append') return;

      const myDigits = (sock.user?.id ?? '').split('@')[0]?.split(':')[0]?.replace(/\D/g, '') || digits;

      for (const msg of upsert.messages) {
        if (!msg.message) continue;
        const remoteJid = msg.key?.remoteJid ?? '';
        if (!remoteJid || remoteJid === 'status@broadcast' || remoteJid.endsWith('@newsletter')) {
          continue;
        }

        const remoteDigits = remoteJid.split('@')[0]?.split(':')[0]?.replace(/\D/g, '') ?? '';
        const isSelfChat = Boolean(myDigits && remoteDigits === myDigits);
        if (msg.key?.fromMe && !isSelfChat) {
          continue;
        }

        const content = extractBaileysMessageText(msg.message);
        if (!content) continue;

        const senderJid = msg.key?.participant || remoteJid;
        const senderPhone = formatPhoneFromJid(senderJid);
        const pushName = typeof msg.pushName === 'string' ? msg.pushName.trim() : '';
        const sender =
          isSelfChat
            ? `Self Note (${phoneE164})`
            : pushName && senderPhone
              ? `${pushName} (${senderPhone})`
              : senderPhone || pushName || 'WhatsApp Contact';

        const tsSeconds =
          typeof msg.messageTimestamp === 'number'
            ? msg.messageTimestamp
            : typeof msg.messageTimestamp === 'object' &&
                msg.messageTimestamp !== null &&
                'toNumber' in msg.messageTimestamp
              ? Number((msg.messageTimestamp as { toNumber: () => number }).toNumber())
              : Math.floor(Date.now() / 1000);

        const receivedAt =
          Number.isFinite(tsSeconds) && tsSeconds > 1e9
            ? new Date(tsSeconds * 1000).toISOString()
            : new Date().toISOString();

        this.callbacks.onIncomingMessage({
          externalId: msg.key?.id || `wa-live-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
          sender,
          content,
          receivedAt,
        });
      }
    });

    return await new Promise<WhatsAppSessionSnapshot>((resolve) => {
      let settled = false;
      let pairingRequested = false;

      const settleOnce = () => {
        if (!settled) {
          settled = true;
          clearTimeout(waitTimer);
          resolve(this.getSnapshot());
        }
      };

      const waitTimer = setTimeout(() => {
        settleOnce();
      }, 9000);

      sock.ev.on('connection.update', async (update) => {
        if (gen !== this.sessionGen) {
          settleOnce();
          return;
        }

        const { connection, lastDisconnect, qr } = update;

        if (qr) {
          let qrDataUrl: string | null = this.snapshot.qrDataUrl;
          try {
            qrDataUrl = await QRCode.toDataURL(qr, { margin: 1, width: 180 });
          } catch {
            // Keep existing or null QR URL
          }

          if (!pairingRequested && !state.creds.registered) {
            pairingRequested = true;
            try {
              const rawCode = await sock.requestPairingCode(digits);
              const pairingCode = formatPairingCode(rawCode);
              if (gen === this.sessionGen) {
                this.setSnapshot({
                  state: 'pairing',
                  pairingCode,
                  qrDataUrl,
                  error: null,
                });
                settleOnce();
              }
            } catch (err: unknown) {
              if (gen === this.sessionGen) {
                this.setSnapshot({
                  state: 'pairing',
                  qrDataUrl,
                  error:
                    err instanceof Error
                      ? `Could not request pairing code (${err.message}). Scan the QR code below instead.`
                      : 'Could not request pairing code. Scan the QR code below instead.',
                });
                settleOnce();
              }
            }
          } else {
            this.setSnapshot({
              state: 'pairing',
              qrDataUrl,
            });
          }
        }

        if (connection === 'open') {
          const connectedPhone = formatPhoneFromJid(sock.user?.id) || phoneE164;
          this.setSnapshot({
            phone: connectedPhone,
            state: 'connected',
            pairingCode: null,
            qrDataUrl: null,
            error: null,
          });
          settleOnce();
        }

        if (connection === 'close') {
          const statusCode = (
            lastDisconnect?.error as { output?: { statusCode?: number } } | undefined
          )?.output?.statusCode;
          const errMsg =
            lastDisconnect?.error instanceof Error
              ? lastDisconnect.error.message
              : 'WhatsApp connection closed.';

          if (statusCode === DisconnectReason.loggedOut) {
            try {
              fs.rmSync(WA_AUTH_DIR, { recursive: true, force: true });
            } catch {
              // Ignore cleanup
            }
            this.sock = null;
            this.setSnapshot({
              state: 'error',
              pairingCode: null,
              qrDataUrl: null,
              error: 'WhatsApp device was unlinked. Reconnect your phone number to generate a new pairing code.',
            });
            settleOnce();
            return;
          }

          if (statusCode === DisconnectReason.restartRequired || state.creds.registered) {
            setTimeout(() => {
              if (gen === this.sessionGen) {
                void this.startSocket(gen, phoneE164, digits);
              }
            }, 1000);
            return;
          }

          if (this.snapshot.state !== 'connected') {
            this.setSnapshot({
              state: 'error',
              error: `WhatsApp connection interrupted (${errMsg}). Make sure the phone number includes its country code (e.g. +91 or +1) and try again.`,
            });
            settleOnce();
          }
        }
      });
    });
  }
}
