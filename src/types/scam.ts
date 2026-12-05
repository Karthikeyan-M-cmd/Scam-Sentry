export type MessageChannel = 'email' | 'whatsapp' | 'sms';

export type RiskVerdict = 'safe' | 'suspicious' | 'scam';

export type Severity = 'critical' | 'high' | 'medium' | 'low';

export type SignalCategory =
  | 'suspicious_link'
  | 'urgency_pressure'
  | 'credential_harvest'
  | 'financial_lure'
  | 'brand_impersonation'
  | 'sender_anomaly';

export interface SignalMatch {
  id: string;
  category: SignalCategory;
  title: string;
  detail: string;
  severity: Severity;
  weight: number;
  matchedText: string;
  startIndex?: number;
  endIndex?: number;
}

export interface UrlFlag {
  code: string;
  label: string;
  severity: Severity;
  detail: string;
}

export interface UrlFinding {
  id: string;
  rawUrl: string;
  normalizedUrl: string;
  protocol: string;
  hostname: string;
  registeredDomain: string;
  tld: string;
  path: string;
  riskScore: number;
  verdict: RiskVerdict;
  flags: UrlFlag[];
  startIndex: number;
  endIndex: number;
}

export interface HighlightSpan {
  start: number;
  end: number;
  text: string;
  kind: 'url' | 'pattern';
  severity: Severity;
  label: string;
  detail: string;
}

export interface DeterministicAnalysis {
  score: number;
  verdict: RiskVerdict;
  channel: MessageChannel;
  signals: SignalMatch[];
  urls: UrlFinding[];
  spans: HighlightSpan[];
  categoryBreakdown: Record<SignalCategory, number>;
  analyzedAt: string;
}

export interface AiDeepAnalysis {
  verdict: RiskVerdict;
  confidence: number;
  scamType: string;
  impersonatedEntity: string | null;
  summary: string;
  socialEngineeringTactics: string[];
  linkAssessment: string;
  recommendedActions: string[];
  safeVerificationTip: string;
  analyzedByModel: string;
}

export interface ScanRecord {
  id: string;
  channel: MessageChannel;
  sender: string;
  subject: string;
  content: string;
  deterministic: DeterministicAnalysis;
  aiAnalysis?: AiDeepAnalysis;
  createdAt: string;
  starred?: boolean;
}

export interface SamplePreset {
  id: string;
  label: string;
  channel: MessageChannel;
  sender: string;
  subject: string;
  content: string;
  expectedHint: string;
}

export type WhatsAppConnectionState =
  | 'disconnected'
  | 'connecting'
  | 'pairing'
  | 'connected'
  | 'error';

export interface LiveFeedItem {
  id: string;
  externalId: string;
  source: 'whatsapp_webhook' | 'sms_webhook';
  channel: MessageChannel;
  sender: string;
  recipientPhone?: string;
  subject: string;
  content: string;
  receivedAt: string;
  deterministic: DeterministicAnalysis;
}

export type SmsStreamState = 'disconnected' | 'connecting' | 'connected' | 'error';

export interface ChannelWebhookStatus {
  appUrl: string;
  whatsappWebhookPath: string;
  smsWebhookPath: string;
  whatsappPhone: string | null;
  whatsappState: WhatsAppConnectionState;
  whatsappPairingCode: string | null;
  whatsappQrDataUrl: string | null;
  whatsappError: string | null;
  smsPhone: string | null;
  smsStreamState: SmsStreamState;
  smsRelayUrl: string | null;
  smsQrDataUrl: string | null;
  smsError: string | null;
  smsRelayKey: string | null;
  smsVerified: boolean;
  whatsappSignatureRequired: boolean;
  twilioSignatureRequired: boolean;
  aiConfigured: boolean;
}

