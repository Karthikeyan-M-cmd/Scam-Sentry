import type {
  DeterministicAnalysis,
  HighlightSpan,
  MessageChannel,
  RiskVerdict,
  Severity,
  SignalCategory,
  SignalMatch,
  UrlFinding,
  UrlFlag,
} from '../types/scam.ts';

const URL_SHORTENERS = new Set([
  'bit.ly',
  'tinyurl.com',
  't.co',
  'rb.gy',
  'cutt.ly',
  'is.gd',
  'ow.ly',
  'shorturl.at',
  'tiny.cc',
  'rebrand.ly',
  'goo.gl',
  'buff.ly',
  'v.gd',
  's.id',
  'short.io',
  't.ly',
  'bit.do',
  'clck.ru',
  'shrtco.de',
  'chilp.it',
  'u.to',
  'x.co',
  'han.gl',
  'kutt.it',
  'bl.ink',
  'soo.gd',
  'urlz.fr',
  'vurl.com',
  'mcaf.ee',
  'qr.ae',
  'snip.ly',
  'short.cm',
  'trib.al',
  'tiny.one',
  'ln.run',
  'cutt.us',
  'adf.ly',
  'bc.vc',
  'shorturl.asia',
  'db.tt',
  'su.pr',
  'po.st',
  'short.link',
  'gg.gg',
  'q.gs',
  'ity.im',
  'tr.im',
  'shorte.st',
  'clicky.me',
  'tiny.pl',
  'x.gd',
  '2no.co',
  'grabify.link',
  'iplogger.org',
  'clk.sh',
  'ouo.io',
  'short.gy',
  'tini.cc',
  'hyperurl.co',
  'shr.lc',
  'spr.ly',
  'url.ie',
]);

const HIGH_RISK_TLDS = new Set([
  'xyz',
  'top',
  'click',
  'tk',
  'ml',
  'ga',
  'cf',
  'gq',
  'buzz',
  'loan',
  'work',
  'icu',
  'vip',
  'cfd',
  'sbs',
  'cyou',
  'rest',
  'quest',
  'bond',
  'monster',
  'cam',
  'fun',
  'lol',
  'xin',
  'wang',
  'uno',
  'bar',
  'zip',
  'mov',
  'pw',
  'cc',
  'bid',
  'trade',
  'win',
  'stream',
  'download',
  'racing',
  'party',
  'date',
  'faith',
  'gdn',
  'kim',
  'mom',
  'support',
  'link',
  'club',
  'surf',
  'boats',
  'autos',
  'hair',
  'makeup',
  'skin',
  'beauty',
  'fit',
  'shop',
  'store',
  'online',
  'site',
  'live',
  'digital',
  'cloud',
  'today',
  'lat',
  'casa',
  'ooo',
  'ws',
  'ru',
  'su',
  'space',
  'world',
  'life',
  'mobi',
  'zone',
  'agency',
]);

const OFFICIAL_BRAND_DOMAINS: Record<string, string[]> = {
  paypal: ['paypal.com', 'paypal.me'],
  amazon: ['amazon.com', 'amazon.co.uk', 'amazon.in', 'amazon.de', 'amzn.to'],
  apple: ['apple.com', 'icloud.com'],
  microsoft: ['microsoft.com', 'live.com', 'outlook.com', 'office.com'],
  google: ['google.com', 'accounts.google.com', 'gmail.com'],
  whatsapp: ['whatsapp.com', 'wa.me'],
  meta: ['meta.com', 'facebook.com', 'instagram.com'],
  instagram: ['instagram.com'],
  telegram: ['telegram.org', 't.me'],
  chase: ['chase.com'],
  bankofamerica: ['bankofamerica.com'],
  wellsfargo: ['wellsfargo.com'],
  citibank: ['citi.com', 'citibank.com'],
  capitalone: ['capitalone.com'],
  hsbc: ['hsbc.com', 'hsbc.co.uk'],
  barclays: ['barclays.co.uk', 'barclays.com'],
  americanexpress: ['americanexpress.com'],
  discover: ['discover.com'],
  venmo: ['venmo.com'],
  cashapp: ['cash.app', 'squareup.com'],
  zelle: ['zellepay.com'],
  revolut: ['revolut.com'],
  wise: ['wise.com'],
  netflix: ['netflix.com'],
  spotify: ['spotify.com'],
  adobe: ['adobe.com'],
  dropbox: ['dropbox.com'],
  linkedin: ['linkedin.com'],
  steam: ['steampowered.com', 'steamcommunity.com'],
  roblox: ['roblox.com'],
  fedex: ['fedex.com'],
  usps: ['usps.com'],
  dhl: ['dhl.com'],
  ups: ['ups.com'],
  royalmail: ['royalmail.com'],
  evri: ['evri.com'],
  canadapost: ['canadapost-postescanada.ca'],
  auspost: ['auspost.com.au'],
  bluedart: ['bluedart.com'],
  delhivery: ['delhivery.com'],
  indiapost: ['indiapost.gov.in'],
  binance: ['binance.com'],
  coinbase: ['coinbase.com'],
  kraken: ['kraken.com'],
  metamask: ['metamask.io'],
  ledger: ['ledger.com'],
  trezor: ['trezor.io'],
  trustwallet: ['trustwallet.com'],
  stripe: ['stripe.com'],
  docusign: ['docusign.com', 'docusign.net'],
  hdfc: ['hdfcbank.com'],
  icici: ['icicibank.com'],
  sbi: ['onlinesbi.sbi', 'sbi.co.in'],
  axisbank: ['axisbank.com'],
  kotak: ['kotak.com'],
  paytm: ['paytm.com'],
  phonepe: ['phonepe.com'],
  verizon: ['verizon.com'],
  tmobile: ['t-mobile.com'],
  airtel: ['airtel.in'],
  irs: ['irs.gov'],
  hmrc: ['gov.uk'],
  ezpass: ['e-zpassny.com', 'ezpassnj.com', 'ezpasspa.com'],
  icloud: ['icloud.com', 'apple.com'],
  outlook: ['outlook.com', 'live.com', 'microsoft.com'],
  office365: ['office.com', 'microsoft.com'],
  ebay: ['ebay.com', 'ebay.co.uk'],
  walmart: ['walmart.com'],
  target: ['target.com'],
  bestbuy: ['bestbuy.com'],
  geeksquad: ['bestbuy.com'],
  norton: ['norton.com'],
  mcafee: ['mcafee.com'],
  airbnb: ['airbnb.com'],
  booking: ['booking.com'],
  zillow: ['zillow.com'],
  fidelity: ['fidelity.com'],
  schwab: ['schwab.com'],
  vanguard: ['vanguard.com'],
  navyfederal: ['navyfederal.org'],
  santander: ['santander.co.uk', 'santanderbank.com'],
  natwest: ['natwest.com'],
  lloyds: ['lloydsbank.com'],
  scotiabank: ['scotiabank.com'],
  commbank: ['commbank.com.au'],
  fastag: ['ihmcl.co.in', 'npci.org.in'],
  parivahan: ['parivahan.gov.in'],
  incometax: ['incometax.gov.in'],
  flipkart: ['flipkart.com'],
  meesho: ['meesho.com'],
  disneyplus: ['disneyplus.com'],
  discord: ['discord.com'],
  twitch: ['twitch.tv'],
  tiktok: ['tiktok.com'],
  snapchat: ['snapchat.com'],
  blockchain: ['blockchain.com'],
  phantom: ['phantom.app'],
  exodus: ['exodus.com'],
  robinhood: ['robinhood.com'],
  etrade: ['etrade.com'],
  klarna: ['klarna.com'],
  afterpay: ['afterpay.com'],
  westernunion: ['westernunion.com'],
  moneygram: ['moneygram.com'],
  mygov: ['my.gov.au'],
  centrelink: ['servicesaustralia.gov.au'],
  dvla: ['gov.uk'],
};

const FREE_EMAIL_PROVIDERS = new Set([
  'gmail.com',
  'yahoo.com',
  'yahoo.co.uk',
  'yahoo.in',
  'hotmail.com',
  'outlook.com',
  'live.com',
  'msn.com',
  'aol.com',
  'proton.me',
  'protonmail.com',
  'icloud.com',
  'me.com',
  'mac.com',
  'yandex.com',
  'mail.ru',
  'gmx.com',
  'zoho.com',
  'rediffmail.com',
  'tutanota.com',
  'tuta.io',
  'mail.com',
  'inbox.com',
]);

interface PatternRule {
  id: string;
  category: SignalCategory;
  title: string;
  detail: string;
  severity: Severity;
  weight: number;
  regex: RegExp;
  channels?: MessageChannel[];
}

const PATTERN_RULES: PatternRule[] = [
  {
    id: 'urgency-deadline',
    category: 'urgency_pressure',
    title: 'Artificial Deadline & Account Threat',
    detail: 'Uses urgent countdowns or suspension threats to force hasty action before verification.',
    severity: 'high',
    weight: 22,
    regex: /\b(within\s+\d+\s+(?:business\s+)?(?:hours?|hrs?|minutes?|mins?|days?)|expires?\s+in\s+\d+\s+(?:hours?|hrs?|minutes?|mins?|days?)|(?:\d+\s+hours?)\s+(?:left|to\s+(?:pay|verify|confirm|respond))|immediately|urgent(?:ly)?|asap|right\s+away|do\s+not\s+ignore|final\s+(?:warning|notice|reminder|attempt|demand|step\s+before\s+(?:closure|suspension|cancellation))|second\s+notice|last\s+(?:chance|warning|opportunity|day\s+to\s+(?:claim|verify|respond|update))|time[- ]?sensitive|time\s+is\s+running\s+out|action\s+required|immediate\s+(?:action|attention|verification|response)\s+(?:required|needed)|urgent\s+(?:attention|update|matter|notice|reply|verification)|act\s+(?:now|fast|immediately)|respond\s+(?:immediately|urgently|now|asap)|must\s+(?:verify|respond|act|update|confirm)\s+(?:within|before|today|immediately)|without\s+delay|before\s+(?:it'?s?\s+too\s+late|midnight|your\s+account\s+is\s+(?:closed|deleted|suspended))|deadline\s+(?:today|tonight|expires?)|expires?\s+(?:today|soon|tonight|shortly|at\s+midnight)|due\s+(?:today|immediately)|failure\s+to\s+(?:verify|confirm|respond|comply|update)|avoid\s+(?:suspension|deactivation|termination|penalties|legal\s+action|service\s+(?:interruption|disruption)|account\s+closure|losing\s+access|late\s+fees)|prevent\s+(?:account\s+)?(?:closure|suspension|lockout|deactivation)|temporary\s+hold|pending\s+(?:deactivation|suspension|closure|termination)|limited\s+access|account\s+(?:termination|on\s+hold|flagged|under\s+review|at\s+risk|scheduled\s+for\s+(?:deletion|closure|termination|suspension))|account\s+(?:will\s+be|has\s+been)\s+(?:suspended|locked|terminated|restricted|frozen|disabled|deactivated|blocked|compromised)|your\s+access\s+(?:has\s+been|will\s+be)\s+(?:suspended|revoked|blocked|limited)|service\s+(?:will\s+be\s+(?:suspended|terminated|disconnected|cut\s+off)|interruption\s+notice)|deactivated\s+(?:within|in|unless)|permanently\s+(?:closed|banned|deleted|suspended))\b/gi,
  },
  {
    id: 'credential-otp',
    category: 'credential_harvest',
    title: 'OTP / Verification Code Solicitation',
    detail: 'Requests one-time passcodes, PINs, or private verification codes that legitimate services never ask you to share.',
    severity: 'critical',
    weight: 34,
    regex: /\b(?:share|send|forward|reply\s+with|enter|confirm|verify|provide|read\s+(?:me|out)|give\s+me|tell\s+me)\s+(?:the\s+|that\s+|this\s+|your\s+)?(?:\d{4,8}[- ]?digit\s+)?(?:otp|passcode|one[- ]?time\s+(?:password|passcode|pin|code)|verification\s+code|security\s+(?:code|digits)|auth(?:entication)?\s+code|mfa\s+code|2fa\s+code|login\s+code|whatsapp\s+(?:linking|pair(?:ing)?|6[- ]?digit)?\s*code|telegram\s+(?:login\s+)?code|google\s+voice\s+(?:verification|code)|secret\s+(?:code|phrase)|recovery\s+code|backup\s+code|reset\s+code|sms\s+code|text\s+code|confirmation\s+code|bank\s+otp|transaction\s+pin|upi\s+pin|mpin|card\s+pin|atm\s+pin|passphrase|cvv|cvc|pin|ssn|dob|date\s+of\s+birth|social\s+security|mother'?s\s+maiden|routing\s+number|account\s+number|bank\s+account|card\s+number)\b|\b(?:\d[- ]?digit\s+google\s+voice\s+code|accidentally\s+sent\s+(?:you\s+)?a\s+(?:\d+[- ]?digit\s+)?code|sent\s+by\s+mistake|confirm\s+your\s+\d{4,8}[- ]?digit|do\s+not\s+disclose|approve\s+(?:the\s+)?(?:sign[- ]?in|login|push\s+(?:notification|prompt|request)|mfa\s+request)|tap\s+yes\s+(?:on\s+your\s+phone|to\s+approve)|did\s+you\s+(?:attempt|authorize|make)\s+this|fraud\s+alert[:\s]+reply\s+yes\s+or\s+no|reply\s+(?:yes|no|stop)\s+to\s+(?:confirm|verify|cancel)|quishing|scan\s+(?:this\s+|the\s+)?qr(?:\s+code)?\s+to\s+(?:receive|accept|claim|verify|pay|login)|enter\s+(?:your\s+)?upi\s+pin\s+to\s+(?:receive|claim)|receive\s+money\s+pin)\b/gi,
  },
  {
    id: 'credential-kyc',
    category: 'credential_harvest',
    title: 'Credential / KYC Harvesting Prompt',
    detail: 'Pressures the recipient to click through and re-enter banking credentials, identity documents, or billing details.',
    severity: 'high',
    weight: 26,
    regex: /\b(?:(?:re-?)?verify\s+(?:your\s+)?(?:identity|account|wallet|kyc|card|details|email|mailbox|banking|ownership|seed)|re-?confirm\s+(?:your\s+)?(?:card|bank|account|billing|login)|confirm\s+(?:your\s+)?(?:identity|account|payment|card|banking|ownership)|validate\s+(?:your\s+)?(?:account|mailbox|wallet|credentials|seed|dapp|node)|re-?activate\s+(?:your\s+)?(?:account|card|sim|service|membership|subscription)|update\s+(?:your\s+)?(?:kyc|e-?kyc|billing(?:\s+address)?|payment\s+(?:method|info|details)|bank\s+(?:details|info)|card\s+details|credentials|login|profile|mobile\s+number|sim|aadhaar|pan(?:\s+card)?|ssn|social\s+security|tax\s+info)|link\s+(?:your\s+)?(?:pan|aadhaar)|(?:kyc|e-?kyc|pan|aadhaar|fastag|paytm|phonepe|gpay|upi)\s+(?:pending|expired|update|suspended|blocked|deactivated|verification|incomplete|kyc|cashback)|sim\s+(?:blocked|suspended|deactivated|upgrade|swap|replacement|re-?verification)|esim\s+(?:activation|upgrade|transfer)\s+(?:required|pending|detected)|call\s+forwarding\s+(?:enabled|activated)|national\s+insurance\s+number\s+(?:suspended|compromised)|medicare\s+card\s+(?:replacement|update|suspended)|(?:nhs\s+(?:pass|covid\s+pass|refund)|centrelink\s+(?:payment|update|claim)|mygov\s+(?:refund|message|update))|account\s+(?:verification|validation|reactivation|recovery)\s+(?:required|needed|pending)|(?:billing|payment)\s+(?:problem|issue|error|failure|failed|declined|rejected|suspended|expired|on\s+hold)|card\s+(?:declined|suspended|blocked|expired|frozen|deactivated|upgrade\s+offer)|credit\s+limit\s+increase\s+approved|cibil\s+(?:score|alert|update)|insurance\s+(?:policy\s+)?(?:lapsed|expired|renewal\s+failed)|declined\s+transaction|transaction\s+flagged|attempting\s+to\s+charge|beneficiary\s+(?:added|activation|removal)|new\s+payee\s+added|password\s+(?:expired|compromised|leak|reset\s+required|change\s+required)|compromised\s+(?:credentials|password|account)|data\s+breach\s+alert|session\s+expired|re-?enter\s+(?:your\s+)?password|unlock\s+your\s+account|secure\s+your\s+account\s+now|move\s+(?:your\s+)?(?:money|funds)\s+to\s+(?:a\s+)?safe\s+account|transfer\s+(?:your\s+)?(?:money|funds)\s+to\s+(?:a\s+)?safe\s+account|protect\s+your\s+funds|enable\s+(?:macros|editing|content)|(?:view|open)\s+(?:the\s+)?attached\s+(?:invoice|document|remittance|file|pdf|zip)|log\s*in\s+to\s+prevent|sign\s*in\s+to\s+(?:confirm|verify|avoid|cancel)|(?:synchronize|connect|import|restore|rectify|whitelist)\s+(?:your\s+)?(?:wallet|metamask|dapp)|dapp\s+(?:sync|rectification|validation)|airdrop\s+(?:claim|eligibility|verification)|claim\s+(?:airdrop|tokens)|mint\s+(?:free\s+)?nft|frozen\s+wallet|aml\s+(?:verification|check|clearance)\s+(?:required|fee)|mailbox\s+(?:is\s+full|quota\s+exceeded|storage\s+full)|cloud\s+storage\s+suspended|storage\s+(?:almost\s+)?full\s+upgrade|(?:unusual|unauthorized|suspicious)\s+(?:sign[- ]?in|login|activity|attempt|transaction|charge|transfer|device|ip|location|purchase|withdrawal|access|debit|wire)(?:\s+detected)?|unrecognized\s+(?:device|browser|location|login|sign[- ]?in|ip)|new\s+device\s+(?:login|detected|signed\s+in)|someone\s+(?:tried|attempted)\s+to\s+(?:log\s*in|access|sign\s*in)|if\s+this\s+was(?:n'?t|\s+not)\s+you\s+(?:click|tap|verify|cancel)|verify\s+(?:to\s+)?(?:cancel|stop|reverse)\s+(?:this\s+)?(?:transaction|charge|transfer|order)|click\s+(?:below|here|the\s+link)\s+to\s+(?:verify|confirm|restore|unlock|claim|avoid))\b/gi,
  },
  {
    id: 'tech-support-remote',
    category: 'credential_harvest',
    title: 'Fake Tech Support & Remote Access Lure',
    detail: 'Impersonates antivirus or support teams with bogus auto-renewal charges or asks to install remote desktop tools.',
    severity: 'high',
    weight: 28,
    regex: /\b(?:(?:norton|mcafee|geek\s+squad|windows\s+defender|microsoft\s+defender|avast|kaspersky|bitdefender|webroot|trend\s+micro|totalav|paypal\s+security|apple\s+support|amazon\s+prime\s+support)\s+(?:auto[- ]?renewal|subscription|invoice|expired|support|billing|refund|cancellation)|annual\s+(?:membership|protection|plan)\s+(?:renewed|auto[- ]?renewed|charged)|(?:thank\s+you\s+for\s+your\s+order\s+of|invoice\s+of)\s+\$?\d{3,5}(?:\.\d{2})?|cancel\s+this\s+order\s+immediately|(?:charged|auto[- ]?debited|unauthorized\s+(?:debit|charge)\s+of)\s+\$?\d{2,4}(?:\.\d{2})?\s+(?:today|automatically)?|call\s+(?:our\s+)?(?:helpline|helpdesk|toll[- ]?free|support(?:\s+line)?|cancellation\s+(?:desk|department|team)|refund\s+(?:department|team)|billing\s+(?:department|team))\s+(?:at|immediately|now|to\s+cancel)|call\s+(?:immediately|now)?\s*to\s+(?:cancel|stop|block|reverse)(?:\s+and\s+get\s+(?:a\s+)?)?(?:refund)?|(?:install|download)\s+(?:anydesk|teamviewer|ultraviewer|rustdesk|quicksupport|screen\s*connect|logmein|splashtop|supremo|ammyy|zoho\s+assist|connectwise|gotoassist|chrome\s+remote\s+desktop)|share\s+your\s+(?:anydesk|teamviewer|zoho\s+assist)\s+(?:id|code)|(?:allow|grant)\s+remote\s+(?:access|control)|remote\s+(?:session|support\s+app|assistance\s+tool)|screen\s+sharing\s+app|(?:windows|system|microsoft|apple|safari|chrome)\s+security\s+(?:warning|alert|lockdown)|(?:defender\s+alert|firewall\s+(?:expired|disabled|breached)|blue\s+screen|bsod|system\s+locked)|error\s+code\s+#?[a-z0-9-]{4,}|(?:device|computer|mac|pc|iphone|android|ip|windows)\s+(?:is\s+(?:infected|compromised|hacked|at\s+risk)|has\s+been\s+(?:compromised|locked))(?:\s+with\s+\d+\s+viruses)?|(?:trojan|spyware|virus(?:es)?)\s+(?:detected|found|infection)|ransomware|keylogger)\b/gi,
  },
  {
    id: 'financial-wire-giftcard',
    category: 'financial_lure',
    title: 'Irreversible Payment Demand',
    detail: 'Mentions gift cards, crypto transfers, upfront fees, or urgent wire payments—hallmarks of financial fraud.',
    severity: 'critical',
    weight: 35,
    regex: /\b(?:gift\s+cards?|apple\s+(?:pay\s+)?card|itunes\s+card|steam\s+(?:wallet\s+)?card|google\s+play\s+card|razer\s+gold|target\s+gift\s+card|amazon\s+gift\s+card|best\s+buy\s+gift\s+card|walmart\s+gift\s+card|sephora\s+gift\s+card|ebay\s+gift\s+card|roblox\s+gift\s+card|xbox\s+gift\s+card|playstation\s+gift\s+card|send\s+(?:steam|apple|itunes|google\s+play|razer)\s+card|vanilla\s+visa|paysafe(?:card)?|neosurf|green\s+dot\s+moneypak|prepaid\s+debit\s+card|scratch\s+off\s+the\s+pin|photo\s+of\s+the\s+(?:card|receipt|back\s+of\s+card)|wire\s+transfer|money\s+order|cashier'?s\s+check|fake\s+check|cash\s+the\s+check|send\s+(?:the\s+)?rest\s+back|return\s+the\s+excess|reimburse\s+the\s+mover|mobile\s+(?:check\s+)?deposit|deposit\s+this\s+check|equipment\s+(?:check|reimbursement|deposit)|send\s+(?:via|through|using)\s+(?:zelle|venmo|cash\s*app|bitcoin|crypto|western\s+union|moneygram|ria\s+money\s+transfer|wire)|western\s+union|moneygram|send\s+(?:money|funds|cash|payment)\s+(?:urgently|immediately|now|today)|bitcoin(?:\s+(?:atm|address\s+below))?|crypto\s+(?:kiosk|wallet|airdrop|giveaway|doubler|relief\s+fund|staking\s+reward|(?:recovery|reclamation|unlock)\s+fee)|urgent\s+charity\s+donation|deposit\s+cash\s+at\s+(?:a\s+)?(?:bitcoin|crypto)\s+(?:atm|machine|kiosk)|btc|usdt(?:\s+(?:mining|staking|liquidity|node))?|ethereum|eth|solana|tether|defi\s+(?:mining|node|airdrop)|liquidity\s+(?:pool|mining)\s+(?:voucher|certificate|reward)|wallet\s+drainer|seed\s+phrase|recovery\s+phrase|metamask\s+phrase|trust\s+wallet\s+phrase|private\s+key|\d{2}[- ]word\s+(?:phrase|recovery|mnemonic)|pig\s+butchering|money\s+mule|inheritance|next\s+of\s+kin|unclaimed\s+estate|deceased\s+client|diplomatic\s+(?:box|parcel|courier)|trapped\s+funds|million\s+dollars|zelle(?:\s+(?:business\s+account|upgrade|limit|verification))?|upgrade\s+(?:your\s+)?(?:zelle|venmo|cash\s*app|paypal)\s+to\s+(?:a\s+)?business\s+account|buyer\s+paid\s+extra|send\s+back\s+the\s+difference|cash\s*app\s+(?:me|tag|flip|clearance|fee)|venmo\s+me\s+urgently|overdue\s+(?:invoice|bill)|unpaid\s+(?:customs|toll|duty|shipping|postage|freight|import)\s+(?:fee|tax)|(?:upfront|processing|activation|clearance|advance|brokerage|release|unlock|gas|remittance|shipping\s+agent|withdrawal|apartment\s+viewing|pet\s+shipping)\s+fee|pay\s+(?:the\s+)?(?:tax|gas|liquidity|aml|verification)\s+fee\s+to\s+withdraw|unlock\s+(?:your\s+)?withdrawal|pay\s+ransom|ransom\s+demand|verification\s+deposit|refundable\s+(?:security\s+)?deposit|key\s+deposit|puppy\s+deposit|airline\s+pet\s+courier|landlord\s+(?:overseas|abroad)|send\s+(?:a\s+)?deposit\s+to\s+hold|first\s+month(?:'s)?\s+(?:rent\s+)?upfront|security\s+deposit\s+required|pay\s+(?:a\s+)?small\s+fee\s+to\s+(?:release|unlock|claim)|pre-?approved\s+loan|instant\s+loan\s+approved|no\s+credit\s+check|guaranteed\s+loan|debt\s+(?:forgiveness|relief|cancellation)\s+program|student\s+loan\s+(?:forgiveness|discharge))\b/gi,
  },
  {
    id: 'financial-prize-job',
    category: 'financial_lure',
    title: 'Unrealistic Reward or Task Scam Lure',
    detail: 'Promises windfall prizes, crypto investment returns, unclaimed refunds, or abnormally high daily pay for simple online tasks.',
    severity: 'high',
    weight: 26,
    regex: /\b(?:congratulations!?\s+you(?:'ve|\s+have)?\s+(?:been\s+selected|won)|you(?:'ve|\s+have)?\s+won|won\s+(?:a\s+)?(?:prize|lottery|raffle|giveaway|sweepstakes|gift\s+card|iphone|cash)|selected\s+as\s+(?:a\s+|the\s+)?winner|lucky\s+(?:winner|draw|recipient|order)|cash\s+prize|grand\s+prize|lottery\s+winner|(?:kbc|kaun\s+banega\s+crorepati|whatsapp|jio|amazon|flipkart|meesho)\s+(?:lottery|lucky\s+draw|spin\s+and\s+win)|gpay\s+scratch\s+card|sweepstakes|jackpot|mega\s+millions|powerball|free\s+(?:iphone|ipad|macbook|gift|voucher|crypto|spins)|claim\s+(?:now|here|today|immediately|before\s+it\s+expires|your\s+(?:free|cash|money|gift|voucher|payout|settlement|winnings|inheritance|prize|reward|refund|rebate|bonus|grant|compensation|loyalty\s+points|reward\s+points))|release\s+your\s+payout|redeem\s+(?:your\s+)?(?:points|reward|gift|bonus|voucher)\s+(?:today|now|before)|(?:reward\s+)?points?\s+(?:about\s+to\s+expire|expiring)|cashback\s+(?:claim|reward\s+waiting)|(?:tax\s+rebate|refund)\s+available|(?:cost\s+of\s+living|energy\s+bill|council\s+tax|irs\s+stimulus)\s+(?:payment|rebate|relief)|unclaimed\s+(?:funds|refund|package|inheritance|grant|tax\s+refund|settlement|compensation|dividend|reward)|earn\s+\$?\d{2,4}\s*(?:\/|\s+per\s+)?(?:day|hour)|no\s+experience\s+needed\s+earn\s+\$?\d+|make\s+\$?\d{3,5}\s+(?:weekly|monthly|a\s+week|a\s+day)|daily\s+commission|passive\s+income|easy\s+money|sign[- ]?up\s+bonus|training\s+bonus|task\s+scam|combo\s+order|negative\s+balance|upgrade\s+vip\s+level|merchant\s+(?:orders|tasks)|click\s+tasks?|mystery\s+shopper|data\s+entry\s+remote|part[- ]time\s+remote\s+task|remote\s+payroll\s+(?:clerk|assistant)|check\s+deposit\s+for\s+(?:home\s+office\s+)?equipment|salary\s+(?:paid\s+)?in\s+(?:usdt|crypto|bitcoin)|liking\s+videos|youtube\s+subscribe\s+(?:task|job)|hotel\s+booking\s+optimization|app\s+(?:review|optimization)\s+(?:job|task|role)|rate\s+(?:apps|movies|hotels|products)\s+(?:and\s+earn|for\s+\$?\d+)|recharge\s+to\s+complete\s+order|work\s+from\s+home\s+earn\s+\$?\d+|(?:recruiter|hiring\s+manager)\s+(?:from|at)\s+(?:indeed|linkedin|glassdoor|tiktok|amazon|youtube|ziprecruiter)|(?:telegram|whatsapp)\s+(?:recruiter|hr\s+manager|mentor)|(?:elon\s+musk|mrbeast|tesla|spacex)\s+(?:giveaway|crypto|airdrop)|(?:ai|quantum\s+ai)\s+(?:trading|crypto)\s+bot|risk[- ]?free\s+(?:profit|investment|returns?|trading)|zero\s+risk\s+(?:returns?|profit|arbitrage)|guaranteed\s+(?:profit|income|returns?|daily\s+(?:return|profit|payout|income|yield)|roi|\d+%\s+(?:return|profit|apy))|high[- ]yield\s+(?:crypto|investment)\s+(?:pool|plan)|yield\s+farming\s+(?:bonus|guaranteed)|profit\s+sharing\s+(?:plan|signal)|trading\s+(?:mentor|professor|assistant|signal\s+group)|double\s+your\s+(?:bitcoin|crypto|money|deposit|investment)|insider\s+(?:tip|trading|signal)|forex\s+(?:bot|vip|signals?)|binary\s+options|(?:whatsapp|telegram)\s+(?:investment|vip\s+signals?)\s+group)\b/gi,
  },
  {
    id: 'govt-legal-extortion',
    category: 'urgency_pressure',
    title: 'Government, Legal & Extortion Coercion',
    detail: 'Threatens arrest warrants, court summons, tax seizures, or leaked webcam recordings to coerce immediate payment.',
    severity: 'critical',
    weight: 30,
    regex: /\b(?:(?:arrest|bench|non-?bailable)\s+warrant|warrant\s+for\s+your\s+arrest|digital\s+arrest|cyber\s+(?:crime\s+department|cell\s+(?:notice|complaint|summons))|fir\s+(?:registered|filed)\s+against\s+you|federal\s+(?:bureau|trade\s+commission|court|reserve|agent|investigation)|department\s+of\s+(?:justice|treasury|homeland\s+security)|police\s+(?:complaint|notice|summons|investigation)|(?:court|high\s+court|lok\s+adalat)\s+(?:summons|appearance|order|notice)|supreme\s+court\s+notice|court\s+date|bailiff\s+(?:notice|warrant)|collection\s+agency|debt\s+collector|final\s+demand\s+notice|subpoena|criminal\s+(?:charges|record|investigation|indictment)|money\s+laundering|drug\s+trafficking|contraband\s+parcel|narcotics\s+(?:control\s+bureau|department|parcel|seizure)|fedex\s+(?:illegal|contraband|drugs)\s+parcel|your\s+aadhaar\s+(?:was\s+used|has\s+been\s+linked\s+to)|legal\s+(?:action\s+(?:will\s+be\s+taken|initiated|filed)|notice)|lawsuit\s+filed|wage\s+garnishment|student\s+loan\s+garnishment|property\s+lien|social\s+security\s+(?:suspended|compromised)|national\s+insurance\s+number|passport\s+(?:suspended|cancelled|flagged)|visa\s+(?:cancelled|revoked|flagged)|immigration\s+(?:violation|notice|deportation)|trai\s+(?:disconnection|notice)|ed\s+notice|enforcement\s+directorate|(?:irs|hmrc|cra|ato|dvla)\s+(?:audit|lien|warrant|refund|rebate|debt|investigation|penalty|notice|fine|tax)|tax\s+(?:evasion|refund\s+pending|arrears|rebate)|e-?challan|(?:traffic|pending)\s+challan|challan\s+(?:payment|notice|fine|overdue)|customs\s+(?:seizure|officer|investigation|hold|detained\s+parcel)|illegal\s+package\s+in\s+your\s+name|(?:seize|freeze)\s+your\s+(?:assets|bank\s+account|property|ssn)|blackmail|sextortion|compromising\s+(?:video|photos|footage)|leaked\s+(?:intimate|private)\s+(?:video|photos)|sexually\s+explicit|visited\s+adult|your\s+contacts\s+will\s+see|pixel\s+tracking|deepfake|voice\s+clone|kidnapped|do\s+not\s+call\s+police|webcam\s+(?:hacked|recorded|footage)|compromised\s+device\s+camera|recorded\s+you\s+through\s+your\s+camera|i\s+have\s+(?:your\s+)?(?:passwords?|browsing\s+history|webcam\s+video)|private\s+(?:videos|photos)\s+will\s+be\s+sent\s+to\s+(?:your\s+)?contacts|installed\s+(?:spyware|pegasus|trojan)\s+on\s+your\s+device|to\s+(?:delete|prevent\s+leak|avoid\s+release))\b/gi,
  },
  {
    id: 'whatsapp-family-pretext',
    category: 'brand_impersonation',
    title: 'New Number / Family Emergency Pretext',
    detail: 'Classic WhatsApp or SMS impersonation claiming a lost phone, wrong-number friendship lure, or urgent emergency transfer.',
    severity: 'critical',
    weight: 32,
    channels: ['whatsapp', 'sms'],
    regex: /\b(?:(?:hi|hey)\s+(?:mom|mum|dad|grandma|grandpa|auntie|uncle|sis|bro)|this\s+is\s+my\s+new\s+number|new\s+whatsapp\s+number|save\s+my\s+new\s+number|delete\s+my\s+old\s+number|changed\s+my\s+number|dropped\s+my\s+phone|lost\s+my\s+(?:phone|wallet|card|passport)|(?:old\s+)?phone\s+(?:broke|fell\s+in\s+water|is\s+broken|got\s+(?:stolen|damaged)|stopped\s+working)|texting\s+from\s+a\s+friend'?s\s+number|bank\s+card\s+(?:isn'?t|not)\s+working|locked\s+out\s+of\s+my\s+bank(?:ing)?\s+app|need\s+you\s+to\s+pay\s+a\s+bill\s+for\s+me|need\s+to\s+pay\s+(?:a\s+contractor|hospital|rent|emergency\s+bill)\s+today|need\s+money\s+for\s+(?:flight|ticket|visa|food|surgery)|cannot\s+access\s+my\s+banking\s+app|can\s+you\s+(?:lend|spot|transfer)\s+me\s+\$?\d+|need\s+(?:an\s+emergency\s+transfer|help\s+urgently|cash\s+right\s+now|money\s+desperately)|urgent\s+favor|(?:will\s+)?pay\s+(?:you|him)\s+back\s+(?:tomorrow|tonight|asap|when\s+i\s+get\s+home)|(?:stuck|trapped)\s+at\s+(?:the\s+)?(?:airport|customs)|stuck\s+(?:in\s+(?:hospital|customs|immigration|police\s+station)|offshore)|(?:military\s+base|peacekeeping\s+mission|oil\s+rig|deployment)|hospital\s+bill|bail\s+money|customs\s+duty\s+for\s+my\s+luggage|send\s+the\s+money\s+to\s+my\s+friend'?s\s+account|stranded\s+(?:overseas|abroad)|don'?t\s+(?:call\s+this\s+number|tell\s+anyone)|keep\s+it\s+between\s+us|sorry\s+wrong\s+(?:number|person)|my\s+assistant\s+(?:saved|entered)\s+your\s+number|verify\s+it'?s\s+you\s+by\s+sending\s+the\s+code)\b/gi,
  },
  {
    id: 'email-bec-executive',
    category: 'brand_impersonation',
    title: 'Executive / BEC Wire & Payroll Pretext',
    detail: 'Mirrors Business Email Compromise phrasing used to isolate targets or hijack direct deposit and vendor payments.',
    severity: 'high',
    weight: 28,
    channels: ['email'],
    regex: /\b(?:are\s+you\s+(?:at\s+your\s+desk|free\s+right\s+now|available\s+(?:for\s+a\s+quick\s+task|by\s+email|for\s+a\s+moment))|let\s+me\s+know\s+when\s+you\s+get\s+this|need\s+(?:a\s+quick\s+favor\s+from\s+you|you\s+to\s+run\s+an\s+errand)|keep\s+this\s+confidential|handle\s+this\s+discreetly|please\s+treat\s+as\s+(?:urgent|confidential)|reimburse\s+you\s+later|(?:bank\s+manager|fraud\s+department|compliance\s+team)|process\s+this\s+payment\s+today|wire\s+(?:the\s+)?funds\s+(?:today|asap|immediately)|urgent\s+(?:wire\s+transfer|invoice\s+attached|vendor\s+(?:invoice|remittance))|remittance\s+advice\s+attached|kindly\s+revert\s+with\s+receipt|(?:stuck\s+)?in\s+a\s+(?:board\s+)?meeting(?:\s+can'?t\s+answer)?|can'?t\s+talk\s+on\s+the\s+phone|reply\s+only\s+by\s+email|new\s+(?:beneficiary\s+(?:account|details)|bank\s+(?:account|routing)\s+for\s+payroll)|bank\s+account\s+changed|iban\s+(?:changed|updated)|ach\s+(?:details|routing|payment)\s+(?:update|changed)|change\s+(?:our\s+|my\s+)?(?:direct\s+deposit|bank\s+account|routing\s+number|wire\s+instructions)|updated\s+(?:bank\s+details|remittance\s+details|payment\s+instructions|ach\s+(?:instructions|form))|vendor\s+payment\s+update|payroll\s+update\s+request|purchase\s+(?:some\s+)?gift\s+cards\s+for\s+(?:clients|staff|team)|send\s+(?:the\s+)?gift\s+card\s+codes?\s+(?:to\s+me|via\s+email|asap)|send\s+me\s+your\s+(?:cell|whatsapp|mobile)\s+number\s+urgently|(?:docusign|adobe\s+sign)\s+(?:document|agreement)\s+(?:ready|pending|expired)|sign\s+(?:pending|urgent)\s+(?:docusign|adobe\s+sign|payroll)\s+(?:document|agreement)|secure\s+message\s+(?:from|waiting)\s+(?:hr|payroll|finance|ceo|cfo)|shared\s+(?:an\s+encrypted|a\s+protected)\s+(?:file|document|pdf)|voicemail\s+(?:message|notification)\s+attached|w-?2\s+(?:forms?|copies|request)|tax\s+documents?\s+urgently)\b/gi,
  },
  {
    id: 'sms-delivery-toll',
    category: 'brand_impersonation',
    title: 'Parcel / Toll Road Smishing Lure',
    detail: 'Impersonates postal carriers or highway toll agencies citing failed delivery, missing address details, or unpaid toll balances.',
    severity: 'high',
    weight: 25,
    channels: ['sms', 'whatsapp'],
    regex: /\b(?:(?:package|consignment)\s+(?:could\s+not\s+be\s+delivered|cannot\s+be\s+delivered|on\s+hold|returned(?:\s+to\s+warehouse)?)|parcel\s+awaiting\s+payment|failed\s+delivery\s+attempt|undeliverable\s+package|delivery\s+(?:suspended|halted|failed|attempted|reschedule)|shipment\s+(?:on\s+hold|detained|suspended|delayed|intercepted)|courier\s+(?:failed|hold|attempt|fee)|postal\s+(?:service|warehouse|notice|fee)|awaiting\s+(?:delivery\s+instructions|customs\s+clearance|address\s+confirmation|pickup)|confirm\s+(?:your\s+)?delivery\s+(?:address|slot|time|preferences?)|re-?confirm\s+(?:your\s+)?address|update\s+shipping\s+details|re-?schedule\s+(?:your\s+)?delivery|track(?:ing)?\s+(?:suspended|paused|number\s+invalid)|incomplete\s+address|missing\s+(?:house|apartment|street)\s+number|shipping\s+label\s+issue|unclaimed\s+parcel|(?:royal\s+mail|evri|dpd|canada\s+post|india\s+post|auspost)\s+(?:redelivery|parcel|consignment|customs|delivery(?:\s+failed)?|fee)|(?:ups|fedex|usps|dhl)\s+(?:mychoice|informed\s+delivery|parcel\s+hold|redelivery|delivery\s+(?:issue|attempt)|package\s+hold|customs|shipment\s+hold)|unpaid\s+(?:bridge\s+)?toll(?:\s+(?:invoice|notice|charge|alert))?|toll\s+road\s+alert|road\s+toll|outstanding\s+toll\s+(?:balance|amount|fee)|toll\s+(?:balance|violation|evasion|penalty|invoice)|highway\s+toll|express\s+lanes?\s+toll|e-?zpass|sunpass|fastrak|txtag|i-?pass|good\s+to\s+go|peach\s+pass|riverlink|fastag\s+(?:blacklisted|suspended|kyc|low\s+balance|re-?kyc)|customs\s+(?:clearance\s+fee|duty\s+pending)|redelivery\s+fee|unpaid\s+parking\s+(?:ticket|fine|penalty)|congestion\s+charge\s+(?:unpaid|fine|penalty)|ulez\s+(?:fine|penalty|notice)|clean\s+air\s+zone\s+fine|speeding\s+fine|pcn\s+(?:notice|fine)|dmv\s+(?:notice|suspension|fine)|utility\s+(?:disconnection|shutoff|shut-off)|unpaid\s+(?:water|gas|electric(?:ity)?)\s+bill|electricity\s+(?:will\s+be\s+cut|disconnection|bill\s+overdue)|power\s+(?:will\s+be\s+disconnected|shut\s+off))\b/gi,
  },
];

function normalizeHomoglyphs(input: string): string {
  return input
    .toLowerCase()
    .replace(/0/g, 'o')
    .replace(/1/g, 'l')
    .replace(/3/g, 'e')
    .replace(/4/g, 'a')
    .replace(/5/g, 's')
    .replace(/7/g, 't')
    .replace(/rn/g, 'm')
    .replace(/vv/g, 'w')
    .replace(/[\u0430]/g, 'a')
    .replace(/[\u0435]/g, 'e')
    .replace(/[\u043e]/g, 'o')
    .replace(/[\u0440]/g, 'p')
    .replace(/[\u0441]/g, 'c')
    .replace(/[\u0443]/g, 'y')
    .replace(/[\u0445]/g, 'x');
}

function levenshtein(a: string, b: string): number {
  const m = a.length;
  const n = b.length;
  if (m === 0) return n;
  if (n === 0) return m;
  const dp: number[][] = Array.from({ length: m + 1 }, () => Array(n + 1).fill(0));
  for (let i = 0; i <= m; i++) dp[i][0] = i;
  for (let j = 0; j <= n; j++) dp[0][j] = j;
  for (let i = 1; i <= m; i++) {
    for (let j = 1; j <= n; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      dp[i][j] = Math.min(
        dp[i - 1][j] + 1,
        dp[i][j - 1] + 1,
        dp[i - 1][j - 1] + cost
      );
    }
  }
  return dp[m][n];
}

function getRegisteredDomain(hostname: string): string {
  const clean = hostname.toLowerCase().replace(/\.$/, '');
  const parts = clean.split('.').filter(Boolean);
  if (parts.length <= 2) return clean;
  const lastTwo = parts.slice(-2).join('.');
  const multiPartSlds = new Set(['co.uk', 'co.in', 'com.au', 'co.jp', 'org.uk', 'gov.uk']);
  if (multiPartSlds.has(lastTwo) && parts.length >= 3) {
    return parts.slice(-3).join('.');
  }
  return lastTwo;
}

function isIpLiteral(hostname: string): boolean {
  const ipv4 = /^(?:\d{1,3}\.){3}\d{1,3}$/;
  const numericOrHex = /^(?:0x[0-9a-f]+|\d{8,12})$/i;
  return ipv4.test(hostname) || numericOrHex.test(hostname) || hostname.startsWith('[');
}

export function inspectSingleUrl(rawUrl: string, startIndex = 0, endIndex = rawUrl.length): UrlFinding {
  const trimmed = rawUrl.replace(/[),.;!?'"]+$/, '');
  const adjustedEnd = startIndex + trimmed.length;
  const hasScheme = /^https?:\/\//i.test(trimmed);
  const normalizedUrl = hasScheme ? trimmed : `https://${trimmed}`;

  let protocol = hasScheme ? trimmed.split('://')[0].toLowerCase() : 'implicit-https';
  let hostname = '';
  let path = '/';
  let hasAtMasking = false;
  let hasNonStandardPort = false;

  try {
    const parsed = new URL(normalizedUrl);
    hostname = parsed.hostname.toLowerCase();
    path = `${parsed.pathname}${parsed.search}${parsed.hash}` || '/';
    hasAtMasking = Boolean(parsed.username || parsed.password || trimmed.includes('@'));
    if (parsed.port && parsed.port !== '80' && parsed.port !== '443') {
      hasNonStandardPort = true;
    }
  } catch {
    hostname = trimmed.replace(/^https?:\/\//i, '').split('/')[0].toLowerCase();
  }

  const registeredDomain = getRegisteredDomain(hostname);
  const tld = hostname.includes('.') ? hostname.split('.').pop() || '' : '';
  const flags: UrlFlag[] = [];
  let riskScore = 0;

  if (hasAtMasking) {
    riskScore += 50;
    flags.push({
      code: 'CREDENTIAL_MASK',
      label: 'Authority "@" Masking',
      severity: 'critical',
      detail: 'Uses "@" in the URL authority so a trusted brand appears before the true destination host.',
    });
  }

  if (isIpLiteral(hostname)) {
    riskScore += 46;
    flags.push({
      code: 'IP_HOST',
      label: 'Raw IP Address Host',
      severity: 'critical',
      detail: 'Links directly to an IP address rather than a verifiable domain name.',
    });
  }

  if (hostname.includes('xn--') || /[^\x00-\x7F]/.test(hostname)) {
    riskScore += 45;
    flags.push({
      code: 'PUNYCODE_IDN',
      label: 'IDN / Punycode Homograph',
      severity: 'critical',
      detail: 'Contains Punycode (xn--) or non-ASCII characters often used to spoof legitimate brand glyphs.',
    });
  }

  if (URL_SHORTENERS.has(registeredDomain)) {
    riskScore += 30;
    flags.push({
      code: 'URL_SHORTENER',
      label: 'Obfuscated URL Shortener',
      severity: 'medium',
      detail: `Uses ${registeredDomain} to conceal the final redirect destination.`,
    });
  }

  if (HIGH_RISK_TLDS.has(tld)) {
    riskScore += 28;
    flags.push({
      code: 'HIGH_RISK_TLD',
      label: `High-Risk .${tld} TLD`,
      severity: 'high',
      detail: `Top-level domain .${tld} is disproportionately associated with disposable phishing infrastructure.`,
    });
  }

  // Brand impersonation / typosquatting detection
  const normalizedHost = normalizeHomoglyphs(hostname);
  const hostLabels = hostname.split('.').filter(Boolean);
  let brandMatched = false;

  for (const [brand, officialDomains] of Object.entries(OFFICIAL_BRAND_DOMAINS)) {
    const isOfficial = officialDomains.some(
      (official) => registeredDomain === official || hostname.endsWith(`.${official}`)
    );
    if (isOfficial) {
      brandMatched = true;
      break;
    }

    const sld = registeredDomain.split('.')[0] || '';
    const normSld = normalizeHomoglyphs(sld);

    // 1) Brand appears in subdomain or hyphenated spoofed domain (e.g. paypal.com.verify.xyz or paypal-secure.com)
    if (
      normalizedHost.includes(brand) ||
      normSld.includes(brand)
    ) {
      riskScore += 46;
      flags.push({
        code: 'BRAND_SPOOF',
        label: `Impersonates "${brand}"`,
        severity: 'critical',
        detail: `Domain references "${brand}" but is hosted on unverified domain "${registeredDomain}".`,
      });
      brandMatched = true;
      break;
    }

    // 2) Close Levenshtein typosquat on the main SLD (e.g., paypa1, arnazon, microsft, netflx)
    if (brand.length >= 5 && Math.abs(normSld.length - brand.length) <= 2) {
      const distRaw = levenshtein(sld, brand);
      const distNorm = levenshtein(normSld, brand);
      if ((distRaw > 0 && distRaw <= 2) || distNorm === 0 || (distNorm > 0 && distNorm <= 1)) {
        riskScore += 48;
        flags.push({
          code: 'TYPOSQUAT',
          label: `Lookalike Typosquat (${brand})`,
          severity: 'critical',
          detail: `Host "${sld}" closely mimics official "${brand}" domain using character substitution or typo.`,
        });
        brandMatched = true;
        break;
      }
    }
  }

  // Check if host looks official
  const isKnownOfficial = Object.values(OFFICIAL_BRAND_DOMAINS)
    .flat()
    .some((official) => registeredDomain === official || hostname.endsWith(`.${official}`));

  const sensitivePathRegex =
    /\/(login|signin|sign-in|signin-check|log-in|verify|verification|account-verify|security-check|auth|oauth|sso|kyc|ekyc|e-kyc|wallet|connect-wallet|dapp|rectify|seed|otp|2fa|mfa|billing|invoice|payment|pay|payroll|direct-deposit|remittance|wire|giftcard|gift-card|safe-account|password|reset|recover|update|claim|airdrop|bonus|lottery|giveaway|inheritance|refund|rebate|withdraw|withdrawal|unlock|suspended|restricted|security|confirm|webscr|dispute|appeal|tax|customs|redelivery|parcel|pickup|toll|fastrak|fastag|challan|esim|docusign|warrant|subpoena|dvla|mygov|centrelink|breach|ransom|macros)/i;
  const hasSensitivePath = sensitivePathRegex.test(path);

  if (protocol === 'http') {
    if (hasSensitivePath || !isKnownOfficial) {
      riskScore += hasSensitivePath ? 32 : 18;
      flags.push({
        code: 'INSECURE_HTTP',
        label: 'Unencrypted HTTP Transport',
        severity: hasSensitivePath ? 'high' : 'medium',
        detail: 'Uses plaintext HTTP without TLS encryption on a link expecting user interaction.',
      });
    }
  }

  if (hasSensitivePath && !isKnownOfficial && !brandMatched) {
    riskScore += 20;
    flags.push({
      code: 'CREDENTIAL_PATH',
      label: 'Sensitive Auth/Billing Path',
      severity: 'medium',
      detail: 'URL path targets login, verification, or billing endpoints on an unverified domain.',
    });
  }

  if (hostLabels.length >= 4 && !isKnownOfficial) {
    riskScore += 18;
    flags.push({
      code: 'DEEP_SUBDOMAIN',
      label: 'Excessive Subdomain Nesting',
      severity: 'medium',
      detail: `Hostname stacks ${hostLabels.length} subdomain levels to disguise the registered root domain.`,
    });
  }

  if (hasNonStandardPort) {
    riskScore += 22;
    flags.push({
      code: 'NON_STANDARD_PORT',
      label: 'Non-Standard Port',
      severity: 'high',
      detail: 'Specifies an unusual TCP port rarely used by legitimate customer portals.',
    });
  }

  const clampedScore = Math.min(100, riskScore);
  const verdict: RiskVerdict =
    clampedScore >= 55 ? 'scam' : clampedScore >= 25 ? 'suspicious' : 'safe';

  return {
    id: `url-${startIndex}-${adjustedEnd}`,
    rawUrl: trimmed,
    normalizedUrl,
    protocol,
    hostname,
    registeredDomain,
    tld,
    path,
    riskScore: clampedScore,
    verdict,
    flags,
    startIndex,
    endIndex: adjustedEnd,
  };
}

export function extractUrlsFromText(text: string): UrlFinding[] {
  const results: UrlFinding[] = [];
  const seenRanges: Array<[number, number]> = [];

  // Match explicit http(s):// URLs, www. domains, or bare domain/path links while excluding email addresses
  const urlRegex =
    /(?<![\w@.-])(?:https?:\/\/[^\s<>"'`]+|www\.[^\s<>"'`]+|(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:com|net|org|io|co|me|ly|to|gd|gy|xyz|top|click|tk|ml|ga|cf|gq|buzz|loan|work|icu|vip|cfd|sbs|cyou|rest|quest|bond|monster|cam|fun|lol|xin|wang|uno|bar|zip|mov|pw|cc|bid|trade|win|stream|download|racing|party|date|faith|gdn|kim|mom|support|link|club|surf|boats|autos|hair|makeup|skin|beauty|fit|shop|store|online|site|live|digital|cloud|today|lat|casa|ooo|ws|ru|su|space|world|life|mobi|zone|agency|info|biz|app|gov|uk|in|de|ca|au)(?:\/[^\s<>"'`]*)?)/gi;

  let match: RegExpExecArray | null;
  while ((match = urlRegex.exec(text)) !== null) {
    const start = match.index;
    const raw = match[0];

    // Skip if preceded immediately by '@' (email address domain part)
    if (start > 0 && text[start - 1] === '@') {
      continue;
    }

    const overlaps = seenRanges.some(([s, e]) => start < e && start + raw.length > s);
    if (overlaps) continue;

    const finding = inspectSingleUrl(raw, start, start + raw.length);
    seenRanges.push([finding.startIndex, finding.endIndex]);
    results.push(finding);
  }

  return results;
}

function analyzeSenderAnomaly(channel: MessageChannel, sender: string, subject: string): SignalMatch[] {
  const signals: SignalMatch[] = [];
  const cleanSender = sender.trim();
  const cleanSubject = subject.trim();

  if (channel === 'email' && cleanSender) {
    const emailMatch = cleanSender.match(/<([^>]+)>/) || cleanSender.match(/([^\s<>]+@[^\s<>]+)/);
    const emailAddr = emailMatch ? emailMatch[1].toLowerCase() : '';
    const senderDomain = emailAddr.includes('@') ? emailAddr.split('@')[1] : '';
    const displayPart = cleanSender.replace(/<[^>]+>/, '').toLowerCase();

    if (senderDomain) {
      for (const [brand, officialDomains] of Object.entries(OFFICIAL_BRAND_DOMAINS)) {
        const claimsBrand = displayPart.includes(brand) || cleanSubject.toLowerCase().includes(brand);
        const isOfficial = officialDomains.some(
          (d) => senderDomain === d || senderDomain.endsWith(`.${d}`)
        );
        if (claimsBrand && !isOfficial) {
          const isFreemail = FREE_EMAIL_PROVIDERS.has(senderDomain);
          signals.push({
            id: `sender-mismatch-${brand}`,
            category: 'sender_anomaly',
            title: isFreemail ? 'Official Brand Sent from Free Webmail' : 'Sender Domain Mismatch',
            detail: `Message claims to be from "${brand}" but originated from "${senderDomain}".`,
            severity: 'critical',
            weight: 36,
            matchedText: cleanSender,
          });
          break;
        }
      }

      const tld = senderDomain.split('.').pop() || '';
      if (HIGH_RISK_TLDS.has(tld) && signals.length === 0) {
        signals.push({
          id: 'sender-high-risk-tld',
          category: 'sender_anomaly',
          title: 'High-Risk Sender Domain',
          detail: `Sender domain "${senderDomain}" uses disposable TLD .${tld}.`,
          severity: 'high',
          weight: 24,
          matchedText: cleanSender,
        });
      }
    }
  }

  if (channel === 'email' && cleanSubject) {
    const urgentSubject = cleanSubject.match(
      /\b(urgent|final notice|final reminder|final demand|last warning|important notice|account alert|account deactivation|suspended|locked|action required|immediate action|overdue(?:\s+invoice)?|unpaid(?:\s+invoice|\s+toll)?|toll\s+balance|payment failed|card declined|unauthorized|security alert|fraud\s+alert|data\s+breach|compromised|safe\s+account|verify immediately|account restricted|kyc\s+(?:pending|update)|fastag|esim|sim\s+blocked|e-?challan|challan|auto[- ]?renewal|refund pending|cost\s+of\s+living|energy\s+rebate|delivery failed|shipment held|package on hold|customs\s+(?:fee|hold|seizure)|confidential request|quick favor|wire request|vendor\s+payment|remittance\s+(?:update|advice)|payroll\s+update|direct\s+deposit|w-?2\s+request|gift\s+card\s+request|enable\s+macros|inheritance|ransom|tax refund|password expired|new voicemail|document shared|docusign|airdrop|beneficiary\s+added|mfa\s+request|approve\s+sign[- ]?in|arrest\s+warrant|court\s+summons|dvla|mygov|centrelink|violation notice|disconnection notice|termination notice|prize notification|you won|unclaimed)\b/i
    );
    if (urgentSubject) {
      signals.push({
        id: 'subject-urgency',
        category: 'urgency_pressure',
        title: 'High-Pressure Subject Trigger',
        detail: `Subject line opens with pressure trigger "${urgentSubject[0]}".`,
        severity: 'medium',
        weight: 14,
        matchedText: cleanSubject,
      });
    }
  }

  if ((channel === 'sms' || channel === 'whatsapp') && cleanSender) {
    // International unknown prefix or random 10-digit sender claiming corporate identity
    const claimsCorporateInText = Object.keys(OFFICIAL_BRAND_DOMAINS).some((b) =>
      cleanSubject.toLowerCase().includes(b)
    );
    if (/^\+\d{1,3}[\s-]?\d{6,}/.test(cleanSender) && claimsCorporateInText) {
      signals.push({
        id: 'sms-personal-number-brand',
        category: 'sender_anomaly',
        title: 'Personal Phone Number Impersonation',
        detail: `Corporate notification sent from personal phone number (${cleanSender}).`,
        severity: 'high',
        weight: 24,
        matchedText: cleanSender,
      });
    }
  }

  return signals;
}

function buildNonOverlappingSpans(
  urls: UrlFinding[],
  signals: SignalMatch[]
): HighlightSpan[] {
  const candidates: HighlightSpan[] = [];

  for (const url of urls) {
    if (url.riskScore >= 15 || url.flags.length > 0) {
      const severity: Severity =
        url.riskScore >= 55 ? 'critical' : url.riskScore >= 25 ? 'high' : 'medium';
      candidates.push({
        start: url.startIndex,
        end: url.endIndex,
        text: url.rawUrl,
        kind: 'url',
        severity,
        label: url.flags[0]?.label ?? 'External Link',
        detail: url.flags.map((f) => f.label).join(' · ') || 'External URL detected in message',
      });
    }
  }

  for (const sig of signals) {
    if (sig.startIndex !== undefined && sig.endIndex !== undefined) {
      candidates.push({
        start: sig.startIndex,
        end: sig.endIndex,
        text: sig.matchedText,
        kind: 'pattern',
        severity: sig.severity,
        label: sig.title,
        detail: sig.detail,
      });
    }
  }

  const severityRank: Record<Severity, number> = {
    critical: 4,
    high: 3,
    medium: 2,
    low: 1,
  };

  // Sort by start index ascending, then higher priority first
  candidates.sort((a, b) => {
    if (a.start !== b.start) return a.start - b.start;
    if (a.kind !== b.kind) return a.kind === 'url' ? -1 : 1;
    return severityRank[b.severity] - severityRank[a.severity];
  });

  const merged: HighlightSpan[] = [];
  for (const span of candidates) {
    const last = merged[merged.length - 1];
    if (!last || span.start >= last.end) {
      merged.push(span);
    } else if (
      severityRank[span.severity] > severityRank[last.severity] &&
      span.end <= last.end
    ) {
      // Keep higher-priority earlier span without creating invalid overlap
      continue;
    }
  }

  return merged;
}

export function analyzeMessageDeterministic(input: {
  channel: MessageChannel;
  sender?: string;
  subject?: string;
  content: string;
}): DeterministicAnalysis {
  const { channel, sender = '', subject = '', content } = input;
  const trimmedContent = content ?? '';

  const categoryBreakdown: Record<SignalCategory, number> = {
    suspicious_link: 0,
    urgency_pressure: 0,
    credential_harvest: 0,
    financial_lure: 0,
    brand_impersonation: 0,
    sender_anomaly: 0,
  };

  const signals: SignalMatch[] = [];
  const urls = extractUrlsFromText(trimmedContent);

  // Convert risky URLs into SignalMatches
  for (const url of urls) {
    if (url.riskScore > 0) {
      const topSeverity: Severity =
        url.riskScore >= 55 ? 'critical' : url.riskScore >= 25 ? 'high' : 'medium';
      const weight = Math.round(url.riskScore * 0.85);
      signals.push({
        id: `sig-${url.id}`,
        category: 'suspicious_link',
        title: url.flags[0]?.label ?? 'Suspicious Link Detected',
        detail: url.flags.map((f) => f.detail).join(' '),
        severity: topSeverity,
        weight,
        matchedText: url.rawUrl,
        startIndex: url.startIndex,
        endIndex: url.endIndex,
      });
      categoryBreakdown.suspicious_link = Math.min(100, categoryBreakdown.suspicious_link + weight);
    }
  }

  // Run regex rules against content
  for (const rule of PATTERN_RULES) {
    if (rule.channels && !rule.channels.includes(channel)) continue;

    rule.regex.lastIndex = 0;
    let match: RegExpExecArray | null;
    let ruleHits = 0;

    while ((match = rule.regex.exec(trimmedContent)) !== null) {
      const matchedText = match[0];
      const startIndex = match.index;
      const endIndex = startIndex + matchedText.length;

      // Avoid tagging inside a URL string
      const insideUrl = urls.some((u) => startIndex >= u.startIndex && endIndex <= u.endIndex);
      if (insideUrl) continue;

      ruleHits += 1;
      const effectiveWeight = ruleHits === 1 ? rule.weight : Math.round(rule.weight * 0.35);

      signals.push({
        id: `${rule.id}-${startIndex}`,
        category: rule.category,
        title: rule.title,
        detail: rule.detail,
        severity: rule.severity,
        weight: effectiveWeight,
        matchedText,
        startIndex,
        endIndex,
      });

      categoryBreakdown[rule.category] = Math.min(
        100,
        categoryBreakdown[rule.category] + effectiveWeight
      );

      if (ruleHits >= 3) break;
    }
  }

  // Sender & subject checks
  const senderSignals = analyzeSenderAnomaly(channel, sender, subject);
  for (const s of senderSignals) {
    signals.push(s);
    categoryBreakdown[s.category] = Math.min(100, categoryBreakdown[s.category] + s.weight);
  }

  // Check brand mention in body without official URL
  const lowerBody = trimmedContent.toLowerCase();
  for (const [brand, officialDomains] of Object.entries(OFFICIAL_BRAND_DOMAINS)) {
    const brandRegex = new RegExp(`\\b${brand}\\b`, 'i');
    const bodyMatch = brandRegex.exec(lowerBody);
    if (bodyMatch && urls.length > 0) {
      const hasOfficialUrl = urls.some((u) =>
        officialDomains.some(
          (d) => u.registeredDomain === d || u.hostname.endsWith(`.${d}`)
        )
      );
      if (!hasOfficialUrl && !signals.some((s) => s.category === 'brand_impersonation')) {
        signals.push({
          id: `brand-link-mismatch-${brand}`,
          category: 'brand_impersonation',
          title: `Brand "${brand}" Paired with Unverified Link`,
          detail: `Message mentions "${brand}" while directing users to an unrelated domain (${urls[0].registeredDomain}).`,
          severity: 'high',
          weight: 26,
          matchedText: bodyMatch[0],
          startIndex: bodyMatch.index,
          endIndex: bodyMatch.index + bodyMatch[0].length,
        });
        categoryBreakdown.brand_impersonation = Math.min(
          100,
          categoryBreakdown.brand_impersonation + 26
        );
      }
      break;
    }
  }

  // Aggregate weighted total score (capped at 100, scaled slightly for compound multi-category scams)
  const rawSum = signals.reduce((acc, s) => acc + s.weight, 0);
  const activeCategories = Object.values(categoryBreakdown).filter((v) => v > 0).length;
  const compoundBonus = activeCategories >= 3 ? 10 : activeCategories === 2 ? 4 : 0;
  const totalScore = trimmedContent.trim().length === 0 ? 0 : Math.min(100, rawSum + compoundBonus);

  const verdict: RiskVerdict =
    totalScore >= 60 ? 'scam' : totalScore >= 25 ? 'suspicious' : 'safe';

  const spans = buildNonOverlappingSpans(urls, signals);

  return {
    score: totalScore,
    verdict,
    channel,
    signals: signals.sort((a, b) => b.weight - a.weight),
    urls,
    spans,
    categoryBreakdown,
    analyzedAt: new Date().toISOString(),
  };
}
