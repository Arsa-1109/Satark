"""Layer 1: Exact 37-Feature Indian Forensics Vector (f[0..36]) & 4-Pillar X-Ray (SDD §2.2).

CRITICAL INVARIANT: FEATURE_NAMES[0..34] order is frozen across Python and JS;
new signals are appended at indices 35+ in identical order across Python and JS.
"""

from __future__ import annotations

import math
import re
from dataclasses import dataclass
from urllib.parse import parse_qs, urlparse

from .normalizer import NormalizedResult

FEATURE_NAMES: tuple[str, ...] = (
    "has_url",                      # 0
    "url_count",                    # 1
    "has_shortener",                # 2
    "has_suspicious_tld",           # 3
    "has_raw_ip_url",               # 4
    "has_punycode_url",             # 5
    "has_official_domain",          # 6
    "brand_domain_mismatch",        # 7
    "has_apk_lure",                 # 8
    "has_remote_access_app",        # 9
    "has_upi_uri",                  # 10
    "upi_collect_cashback_trap",    # 11
    "has_whatsapp_telegram_link",   # 12
    "has_indian_phone_callback",    # 13
    "has_tollfree_official",        # 14
    "has_currency_amount",          # 15
    "has_large_amount",             # 16
    "urgency_score",                # 17
    "threat_authority_score",       # 18
    "reward_lure_score",            # 19
    "kyc_bank_lex_score",           # 20
    "loan_credit_lex_score",        # 21
    "job_invest_lex_score",         # 22
    "asks_otp_or_pin",              # 23
    "has_otp_do_not_share",         # 24
    "has_dlt_header",               # 25
    "has_dlt_transactional_suffix", # 26
    "has_bank_tx_template",         # 27
    "has_delivery_template",        # 28
    "has_casual_hinglish_chat",     # 29
    "obfuscation_count",            # 30
    "upper_ratio",                  # 31
    "digit_ratio",                  # 32
    "excl_ratio",                   # 33
    "log_char_len",                 # 34
    "asks_sensitive_credentials",   # 35
    "prize_credential_trap",        # 36
)

SHORTENERS = frozenset({
    "bit.ly", "tinyurl.com", "t.ly", "cutt.ly", "rb.gy",
    "is.gd", "ow.ly", "shorturl.at", "goo.gl", "rebrand.ly", "s.id",
})

SUSPICIOUS_TLDS = (
    ".xyz", ".top", ".click", ".tk", ".ml", ".ga", ".cf", ".gq",
    ".buzz", ".vip", ".club", ".shop", ".online", ".site", ".live",
    ".icu", ".loan", ".work",
)

OFFICIAL_DOMAINS = frozenset({
    "sbi.co.in", "hdfcbank.com", "icicibank.com", "axisbank.com", "kotak.com",
    "amazon.in", "flipkart.com", "irctc.co.in", "swiggy.com", "zomato.com",
    "bluedart.com", "delhivery.com", "npci.org.in", "rbi.org.in",
    "onlinesbi.sbi", "pnbindia.in", "bankofbaroda.in", "uidai.gov.in",
    "epfindia.gov.in", "indiapost.gov.in", "cybercrime.gov.in",
    "tneu.in", "titan.co.in", "tanishq.co.in", "croma.com", "tatacliq.com",
    "myntra.com", "nykaa.com", "lenskart.com", "bookmyshow.com", "jiomart.com",
    "bigbasket.com", "blinkit.com", "zepto.in", "airtel.in", "jio.com", "vi.in",
    "makemytrip.com", "goibibo.com", "uber.com", "olacabs.com", "urbancompany.com",
    "dominos.co.in", "decathlon.in", "bsesdelhi.com", "bescom.co.in", "tatapower.com",
    "bseindia.com", "nseindia.com", "sebi.gov.in", "trai.gov.in", "dot.gov.in",
    "linkedin.com", "naukri.com", "internshala.com", "zerodha.com",
    "groww.in", "cred.club", "jiocinema.com", "hotstar.com",
    "sihub.in", "billdesk.com", "hdfcbk.io", "kotak.in", "axbk.in",
    "sbi.in", "icicibank.in", "canarabank.com", "unionbankofindia.co.in",
    "federalbank.co.in", "yesbank.in", "indusind.com", "idfcfirstbank.com",
    "incometax.gov.in", "licindia.in", "gst.gov.in", "passportindia.gov.in",
    "licindia.com", "ajio.com", "nsdl.co.in",
    "hdfcergo.com", "hdfclife.com", "icicilombard.com", "iciciprulife.com",
    "sbilife.co.in", "sbicard.com", "axisdirect.in", "kotaklife.com",
    "bajajfinserv.in", "bsnl.co.in", "goindigo.in", "pizzahut.co.in", "puma.com",
})

BRAND_KEYWORDS = (
    "sbi", "hdfc", "icici", "axis", "pnb", "bob", "kotak",
    "paytm", "phonepe", "gpay", "rbi", "npci", "epfo", "uidai",
    "aadhaar", "indiapost", "bescom", "msedcl", "trai", "cbi",
    "income tax", "itr", "incometax", "gst", "lic", "irctc", "passport", "fastag",
)

URGENCY_LEX = (
    "urgent", "urgently", "immediately", "24 hours", "24 hrs", "blocked today", "expires today",
    "ends today", "deactivated today", "cut tonight", "cut off", "expire",
    "suspended", "blocked", "deactivated", "last warning", "final notice",
    "turant", "abhi", "band", "jaldi", "aaj", "warn",
)

THREAT_AUTH_LEX = (
    "cbi", "police", "arrest", "warrant", "court", "customs", "fedex",
    "narcotics", "money laundering", "trai", "disconnection", "legal action",
    "fir", "freeze", "seizure",
)

REWARD_LEX = (
    "congratulations", "winner", "lottery", "kbc", "lucky draw", "jackpot",
    "prize", "won", "cashback", "free iphone", "free gift", "free cash",
    "free recharge", "free bonus", "free money", "free prize", "claim free",
    "win free", "bonus", "spin", "jeeta", "inam", "gift",
)

KYC_BANK_LEX = (
    "kyc", "pan", "aadhaar", "yono", "netbanking", "fastag", "cvv", "atm",
    "debit card", "credit card", "account block", "update kyc", "khata",
)

LOAN_CREDIT_LEX = (
    "loan", "pre-approved", "cibil", "emi", "credit limit", "instant approval",
    "low interest", "processing fee", "karz", "sanction",
)

JOB_INVEST_LEX = (
    "part time", "work from home", "daily income", "earn per day",
    "youtube like", "subscribe", "telegram task", "hr", "trading", "crypto",
    "stock tips", "guaranteed return", "investment", "salary",
    "usdt", "forex", "monthly returns", "weekly returns", "payout",
)

_URL_RE = re.compile(
    r"(?:https?://[^\s<>\"']+|www\.[^\s<>\"']+|\b[a-z0-9][a-z0-9\-]{1,62}\.(?:com|in|co\.in|org\.in|gov\.in|nic\.in|bank\.in|fin\.in|net|org|ly|xyz|top|click|tk|ml|ga|cf|gq|buzz|vip|club|shop|online|site|live|icu|loan|work|at|gd|id|gy)(?:/[^\s<>\"']*)?)",
    re.IGNORECASE,
)
_IPV4_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")
_APK_RE = re.compile(r"(?:\.apk\b|(?:download|install).{0,20}(?:\.apk|apk\b|this\s+app|our\s+app|app\s+from))", re.IGNORECASE)
_REMOTE_APP_RE = re.compile(r"\b(?:anydesk|teamviewer|quicksupport|rustdesk|ammyy|screen\s*share)\b", re.IGNORECASE)
_UPI_URI_RE = re.compile(r"upi://pay\?[^\s<>\"']+", re.IGNORECASE)
_WA_TG_RE = re.compile(
    r"(?:wa\.me/|chat\.whatsapp\.com/|t\.me/|\b(?:join|contact|message|dm)\b.{0,20}\b(?:whatsapp|telegram)\b|\btelegram\s+(?:group|channel|task|hr|bot|link|id)\b)",
    re.IGNORECASE,
)
_PHONE_CALLBACK_RE = re.compile(
    r"(?:\b(?:call|contact|whatsapp|helpline|dial|message|कॉल|संपर्क|ಕರೆ|தொடர்பு|కాల్)\b.{0,35}(?<!\d)(?:\+91[\-\s]?)?[6-9]\d{9}(?!\d)|(?<!\d)(?:\+91[\-\s]?)?[6-9]\d{9}(?!\d).{0,35}\b(?:call|contact|whatsapp|helpline|dial|message|कॉल|संपर्क|ಕರೆ|தொடர்பு|కాల్)\b)",
    re.IGNORECASE,
)
_BANK_DISPUTE_PHONE_RE = re.compile(
    r"\b(?:not\s+you|if\s+not\s+done\s+by\s+you|to\s+report|to\s+dispute|sms\s+block|forward\s+this\s+sms\s+to)\b",
    re.IGNORECASE,
)
_SENDER_DLT_RE = re.compile(r"^[A-Z]{2}-[A-Z0-9]{5,6}(?:-([TSGP]))?$", re.IGNORECASE)
_SENDER_MOBILE_RE = re.compile(r"^(?:\+91[\-\s]?)?[6-9]\d{9}$")
_TOLLFREE_RE = re.compile(r"(?:1800[\-\s]?\d{3}[\-\s]?\d{4}|\b1930\b)")
_CURRENCY_RE = re.compile(r"(?:(?:rs\.?|inr|₹)\s*(\d[\d,]*(?:\.\d+)?)|\b(\d+(?:\.\d+)?)\s*(lakh|crore|k)\b)", re.IGNORECASE)
_ASKS_OTP_RE = re.compile(
    r"\b(?:share|send|enter|tell|provide|verify|read(?:\s+me)?|forward|confirm|batao|bhejo)\b.{0,25}\b(?:otp|pin|cvv|mpin|password|(?:4|6)[\s-]?digit\s+(?:code|otp|pin)|(?:confirmation|verification|security)\s+code)\b",
    re.IGNORECASE,
)
_ASKS_SENSITIVE_CRED_RE = re.compile(
    r"(?:"
    r"\b(?:share|send|provide|enter|confirm|submit|fill(?:\s+in|\s+out)?|give|type|reply\s+with|whatsapp|email(?:\s+me)?|forward|upload|dm)\b(?!\s+(?:you\s+)?my\b).{0,30}"
    r"\b(?:(?:credit|debit|atm|visa|mastercard|rupay)\s+card\s+(?:details?|numbers?|no\.?|info(?:rmation)?|photos?|pics?|images?|cop(?:y|ies)|pin|cvv|cvc|expiry|exp\.?)"
    r"|card\s+(?:details?|numbers?|no\.?|info(?:rmation)?|expiry(?:\s+date)?|exp\.?\s+date|cvv|cvc|pin)"
    r"|(?:cvv|cvc|expiry\s+date|card\s+expiry|atm\s+pin|upi\s+pin|mpin)"
    r"|(?:net\s*banking|internet\s+banking)\s+(?:details?|credentials?|passwords?|login|id|pin)"
    r"|bank\s+(?:account\s+)?(?:details?|credentials?|numbers?|no\.?)"
    r"|bank\s+account\s+(?:and|&|with)\s+[\w\s]{0,25}?\b(?:details?|ifsc|fee|number|no\.?)"
    r"|(?:pan|aadhaar|aadhar)\s+(?:card\s+)?(?:photos?|pics?|images?|cop(?:y|ies)|details?))\b"
    r"|"
    r"\b(?:verify|update)\b.{0,20}\b(?:(?:your\s+)?(?:login\s+|banking\s+|netbanking\s+)?credentials|(?:credit|debit|atm)\s+card\s+(?:details?|number|pin|cvv|expiry)|card\s+(?:details?|number|pin|cvv|expiry)|bank\s+(?:account\s+)?details?)\b"
    r"|"
    r"\b(?:(?:credit|debit|atm|pan|aadhaar|aadhar)\s+card\s+(?:details?|number|photo|pic|copy|pin|cvv|expiry)|card\s+(?:details?|number|photo|cvv|expiry)|bank\s+(?:account\s+)?details?|cvv|mpin|upi\s+pin|atm\s+pin)\b.{0,25}\b(?:bhejo|bhejein|bhej\s*do|batao|bataye|share\s+karo|send\s+karo|dena)\b"
    r")",
    re.IGNORECASE,
)
_PRIZE_CLAIM_LURE_RE = re.compile(
    r"\b(?:won|win|winner|congratulations?|congrats|lottery|kbc|lucky\s+draw|jackpot|prize|cashback|voucher|gift\s*card|tickets?|complimentary|free\s+(?:lunch|dinner|meal|buffet|stay|gift|tickets?|voucher|trip|flight|iphone|recharge|bonus|cash|money|prize)|bonus|jeeta|inam|reward|avail)\b",
    re.IGNORECASE,
)
_OTP_DO_NOT_SHARE_RE = re.compile(
    r"(?:"
    r"\b(?:do\s*not|don'?t|never(?:\s+need\s+to)?|mat|pls\s*do\s*not)\b.{0,20}\b(?:share|disclose|tell|enter|batana)\b(?:\s.{0,25}\b(?:otp|pin|cvv|cvc|code|password|card|bank)\b)?"
    r"|\b(?:do\s*not|don'?t|never|avoid|will\s+not|does\s+not|doesn'?t)\b.{0,25}\b(?:share|sharing|provide|send|submit|enter|entering|reveal|ask(?:\s+for)?|request)\b.{0,40}\b(?:otp|pin|mpin|cvv|cvc|password|(?:credit|debit|atm)\s+card|card\s+(?:details|number|info|expiry)|expiry\s+date|bank\s+(?:account\s+)?details)\b"
    r")",
    re.IGNORECASE,
)
_AWARENESS_PSA_RE = re.compile(
    r"\b(?:beware\s+(?:of|dealing)|unsolicited\s+tips|take\s+informed\s+decision|use\s+telecom\s+services\s+responsibly|official\s+and\s+legitimate|rbi\s+kehta\s+hai|report\s+cyber\s*fraud|cyber\s*dost|stay\s+safe\s+from\s+fraud)\b",
    re.IGNORECASE,
)
_PHYSICAL_HANDOVER_RE = re.compile(
    r"\b(?:driver|trip|cab|ride|uber|ola|rapido|delivery\s*(?:boy|partner|agent|executive)|doorstep|at\s+the\s+gate|amazon\s+delivery|flipkart\s+delivery)\b",
    re.IGNORECASE,
)
_UPI_VPA_RE = re.compile(
    r"\b[a-z0-9.\-_]{3,}@(?:ybl|okicici|okaxis|oksbi|okhdfcbank|paytm|ibl|axl|upi|apl|icici|hdfcbank|sbi|kotak|pingpay|airtel|jio|freecharge|fbl)\b",
    re.IGNORECASE,
)
_IMPERSONATION_CUE_RE = re.compile(
    r"\b(?:dear\s+(?:customer|user|account\s+holder)|account\s+(?:is\s+)?(?:blocked|suspended|deactivated)|verify\s+(?:your\s+)?kyc|update\s+(?:your\s+)?(?:kyc|pan))\b",
    re.IGNORECASE,
)
_DLT_HEADER_RE = re.compile(r"\b[A-Z]{2}-[A-Z0-9]{5,6}(?:-[TSGP])?\b")
_DLT_TX_SUFFIX_RE = re.compile(r"\b[A-Z]{2}-[A-Z0-9]{5,6}-[TSG]\b")
_DLT_PARSE_RE = re.compile(r"^[A-Z]{2}-([A-Z0-9]{4,9})(?:-([TSGP]))?$", re.IGNORECASE)

KNOWN_DLT_ENTITIES: dict[str, tuple[str, str | None]] = {
    # Banks & Financial
    "HDFCBK": ("HDFC Bank", "hdfc"), "HDFCCC": ("HDFC Bank", "hdfc"), "HDFCBL": ("HDFC Bank", "hdfc"),
    "SBIINB": ("SBI", "sbi"), "SBIPSG": ("SBI", "sbi"), "SBIUPI": ("SBI", "sbi"),
    "SBICRD": ("SBI", "sbi"), "SBIBNK": ("SBI", "sbi"), "CBSSBI": ("SBI", "sbi"),
    "ATMSBI": ("SBI", "sbi"), "SBILIF": ("SBI", "sbi"),
    "ICICIB": ("ICICI Bank", "icici"), "ICICIP": ("ICICI Bank", "icici"), "ICICIC": ("ICICI Bank", "icici"),
    "AXISBK": ("Axis Bank", "axis"), "AXISCC": ("Axis Bank", "axis"),
    "KOTAKB": ("Kotak Bank", "kotak"), "KOTAKM": ("Kotak Bank", "kotak"),
    "PNBSMS": ("PNB", "pnb"), "PNBBNK": ("PNB", "pnb"),
    "BOBSMS": ("Bank of Baroda", "bob"), "BOBTXN": ("Bank of Baroda", "bob"), "BARODA": ("Bank of Baroda", "bob"),
    "CANBNK": ("Canara Bank", "canara"),
    "INDUSB": ("IndusInd Bank", "indusind"),
    "IDFCFB": ("IDFC First Bank", "idfc"),
    "YESBNK": ("Yes Bank", "yesbank"),
    "FEDBNK": ("Federal Bank", "federal"),
    "PAYTMB": ("Paytm", "paytm"), "PYTMBK": ("Paytm", "paytm"),
    "PHONPE": ("PhonePe", "phonepe"),
    "BAJAJF": ("Bajaj Finserv", "bajaj"), "BAJFIN": ("Bajaj Finserv", "bajaj"),
    "LICIND": ("LIC", "lic"),
    # Government & Regulatory
    "UIDAI": ("UIDAI / Aadhaar", "uidai"), "AADHAA": ("UIDAI / Aadhaar", "uidai"),
    "EPFOHO": ("EPFO", "epfo"),
    "IRCTCI": ("IRCTC", "irctc"), "IRCTCS": ("IRCTC", "irctc"),
    "ITDIND": ("Income Tax Dept", "incometax"), "CPCBIT": ("Income Tax Dept", "incometax"),
    "INDPST": ("India Post", "indiapost"),
    "NPCIIN": ("NPCI", "npci"),
    "RBISAY": ("RBI", "rbi"), "RBIIND": ("RBI", "rbi"),
    "TRAIIN": ("TRAI", "trai"),
    # E-commerce, Delivery, Telecom & Retail
    "AMAZON": ("Amazon", None), "AMZNIN": ("Amazon", None),
    "FLPKRT": ("Flipkart", None),
    "SWIGGY": ("Swiggy", None),
    "ZOMATO": ("Zomato", None),
    "BLUDRT": ("BlueDart", None),
    "DLHVRY": ("Delhivery", None),
    "AIRTEL": ("Airtel", None),
    "JIOINF": ("Jio", None), "JIOFIN": ("Jio", None), "JIOPAY": ("Jio", None),
    "MYNTRA": ("Myntra", None),
    "ZEPTO": ("Zepto", None),
    "BIGBSK": ("BigBasket", None),
    "MCDIND": ("McDonald's", None),
    "DOMINO": ("Domino's", None),
    "KFCIND": ("KFC", None),
    "SUBWAY": ("Subway", None),
    "PIZAHU": ("Pizza Hut", None),
    "STARBK": ("Starbucks", None),
    "BKMYSH": ("BookMyShow", None),
    "AJIOIN": ("AJIO", None),
    "BOATLF": ("boAt", None),
    "URBNCP": ("Urban Company", None),
    "DMART": ("DMart", None),
    "BBQN": ("Barbeque Nation", None),
}

DLT_BRAND_PATTERNS: dict[str, tuple[str, re.Pattern[str]]] = {
    "hdfc": ("HDFC Bank", re.compile(r"\bhdfc\b", re.IGNORECASE)),
    "sbi": ("SBI", re.compile(r"\b(?:sbi|yono)\b", re.IGNORECASE)),
    "icici": ("ICICI Bank", re.compile(r"\bicici\b", re.IGNORECASE)),
    "axis": ("Axis Bank", re.compile(r"\baxis\b", re.IGNORECASE)),
    "kotak": ("Kotak Bank", re.compile(r"\bkotak\b", re.IGNORECASE)),
    "pnb": ("PNB", re.compile(r"\bpnb\b", re.IGNORECASE)),
    "bob": ("Bank of Baroda", re.compile(r"\b(?:bob|bank\s+of\s+baroda)\b", re.IGNORECASE)),
    "paytm": ("Paytm", re.compile(r"\bpaytm\b", re.IGNORECASE)),
    "phonepe": ("PhonePe", re.compile(r"\bphonepe\b", re.IGNORECASE)),
    "uidai": ("UIDAI / Aadhaar", re.compile(r"\b(?:uidai|aadhaar)\b", re.IGNORECASE)),
    "epfo": ("EPFO", re.compile(r"\bepfo\b", re.IGNORECASE)),
    "irctc": ("IRCTC", re.compile(r"\birctc\b", re.IGNORECASE)),
}

_DLT_SUFFIX_LABELS: dict[str, str] = {
    "S": "Service (-S)",
    "T": "Transactional (-T)",
    "G": "Government (-G)",
    "P": "Promotional (-P)",
    "": "no TRAI suffix",
}
_BANK_TX_RE = re.compile(
    r"(?:"
    r"\b(?:debited|credited|spent|withdrawn|auto-debited|autodebited)\b.{0,45}\b(?:a/c|ac|acct|account|card)\b.{0,25}(?:x{1,8}\d{3,4}|\*{1,4}\d{3,4}|ending\s+\d{4}|\.\.\.\d{4})"
    r"|\b(?:a/c|ac|acct|account|card)\b.{0,25}(?:x{1,8}\d{3,4}|\*{1,4}\d{3,4}|ending\s+\d{4}|\.\.\.\d{4}).{0,45}\b(?:debited|credited|spent|withdrawn|declined)\b"
    r"|\b(?:amt\s+)?sent\s+(?:rs\.?|inr|₹)\s*[\d,]+.{0,35}\b(?:from|a/c|ac)\b"
    r"|\bthank\s+you\s+for\s+using\s+your\b.{0,35}\b(?:debit|credit)\s+card\b"
    r"|\btransaction\s+of\s+(?:rs\.?|inr|₹)\s*[\d,]+.{0,50}\bcard\b.{0,30}\b(?:declined|approved)\b"
    r"|\b(?:neft|imps|rtgs)\s+transfer\s+of\s+(?:rs\.?|inr|₹)\s*[\d,]+.{0,60}\b(?:processed|credited|completed)\b"
    r"|\bcheque\s+no\.?\s*\d+.{0,50}\bcleared\b"
    r")",
    re.IGNORECASE,
)
_BANK_TX_META_RE = re.compile(r"\b(?:avail|avl|bal|balance|upi|imps|neft|rtgs|ref|refno|limit|mandate|standing|cheque|ending|declined|sent|towards|salary|rs|inr)\b", re.IGNORECASE)
_DELIVERY_ACTION_RE = re.compile(r"\b(?:out for delivery|dispatched|delivered|awb|tracking|order\s*#)\b", re.IGNORECASE)
_DELIVERY_BRAND_RE = re.compile(r"\b(?:amazon|flipkart|swiggy|zomato|bluedart|delhivery|dtdc|ekart|myntra)\b", re.IGNORECASE)
_CASUAL_HINGLISH_RE = re.compile(r"\b(?:bhai|yaar|bro|kal|mummy|papa|ghar|milte|dedunga|deta hu|bhej de|ok|haha)\b", re.IGNORECASE)


@dataclass(frozen=True)
class ForensicsResult:
    features: list[float]  # exact length 37
    pillars: dict[str, float]
    urls: list[str]
    upi_payloads: list[dict[str, str]]
    dlt_header: str | None
    triggers: list[dict[str, str]]
    sender_analysis: dict[str, object]
    all_urls_official: bool = False
    dlt_analysis: dict[str, object] | None = None


def _analyze_dlt_header(
    header: str,
    body_without_header_canon: str,
    has_spoof_trap: bool,
    has_bank_tx_template: float,
) -> tuple[dict[str, object], str, str]:
    """Classify a TRAI DLT header against the curated offline registry and body brand cues."""
    hdr_upper = header.upper()
    m = _DLT_PARSE_RE.match(hdr_upper)
    entity_code = m.group(1).upper() if m else hdr_upper
    suffix = (m.group(2) or "").upper() if m else ""
    suffix_label = _DLT_SUFFIX_LABELS.get(suffix, "no TRAI suffix")
    short_suffix = f"-{suffix}" if suffix else "no suffix"

    known = KNOWN_DLT_ENTITIES.get(entity_code)
    registered = known is not None
    entity_name = known[0] if known else None
    brand_key = known[1] if known else None

    claimed_brand: str | None = None
    is_cross_brand_mismatch = False
    if brand_key and has_bank_tx_template == 0.0:
        own_pat = DLT_BRAND_PATTERNS.get(brand_key)
        own_in_body = bool(own_pat and own_pat[1].search(body_without_header_canon))
        if not own_in_body:
            for other_key, (other_label, other_re) in DLT_BRAND_PATTERNS.items():
                if other_key != brand_key and other_re.search(body_without_header_canon):
                    claimed_brand = other_label
                    is_cross_brand_mismatch = True
                    break

    if registered and is_cross_brand_mismatch:
        status = "spoofed_mismatch"
        polarity = "risk"
        phish_word = "phishing " if has_spoof_trap else ""
        reason = f"{entity_name} DLT ({short_suffix}) header spoofed on {claimed_brand} {phish_word}message"
    elif registered and has_spoof_trap:
        status = "spoofed_trap"
        polarity = "risk"
        reason = f"{entity_name} DLT ({short_suffix}) header likely spoofed (paired with scam trap)"
    elif not registered and has_spoof_trap:
        status = "unregistered_spoof"
        polarity = "risk"
        suffix_note = "missing TRAI -S/-T/-G/-P suffix" if not suffix else suffix_label
        reason = f"Unregistered DLT header ({suffix_note}) paired with scam indicators"
    elif registered:
        status = "consistent"
        polarity = "safe"
        reason = f"Known {entity_name} TRAI DLT {suffix_label} header"
    elif suffix:
        status = "unlisted_format"
        polarity = "safe"
        reason = f"Valid TRAI DLT {suffix_label} format (entity not in offline list)"
    else:
        status = "unlisted_no_suffix"
        polarity = "safe"
        reason = "DLT-like header format (missing TRAI -S/-T/-G/-P suffix)"

    info: dict[str, object] = {
        "header": hdr_upper,
        "entity_code": entity_code,
        "entity_name": entity_name,
        "suffix": suffix or None,
        "suffix_label": suffix_label,
        "registered": registered,
        "status": status,
        "claimed_brand": claimed_brand,
    }
    return info, reason, polarity


def _extract_host(raw_url: str) -> str:
    candidate = raw_url if "://" in raw_url else f"http://{raw_url}"
    try:
        parsed = urlparse(candidate)
        host = (parsed.hostname or "").lower().rstrip(".")
        return host
    except ValueError:
        return ""


def _is_official_host(host: str) -> bool:
    if not host:
        return False
    if host.endswith((".bank.in", ".fin.in", ".gov.in", ".nic.in")):
        return True
    return any(host == d or host.endswith("." + d) for d in OFFICIAL_DOMAINS)


def _lex_density(text_lower: str, lexicon: tuple[str, ...]) -> float:
    hits = 0
    for term in lexicon:
        if re.search(r"\b" + re.escape(term) + r"\b", text_lower):
            hits += 1
    return min(hits / 4.0, 1.0)


def parse_upi_uris(text: str) -> list[dict[str, str]]:
    """Parse upi://pay?... URIs into structured payloads with risk notes."""
    results: list[dict[str, str]] = []
    text_lower = text.lower()
    has_lure = any(w in text_lower for w in ("receive", "cashback", "refund", "credit", "prize", "won", "claim"))
    for match in _UPI_URI_RE.finditer(text):
        raw = match.group(0)
        parsed = urlparse(raw)
        qs = parse_qs(parsed.query)
        pa = qs.get("pa", [""])[0]
        pn = qs.get("pn", [""])[0]
        am = qs.get("am", [""])[0]
        cu = qs.get("cu", ["INR"])[0]
        tn = qs.get("tn", [""])[0]
        if has_lure:
            risk_note = (
                f"Collect/Payment trap: paying ₹{am or '?'} to {pa or 'unknown VPA'} "
                "while claiming cashback/prize/refund (UPI PIN is never needed to receive money)."
            )
        else:
            risk_note = f"UPI payment request to {pa or 'unknown VPA'} for {cu} {am or 'unspecified'}."
        results.append({
            "raw": raw,
            "pa": pa,
            "pn": pn,
            "am": am,
            "cu": cu,
            "tn": tn,
            "risk_note": risk_note,
        })
    return results


def extract_forensics(norm: NormalizedResult, sender: str | None = None) -> ForensicsResult:
    """Extract the exact 37-feature vector f[0..36], 4-pillar X-ray, and trigger spans."""
    clean = norm.clean_text
    canon = norm.canonical_text  # already lowercased + Hinglish folded
    clean_lower = clean.lower()

    triggers: list[dict[str, str]] = []
    seen_triggers: set[tuple[str, str]] = set()

    def add_trigger(span: str, reason: str, polarity: str) -> None:
        key = (span.lower(), polarity)
        if span and key not in seen_triggers:
            seen_triggers.add(key)
            triggers.append({"span": span, "reason": reason, "polarity": polarity})

    # URL extraction
    raw_urls = [m.group(0).rstrip(".,);!") for m in _URL_RE.finditer(clean)]
    urls = list(dict.fromkeys(raw_urls))
    hosts = [_extract_host(u) for u in urls]

    has_url = 1.0 if len(urls) > 0 else 0.0
    url_count = min(len(urls), 5) / 5.0
    has_shortener = 1.0 if any(h in SHORTENERS for h in hosts) else 0.0
    has_suspicious_tld = 1.0 if any(any(h.endswith(tld) for tld in SUSPICIOUS_TLDS) for h in hosts) else 0.0
    has_raw_ip_url = 1.0 if any(_IPV4_RE.match(h) for h in hosts) else 0.0
    has_punycode_url = 1.0 if any("xn--" in h or any(ord(c) > 127 for c in h) for h in hosts) else 0.0
    has_official_domain = 1.0 if any(_is_official_host(h) for h in hosts) else 0.0
    all_urls_official = len(urls) > 0 and all(_is_official_host(h) for h in hosts)

    for u, h in zip(urls, hosts):
        if h in SHORTENERS:
            add_trigger(u, "URL shortener obscures destination", "risk")
        elif _IPV4_RE.match(h):
            add_trigger(u, "Raw IPv4 URL instead of official domain", "risk")
        elif "xn--" in h or any(ord(c) > 127 for c in h):
            add_trigger(u, "Punycode/IDN lookalike domain", "risk")
        elif any(h.endswith(tld) for tld in SUSPICIOUS_TLDS):
            add_trigger(u, "High-risk suspicious TLD", "risk")
        elif _is_official_host(h):
            add_trigger(u, "Verified official Indian domain", "safe")

    has_wa_tg = 1.0 if _WA_TG_RE.search(clean) else 0.0
    if has_wa_tg:
        m = _WA_TG_RE.search(clean)
        if m:
            add_trigger(m.group(0), "Off-platform WhatsApp/Telegram lure", "risk")

    mentions_brand = any(re.search(r"\b" + b + r"\b", canon) for b in BRAND_KEYWORDS)
    brand_domain_mismatch = 1.0 if (mentions_brand and (has_url > 0 or has_wa_tg > 0) and has_official_domain == 0.0) else 0.0
    if brand_domain_mismatch and urls:
        add_trigger(urls[0], "Brand-domain mismatch (non-official link)", "risk")

    apk_m = _APK_RE.search(clean)
    negated_apk = bool(re.search(r"\b(?:avoid|never|do\s*not|don'?t)\b.{0,20}\b(?:download|install)", canon))
    has_apk_lure = 1.0 if (apk_m and not negated_apk) else 0.0
    if has_apk_lure and apk_m:
        add_trigger(apk_m.group(0), "Malicious APK / sideloading lure", "risk")

    remote_m = _REMOTE_APP_RE.search(clean)
    has_remote_access_app = 1.0 if remote_m else 0.0
    if remote_m:
        add_trigger(remote_m.group(0), "Remote screen-share app request", "risk")

    upi_payloads = parse_upi_uris(clean)
    has_upi_uri = 1.0 if len(upi_payloads) > 0 else 0.0
    if upi_payloads:
        add_trigger(upi_payloads[0]["raw"][:48], "Direct upi://pay payment request URI", "risk")

    upi_vpa_m = _UPI_VPA_RE.search(clean)
    has_upi_vpa = 1.0 if upi_vpa_m else 0.0

    has_upi_mention = has_upi_uri > 0 or bool(re.search(r"\b(?:upi\s*id|upi\s*pin)\b", canon))
    has_receive_lure = any(re.search(r"\b" + w + r"\b", canon) for w in ("receive", "cashback", "refund", "credit", "prize", "won", "claim"))
    urgent_transfer_cues = (
        "accidentally", "mistakenly", "by mistake", "refund", "urgently", "urgent", "hospital",
        "emergency", "upi is not working", "send rs", "send ₹", "transfer rs",
        "right now", "asap", "return in", "return it", "send it back", "cashback", "prize", "won", "claim",
    )
    has_urgent_transfer_cue = any(cue in canon for cue in urgent_transfer_cues)
    bank_tx_m_pre = _BANK_TX_RE.search(clean)
    is_genuine_receipt = bool(bank_tx_m_pre and _BANK_TX_META_RE.search(clean)) or ("you received" in canon)
    is_upi_safety_psa = bool(re.search(r"\b(?:never\s+need\s+to\s+enter|never\s+ask|not\s+required\s+to\s+receive|safety\s+tip|npci)\b", canon))
    urgent_transfer_trap = bool(has_upi_vpa > 0 and has_urgent_transfer_cue and not is_genuine_receipt)

    upi_collect_cashback_trap = 1.0 if (((has_upi_mention and has_receive_lure) or urgent_transfer_trap) and not is_upi_safety_psa) else 0.0
    if urgent_transfer_trap and upi_vpa_m:
        add_trigger(upi_vpa_m.group(0), "Urgent / unverified UPI VPA transfer request", "risk")
    elif upi_collect_cashback_trap and not upi_payloads:
        add_trigger("UPI / cashback", "UPI payment/PIN paired with receive/cashback claim", "risk")

    toll_m = _TOLLFREE_RE.search(clean)
    has_tollfree_official = 1.0 if toll_m else 0.0
    if toll_m:
        add_trigger(toll_m.group(0), "Official 1800/1930 helpline reference", "safe")

    bank_tx_m = _BANK_TX_RE.search(clean)
    no_tx_traps = (
        has_shortener == 0.0
        and has_apk_lure == 0.0
        and has_suspicious_tld == 0.0
        and brand_domain_mismatch == 0.0
        and upi_collect_cashback_trap == 0.0
    )
    has_bank_tx_template = 1.0 if (bank_tx_m and _BANK_TX_META_RE.search(clean) and no_tx_traps) else 0.0
    if has_bank_tx_template and bank_tx_m:
        add_trigger(bank_tx_m.group(0)[:40], "Standard bank transaction alert template", "safe")

    phone_m = _PHONE_CALLBACK_RE.search(clean)
    is_bank_dispute_line = bool((has_bank_tx_template > 0.0 or has_tollfree_official > 0.0) and _BANK_DISPUTE_PHONE_RE.search(clean))
    has_indian_phone_callback = 1.0 if (phone_m and not is_bank_dispute_line) else 0.0
    if has_indian_phone_callback and phone_m:
        add_trigger(phone_m.group(0)[:36], "Personal 10-digit mobile callback number", "risk")

    has_currency_amount = 0.0
    has_large_amount = 0.0
    for cm in _CURRENCY_RE.finditer(clean):
        has_currency_amount = 1.0
        if cm.group(1):
            cleaned_num = cm.group(1).replace(",", "")
            if cleaned_num:
                val = float(cleaned_num)
                if val >= 25_000:
                    has_large_amount = 1.0
        elif cm.group(2) and cm.group(3):
            unit = cm.group(3).lower()
            num = float(cm.group(2))
            if unit in ("lakh", "crore") or (unit == "k" and num >= 25):
                has_large_amount = 1.0

    urgency_score = _lex_density(canon, URGENCY_LEX)
    threat_authority_score = _lex_density(canon, THREAT_AUTH_LEX)
    reward_lure_score = _lex_density(canon, REWARD_LEX)
    kyc_bank_lex_score = _lex_density(canon, KYC_BANK_LEX)
    loan_credit_lex_score = _lex_density(canon, LOAN_CREDIT_LEX)
    job_invest_lex_score = _lex_density(canon, JOB_INVEST_LEX)

    for lex_list, reason in (
        (URGENCY_LEX, "Artificial urgency / countdown pressure"),
        (THREAT_AUTH_LEX, "Authority / legal threat coercion"),
        (REWARD_LEX, "Reward / prize / cashback lure"),
    ):
        for term in lex_list:
            m = re.search(r"\b" + re.escape(term) + r"\b", clean_lower)
            if m:
                add_trigger(m.group(0), reason, "risk")
                break

    otp_safe_m = _OTP_DO_NOT_SHARE_RE.search(canon)
    physical_m = _PHYSICAL_HANDOVER_RE.search(canon)
    asks_otp_m = _ASKS_OTP_RE.search(canon)
    asks_otp_or_pin = 1.0 if (asks_otp_m and not otp_safe_m and not physical_m and not is_upi_safety_psa) else 0.0
    if asks_otp_or_pin and asks_otp_m:
        add_trigger(asks_otp_m.group(0), "Solicits OTP / PIN / CVV", "risk")

    asks_cred_m = _ASKS_SENSITIVE_CRED_RE.search(canon)
    asks_sensitive_credentials = 1.0 if (asks_cred_m and not otp_safe_m and not is_upi_safety_psa) else 0.0
    if asks_sensitive_credentials and asks_cred_m:
        add_trigger(asks_cred_m.group(0), "Solicits sensitive card / bank credentials", "risk")

    has_prize_claim_lure = reward_lure_score > 0.0 or bool(_PRIZE_CLAIM_LURE_RE.search(canon))
    prize_credential_trap = 1.0 if (
        (asks_sensitive_credentials > 0.0 or asks_otp_or_pin > 0.0)
        and has_prize_claim_lure
        and not otp_safe_m
        and not is_upi_safety_psa
    ) else 0.0
    if prize_credential_trap:
        add_trigger("Prize + credential request", "Prize/offer lure demanding sensitive card or OTP credentials", "risk")

    awareness_m = _AWARENESS_PSA_RE.search(canon)
    no_malicious_traps = (
        has_shortener == 0.0
        and has_apk_lure == 0.0
        and has_suspicious_tld == 0.0
        and brand_domain_mismatch == 0.0
        and upi_collect_cashback_trap == 0.0
        and asks_otp_or_pin == 0.0
        and asks_sensitive_credentials == 0.0
    )
    has_otp_do_not_share = 1.0 if (otp_safe_m or (awareness_m and no_malicious_traps)) else 0.0
    if otp_safe_m:
        add_trigger(otp_safe_m.group(0), "Standard anti-fraud OTP warning", "safe")
    elif awareness_m and no_malicious_traps:
        add_trigger(awareness_m.group(0), "Public cyber-safety / regulatory awareness advisory", "safe")

    if asks_otp_or_pin > 0.0 or asks_sensitive_credentials > 0.0:
        has_bank_tx_template = 0.0

    no_serious_promo_traps = (
        has_apk_lure == 0.0
        and has_suspicious_tld == 0.0
        and has_raw_ip_url == 0.0
        and has_punycode_url == 0.0
        and brand_domain_mismatch == 0.0
        and has_remote_access_app == 0.0
        and has_upi_uri == 0.0
        and upi_collect_cashback_trap == 0.0
        and has_wa_tg == 0.0
        and has_indian_phone_callback == 0.0
        and asks_otp_or_pin == 0.0
        and asks_sensitive_credentials == 0.0
        and threat_authority_score == 0.0
        and kyc_bank_lex_score == 0.0
        and loan_credit_lex_score == 0.0
        and job_invest_lex_score == 0.0
        and has_large_amount == 0.0
    )

    dlt_m = _DLT_HEADER_RE.search(clean)
    dlt_header = dlt_m.group(0) if dlt_m else None
    has_dlt_header = 1.0 if dlt_header else 0.0
    has_dlt_transactional_suffix = 1.0 if _DLT_TX_SUFFIX_RE.search(clean) else 0.0
    is_benign_promo_dlt = bool(dlt_header and dlt_header.upper().endswith("-P") and no_serious_promo_traps)
    has_dlt_spoof_trap = (
        (not is_benign_promo_dlt and has_shortener > 0.0)
        or has_apk_lure > 0.0
        or has_suspicious_tld > 0.0
        or has_raw_ip_url > 0.0
        or has_punycode_url > 0.0
        or brand_domain_mismatch > 0.0
        or has_remote_access_app > 0.0
        or has_upi_uri > 0.0
        or upi_collect_cashback_trap > 0.0
        or asks_otp_or_pin > 0.0
        or asks_sensitive_credentials > 0.0
    )
    dlt_analysis: dict[str, object] | None = None
    if dlt_header:
        body_wo_hdr = re.sub(re.escape(dlt_header.lower()), " ", canon, count=1)
        dlt_analysis, dlt_reason, dlt_pol = _analyze_dlt_header(
            dlt_header, body_wo_hdr, has_dlt_spoof_trap, has_bank_tx_template
        )
        add_trigger(dlt_header, dlt_reason, dlt_pol)

    sender_clean = sender.strip() if isinstance(sender, str) and sender.strip() else None
    sender_analysis: dict[str, object] = {"raw": sender_clean, "type": None, "impersonation_risk": False}
    if sender_clean:
        sm_dlt = _SENDER_DLT_RE.match(sender_clean)
        sm_mob = _SENDER_MOBILE_RE.match(sender_clean)
        if sm_dlt:
            dlt_header = sender_clean.upper()
            has_dlt_header = 1.0
            suffix = (sm_dlt.group(1) or "").upper()
            type_map = {"S": "dlt_service", "T": "dlt_transactional", "G": "dlt_govt", "P": "dlt_promo"}
            sender_analysis["type"] = type_map.get(suffix, "dlt_service")
            is_benign_promo_sender = suffix == "P" and no_serious_promo_traps
            sender_dlt_spoof = (
                (not is_benign_promo_sender and has_shortener > 0.0)
                or has_apk_lure > 0.0
                or has_suspicious_tld > 0.0
                or has_raw_ip_url > 0.0
                or has_punycode_url > 0.0
                or brand_domain_mismatch > 0.0
                or has_remote_access_app > 0.0
                or has_upi_uri > 0.0
                or upi_collect_cashback_trap > 0.0
                or asks_otp_or_pin > 0.0
                or asks_sensitive_credentials > 0.0
            )
            if suffix in ("T", "S", "G"):
                has_dlt_transactional_suffix = 1.0
            dlt_analysis, dlt_reason, dlt_pol = _analyze_dlt_header(
                dlt_header, canon, sender_dlt_spoof, has_bank_tx_template
            )
            if sender_dlt_spoof or dlt_analysis.get("status") == "spoofed_mismatch":
                sender_analysis["impersonation_risk"] = True
                add_trigger(dlt_header, dlt_reason, "risk")
            elif suffix in ("T", "S", "G") or (suffix == "P" and no_serious_promo_traps):
                add_trigger(dlt_header, dlt_reason, "safe")
        elif sm_mob:
            sender_analysis["type"] = "personal_mobile"
            has_inst_cue = (
                has_url > 0.0
                or asks_otp_or_pin > 0.0
                or asks_sensitive_credentials > 0.0
                or has_apk_lure > 0.0
                or has_remote_access_app > 0.0
                or upi_collect_cashback_trap > 0.0
                or urgency_score > 0.0
                or threat_authority_score > 0.0
                or bool(_IMPERSONATION_CUE_RE.search(canon))
            )
            if (mentions_brand or kyc_bank_lex_score > 0 or threat_authority_score > 0) and has_inst_cue:
                sender_analysis["impersonation_risk"] = True
                add_trigger(sender_clean, "Personal mobile sender impersonating institutional brand", "risk")
        else:
            sender_analysis["type"] = "unknown"

    deliv_m = _DELIVERY_ACTION_RE.search(canon)
    has_delivery_template = 1.0 if (
        deliv_m
        and _DELIVERY_BRAND_RE.search(canon)
        and not any(w in canon for w in ("customs", "fee", "pay", "bit.ly", ".apk"))
    ) else 0.0
    if has_delivery_template and deliv_m:
        add_trigger(deliv_m.group(0), "Genuine e-commerce/courier delivery pattern", "safe")

    casual_m = _CASUAL_HINGLISH_RE.search(canon)
    has_casual_hinglish_chat = 1.0 if (
        casual_m
        and has_url == 0.0
        and has_apk_lure == 0.0
        and threat_authority_score == 0.0
        and has_upi_vpa == 0.0
        and upi_collect_cashback_trap == 0.0
        and asks_otp_or_pin == 0.0
        and asks_sensitive_credentials == 0.0
        and has_indian_phone_callback == 0.0
    ) else 0.0
    if has_casual_hinglish_chat and casual_m:
        add_trigger(casual_m.group(0), "Informal Hinglish conversational marker", "safe")

    obfuscation_count = min(len(norm.obfuscations), 4) / 4.0

    alpha_chars = [c for c in clean if ("a" <= c <= "z") or ("A" <= c <= "Z")]
    upper_ratio = (
        sum(1 for c in alpha_chars if "A" <= c <= "Z") / len(alpha_chars)
        if len(alpha_chars) >= 15
        else 0.0
    )
    digit_ratio = sum(1 for c in clean if "0" <= c <= "9") / max(len(clean), 1)
    excl_ratio = min(clean.count("!"), 5) / 5.0
    log_char_len = min(math.log1p(len(clean)) / 8.5, 1.0)

    features: list[float] = [
        has_url,                      # 0
        url_count,                    # 1
        has_shortener,                # 2
        has_suspicious_tld,           # 3
        has_raw_ip_url,               # 4
        has_punycode_url,             # 5
        has_official_domain,          # 6
        brand_domain_mismatch,        # 7
        has_apk_lure,                 # 8
        has_remote_access_app,        # 9
        has_upi_uri,                  # 10
        upi_collect_cashback_trap,    # 11
        has_wa_tg,                    # 12
        has_indian_phone_callback,    # 13
        has_tollfree_official,        # 14
        has_currency_amount,          # 15
        has_large_amount,             # 16
        urgency_score,                # 17
        threat_authority_score,       # 18
        reward_lure_score,            # 19
        kyc_bank_lex_score,           # 20
        loan_credit_lex_score,        # 21
        job_invest_lex_score,         # 22
        asks_otp_or_pin,              # 23
        has_otp_do_not_share,         # 24
        has_dlt_header,               # 25
        has_dlt_transactional_suffix, # 26
        has_bank_tx_template,         # 27
        has_delivery_template,        # 28
        has_casual_hinglish_chat,     # 29
        obfuscation_count,            # 30
        upper_ratio,                  # 31
        digit_ratio,                  # 32
        excl_ratio,                   # 33
        log_char_len,                 # 34
        asks_sensitive_credentials,   # 35
        prize_credential_trap,        # 36
    ]

    pillars = {
        "urgency_fear": round(min(1.0, urgency_score * 0.65 + upper_ratio * 0.20 + excl_ratio * 0.15), 3),
        "authority_spoof": round(min(1.0, threat_authority_score * 0.55 + brand_domain_mismatch * 0.45), 3),
        "reward_lure": round(min(1.0, reward_lure_score * 0.65 + has_large_amount * 0.25 + upi_collect_cashback_trap * 0.20 + prize_credential_trap * 0.25), 3),
        "trap_vector": round(
            min(
                1.0,
                has_shortener * 0.30
                + has_suspicious_tld * 0.25
                + has_apk_lure * 0.45
                + has_remote_access_app * 0.45
                + has_upi_uri * 0.30
                + asks_otp_or_pin * 0.40
                + asks_sensitive_credentials * 0.45
                + prize_credential_trap * 0.25
                + has_punycode_url * 0.35
                + has_raw_ip_url * 0.35
                + has_wa_tg * 0.20
                + obfuscation_count * 0.25,
            ),
            3,
        ),
        "safe_counter_signals": round(
            min(
                1.0,
                has_official_domain * 0.35
                + has_dlt_transactional_suffix * 0.25
                + has_otp_do_not_share * 0.30
                + has_bank_tx_template * 0.30
                + has_delivery_template * 0.25
                + has_casual_hinglish_chat * 0.25
                + has_tollfree_official * 0.15
                + (0.20 if (sender_analysis.get("type") == "dlt_promo" and no_serious_promo_traps) else 0.0),
            ),
            3,
        ),
    }

    return ForensicsResult(
        features=features,
        pillars=pillars,
        urls=urls,
        upi_payloads=upi_payloads,
        dlt_header=dlt_header,
        triggers=triggers[:10],
        sender_analysis=sender_analysis,
        all_urls_official=all_urls_official,
        dlt_analysis=dlt_analysis,
    )
