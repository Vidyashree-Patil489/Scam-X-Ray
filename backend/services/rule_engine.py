import re
import tldextract

ROLES_PATTERN = (
    r"(?:telecaller|back[\s-]office|receptionist|data\s+entry|hr\s+executive|"
    r"computer\s+operator|helper|sales\s+executive|office\s+assistant|accountant|"
    r"software\s+developer|web\s+developer|data\s+analyst|python\s+developer|"
    r"graphic\s+designer|content\s+writer)"
)

# Intra-sentence bridge that tolerates single OCR line breaks but stops at sentence or paragraph boundaries
_IN_SENT = r"(?:(?!\n\n)[^.!?])"

# =============================================================================
# CONTEXT & NEGATION GUARDS
# =============================================================================

JOB_CONTEXT_PATTERN = re.compile(
    r"\b(?:job|jobs|hiring|vacanc(?:y|ies)|offer\s+letter|interview|salary|hr|"
    r"recruitment|recruiter|position|cv|resume|joining|wfh|work\s+from\s+home|"
    r"data\s+entry|internship|intern|stipend|onboarding|designation|freshers?|"
    r"telecaller|back[\s-]office|receptionist|computer\s+operator|sales\s+executive|"
    r"office\s+assistant|software\s+(?:developer|engineer)|web\s+developer|"
    r"data\s+analyst|graphic\s+designer|content\s+writer)\b",
    re.IGNORECASE,
)

URL_OR_LINK_PATTERN = re.compile(
    r"https?://\S+|www\.\S+|\b[a-z0-9][a-z0-9.-]*\."
    r"(?:example|xyz|top|click|in|com|net|org|co|info|ly|gl|me|link|site|online|tk|ml|ga|cf)/\S+",
    re.IGNORECASE,
)

# Link extractor for highlight-only spans (Item 1):
# Matches http/https URLs, www. links, and bare domains with a path (e.g. parivahan-echallan.xyz/pay).
# Excludes email addresses via negative lookbehind for '@'.
HIGHLIGHT_LINK_PATTERN = re.compile(
    r"(?<!@)(?:"
    r"https?://[^\s<>\"'`]+|"
    r"(?<![A-Za-z0-9._%+-])www\.[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+(?:/[^\s<>\"'`]*)?|"
    r"(?<![@\w./-])\b[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?)*"
    r"\.(?:[A-Za-z]{2,12})/[^\s<>\"'`]*"
    r")",
    re.IGNORECASE,
)
_LINK_TRAILING_PUNCT = ".,;:!?)'\"]}>"

# Sentence-level warning / negation guard for genuine bank/OTP/KYC/ID security warnings
CREDENTIAL_WARNING_RE = re.compile(
    r"\b(?:do\s+not|don'?t|dont|never|not\s+to|avoid|refuse\s+to|should\s+not|shouldn'?t|must\s+not|mustn'?t)\s+"
    r"(?:ever\s+)?(?:share|disclose|reveal|tell|give|enter|provide|send|forward|divulge|submit)\b|"
    r"\b(?:we|bank|banks|staff|officials?|executives?|employees?|representatives?|company|rbi|npci|government|govt|portal)\s+"
    r"(?:will\s+)?never\s+(?:ask|call|sms|message|request|seek|demand)\b|"
    r"\bnever\s+(?:share|disclose|give|tell|enter|reveal|submit|ask\s+for)\b|"
    r"\bkisi\s+(?:ko|ke\s+saath|se)\s+(?:bhi\s+)?(?:share\s+(?:mat|na)|mat\s+bat|na\s+bat)\b|"
    r"\b(?:otp|pin|cvv|password|aadhaar|aadhar|pan|bank\s+details|card\s+details)\s+(?:kisi\s+ko\s+)?(?:mat|na)\s+(?:batayein|batao|bata|share|do|dein|bhejo|bhejein)\b",
    re.IGNORECASE,
)

# Clause-level negation guard for genuine "no registration fee" / "no payment needed" statements
FEE_NEGATION_PREFIX_RE = re.compile(
    r"(?:\b(?:no|zero|without)\s+(?:any\s+|upfront\s+|hidden\s+|extra\s+)?$|"
    r"\b(?:no|zero|never|not|don'?t|dont|do\s+not|doesn'?t|doesnt|does\s+not|won'?t|wont|will\s+not)\s+"
    r"(?:be\s+|ever\s+)?(?:charged?|charging|asked?|asking|needed?|need\s+to\s+pay|"
    r"required?|requiring|collected?|collecting|demanded?|demanding|pay(?:ing)?)\s*(?:any\s+|a\s+|for\s+|the\s+)?$)",
    re.IGNORECASE,
)

FEE_NEGATION_SUFFIX_RE = re.compile(
    r"^\s*(?:is|are|:|-)?\s*(?:not\s+(?:required|needed|charged|applicable)|"
    r"are\s+(?:never|ever)\s+charged|none|nil|n/a|free\b|rs\.?\s*0\b|₹\s*0\b)",
    re.IGNORECASE,
)

INSTITUTIONAL_DOMAIN_SUFFIXES = (".edu", ".edu.in", ".ac.in", ".edu.au", ".ac.uk")
PLACEMENT_CONTEXT_RE = re.compile(
    r"\b(?:placement\s+cell|placement\s+office|training\s+and\s+placement|"
    r"campus\s+drive|campus\s+placement|placement\s+portal|seminar\s+hall|"
    r"cgpa|dear\s+students|college\s+placement)\b",
    re.IGNORECASE,
)
SPOOF_DOMAIN_TOKENS = (
    "hiring", "career", "careers", "job", "jobs", "recruit", "recruitment",
    "apply", "verify", "kyc", "login", "secure", "update", "support", "helpdesk",
    "offer", "portal", "reward", "refund", "pay", "claim",
)


def has_job_context(text: str) -> bool:
    """Return True when the text contains clear employment/recruitment context."""
    return bool(text and JOB_CONTEXT_PATTERN.search(text))


def _enclosing_sentence(text: str, start: int, end: int) -> str:
    """Return the sentence containing [start, end], tolerating single OCR line breaks."""
    left_candidates = [
        text.rfind(".", 0, start),
        text.rfind("!", 0, start),
        text.rfind("?", 0, start),
    ]
    para_left = text.rfind("\n\n", 0, start)
    if para_left != -1:
        left_candidates.append(para_left + 1)
    left = max(left_candidates)

    right_candidates = [
        pos for pos in (
            text.find(".", end),
            text.find("!", end),
            text.find("?", end),
            text.find("\n\n", end),
        )
        if pos != -1
    ]
    right = min(right_candidates) if right_candidates else len(text)
    return text[left + 1 : right]


def _is_credential_warning_sentence(text: str, start: int, end: int) -> bool:
    """Return True if the sentence containing the match is a security warning not to share credentials."""
    sentence = _enclosing_sentence(text, start, end)
    return bool(CREDENTIAL_WARNING_RE.search(sentence))


def _is_fee_negated(text: str, start: int, end: int) -> bool:
    """Return True if a fee/payment mention is explicitly negated (e.g. 'no registration fee')."""
    left_candidates = [
        text.rfind(".", 0, start),
        text.rfind("!", 0, start),
        text.rfind("?", 0, start),
        text.rfind(",", 0, start),
        text.rfind(";", 0, start),
    ]
    para_left = text.rfind("\n\n", 0, start)
    if para_left != -1:
        left_candidates.append(para_left + 1)
    left = max(left_candidates)
    prefix = text[left + 1 : start]
    if FEE_NEGATION_PREFIX_RE.search(prefix):
        return True

    right_candidates = [
        pos for pos in (
            text.find(".", end),
            text.find("!", end),
            text.find("?", end),
            text.find(",", end),
            text.find(";", end),
            text.find("\n\n", end),
        )
        if pos != -1
    ]
    right = min(right_candidates) if right_candidates else len(text)
    suffix = text[end:right]
    if FEE_NEGATION_SUFFIX_RE.search(suffix):
        return True
    return False


def is_genuine_transactional_context(text: str) -> bool:
    """
    Transactional false-positive guard (parallels the legitimate recruitment guard):
    Identifies routine genuine messages that should not trigger high-risk scam rules:
    1. Genuine OTP SMS that includes a do-not-share warning and no link or payment demand.
    2. Genuine delivery/order tracking update with no payment request and no link.
    3. Genuine bank KYC renewal advisory telling the user to visit a branch/official app with no link or threat.
    4. Genuine scholarship/grant credit notification ('scholarship credited to your account') with no fee or ID request.
    """
    if not text:
        return False

    has_link = bool(URL_OR_LINK_PATTERN.search(text))
    if has_link:
        return False

    # 1. Genuine OTP message: mentions OTP/code + warning not to share + no collect/remote-access cues
    if (
        re.search(r"\botp\b", text, re.IGNORECASE)
        and CREDENTIAL_WARNING_RE.search(text)
        and not re.search(r"\b(?:collect\s+request|anydesk|teamviewer|quicksupport|remote\s+support|arrest|seized)\b", text, re.IGNORECASE)
    ):
        return True

    # 2. Genuine delivery update: out for delivery / tracking in app + no non-negated payment demand
    if (
        re.search(r"\b(?:out\s+for\s+delivery|order\s*#?\d+|track\s+(?:it|your\s+order)\s+in\s+(?:the\s+)?app|will\s+(?:reach|arrive)\s+|dispatched|shipped)\b", text, re.IGNORECASE)
        and not re.search(r"\b(?:undelivered|incomplete\s+address|could\s+not\s+be\s+delivered|redelivery\s+fee|customs\s+fee|held\s+at\s+customs)\b", text, re.IGNORECASE)
    ):
        return True

    # 3. Genuine bank KYC advisory: visit nearest branch / official mobile app + we never ask warning + no block threat
    if (
        re.search(r"\b(?:visit\s+(?:your\s+)?nearest\s+branch|official\s+mobile\s+app)\b", text, re.IGNORECASE)
        and CREDENTIAL_WARNING_RE.search(text)
        and not re.search(r"\b(?:will\s+be\s+(?:blocked|suspended|closed)|arrest|pay\s+|deposit)\b", text, re.IGNORECASE)
    ):
        return True

    # 4. Genuine scholarship/grant credit notification with no payment or ID-sharing demand
    if (
        re.search(r"\b(?:scholarship|grant|stipend|subsidy)\b" + _IN_SENT + r"{0,40}\b(?:has\s+been\s+|is\s+)?credited\s+to\s+your\s+(?:bank\s+)?account\b", text, re.IGNORECASE)
        and not re.search(r"\b(?:pay\s+|registration\s+fee|processing\s+fee|share\s+your\s+(?:aadhaar|aadhar|pan|otp|pin|bank))\b", text, re.IGNORECASE)
    ):
        return True

    return False


def is_institutional_placement_email(text: str, contacts: list[dict]) -> bool:
    """
    Return True for genuine campus/placement emails sent from an institutional domain
    (.edu, .edu.in, .ac.in, etc.) with campus placement context and no upfront fee demand.
    """
    if not text or not contacts:
        return False
    has_institutional_contact = any(
        c["type"] == "email" and c["full_host"].endswith(INSTITUTIONAL_DOMAIN_SUFFIXES)
        for c in contacts
    )
    if not has_institutional_contact:
        return False
    return bool(PLACEMENT_CONTEXT_RE.search(text))


def _is_clean_corporate_abbreviation_domain(text: str, reg_domain: str, domain_label: str, named_companies: list[str]) -> bool:
    """
    True when an email domain like 'acmetech.com' is a clean corporate abbreviation of a
    named company like 'Acme Technologies' (NOT a hyphenated lookalike like 'tcs-hiring.in'
    or free webmail), used ONLY when no fraud indicators fired.
    """
    if not reg_domain or not domain_label or reg_domain in USER_CONTENT_OR_SHORTENER_DOMAINS:
        return False
    if "-" in domain_label:
        return False
    if any(tok in domain_label for tok in SPOOF_DOMAIN_TOKENS):
        return False

    suffix_abbrevs = {
        "technologies": ("tech", "technologies"),
        "technology": ("tech", "technology"),
        "solutions": ("sol", "solutions"),
        "systems": ("sys", "systems"),
        "corporation": ("corp", "corporation"),
        "labs": ("labs",),
        "services": ("services", "serv"),
        "infotech": ("infotech",),
    }
    text_lower = text.lower()
    for comp in named_companies:
        base = re.sub(r"[^a-z0-9]", "", comp.lower())
        if len(base) < 3:
            continue
        if domain_label == base:
            return True
        for full_suf, abbrevs in suffix_abbrevs.items():
            if re.search(rf"\b{re.escape(comp)}\s+{full_suf}\b", text_lower):
                for ab in abbrevs:
                    if domain_label == f"{base}{ab}":
                        return True
    return False


def extract_link_highlight_spans(text: str, matches: list[dict]) -> list[dict]:
    """
    Extract highlight-only character spans ({start, end}) for links in the analysed text
    (http/https URLs, www. links, and bare domains with a path such as parivahan-echallan.xyz/pay).
    Returns [] when no rule flag fired for the text (no flags -> no link highlight).
    Trailing punctuation is stripped from each span.
    """
    if not text or not matches:
        return []

    raw_spans = []
    for m in HIGHLIGHT_LINK_PATTERN.finditer(text):
        start, end = m.start(), m.end()
        # Strip trailing punctuation so '.' / ',' / ')' are not highlighted
        while end > start and text[end - 1] in _LINK_TRAILING_PUNCT:
            end -= 1
        if end <= start:
            continue
        # Ensure we did not capture part of an email address (e.g. user@domain.com/...)
        if start > 0 and text[start - 1] == "@":
            continue
        raw_spans.append({"start": start, "end": end})

    return merge_rule_spans(raw_spans)


# =============================================================================
# STANDARD PHRASE RULES
# =============================================================================

RULES = [
    {
        "name": "PIN, OTP, or password harvesting",
        "category": "phishing",
        "severity": 35,
        "critical": True,
        "credential_guard": True,
        "patterns": [
            r"\b(?:share|provide|enter|send|give|tell|confirm|verify|submit|type|input|forward|disclose)\s+(?:me\s+|us\s+)?(?:with\s+)?(?:your\s+|ur\s+|the\s+|this\s+)?(?:(?:4|6)[\s-]?digit\s+)?(?:upi\s+pin|card\s+pin|atm\s+pin|mpin|tpin|pin|cvv|otp|one[\s-]?time\s+password|password|passcode)\b",
            r"\b(?:confirm|verify|authenticate|complete|approve)\b" + _IN_SENT + r"{0,45}\b(?:with\s+)?(?:your\s+|ur\s+|the\s+)?(?:upi\s+pin|card\s+pin|atm\s+pin|mpin|cvv|otp|password)\b",
            r"\b(?:share|send|enter|provide|tell|give|confirm|forward|type|submit)\s+(?:me\s+|us\s+)?(?:your\s+|ur\s+|the\s+|this\s+)?(?:(?:4|6)[\s-]?digit\s+)?(?:verification\s+|security\s+|sms\s+|login\s+|one[\s-]?time\s+)?code\b",
            # Hindi-English (Hinglish) variants
            r"\b(?:upi\s+pin|card\s+pin|atm\s+pin|pin|cvv|otp|password)\s+(?:share|batao|batayein|bhejo|bhejein|daalo|dalein|dal\s+ke|enter|dijiye|do)\b",
            r"\b(?:apna|apni|your)\s+(?:upi\s+pin|pin|otp|cvv|password)\s+(?:share|enter|batao|batayein|bhejo|daalo|dalein)\b",
        ],
    },
    {
        "name": "Sensitive ID / bank details requested",
        "category": "identity",
        "severity": 25,
        "credential_guard": True,
        "patterns": [
            r"\b(?:share|send|provide|submit|forward|upload|give|enter|reply\s+with|whatsapp|bhejo|bhejein|batao|batayein|dijiye)\b"
            + _IN_SENT + r"{0,50}\b(?:aadhaar(?:\s+(?:card|number|no\.?))?|aadhar(?:\s+(?:card|number|no\.?))?|pan\s*(?:card|number|no\.?)|bank\s+(?:account(?:\s+number)?|a/c|details|passbook|info)|account\s+number|ifsc\s+code|(?:debit|credit|atm)\s+card\s+(?:number|details)|card\s+details)\b",
            r"\b(?:aadhaar(?:\s+(?:card|number))?|aadhar(?:\s+(?:card|number))?|pan\s*(?:card|number)|bank\s+(?:details|account)|account\s+number|card\s+details)\b"
            + _IN_SENT + r"{0,30}\b(?:bhejo|bhejein|share\s+karo|send\s+karo|batao|batayein|dijiye|submit\s+karo)\b",
        ],
    },
    {
        "name": "UPI collect-request / refund trick",
        "category": "upi_payment",
        "severity": 35,
        "critical": True,
        "patterns": [
            r"\b(?:approve|accept|confirm|click|tap|authorize|authorise)\b" + _IN_SENT + r"{0,45}\bcollect\s+request\b",
            r"\bcollect\s+request\b",
            r"\b(?:approve|accept|confirm|scan|enter\s+(?:your\s+|ur\s+)?(?:upi\s+)?pin)\b" + _IN_SENT + r"{0,45}\b(?:to\s+)?(?:receive|get|claim|credit)\s+(?:the\s+|your\s+)?(?:money|amount|refund|cashback|prize|payment|rs\.?|₹|inr|\d+)\b",
            r"\b(?:to\s+)?(?:receive|get|claim|credit)\s+(?:the\s+|your\s+)?(?:money|amount|refund|cashback|prize|payment)\b" + _IN_SENT + r"{0,70}\b(?:open\s+(?:your\s+|ur\s+)?(?:upi|gpay|google\s*pay|phonepe|paytm|bhim|payment)\s*(?:app)?|approve|collect\s+request|scan\s+(?:the\s+|this\s+)?qr|enter\s+(?:your\s+|ur\s+)?(?:upi\s+)?pin)\b",
            r"\b(?:refund|cashback|prize|reward)\b" + _IN_SENT + r"{0,75}\b(?:upi\s+app|gpay|google\s*pay|phonepe|paytm|bhim|collect\s+request|scan\s+(?:the\s+|this\s+)?qr|upi\s+pin)\b",
            r"\bscan\s+(?:the\s+|this\s+)?qr\s*(?:code)?\s+(?:to\s+)?(?:receive|get|claim|credit)\b",
            # Hinglish variants
            r"\b(?:paise|paisa|refund|cashback|amount)\s+(?:paane|pane|lene|receive\s+karne|milne)\s+ke\s+liye\b" + _IN_SENT + r"{0,60}\b(?:pin|upi|qr|approve|request|paytm|phonepe|gpay)\b",
            r"\b(?:upi|gpay|phonepe|paytm|bhim)\s+(?:request|collect(?:\s+request)?)\s+(?:approve|accept)\s+(?:karo|karein|kijiye|karna|krna)\b",
            r"\bqr\s*(?:code)?\s+scan\s+(?:karo|karein|kijiye)\b" + _IN_SENT + r"{0,45}\b(?:receive|paise|paisa|refund|cashback|credit|mil)\b",
        ],
    },
    {
        "name": "Remote-access / customer-care scam",
        "category": "remote_access",
        "severity": 35,
        "critical": True,
        "patterns": [
            r"\b(?:anydesk|any\s+desk|teamviewer|team\s+viewer|quicksupport|quick\s+support|rustdesk|ammyy\s+admin|ultraviewer|airdroid)\b",
            r"\b(?:install|download|open|use)\s+(?:the\s+|a\s+|this\s+)?(?:remote\s+(?:support|access|desktop|control|assistance)\s+app|screen[\s-]?sharing\s+app)\b",
            r"\b(?:share|send|give|tell|provide|batao|batayein|bhejo)\s+(?:me\s+|us\s+)?(?:the\s+|your\s+|ur\s+)?9[\s-]?digit\s*(?:code|number|id|pin)\b",
            r"\b(?:customer\s+(?:care|support)|helpline|executive)\b" + _IN_SENT + r"{0,80}\b(?:remote\s+(?:support|access)|screen\s+share|complete\s+(?:the\s+)?refund\s+on\s+your\s+phone|control\s+your\s+phone)\b",
            r"\b9[\s-]?digit\s+(?:code|number|id)\s+(?:batao|batayein|share\s+karo|bhejo|dijiye)\b",
        ],
    },
    {
        "name": "Secrecy demand",
        "category": "secrecy",
        "severity": 20,
        "patterns": [
            r"\bdo\s+not\s+(?:tell|inform|discuss\s+with|share\s+(?:this\s+)?with|mention\s+(?:this\s+)?to)\s+(?:anyone|anybody|family|friends|others|police)\b",
            r"\bdon'?t\s+(?:tell|inform|discuss\s+with|mention\s+(?:this\s+)?to)\s+(?:anyone|anybody|family|friends|others)\b",
            r"\bdont\s+(?:tell|inform|discuss\s+with|mention\s+(?:this\s+)?to)\s+(?:anyone|anybody|family|friends|others)\b",
            r"\bkeep\s+(?:this|it)\s+(?:strictly\s+)?(?:confidential|secret|private|between\s+us)\b",
            r"\b(?:strictly\s+confidential|maintain\s+secrecy|under\s+secrecy|secret\s+investigation)\b",
            r"\bkisi\s+ko\s+(?:bhi\s+)?(?:mat|na)\s+(?:batana|batayein|batao|bolna)\b",
            r"\b(?:gupt\s+rakhein|confidential\s+rakho|secret\s+rakho|chup\s+chap)\b",
        ],
    },
    {
        "name": "Urgency or threat",
        "category": "urgency",
        "severity": 12,
        "patterns": [
            r"\blimited\s+slots?\b",
            r"\bregistration\s+closes?\b",
            r"\bjoin\s+today\b",
            r"\bactivate\s+" + _IN_SENT + r"{1,40}?\s+instantly\b",
            r"\baccount\s+will\s+be\s+blocked\b",
            r"\bact\s+immediately\b",
            r"\bwithin\s+\d+\s+(?:minutes?|mins?|hours?|hrs?)\b",
            r"\bexpires?\s+(?:today|in\s+\d+\s+(?:minutes?|mins?|hours?|hrs?))\b",
            r"\burgent(?:ly)?\b",
            r"\bfinal\s+warning\b",
            r"\bsame[\s-]day\b",
            r"\bhurry\b",
            r"\bonly\s+\d+\s+(?:seats?|vacanc(?:y|ies)|slots?)\s+(?:left|remaining)\b",
            r"\btoday\s+only\b",
            r"\bdo\s+not\s+delay\b",
            r"\bignore\s+this\s+message\s+at\s+your\s+own\s+risk\b",
            r"\bavoid\s+legal\s+action\b",
        ],
    },
    {
        "name": "Rapid next-day interview pressure",
        "category": "job",
        "severity": 18,
        "patterns": [
            r"\b(?:interview|test|technical\s+round|assessment|walk[\s-]?in|reporting)\s*(?:time|timing|date|schedule|slot)?\s*[:\-]?\s*(?:is\s+)?(?:scheduled\s+)?(?:for\s+)?(?:tomorrow|today|within\s+24\s*hours?)\b",
            r"\b(?:interview|walk[\s-]?in)\s+(?:for\s+)?(?:tomorrow|today)\b",
            r"\bcome\s+for\s+(?:the\s+)?interview\s+(?:tomorrow|today)\b",
            r"\binterview\s+timing:?\s*\d+\b",
        ],
    },
    {
        "name": "Unexpected payment request",
        "category": "financial",
        "severity": 25,
        "fee_guard": True,
        "patterns": [
            r"\brefundable\s+" + _IN_SENT + r"{1,30}?\s+deposit\b",
            r"\bactivation\s+deposit\b",
            r"\bserver\s+activation\b",
            r"\bdeposit\s+of\s+[₹$]?\s*\d+",
            r"\bregistration\s+fee\b",
            r"\bprocessing\s+(?:fee|charges?)\b",
            r"\bredelivery\s+(?:fee|charges?)\b",
            r"\brelease\s+(?:fee|charges?)\b",
            r"\bclaim\s+(?:fee|charges?)\b",
            r"\bpay\s+(?:now|first|in\s+advance)\b",
            r"\bsecurity\s+deposit\b",
            r"\btransfer\s+(?:money|funds)\b",
            r"\bsend\s+money\b",
            r"\bpay\s+to\s+receive\b",
            r"\bpay\s+" + _IN_SENT + r"{1,35}?\s+to\s+(?:unlock|release|claim)\b",
            r"\bimmediate\s+payment\s+required\b",
            r"\bsettle\s+(?:the\s+)?(?:amount|balance|invoice)\s+(?:today|immediately)\b",
        ],
    },
    {
        "name": "Prize or reward bait",
        "category": "lottery",
        "severity": 18,
        "patterns": [
            r"\byou\s+(?:have\s+)?won\b",
            r"\b(?:mobile\s+number|sim|phone|email)\s+(?:has\s+)?won\b",
            r"\bclaim\s+your\s+(?:prize|reward)\b",
            r"\bfree\s+gift\b",
            r"\blucky\s+(?:winner|draw)\b",
            r"\bcashback\s+waiting\b",
            r"\bclaim\s+" + _IN_SENT + r"{1,30}?\s+reward\b",
        ],
    },
    {
        "name": "Credential or KYC request",
        "category": "phishing",
        "severity": 25,
        "credential_guard": True,
        "patterns": [
            r"\bverify\s+your\s+(?:bank\s+)?account\b",
            r"\bupdate\s+your\s+kyc\b",
            r"\bkyc\s+expired\b",
            r"\bverify\s+your\s+identity\b",
            r"\bclick\s+here\s+to\s+verify\b",
        ],
    },
    {
        "name": "Impersonation indicators",
        "category": "impersonation",
        "severity": 15,
        "patterns": [
            r"\bwe\s+are\s+from\s+(?:your\s+)?bank\b",
            r"\bpretending\s+to\s+be\b",
            r"\bon\s+behalf\s+of\s+(?:your\s+)?bank\b",
            r"\bcustoms\s+department\b",
            r"\bpolice\s+case\s+registered\b",
            r"\bdigital\s+arrest\b",
        ],
    },
    {
        "name": "Suspicious job offer",
        "category": "job",
        "severity": 18,
        "requires_job_context": True,
        "patterns": [
            r"\bno\s+prior\s+experience\b",
            r"\bworking\s+just\s+(?:\d+\s*(?:[-–—]|\bto\b)\s*)?\d+\s+hours?\b",
            r"\bearn\s+[₹$]?\s*[\d,]+\s+" + _IN_SENT + r"{0,25}?month\b",
            r"\b(?:\d+\s*(?:[-–—]|\bto\b)\s*)?\d+\s+hours?\s+daily\b",
            r"\bno\s+interview\s+required\b",
            r"\bguaranteed\s+income\b",
            r"\bearn\s+" + _IN_SENT + r"{1,30}?\s+per\s+day\b",
            r"\bpay\s+" + _IN_SENT + r"{1,30}?\s+to\s+join\b",
            r"\bno\s+experience\s+needed\b",
            r"\bno\s+experience\s+required\b",
            r"\bno\s+(?:skills?|qualification|degree)\s+(?:required|needed)\b",
            r"\banyone\s+can\s+(?:apply|earn)\b",
            r"\b(?:simple|easy)\s+(?:tasks?|work)\b",
            r"\btask[\s-]based\b",
            r"\b(?:like|subscribe|rate|review)\b[\s\S]{0,30}\b(?:youtube|videos?|products?|reels?|posts?)\b",
        ],
    },
    {
        "name": "Anonymous recruiter or vague job portal",
        "category": "job",
        "severity": 18,
        "patterns": [
            r"\bonline\s+job\s+portal\b",
            r"\bjob\s+portal\b",
            r"\bdirect\s+company\s+hiring\b",
            r"\bhr\s+consultancy\b",
            r"\brecruitment\s+hub\b",
            r"\bcorporate\s+hiring\s+desk\b",
            r"\bdirect\s+hiring\b",
            r"\b(?:you\s+are\s+)?(?:invited|selected|shortlisted|eligible)\s+(?:to\s+)?proceed\s+with\s+(?:the\s+)?next\s+step\b",
            r"\b(?:you\s+have\s+been\s+|you\s+are\s+)?(?:selected|shortlisted|invited)\s+for\s+(?:the\s+)?(?:next\s+step|interview|round)\b",
            r"\bapplication\s+from\s+(?:the\s+)?(?:online\s+)?job\s+portal\b",
        ],
    },
    {
        "name": "Multiple clustered job roles in informal notice",
        "category": "job",
        "severity": 18,
        "patterns": [
            rf"\b{ROLES_PATTERN}\s*(?:[/,|]|\band\b|&)\s*{ROLES_PATTERN}\b",
            rf"\b{ROLES_PATTERN}\s*,\s*{ROLES_PATTERN}\s*(?:[/,|&]|\band\b)\s*{ROLES_PATTERN}\b",
        ],
    },
    {
        "name": "Unverified CV or resume solicitation on chat apps",
        "category": "job",
        "severity": 20,
        "patterns": [
            r"\b(?:share|send|forward|submit|drop|whatsapp)\s+(?:your\s+)?(?:cv|resume|biodata|profile|documents?)\s+(?:on|to|at|via|through|over)?\s*(?:this\s+)?(?:whats\s?app|telegram)(?:\s+number)?\b",
            r"\b(?:cv|resume)\s+(?:on|to|at)\s+(?:whats\s?app|telegram|this\s+number|\+?\d{10,12})\b",
            r"\bwhats\s?app\s+(?:your\s+)?(?:cv|resume)\b",
            r"\b(?:share|send|forward)\s+(?:your\s+)?(?:cv|resume)\b",
            r"\b(?:share|send)\s+(?:cv|resume)\b",
            r"\bwhatsapp\s+cv\b",
        ],
    },
    {
        "name": "Withheld interview address or venue",
        "category": "job",
        "severity": 25,
        "patterns": [
            r"\b(?:provide|share|send|give|release|disclose)\s+(?:the\s+)?(?:detailed\s+|full\s+)?(?:interview\s+)?(?:address|venue|location)\b",
            r"\b(?:address|venue|location)\s+(?:will\s+be|is)\s+(?:shared|sent|given|provided|disclosed)\b",
            r"\b(?:address|venue|location)\b[\s\S]{0,50}\b(?:after|once|upon)\b[\s\S]{0,40}\b(?:cv|resume|sharing|sending|confirm|received?)\b",
            r"\b(?:share|send)\s+(?:your\s+)?(?:cv|resume)\b[\s\S]{0,60}\b(?:provide|share|send|give)\s+(?:the\s+)?(?:detailed\s+)?(?:interview\s+)?(?:address|venue|location)\b",
            r"\b(?:share|send|forward)\s+(?:your\s+)?(?:cv|resume)\b[\s\S]{0,50}\bfor\s+(?:the\s+)?(?:detailed\s+|full\s+)?(?:interview\s+)?(?:address|venue|location)\b",
            r"\baddress\s+on\s+whats\s?app\b",
            r"\bshare\s+cv\s+for\s+address\b",
        ],
    },
    {
        "name": "Suspicious communication channel",
        "category": "other",
        "severity": 12,
        "patterns": [
            r"\bwhats\s?app[\s-]+only\b",
            r"\btelegram[\s-]+only\b",
            r"\b(?:contact|message|text|apply|reach|dm)\b[^\n\r]{0,30}\b(?:whats\s?app|telegram)\b",
            r"\b(?:contact|message|text|apply|reach|dm)\s+(?:me\s+|us\s+|hr\s+|manager\s+|them\s+)?(?:on|at|via|over|through)\s+(?:this\s+)?(?:whats\s?app|telegram)\b",
            r"\b(?:telegram|whatsapp)\s+(?:group|channel)\b",
            r"\bjoin\s+(?:our\s+|the\s+)?(?:telegram|whatsapp)\b",
            r"\btelegram:\s*@[\w]+",
            r"[\w.+-]+@(?:gmail|yahoo|outlook|hotmail|rediffmail)\.com",
        ],
    },
    {
        "name": "Upfront fee for a job",
        "category": "job",
        "severity": 35,
        "requires_job_context": True,
        "fee_guard": True,
        "patterns": [
            r"(?:₹|rs\.?|inr)\s?\d[\d,]*\s*(?:/-)?\s*(?:as\s+|for\s+)?(?:a\s+|the\s+)?(?:\w+\s+){0,2}?(?:fee|fees|deposit|charges?)\b",
            r"\b(?:registration|training|kit|joining|onboarding|verification|security|processing|refundable)\s+(?:fee|fees|charges?|deposit|amount)\b",
            r"\b(?:pay|deposit|send|transfer)\b[\s\S]{0,40}(?:₹|rs\.?|inr)\s?\d",
        ],
    },
    {
        "name": "Unrealistic earnings",
        "category": "job",
        "severity": 25,
        "requires_job_context": True,
        "patterns": [
            r"(?:₹|rs\.?|inr)\s?\d[\d,]*\s*(?:/-)?\s*(?:per\s+day|a\s+day|/day|daily)\b",
            r"\bearn\s+up\s+to\b",
            r"\bdaily\s+(?:payout|payment|income|salary)\b",
            r"\bsame[\s-]day\s+(?:payment|payout|salary)\b",
            r"\bhigh\s+(?:income|salary|pay)\s+[\s\S]{0,20}(?:no|without)\s+(?:skills?|experience|qualification)\b",
        ],
    },
]


# =============================================================================
# COMPOSITIONAL NON-JOB SCAM RULES (Items 1c-1i, 1k-1l, Round 2 Items 2-4)
# =============================================================================

# 1c. Account-block phishing
_ACCT_BLOCK_RE = re.compile(
    r"\b(?:bank\s+|net\s*banking\s+|sbi\s+|hdfc\s+|icici\s+|axis\s+|paytm\s+|upi\s+|your\s+|ur\s+|aapka\s+|apka\s+)?"
    r"(?:account|a/c|acct|khata|sim(?:\s+card)?|mobile\s+number|debit\s+card|credit\s+card|card|wallet|net\s*banking|service)\b"
    + _IN_SENT + r"{0,45}\b(?:(?:will|shall|may|is\s+going\s+to|about\s+to)\s+be\s+|is\s+(?:being\s+)?|has\s+been\s+|ho\s+jayega|kar\s+diya\s+jayega|band\s+ho\s+jayega)?"
    r"(?:permanently\s+|temporarily\s+)?(?:blocked|suspended|closed|deactivated|frozen|locked|restricted|terminated|disabled|band|block)\b|"
    r"\bpermanent\s+loss\s+of\s+(?:your\s+)?(?:data|account|access)\b",
    re.IGNORECASE,
)
_ACCT_KYC_RE = re.compile(
    r"\b(?:pending\s+kyc(?:\s+update)?|kyc\s+(?:update|verification|expired|pending|incomplete|not\s+updated|karo|karein|karwayein|karna)|"
    r"update\s+(?:your\s+|ur\s+)?(?:kyc|pan|aadhaar|account|details)(?:\s+now|\s+today|\s+immediately)?|"
    r"(?:re[\s-]?)?verify\s+(?:your\s+|ur\s+)?(?:bank\s+)?(?:account|identity|kyc|sim|card|details|now|here)|"
    r"complete\s+(?:your\s+|ur\s+)?(?:kyc|verification)|unusual\s+sign[\s-]?in\s+activity|update\s+now)\b",
    re.IGNORECASE,
)
_ACCT_URGENCY_RE = re.compile(
    r"\b(?:today|tonight|immediately|within\s+\d+\s*(?:hours?|hrs?|mins?|minutes?)|24\s*hours?|"
    r"urgent(?:ly)?|right\s+now|asap|final\s+warning|ignore\s+this\s+message\s+at\s+your\s+own\s+risk|"
    r"do\s+not\s+ignore|turant|abhi|aaj\s+hi)\b",
    re.IGNORECASE,
)

# 1d. Authority impersonation (Digital Arrest)
_AUTH_ENTITY_RE = re.compile(
    r"\b(?:customs(?:\s+department)?|police|cbi|central\s+bureau\s+of\s+investigation|"
    r"(?:supreme\s+|high\s+)?court|magistrate|cyber\s*(?:cell|crime|police)|"
    r"rbi|reserve\s+bank(?:\s+of\s+india)?|\bed\b|enforcement\s+directorate|"
    r"narcotics|ncb|income\s+tax\s+(?:department|officer)|trai|crime\s+branch|"
    r"investigating\s+officer|fedex\s+customs|narcotics\s+control)\b",
    re.IGNORECASE,
)
_AUTH_THREAT_RE = re.compile(
    r"\b(?:arrest(?:ed)?|digital\s+arrest|arrest\s+warrant|warrant\s+(?:issued|against)|"
    r"case\s+(?:is\s+|has\s+been\s+)?(?:registered|filed|lodged)|fir\s+(?:is\s+)?(?:registered|filed|lodged)|"
    r"(?:parcel|package|courier|consignment)\b" + _IN_SENT + r"{0,60}\b(?:illegal|drugs|narcotics|contraband|seized|held)|"
    r"seized\s+(?:parcel|package|courier|consignment|drugs)|"
    r"(?:join\s+(?:a\s+)?|on\s+(?:a\s+)?)?video[\s-]?call\b" + _IN_SENT + r"{0,45}\b(?:investigat|officer|police|cbi|court|verif|interrogat|statement)?|"
    r"money\s+laundering|non[\s-]?bailable|giraftar(?:i)?|case\s+darj)\b",
    re.IGNORECASE,
)
_AUTH_PAY_OR_SECRECY_RE = re.compile(
    r"(?:(?:₹|rs\.?|inr)\s?\d|security\s+deposit|\b(?:pay|transfer|deposit|send)\b" + _IN_SENT + r"{0,40}\b(?:money|funds|amount|fine|penalty|bail|deposit|account|rs\.?|₹|inr)|"
    r"\b(?:rbi\s+verification\s+account|safe\s+custody\s+account|clearance\s+fee|jama\s+karo|bhugtan)\b|"
    r"\bdo\s+not\s+tell\s+anyone\b|\bdon'?t\s+tell\s+anyone\b|\bdont\s+tell\s+anyone\b|"
    r"\bkeep\s+(?:this|it)\s+(?:strictly\s+)?(?:confidential|secret)\b|\bkisi\s+ko\s+(?:bhi\s+)?(?:mat|na)\s+(?:batana|batayein|batao)\b)",
    re.IGNORECASE,
)

# 1e / Round 2 Item 3. Utility disconnection threat (OCR-wrap & split-phone-number safe)
_UTILITY_DISCONNECT_RE = re.compile(
    r"\b(?:electricity|power|electric|bijli|gas|png|lpg|water|pani|mobile|sim|broadband|dth|postpaid|phone)\s*"
    r"(?:connection|supply|meter|service|line|number|account)?\b"
    + _IN_SENT + r"{0,60}\b(?:(?:will|shall)\s+be\s+|going\s+to\s+be\s+|about\s+to\s+be\s+|is\s+scheduled\s+to\s+be\s+|aaj\s+(?:raat|shaam)\s+)?"
    r"(?:disconnected|cut\s+off|terminated|suspended|deactivated|switched\s+off|blocked|kat\s+jayega|kat\s+di\s+jayegi|band\s+ho\s+jayega)\b|"
    r"\b(?:disconnection|cut\s+off|suspension)\s+of\s+(?:your\s+|ur\s+)?(?:electricity|power|gas|water|mobile|sim|broadband)\b",
    re.IGNORECASE,
)
_UTILITY_TIME_OR_BILL_RE = re.compile(
    r"\b(?:tonight|today|at\s+\d{1,2}(?::\d{2})?\s*(?:pm|am)|within\s+\d+\s*(?:hours?|hrs?)|"
    r"bill\s+(?:is\s+)?(?:not\s+updated|unpaid|overdue|pending)|aaj\s+(?:raat|shaam|hi)|abhi)\b",
    re.IGNORECASE,
)
_UTILITY_CONTACT_RE = re.compile(
    r"\b(?:contact|call|whatsapp|message|reach|dial|sampark)\b" + _IN_SENT + r"{0,55}"
    r"\b(?:(?:our\s+|electricity\s+|billing\s+|gas\s+|water\s+)?(?:officer|executive|helpline|agent|desk|number)|"
    r"immediately|urgent(?:ly)?|turant|abhi|\+?\d[\d\s-]{8,16}\d)\b|"
    r"(?:\+91[\s-]+)?(?:[6-9]\d{4}[\s-]+\d{5}|99999[\s-]+\d{5}|[6-9]\d{9})\b",
    re.IGNORECASE,
)

# 1f. Delivery / parcel fee scam
_PARCEL_ISSUE_RE = re.compile(
    r"\b(?:parcel|package|courier|shipment|consignment|delivery|india\s*post|speed\s*post|dhl|fedex|bluedart|dtdc|delhivery)\b"
    + _IN_SENT + r"{0,70}\b(?:could\s+not\s+be\s+delivered|cannot\s+be\s+delivered|cant\s+be\s+delivered|"
    r"undelivered|delivery\s+(?:failed|attempted|pending|on\s+hold)|held(?:\s+at|\s+by|\s+in)?|on\s+hold|"
    r"incomplete\s+address|missing\s+address|incorrect\s+address|address\s+(?:incomplete|missing|invalid|issue)|"
    r"returned\s+to\s+sender|stuck|ruka\s+hua|deliver\s+nahi)\b|"
    r"\b(?:incomplete\s+address|undelivered|failed\s+delivery)\b" + _IN_SENT + r"{0,50}\b(?:parcel|package|courier|shipment|consignment)\b",
    re.IGNORECASE,
)
_PARCEL_FEE_RE = re.compile(
    r"\b(?:pay|deposit|clear|settle|bharo|bhugtan)\b" + _IN_SENT + r"{0,45}"
    r"\b(?:(?:₹|rs\.?|inr)\s?\d|redelivery\s+(?:fee|charges?)|re[\s-]?delivery\s+(?:fee|charges?)|"
    r"delivery\s+(?:fee|charges?)|customs\s+(?:fee|duty|charges?)|clearance\s+(?:fee|charges?)|"
    r"small\s+fee|nominal\s+fee|handling\s+(?:fee|charges?)|warehouse\s+(?:fee|charges?)|address\s+update\s+fee)\b|"
    r"\b(?:redelivery|re[\s-]?delivery|customs|clearance|handling|address\s+update)\s+(?:fee|fees|charges?|duty)\b",
    re.IGNORECASE,
)
_PARCEL_DEADLINE_RE = re.compile(
    r"\b(?:within\s+\d+\s*(?:hours?|hrs?|mins?|minutes?|days?)|today|tonight|before\s+\d|"
    r"returned\s+to\s+sender|will\s+be\s+returned|forfeited|cancelled|24\s*hours?|12\s*hours?|abhi|aaj)\b",
    re.IGNORECASE,
)

# 1g / Round 2 Item 4. Investment scam (multipliers, recurring profit claims, bare-number deposits)
_INV_RETURNS_RE = re.compile(
    r"\b(?:guaranteed|assured|fixed|100%\s+safe|risk[\s-]?free|sure[\s-]?shot|pakka)\s+"
    r"(?:\d+%?\s+)?(?:returns?|profits?|income|gains?|payouts?|munafa)\b|"
    r"\b(?:1\d{2}|[2-9]\d{2,})\s*%\s*(?:returns?|profits?|gains?|roi|in\s+\d+\s*(?:days?|weeks?|months?))\b|"
    r"\b(?:returns?|profits?|gains?)\s+(?:of\s+)?(?:1\d{2}|[2-9]\d{2,})\s*%\b|"
    r"\b(?:double|triple|quadruple|multiply|\d+(?:\.\d+)?\s*x)\s+(?:your\s+|ur\s+)?(?:money|investment|capital|paise|paisa|returns?|profits?|gains?|income|payouts?|roi)(?:\s+(?:every|per|a|in)\s+(?:day|week|month|\d+\s*(?:days?|weeks?|months?)))?\b|"
    r"\b(?:daily|weekly|monthly|every\s+(?:day|week|month))\s+(?:\d+%?\s+)?(?:profits?|returns?|gains?|payouts?)\b|"
    r"\b(?:returns?|profits?|gains?)\s+(?:every|per)\s+(?:day|week)\b|"
    r"\bpaise\s+(?:double|doguna|duguna)\b|"
    r"\b(?:har\s+(?:hafte|din|week)|roz(?:ana)?)\s+(?:\d+x\s+|double\s+)?(?:profit|return|munafa)\b",
    re.IGNORECASE,
)
_INV_VIP_GROUP_RE = re.compile(
    r"\b(?:vip|premium|exclusive|paid|insider|secret)\s+"
    r"(?:stock|share|equity|crypto|forex|option|intraday|nifty|banknifty|trading|investment|signals?)\s*"
    r"(?:tips?|group|channel|club|calls?|signals?|advisory)?\b|"
    r"\b(?:stock\s+tips|trading\s+(?:group|channel|signals?|app)|crypto\s+(?:group|trading|investment|signals?)|"
    r"forex\s+(?:trading|group|signals?)|ipo\s+allotment\s+group|upper\s+circuit\s+stocks?)\b",
    re.IGNORECASE,
)
_INV_DEPOSIT_RE = re.compile(
    r"\b(?:deposit|invest|start\s+with|add\s+funds?\s+of|recharge|jama\s+(?:karo|karein))\s+"
    r"(?:a\s+|just\s+|only\s+|minimum\s+(?:of\s+)?)?(?:(?:₹|rs\.?|inr|\$)\s*)?\d[\d,]*\b|"
    r"(?:₹|rs\.?|inr)\s?\d[\d,]*\s+(?:rupaye\s+)?(?:jama|deposit|invest)\s+(?:karo|karein|kijiye|karna)\b|"
    r"\b(?:minimum|min\.?)\s+(?:deposit|investment|capital)\s*(?:of|:)?\s*(?:(?:₹|rs\.?|inr|\$)\s*)?\d[\d,]*\b|"
    r"\bdeposit\b" + _IN_SENT + r"{0,40}\bon\s+(?:our|the)\s+(?:app|platform|portal|website)\b",
    re.IGNORECASE,
)
_INV_WITHDRAWAL_RE = re.compile(
    r"\b(?:withdrawals?\s+(?:are\s+|is\s+)?instant|instant\s+withdrawals?|daily\s+withdrawals?|"
    r"withdraw\s+anytime|turant\s+withdrawal)\b",
    re.IGNORECASE,
)
_INV_SCARCITY_RE = re.compile(
    r"\b(?:only\s+\d+\s+(?:seats?|slots?|spots?)\s+(?:left|remaining)|limited\s+(?:seats?|slots?|spots?))\b",
    re.IGNORECASE,
)

# 1h. Task / part-time job scam (5 independent cues)
_TASK_LIKE_RATE_RE = re.compile(
    r"\b(?:like|subscribe|rate|review|comment|follow|watch)\b" + _IN_SENT + r"{0,40}"
    r"\b(?:youtube|videos?|products?|reels?|posts?|movies?|hotels?|apps?|google\s+maps|restaurants?|instagram|amazon|flipkart|channels?)\b|"
    r"\b(?:simple|easy|daily|online|prepaid)\s+(?:tasks?|assignments?)\b|"
    r"\btask[\s-]?based\s+(?:work|job|earning|income)\b|"
    r"\b(?:videos?\s+like|like\s+(?:aur|and)\s+(?:rate|subscribe)|rating\s+(?:ka\s+)?kaam|review\s+likh)\b",
    re.IGNORECASE,
)
_TASK_DAILY_EARN_RE = re.compile(
    r"\b(?:earn|make|get|kamao|kamayein|kamai)\b" + _IN_SENT + r"{0,35}"
    r"(?:(?:₹|rs\.?|inr)\s?[\d,]+(?:\s*(?:to|[-–—])\s*(?:₹|rs\.?|inr)?\s*[\d,]+)?\s*(?:per\s+day|a\s+day|/day|daily|roz|rozana)|"
    r"daily\s+(?:₹|rs\.?|inr)\s?[\d,]+)\b|"
    r"(?:₹|rs\.?|inr)\s?[\d,]+\s*(?:to|[-–—])\s*(?:₹|rs\.?|inr)?\s*[\d,]+\s*(?:per\s+day|a\s+day|/day|daily|roz|rozana)\b|"
    r"(?:₹|rs\.?|inr)\s?[\d,]+(?:/-)?\s*(?:per\s+day|a\s+day|/day|daily|rozana)\b",
    re.IGNORECASE,
)
_TASK_NO_EXP_RE = re.compile(
    r"\b(?:no\s+(?:prior\s+)?(?:experience|skills?|qualification|degree)\s+(?:needed|required)|"
    r"anyone\s+can\s+(?:apply|earn|do\s+this|join)|zero\s+experience|"
    r"bina\s+(?:experience|anubhav)|koi\s+experience\s+nahi)\b",
    re.IGNORECASE,
)
_TASK_FIRST_PAID_RE = re.compile(
    r"\b(?:first|1st|trial|demo|sample)\s+task\b" + _IN_SENT + r"{0,55}"
    r"\b(?:free|paid|instant(?:ly)?|(?:₹|rs\.?|inr)\s?\d|payout|bonus|mil\s+jayega|turant)\b|"
    r"\b(?:get|receive|earn)\s+(?:₹|rs\.?|inr)\s?\d[\d,]*\s*(?:instant(?:ly)?|immediately|right\s+away|turant)\b|"
    r"\b(?:instant|same[\s-]?day)\s+(?:payout|payment|settlement|transfer|credit)\b",
    re.IGNORECASE,
)
_TASK_CHAT_RE = re.compile(
    r"\b(?:telegram|whats\s?app|wa\.me|t\.me)\b",
    re.IGNORECASE,
)

# 1i / Round 2 Item 2. Lottery / prize / scholarship / grant fee scam
_LOTTERY_WON_RE = re.compile(
    r"\b(?:you\s+(?:have\s+)?won|(?:your\s+)?(?:mobile\s+number|sim|phone|email|account|id)\s+(?:has\s+)?won|"
    r"lucky\s+draw|lottery\s+(?:winner|prize|won)|bumper\s+(?:prize|draw|lottery)|jackpot|"
    r"kbc\s+(?:lottery|winner|prize)|claim\s+your\s+(?:prize|winnings|lottery|reward|scholarship|grant|award|subsidy)|"
    r"won\s+(?:₹|rs\.?|inr|\$)\s?[\d,]+|jeeta\s+hai|jeet\s+gaye|inaam|inam|"
    r"(?:you\s+(?:are|have\s+been)\s+)?(?:selected|shortlisted|chosen|approved|eligible|nominated|qualified)\s+(?:for|to\s+receive)\s+(?:a\s+|an\s+|the\s+)?(?:[\w-]+\s+){0,4}?(?:scholarship|grant|fellowship|prize|award|subsidy|cash\s+award)|"
    r"(?:awarded|sanctioned)\s+(?:a\s+|an\s+|the\s+)?(?:[\w-]+\s+){0,4}?(?:scholarship|grant|prize|award|subsidy)|"
    r"(?:scholarship|grant|subsidy|chhatravritti)\s+(?:ke\s+liye\s+)?(?:select|chune|approve|sanction))\b",
    re.IGNORECASE,
)
_LOTTERY_FEE_DEMAND_RE = re.compile(
    r"\b(?:pay|deposit|send|transfer|submit|bharo|jama)\b" + _IN_SENT + r"{0,50}"
    r"\b(?:(?:₹|rs\.?|inr)\s?\d|processing|registration|release|claim|tax|gst|delivery|clearance|verification|disbursement|handling)\s*(?:fee|fees|charges?|amount|tax)?\b|"
    r"\b(?:processing|registration|release|claim|tax|gst|clearance|verification|disbursement)\s+(?:fee|fees|charges?)\b",
    re.IGNORECASE,
)
_LOTTERY_ID_DEMAND_RE = re.compile(
    r"\b(?:send|share|provide|submit|forward|upload|give|enter|reply\s+with|whatsapp|bhejo|bhejein|batao|batayein|dijiye)\b" + _IN_SENT + r"{0,60}"
    r"\b(?:aadhaar|aadhar|pan\s*(?:card|number)?|bank\s*(?:details|account|a/c|passbook)|ifsc|account\s+number|id\s+proof|kyc\s+details|card\s+details)\b|"
    r"\b(?:aadhaar|aadhar|pan\s*card|bank\s*(?:details|account)|account\s+number|card\s+details)\b" + _IN_SENT + r"{0,30}\b(?:bhejo|bhejein|share\s+karo|send\s+karo|batao|batayein|dijiye)\b",
    re.IGNORECASE,
)

# 1k. Loan-app extortion
_LOAN_EXTORTION_SHAME_RE = re.compile(
    r"\b(?:send|share|leak|post|forward|circulate|viral|bhej\s+denge|bhejenge)\s+"
    r"(?:your\s+|ur\s+|tumhari\s+|aapki\s+|teri\s+)?(?:morphed\s+|private\s+|edited\s+|nude\s+)?"
    r"(?:photos?|pictures?|pics?|images?|videos?|contact\s+list|contacts?)"
    r"(?:\s+and\s+(?:contact\s+list|contacts?|photos?|videos?|details))?\s+"
    r"(?:to|with|on)\s+(?:all\s+(?:your\s+|ur\s+)?)?(?:relatives?|family|friends|colleagues?|office|contacts?|everyone|social\s+media|rishtedaro)\b|"
    r"\b(?:call|message|harass|inform|shame|defame)\s+(?:all\s+(?:your\s+|ur\s+)?)?"
    r"(?:relatives?|family\s+members?|colleagues?|office\s+contacts?|contact\s+list|rishtedaro)\b|"
    r"\bmorphed\s+(?:photos?|pictures?|images?)\b|"
    r"\b(?:tumhari|aapki|teri)\s+(?:photos?|pics?|contacts?)\b" + _IN_SENT + r"{0,40}\b(?:relatives?|rishtedaro|family|contacts?|colleagues?)\s+ko\s+bhej\b",
    re.IGNORECASE,
)
_LOAN_OVERDUE_RE = re.compile(
    r"\b(?:instant\s+loan|loan\s+(?:app|amount|of\s+(?:₹|rs\.?|inr))|overdue\s+loan|"
    r"loan\b" + _IN_SENT + r"{0,35}\b(?:overdue|due|unpaid|default))\b",
    re.IGNORECASE,
)
_LOAN_REPAY_AMOUNT_RE = re.compile(
    r"\b(?:repay|pay\s+back|return|settle|chukao|bhugtan)\s+(?:₹|rs\.?|inr)\s?([\d,]+)",
    re.IGNORECASE,
)
_LOAN_ORIG_AMOUNT_RE = re.compile(
    r"\bloan\s+(?:of\s+)?(?:₹|rs\.?|inr)\s?([\d,]+)",
    re.IGNORECASE,
)

# 1l. Gift-card / boss-impersonation request
_GIFT_CARD_RE = re.compile(
    r"\b(?:buy|purchase|get|send|pick\s+up|arrange|kharid(?:o|na|ein)?)\b" + _IN_SENT + r"{0,40}"
    r"\b(?:gift\s*cards?|vouchers?|itunes\s+cards?|amazon\s+(?:gift\s*)?cards?|google\s+play\s+cards?|apple\s+(?:gift\s*)?cards?)\b|"
    r"\b\d+\s+(?:amazon\s+|apple\s+|google\s+play\s+|itunes\s+)?gift\s*cards?\b",
    re.IGNORECASE,
)
_GIFT_BOSS_CONTEXT_RE = re.compile(
    r"[\w.+-]+@(?:gmail|yahoo|outlook|hotmail|rediffmail|protonmail|icloud)\.com|"
    r"\b(?:director|ceo|cfo|md|managing\s+director|boss|chairman|founder|president|principal|hod|dean)\b|"
    r"\bare\s+you\s+at\s+your\s+desk\b|\bin\s+a\s+meeting\s+and\s+(?:can'?t|cant|cannot)\s+talk\b|"
    r"\breimburse\s+you\b|\bquick\s+favou?r\b",
    re.IGNORECASE,
)
_GIFT_URGENCY_OR_SECRECY_RE = re.compile(
    r"\b(?:right\s+now|urgent(?:ly)?|today|asap|immediately|keep\s+(?:this|it)\s+(?:strictly\s+)?(?:confidential|secret)|"
    r"do\s+not\s+tell\s+anyone|don'?t\s+tell\s+anyone|dont\s+tell\s+anyone|kisi\s+ko\s+(?:mat|na)\s+bat|turant|abhi)\b",
    re.IGNORECASE,
)

# Invoice / attachment phishing (BEC / overdue invoice malware lure)
_INVOICE_OVERDUE_RE = re.compile(
    r"\b(?:overdue\s+invoice|invoice\s+(?:#?\d+\s+)?(?:is\s+)?overdue|unpaid\s+invoice|pending\s+invoice)\b",
    re.IGNORECASE,
)
_INVOICE_ATTACHMENT_RE = re.compile(
    r"\b(?:open|download|view|check|enable\s+macros?\s+in)\s+(?:the\s+)?(?:attached\s+(?:file|document|invoice|pdf|zip|sheet)|attachment)\b",
    re.IGNORECASE,
)
_INVOICE_PRESSURE_RE = re.compile(
    r"\b(?:immediate\s+payment\s+required|settle\s+(?:the\s+)?(?:amount|balance|invoice)\s+(?:today|immediately)|"
    r"avoid\s+legal\s+action|legal\s+action\s+will\s+be\s+taken|legal\s+proceedings)\b",
    re.IGNORECASE,
)


# Canonical official domains for prominent employers
COMPANY_OFFICIAL_DOMAINS = {
    "tcs": {"tcs.com"},
    "tata consultancy": {"tcs.com"},
    "tata consultancy services": {"tcs.com"},
    "infosys": {"infosys.com"},
    "wipro": {"wipro.com"},
    "zoho": {"zoho.com"},
    "cognizant": {"cognizant.com"},
    "accenture": {"accenture.com"},
    "microsoft": {"microsoft.com"},
}

# Free webmails, public hosting, shorteners and cloud storage domains never represent official company domains
USER_CONTENT_OR_SHORTENER_DOMAINS = {
    "github.io", "gitlab.io", "vercel.app", "netlify.app", "firebaseapp.com",
    "web.app", "pages.dev", "herokuapp.com", "render.com",
    "bit.ly", "tinyurl.com", "cutt.ly", "t.co", "goo.gl", "ow.ly", "is.gd",
    "buff.ly", "shorturl.at",
    "drive.google.com", "docs.google.com", "forms.gle", "forms.office.com", "notion.site",
    "gmail.com", "yahoo.com", "outlook.com", "hotmail.com", "rediffmail.com",
    "proton.me", "protonmail.com", "icloud.com", "mail.com",
}

# Video conferencing, meeting, and professional networking platforms are valid interview links, not company lookalikes
EXCLUDED_LINK_DOMAINS = {
    "meet.google.com", "teams.microsoft.com", "zoom.us", "webex.com",
    "linkedin.com", "maps.google.com"
}

SUPPRESSED_BY_LEGITIMATE_GUARD = {
    "Rapid next-day interview pressure",
    "Anonymous recruiter or vague job portal",
    "Multiple clustered job roles in informal notice",
}


def extract_named_companies(text: str) -> list[str]:
    """Find corporate entities and named employers in text (excluding URL hosts/emails)."""
    if not text:
        return []
    text_no_urls = re.sub(r"https?://\S+|www\.\S+|\b[A-Za-z0-9._%+-]+@\S+", " ", text)
    detected = []

    known_patterns = [
        (r"\b(?:tcs|tata\s+consultancy(?:\s+services)?)\b", "tcs"),
        (r"\binfosys\b", "infosys"),
        (r"\bwipro\b", "wipro"),
        (r"\bzoho(?:\s+corporation)?\b", "zoho"),
        (r"\bcognizant\b", "cognizant"),
        (r"\baccenture\b", "accenture"),
        (r"\bmicrosoft\b", "microsoft"),
        (r"\bgoogle\b", "google"),
        (r"\bamazon\b", "amazon"),
        (r"\bibm\b", "ibm"),
        (r"\boracle\b", "oracle"),
        (r"\bdeloitte\b", "deloitte"),
        (r"\bcapgemini\b", "capgemini"),
        (r"\bhcl\b", "hcl"),
        (r"\btech\s+mahindra\b", "tech mahindra"),
        (r"\bflipkart\b", "flipkart"),
    ]
    for pattern, canonical in known_patterns:
        if re.search(pattern, text_no_urls, re.IGNORECASE):
            detected.append(canonical)

    general_patterns = [
        r"\b([A-Z][a-zA-Z0-9&.\s]{1,30}?)\s+(?:Limited|Ltd|Corporation|Corp|Technologies|Pvt(?:\s+Ltd)?|Private\s+Limited|Inc)\b",
        r"\b(?:at|with|from|joining)\s+([A-Z][a-zA-Z0-9&.\s]{1,25}(?:Ltd|Limited|Corp|Corporation|Inc|Technologies|Pvt|Private))\b",
        r"\bHR,\s*([A-Z][a-zA-Z0-9&.\s]{1,30})\b",
    ]
    for gp in general_patterns:
        for m in re.finditer(gp, text_no_urls, re.IGNORECASE):
            company_raw = m.group(1).strip()
            cleaned = re.sub(r"\b(?:Limited|Ltd|Corporation|Corp|Technologies|Pvt|Private|Inc|LLC|Solutions)\b", "", company_raw, flags=re.IGNORECASE).strip()
            if cleaned and len(cleaned) >= 3:
                detected.append(cleaned.lower())

    unique = []
    for d in detected:
        if d not in unique:
            unique.append(d)
    return unique


def extract_contacts(text: str) -> list[dict]:
    """
    Extract email addresses and URLs from text.
    Returns list of dicts:
      {'type': 'email'|'link', 'raw': str, 'reg_domain': str, 'domain_label': str, 'full_host': str}
    """
    if not text:
        return []
    contacts = []
    seen = set()

    # 1. Email addresses
    for m in re.finditer(r"\b[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,})\b", text):
        raw = m.group(0)
        host = m.group(1).lower()
        ext = tldextract.extract(host)
        reg_domain = f"{ext.domain}.{ext.suffix}".lower()
        domain_label = ext.domain.lower()
        if reg_domain and (raw, reg_domain) not in seen:
            seen.add((raw, reg_domain))
            contacts.append({
                "type": "email",
                "raw": raw,
                "reg_domain": reg_domain,
                "domain_label": domain_label,
                "full_host": host,
            })

    # 2. URLs / Web links (including bare domains like careers.zoho.com)
    url_pattern = r"\b(?:https?://|www\.)[A-Za-z0-9.-]+\.[A-Za-z]{2,}(?:/[^\s]*)?|\b[a-zA-Z0-9.-]+\.(?:com|org|net|in|co|xyz|io|tech|ai|biz|info)(?:/[^\s]*)?"
    for m in re.finditer(url_pattern, text, re.IGNORECASE):
        raw = m.group(0)
        if "@" in raw:
            continue
        clean_url = raw.rstrip(".,;:!?)'\"")
        host = clean_url.split("://")[-1].split("/")[0].split(":")[0].lower()
        if host.startswith("www."):
            host = host[4:]
        ext = tldextract.extract(host)
        reg_domain = f"{ext.domain}.{ext.suffix}".lower()
        domain_label = ext.domain.lower()
        if reg_domain and (clean_url, reg_domain) not in seen:
            seen.add((clean_url, reg_domain))
            contacts.append({
                "type": "link",
                "raw": clean_url,
                "reg_domain": reg_domain,
                "domain_label": domain_label,
                "full_host": host,
            })

    return contacts


def does_domain_correspond_to_company(reg_domain: str, domain_label: str, company: str) -> bool:
    """
    Check if a domain corresponds to a named company.
    Judged by:
    1. Official domain mapping in COMPANY_OFFICIAL_DOMAINS
    2. Exact token match between company name and domain label
    Lookalikes (e.g. tcs-hiring.in, infosys-careers.in, zoho-jobs.xyz) MUST NOT qualify.
    User content / shortener / free webmail domains MUST NOT qualify.
    """
    if not reg_domain or not company:
        return False

    if reg_domain in USER_CONTENT_OR_SHORTENER_DOMAINS:
        return False

    company_lower = company.lower()

    for comp_key, official_domains in COMPANY_OFFICIAL_DOMAINS.items():
        if comp_key == company_lower or comp_key in company_lower or company_lower in comp_key:
            if reg_domain in official_domains:
                return True

    comp_tokens = [t for t in re.split(r"[\s&.-]+", company_lower) if t and t not in (
        "ltd", "limited", "corp", "corporation", "inc", "pvt", "private", "technologies", "tech", "solutions"
    )]

    for token in comp_tokens:
        if len(token) >= 3 and domain_label == token:
            return True

    return False


def is_legitimate_recruitment_context(text: str) -> bool:
    """
    Tightened legitimate-context guard:
    Returns True only when the email domain or link domain's registrable domain
    actually corresponds to the named company (e.g. 'Infosys' with infosys.com, 'Zoho' with zoho.com).
    A company name or suffix alone never counts.
    Lookalikes (tcs-hiring.in, infosys-careers.in, zoho-jobs.xyz) do not qualify.
    """
    if not text:
        return False

    named_companies = extract_named_companies(text)
    if not named_companies:
        return False

    contacts = extract_contacts(text)
    if not contacts:
        return False

    for contact in contacts:
        reg_domain = contact["reg_domain"]
        domain_label = contact["domain_label"]
        for company in named_companies:
            if does_domain_correspond_to_company(reg_domain, domain_label, company):
                return True

    return False


def merge_rule_spans(raw_spans: list[dict]) -> list[dict]:
    """Merge overlapping or touching spans for a single rule."""
    if not raw_spans:
        return []
    sorted_spans = sorted(raw_spans, key=lambda s: (s["start"], s["end"]))
    merged = [{"start": sorted_spans[0]["start"], "end": sorted_spans[0]["end"]}]
    for s in sorted_spans[1:]:
        prev = merged[-1]
        if s["start"] <= prev["end"]:
            prev["end"] = max(prev["end"], s["end"])
        else:
            merged.append({"start": s["start"], "end": s["end"]})
    return merged


def _build_match(
    text: str,
    rule_name: str,
    rule_category: str,
    rule_severity: int,
    raw_spans: list[dict],
    is_critical: bool = False,
) -> dict:
    """Build a standardized rule match dict with exact character spans satisfying text[start:end] == matched_text."""
    rule_id = re.sub(r"[^a-z0-9]+", "_", rule_name.lower()).strip("_")
    merged_spans = merge_rule_spans(raw_spans)
    primary_text = text[merged_spans[0]["start"]:merged_spans[0]["end"]]
    exact_spans = [
        sp for sp in merged_spans
        if text[sp["start"]:sp["end"]] == primary_text
    ]
    if is_critical:
        severity_label = "CRITICAL"
    elif rule_severity >= 20:
        severity_label = "HIGH"
    else:
        severity_label = "CAUTIONARY"

    return {
        "id": rule_id,
        "rule": rule_name,
        "name": rule_name,
        "label": rule_name,
        "category": rule_category,
        "severity": rule_severity,
        "severity_label": severity_label,
        "evidence": primary_text,
        "matched_text": primary_text,
        "spans": exact_spans,
        "text": f"{rule_name}: matched '{primary_text}'",
    }


def _evaluate_compositional_rules(text: str, is_transactional_safe: bool) -> list[dict]:
    """Evaluate multi-signal non-job scam rules (items 1c-1i, 1k-1l, invoice phishing, Round 2 items 2-4)."""
    if is_transactional_safe:
        return []

    comp_matches = []
    has_link = bool(URL_OR_LINK_PATTERN.search(text))

    # 1c. Account-block phishing: block threat + KYC/verify + link -> CRITICAL; 2 of 3 -> HIGH
    m_block = _ACCT_BLOCK_RE.search(text)
    m_kyc = _ACCT_KYC_RE.search(text)
    m_urg = _ACCT_URGENCY_RE.search(text)
    if m_block and m_kyc and has_link:
        comp_matches.append(_build_match(
            text, "Account-block phishing", "phishing", 35,
            [{"start": m_block.start(), "end": m_block.end()}],
            is_critical=True,
        ))
    elif (m_block and m_kyc) or (m_block and (has_link or m_urg)) or (m_kyc and has_link):
        anchor = m_block or m_kyc
        comp_matches.append(_build_match(
            text, "Account-block phishing", "phishing", 30,
            [{"start": anchor.start(), "end": anchor.end()}],
            is_critical=False,
        ))

    # 1d. Authority impersonation (Digital Arrest): authority + arrest/seized/video-call + payment/secrecy -> CRITICAL
    m_auth = _AUTH_ENTITY_RE.search(text)
    m_auth_threat = _AUTH_THREAT_RE.search(text)
    m_auth_demand = _AUTH_PAY_OR_SECRECY_RE.search(text)
    if m_auth and m_auth_threat and m_auth_demand:
        comp_matches.append(_build_match(
            text, "Authority impersonation", "authority_impersonation", 35,
            [{"start": m_auth.start(), "end": m_auth.end()}],
            is_critical=True,
        ))
    elif m_auth and m_auth_threat:
        comp_matches.append(_build_match(
            text, "Authority impersonation", "authority_impersonation", 25,
            [{"start": m_auth.start(), "end": m_auth.end()}],
            is_critical=False,
        ))

    # 1e / Round 2 Item 3. Utility disconnection threat: disconnection + deadline + contact/phone -> HIGH (NOT critical)
    m_util = _UTILITY_DISCONNECT_RE.search(text)
    m_util_time = _UTILITY_TIME_OR_BILL_RE.search(text)
    m_util_contact = _UTILITY_CONTACT_RE.search(text)
    if m_util and m_util_contact and (m_util_time or re.search(r"\b(?:tonight|today|immediately|urgent|turant)\b", text, re.IGNORECASE)):
        comp_matches.append(_build_match(
            text, "Utility disconnection threat", "utility", 35,
            [{"start": m_util.start(), "end": m_util.end()}],
            is_critical=False,
        ))

    # 1f. Delivery / parcel fee scam: parcel issue + fee demand + link/deadline -> HIGH
    m_parcel = _PARCEL_ISSUE_RE.search(text)
    m_parcel_fee = _PARCEL_FEE_RE.search(text)
    m_parcel_dead = _PARCEL_DEADLINE_RE.search(text)
    if m_parcel and m_parcel_fee and not _is_fee_negated(text, m_parcel_fee.start(), m_parcel_fee.end()):
        if has_link or m_parcel_dead:
            comp_matches.append(_build_match(
                text, "Delivery or parcel fee scam", "delivery", 30,
                [{"start": m_parcel_fee.start(), "end": m_parcel_fee.end()}],
                is_critical=False,
            ))

    # 1g / Round 2 Item 4. Investment scam: guaranteed/inflated/multiplier/recurring returns + deposit -> CRITICAL, else HIGH
    m_inv_ret = _INV_RETURNS_RE.search(text)
    m_inv_vip = _INV_VIP_GROUP_RE.search(text)
    m_inv_dep = _INV_DEPOSIT_RE.search(text)
    m_inv_wd = _INV_WITHDRAWAL_RE.search(text)
    m_inv_scarce = _INV_SCARCITY_RE.search(text)
    if m_inv_ret and m_inv_dep:
        comp_matches.append(_build_match(
            text, "Investment scam", "investment", 35,
            [{"start": m_inv_ret.start(), "end": m_inv_ret.end()}],
            is_critical=True,
        ))
    elif m_inv_ret or (m_inv_vip and (m_inv_dep or m_inv_wd or m_inv_scarce)) or (m_inv_dep and m_inv_wd):
        anchor = m_inv_ret or m_inv_vip or m_inv_dep
        comp_matches.append(_build_match(
            text, "Investment scam", "investment", 30,
            [{"start": anchor.start(), "end": anchor.end()}],
            is_critical=False,
        ))

    # 1h. Task / part-time job scam: 5 cues -> HIGH (2+), CRITICAL (3+)
    m_t_like = _TASK_LIKE_RATE_RE.search(text)
    m_t_earn = _TASK_DAILY_EARN_RE.search(text)
    m_t_noexp = _TASK_NO_EXP_RE.search(text)
    m_t_first = _TASK_FIRST_PAID_RE.search(text)
    m_t_chat = _TASK_CHAT_RE.search(text)
    task_cues = [m for m in (m_t_like, m_t_earn, m_t_noexp, m_t_first, m_t_chat) if m is not None]
    if len(task_cues) >= 3 and (m_t_like or m_t_first or m_t_earn):
        anchor = m_t_like or m_t_first or m_t_earn
        comp_matches.append(_build_match(
            text, "Task / part-time job scam", "task_scam", 35,
            [{"start": anchor.start(), "end": anchor.end()}],
            is_critical=True,
        ))
    elif len(task_cues) >= 2 and (m_t_like or m_t_first):
        anchor = m_t_like or m_t_first
        comp_matches.append(_build_match(
            text, "Task / part-time job scam", "task_scam", 25,
            [{"start": anchor.start(), "end": anchor.end()}],
            is_critical=False,
        ))

    # 1i / Round 2 Item 2. Lottery / prize / scholarship / grant fee scam -> CRITICAL
    m_lot_won = _LOTTERY_WON_RE.search(text)
    if m_lot_won:
        has_valid_fee = any(
            not _is_fee_negated(text, m.start(), m.end())
            for m in _LOTTERY_FEE_DEMAND_RE.finditer(text)
        )
        has_valid_id = any(
            not _is_credential_warning_sentence(text, m.start(), m.end())
            for m in _LOTTERY_ID_DEMAND_RE.finditer(text)
        )
        if has_valid_fee or has_valid_id:
            comp_matches.append(_build_match(
                text, "Lottery, prize, or scholarship scam", "lottery", 35,
                [{"start": m_lot_won.start(), "end": m_lot_won.end()}],
                is_critical=True,
            ))

    # 1k. Loan-app extortion: shaming threat to send photos/contacts OR overdue loan with inflated repayment -> CRITICAL
    m_loan_shame = _LOAN_EXTORTION_SHAME_RE.search(text)
    m_loan_overdue = _LOAN_OVERDUE_RE.search(text)
    inflated_repay = False
    if m_loan_overdue:
        m_orig = _LOAN_ORIG_AMOUNT_RE.search(text)
        m_repay = _LOAN_REPAY_AMOUNT_RE.search(text)
        if m_orig and m_repay:
            try:
                orig_val = int(m_orig.group(1).replace(",", ""))
                repay_val = int(m_repay.group(1).replace(",", ""))
                if repay_val > orig_val:
                    inflated_repay = True
            except ValueError:
                pass
    if m_loan_shame:
        comp_matches.append(_build_match(
            text, "Loan-app extortion", "extortion", 35,
            [{"start": m_loan_shame.start(), "end": m_loan_shame.end()}],
            is_critical=True,
        ))
    elif m_loan_overdue and inflated_repay:
        comp_matches.append(_build_match(
            text, "Loan-app extortion", "extortion", 35,
            [{"start": m_loan_overdue.start(), "end": m_loan_overdue.end()}],
            is_critical=True,
        ))

    # 1l. Gift-card / boss-impersonation request: gift cards + confidentiality/urgency + boss/free-mail -> CRITICAL
    m_gift = _GIFT_CARD_RE.search(text)
    m_gift_ctx = _GIFT_BOSS_CONTEXT_RE.search(text)
    m_gift_urg = _GIFT_URGENCY_OR_SECRECY_RE.search(text)
    if m_gift and (m_gift_urg or m_gift_ctx):
        is_crit_gift = bool(m_gift_urg and m_gift_ctx) or bool(re.search(r"\b(?:keep\s+(?:this|it)\s+(?:strictly\s+)?(?:confidential|secret)|do\s+not\s+tell|don'?t\s+tell|dont\s+tell)\b", text, re.IGNORECASE))
        comp_matches.append(_build_match(
            text, "Gift-card / boss-impersonation request", "gift_card", 35 if is_crit_gift else 25,
            [{"start": m_gift.start(), "end": m_gift.end()}],
            is_critical=is_crit_gift,
        ))

    # Overdue invoice + attachment lure + immediate payment / legal threat -> CRITICAL phishing
    m_inv_over = _INVOICE_OVERDUE_RE.search(text)
    m_inv_att = _INVOICE_ATTACHMENT_RE.search(text)
    m_inv_pres = _INVOICE_PRESSURE_RE.search(text)
    if m_inv_over and m_inv_att and m_inv_pres:
        comp_matches.append(_build_match(
            text, "Invoice / attachment phishing", "phishing", 35,
            [{"start": m_inv_att.start(), "end": m_inv_att.end()}],
            is_critical=True,
        ))

    return comp_matches


def get_rule_analysis(text: str) -> dict:
    """Return matched rule evidence, categories, highlight-only link spans, and a bounded heuristic score."""
    text = text or ""
    matches = []
    categories = set()

    is_legit_context = is_legitimate_recruitment_context(text)
    is_transactional_safe = is_genuine_transactional_context(text)
    job_ctx = has_job_context(text)

    for rule in RULES:
        rule_name = rule["name"]
        rule_category = rule["category"]
        rule_severity = rule["severity"]
        is_critical = bool(rule.get("critical", False))

        # Legitimate-context guard: may ONLY suppress the 3 allowed rules
        if is_legit_context and rule_name in SUPPRESSED_BY_LEGITIMATE_GUARD:
            continue

        # Job-context guard for job-specific rules (including split of Upfront fee for a job)
        if rule.get("requires_job_context") and not job_ctx:
            continue

        # Transactional false-positive guard: suppresses incidental hits on verified benign messages
        if is_transactional_safe and rule_name in {
            "Urgency or threat",
            "Credential or KYC request",
            "Impersonation indicators",
            "Unexpected payment request",
            "Suspicious communication channel",
            "Sensitive ID / bank details requested",
        }:
            continue

        rule_id = re.sub(r"[^a-z0-9]+", "_", rule_name.lower()).strip("_")

        # Behavioral rule with no specific phrase
        if rule_name == "Multiple clustered job roles in informal notice":
            matched_match = None
            for pattern in rule["patterns"]:
                m = re.search(pattern, text, re.IGNORECASE)
                if m:
                    matched_match = m
                    break
            if matched_match:
                evidence = matched_match.group(0)
                matches.append({
                    "id": rule_id,
                    "rule": rule_name,
                    "name": rule_name,
                    "label": rule_name,
                    "category": rule_category,
                    "severity": rule_severity,
                    "severity_label": "HIGH" if rule_severity >= 20 else "CAUTIONARY",
                    "evidence": evidence,
                    "matched_text": "",
                    "spans": [],
                    "text": f"{rule_name}: matched '{evidence}'",
                })
                categories.add(rule_category)
            continue

        # Standard phrase matching rules: collect all valid occurrences
        raw_spans = []
        for pattern in rule["patterns"]:
            for m in re.finditer(pattern, text, re.IGNORECASE):
                if rule.get("credential_guard") and _is_credential_warning_sentence(text, m.start(), m.end()):
                    continue
                if rule.get("fee_guard") and _is_fee_negated(text, m.start(), m.end()):
                    continue
                if rule_name == "PIN, OTP, or password harvesting":
                    prefix_window = text[max(0, m.start() - 15) : m.end()]
                    if re.search(r"\b9[\s-]?digit\b", prefix_window, re.IGNORECASE):
                        continue
                raw_spans.append({"start": m.start(), "end": m.end()})

        if raw_spans:
            effective_category = rule_category
            if rule_name == "PIN, OTP, or password harvesting":
                first_span = merge_rule_spans(raw_spans)[0]
                if "upi" in text[first_span["start"]:first_span["end"]].lower():
                    effective_category = "upi_payment"
            match_obj = _build_match(
                text, rule_name, effective_category, rule_severity, raw_spans, is_critical=is_critical
            )
            matches.append(match_obj)
            categories.add(effective_category)

    # Evaluate multi-signal compositional rules
    for comp_match in _evaluate_compositional_rules(text, is_transactional_safe):
        matches.append(comp_match)
        categories.add(comp_match["category"])

    # Contact-Domain Mismatch Indicator
    named_companies = extract_named_companies(text)
    if named_companies and not is_transactional_safe:
        contacts = extract_contacts(text)
        institutional_placement = is_institutional_placement_email(text, contacts) and not matches
        flagged_mismatch_domains = set()

        for contact in contacts:
            reg_domain = contact["reg_domain"]
            full_host = contact["full_host"]

            if contact["type"] == "link" and any(platform in full_host or platform in reg_domain for platform in EXCLUDED_LINK_DOMAINS):
                continue

            if reg_domain in flagged_mismatch_domains:
                continue

            if institutional_placement and full_host.endswith(INSTITUTIONAL_DOMAIN_SUFFIXES):
                continue

            corresponds = any(
                does_domain_correspond_to_company(reg_domain, contact["domain_label"], comp)
                for comp in named_companies
            )

            if not corresponds and not matches:
                is_email_host = contact["type"] == "email" or any(
                    c["type"] == "email" and c["full_host"] == full_host for c in contacts
                )
                if is_email_host and _is_clean_corporate_abbreviation_domain(text, reg_domain, contact["domain_label"], named_companies):
                    continue

            if not corresponds:
                flagged_mismatch_domains.add(reg_domain)
                rule_name = f"Contact domain does not match the named company: {reg_domain}"
                rule_id = f"contact_domain_mismatch_{re.sub(r'[^a-z0-9]+', '_', reg_domain.lower()).strip('_')}"
                raw_contact = contact["raw"]
                contact_spans = []
                for m in re.finditer(re.escape(raw_contact), text, re.IGNORECASE):
                    contact_spans.append({"start": m.start(), "end": m.end()})
                merged_contact_spans = merge_rule_spans(contact_spans)
                matched_str = text[merged_contact_spans[0]["start"]:merged_contact_spans[0]["end"]] if merged_contact_spans else raw_contact
                exact_contact_spans = [
                    sp for sp in merged_contact_spans
                    if text[sp["start"]:sp["end"]] == matched_str
                ]
                mismatch_cat = "job" if job_ctx else "impersonation"
                matches.append({
                    "id": rule_id,
                    "rule": rule_name,
                    "name": rule_name,
                    "label": rule_name,
                    "category": mismatch_cat,
                    "severity": 25,
                    "severity_label": "HIGH",
                    "evidence": raw_contact,
                    "matched_text": matched_str,
                    "spans": exact_contact_spans,
                    "text": f"{rule_name}: matched '{raw_contact}'",
                })
                categories.add(mismatch_cat)

    score = min(100, sum(item["severity"] for item in matches))

    # Any CRITICAL rule (non-job scams, PIN/OTP harvesting, etc.) guarantees High risk evidence floor (>= 75)
    if any(item.get("severity_label") == "CRITICAL" for item in matches):
        score = max(score, 75)

    # Asking a job seeker to pay upfront is the strongest job-scam signal.
    if any(item["rule"] == "Upfront fee for a job" for item in matches):
        score = max(score, 71)

    # Several different signals, including a money signal, together mean High.
    rules_hit = {item["rule"] for item in matches}
    money_rules = {"Upfront fee for a job", "Unrealistic earnings", "Unexpected payment request"}
    if len(rules_hit) >= 3 and rules_hit & money_rules:
        score = max(score, 71)

    # Multiple recruitment fraud signals together indicate significant threat
    recruitment_fraud_rules = {
        "Unverified CV or resume solicitation on chat apps",
        "Withheld interview address or venue",
        "Anonymous recruiter or vague job portal",
        "Rapid next-day interview pressure",
        "Multiple clustered job roles in informal notice",
    }
    recruitment_matches = [
        item for item in matches
        if item["rule"] in recruitment_fraud_rules or (
            item["rule"].startswith("Contact domain does not match") and item.get("category") == "job"
        )
    ]
    recruitment_hits = {item["rule"] for item in recruitment_matches}

    high_sev_recruitment_hits = {
        item["rule"] for item in recruitment_matches
        if item["severity"] >= 20
    }

    if len(high_sev_recruitment_hits) >= 4:
        score = max(score, 75)
    elif len(recruitment_hits) >= 3:
        score = max(score, 65)
    elif len(recruitment_hits) >= 2:
        score = max(score, 45)

    # Highlight-only link spans (separate from matches/flags; empty when no rule fired; zero score impact)
    highlight_spans = extract_link_highlight_spans(text, matches)

    return {
        "rule_score": score,
        "categories": sorted(categories),
        "matches": matches,
        "highlight_spans": highlight_spans,
        "rule_flags": [
            f"{item['rule']}: matched '{item['evidence']}'"
            for item in matches
        ],
    }
