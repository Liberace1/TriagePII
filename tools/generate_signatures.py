"""Generate data/signatures.json: curated core + hand-written PII/generic + gitleaks provider rules.

Provenance for the signature set (kept reproducible on purpose). To rebuild:

    curl -sL -o gitleaks.toml https://raw.githubusercontent.com/gitleaks/gitleaks/master/config/gitleaks.toml
    python tools/generate_signatures.py data/signatures.json gitleaks.toml

The provider rules are adapted from gitleaks (MIT). The core, PII, and generic
provider-agnostic detectors below, plus all categories/scores, are original.
Only patterns that compile cleanly in Python's re are kept.
"""
import json, re, sys, tomllib, warnings
from pathlib import Path

OUT = Path(sys.argv[1])
GITLEAKS = Path(sys.argv[2])

# --- my original curated core (kept first so tests that check ids still pass) ---
CORE = [
    {"id":"aws_access_key","name":"AWS Access Key ID","category":"secret_live","regex":r"\bAKIA[0-9A-Z]{16}\b","severity":"high","score":45,"reason":"Live-format AWS access key ID exposed in plaintext.","mask":"keyid"},
    {"id":"github_token","name":"GitHub Personal Access Token","category":"secret_live","regex":r"\bghp_[A-Za-z0-9]{36}\b","severity":"high","score":45,"reason":"Live-format GitHub personal access token exposed in plaintext.","mask":"keyid"},
    {"id":"stripe_key","name":"Stripe Live Secret Key","category":"secret_live","regex":r"\bsk_live_[0-9A-Za-z]{16,}\b","severity":"high","score":45,"reason":"Live-format Stripe secret key exposed in plaintext.","mask":"keyid"},
    {"id":"private_key","name":"Private Key Header","category":"secret_live","regex":r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----","severity":"high","score":45,"reason":"Private key material embedded in the file.","mask":"redact"},
    {"id":"ssn","name":"US Social Security Number","category":"pii_gov_id","regex":r"\b(?!000|666|9\d\d)[0-8]\d\d-(?!00)\d\d-(?!0000)\d{4}\b","validator":"ssn","severity":"high","score":40,"reason":"Government ID (US SSN) exposed in plaintext.","mask":"last4"},
    {"id":"credit_card","name":"Credit Card Number","category":"pii_financial","regex":r"\b\d(?:[ -]?\d){12,18}\b","validator":"luhn","severity":"high","score":40,"reason":"Financial PII (Luhn-valid card number) exposed in plaintext.","mask":"last4"},
    {"id":"jwt","name":"JSON Web Token","category":"secret_token","regex":r"\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\b","severity":"medium","score":20,"reason":"JSON Web Token exposed; may carry a live session or claims.","mask":"prefix"},
    {"id":"email","name":"Email Address","category":"pii_contact","regex":r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b","severity":"low","score":8,"reason":"Contact PII (email address) present.","mask":"email"},
    {"id":"phone","name":"US Phone Number","category":"pii_contact","regex":r"\b(?:\+?1[ .-]?)?\(?\d{3}\)?[ .-]?\d{3}[ .-]?\d{4}\b","severity":"low","score":8,"reason":"Contact PII (phone number) present.","mask":"last4"},
]

# --- hand-written PII layer (gitleaks barely covers PII) ---
# tuples: id, name, category, regex, severity, score, mask, reason, validator(optional)
PII = [
    # payment cards by network (Luhn-validated)
    ("card_visa","Visa Card",         "pii_financial", r"\b4[0-9]{12}(?:[0-9]{3})?\b","high",40,"last4","Visa card number exposed.","luhn"),
    ("card_mastercard","Mastercard",  "pii_financial", r"\b(?:5[1-5][0-9]{14}|2(?:22[1-9]|2[3-9][0-9]|[3-6][0-9]{2}|7[01][0-9]|720)[0-9]{12})\b","high",40,"last4","Mastercard number exposed.","luhn"),
    ("card_amex","American Express",  "pii_financial", r"\b3[47][0-9]{13}\b","high",40,"last4","American Express card number exposed.","luhn"),
    ("card_discover","Discover Card", "pii_financial", r"\b6(?:011|5[0-9]{2})[0-9]{12}\b","high",40,"last4","Discover card number exposed.","luhn"),
    ("card_diners","Diners Club",     "pii_financial", r"\b3(?:0[0-5]|[68][0-9])[0-9]{11}\b","high",40,"last4","Diners Club card number exposed.","luhn"),
    ("card_jcb","JCB Card",           "pii_financial", r"\b(?:2131|1800|35\d{3})\d{11}\b","high",40,"last4","JCB card number exposed.","luhn"),
    # bank / financial identifiers
    ("iban","IBAN",                   "pii_financial", r"\b[A-Z]{2}[0-9]{2}[A-Z0-9]{11,30}\b","medium",35,"redact","International Bank Account Number (IBAN) exposed."),
    ("aba_routing","US ABA Routing",  "pii_financial", r"\b(?:0[0-9]|1[0-2]|2[1-9]|3[0-2]|6[1-9]|7[0-2]|80)[0-9]{7}\b","medium",25,"last4","US bank routing number (ABA) present."),
    ("swift_bic","SWIFT/BIC",         "pii_financial", r"\b[A-Z]{4}[A-Z]{2}[A-Z0-9]{2}(?:[A-Z0-9]{3})?\b","low",15,"redact","SWIFT/BIC bank code present."),
    ("btc_address","Bitcoin Address", "pii_financial", r"\b(?:bc1[ac-hj-np-z02-9]{11,71}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})\b","medium",20,"redact","Bitcoin wallet address present."),
    ("eth_address","Ethereum Address","pii_financial", r"\b0x[a-fA-F0-9]{40}\b","medium",20,"redact","Ethereum wallet address present."),
    # government / national IDs
    ("us_itin","US ITIN",             "pii_gov_id",   r"\b9\d{2}-(?:7\d|8[0-8])-\d{4}\b","high",40,"last4","US Individual Taxpayer Identification Number (ITIN) exposed."),
    ("us_ein","US EIN",               "pii_gov_id",   r"\b\d{2}-\d{7}\b","medium",25,"last4","US Employer Identification Number (EIN) present."),
    ("us_medicare_mbi","US Medicare MBI","pii_gov_id",r"\b[1-9][A-Za-z][A-Za-z0-9]\d[A-Za-z][A-Za-z0-9]\d[A-Za-z]{2}\d{2}\b","high",35,"redact","US Medicare Beneficiary Identifier exposed."),
    ("uk_nino","UK NINO",             "pii_gov_id",   r"\b[ABCEGHJ-PRSTW-Zabceghj-prstw-z][ABCEGHJ-NPRSTW-Zabceghj-nprstw-z]\d{6}[A-Da-d]\b","high",35,"redact","UK National Insurance Number exposed."),
    ("canada_sin","Canada SIN",       "pii_gov_id",   r"\b\d{3}-\d{3}-\d{3}\b","medium",30,"last4","Canadian Social Insurance Number present."),
    ("india_aadhaar","India Aadhaar", "pii_gov_id",   r"\b[2-9]\d{3}\s?\d{4}\s?\d{4}\b","high",35,"last4","India Aadhaar number present."),
    ("india_pan","India PAN",         "pii_gov_id",   r"\b[A-Z]{5}[0-9]{4}[A-Z]\b","high",35,"redact","India Permanent Account Number (PAN) exposed."),
    # contact / network identifiers
    ("phone_e164","Phone (E.164)",    "pii_contact",  r"\b\+[1-9]\d{7,14}\b","low",8,"last4","Contact PII (international phone number) present."),
    ("ipv4","IPv4 Address",           "pii_network",  r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b","low",3,"redact","IPv4 address present."),
    ("ipv6","IPv6 Address",           "pii_network",  r"\b(?:[0-9A-Fa-f]{1,4}:){7}[0-9A-Fa-f]{1,4}\b","low",3,"redact","IPv6 address present."),
    ("mac_address","MAC Address",     "pii_network",  r"\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b","low",3,"redact","Hardware MAC address present."),
]

# --- generic, provider-agnostic secret/token/key detectors (context-based) ---
# tuples: id, name, category, regex, severity, score, mask, reason
GENERIC = [
    ("generic_api_key","Generic API Key","secret_generic", r'''(?i)\b(?:api[_-]?key|apikey|api[_-]?secret|x-api-key)\b["'\s]{0,3}[:=]["'\s]{0,3}[A-Za-z0-9._\-]{16,}''',"medium",20,"redact","Generic API key assignment."),
    ("generic_secret","Generic Secret","secret_generic", r'''(?i)\b(?:client[_-]?secret|app[_-]?secret|[a-z0-9]*secret)\b["'\s]{0,3}[:=]["'\s]{0,3}[A-Za-z0-9._\-]{12,}''',"medium",18,"redact","Generic secret assignment."),
    ("generic_access_token","Generic Access Token","secret_token", r'''(?i)\b(?:access[_-]?token|auth[_-]?token|refresh[_-]?token|id[_-]?token|session[_-]?token|[a-z0-9]*token)\b["'\s]{0,3}[:=]["'\s]{0,3}[A-Za-z0-9._\-]{16,}''',"medium",18,"redact","Generic token assignment."),
    ("generic_password","Password Assignment","secret_generic", r'''(?i)\b(?:password|passwd|pwd|passphrase)\b["'\s]{0,3}[:=]["'\s]{0,3}[^\s"']{6,}''',"medium",15,"redact","Password/passphrase assignment present."),
    ("generic_credential","Credential Assignment","secret_generic", r'''(?i)\b(?:credential|cred)\b["'\s]{0,3}[:=]["'\s]{0,3}[^\s"']{8,}''',"medium",15,"redact","Generic credential assignment present."),
    ("bearer_token","Bearer Token","secret_token", r'''(?i)\bbearer\s+[A-Za-z0-9._\-]{16,}''',"medium",20,"prefix","HTTP bearer token present."),
    ("authorization_header","Authorization Header","secret_token", r'''(?i)\bauthorization\b["'\s]{0,3}[:=]["'\s]{0,3}(?:bearer|token|basic)\s+[A-Za-z0-9._\-+/=]{8,}''',"medium",22,"redact","Authorization header carrying a credential."),
    ("basic_auth_url","Credentials in URL","secret_live", r'''(?i)\b[a-z][a-z0-9+.\-]{1,20}://[A-Za-z0-9._%\-]{1,64}:[^@\s/]{3,64}@''',"high",30,"redact","Credentials embedded in a URL (user:pass@host)."),
    ("db_connection_uri","DB Connection URI","secret_generic", r'''(?i)\b(?:mongodb(?:\+srv)?|postgres(?:ql)?|mysql|mariadb|redis|amqps?|jdbc:[a-z0-9]+)://[^\s"'<>]{4,}''',"medium",22,"redact","Database connection URI present."),
    ("generic_base64_secret","Base64 Secret Assignment","secret_generic", r'''(?i)\b(?:secret|token|key|password|api[_-]?key|auth)\b["'\s]{0,3}[:=]["'\s]{0,3}[A-Za-z0-9+/]{24,}={0,2}''',"medium",18,"redact","Long base64-like secret in an assignment."),
    ("api_key_in_query","Secret in URL Query","secret_generic", r'''(?i)[?&](?:api[_-]?key|access[_-]?token|auth[_-]?token|token|key|secret|password)=[A-Za-z0-9._\-]{12,}''',"medium",20,"redact","Secret passed in a URL query parameter."),
    ("ssh_key_material","SSH Key Material","secret_live", r'''\bssh-(?:rsa|ed25519|dss)\s+AAAA[0-9A-Za-z+/]{40,}''',"high",30,"redact","SSH public/authorized key material present."),
    ("age_secret_key","age Secret Key","secret_live", r'''\bAGE-SECRET-KEY-1[0-9A-Za-z]{50,}''',"high",40,"redact","age encryption secret key present."),
    ("bcrypt_hash","bcrypt Hash","secret_generic", r'''\$2[aby]\$\d{2}\$[./A-Za-z0-9]{53}''',"medium",20,"redact","bcrypt password hash present."),
    ("pgp_private_block","PGP Private Key Block","secret_live", r'''-----BEGIN PGP PRIVATE KEY BLOCK-----''',"high",45,"redact","PGP private key block present."),
]

def pii_to_dict(t):
    d = {"id":t[0],"name":t[1],"category":t[2],"regex":t[3],"severity":t[4],"score":t[5],"mask":t[6],"reason":t[7]}
    if len(t) > 8:
        d["validator"] = t[8]
    return d

def classify_gitleaks(rid: str):
    r = rid.lower()
    if "private-key" in r or "privatekey" in r:
        return "secret_live", "high", 45, "redact"
    if r == "jwt" or "jwt" in r:
        return "secret_token", "medium", 20, "prefix"
    if "generic" in r:
        return "secret_generic", "medium", 15, "redact"
    return "secret_live", "high", 40, "redact"

def main():
    data = tomllib.loads(GITLEAKS.read_text(encoding="utf-8"))
    entries = list(CORE) + [pii_to_dict(t) for t in PII] + [pii_to_dict(t) for t in GENERIC]
    used = {e["id"] for e in entries}
    added = skipped_dup = skipped_bad = 0

    for rule in data.get("rules", []):
        rid = rule.get("id"); rx = rule.get("regex")
        if not rid or not rx or rid in used:
            skipped_dup += 1
            continue
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("error")  # drop nested-set / deprecated patterns too
                re.compile(rx)
        except (re.error, FutureWarning):
            skipped_bad += 1
            continue
        cat, sev, score, mask = classify_gitleaks(rid)
        desc = (rule.get("description") or rid).strip()
        if len(desc) > 160:
            desc = desc[:157] + "..."
        entries.append({
            "id": rid.replace("-", "_"),
            "name": rid.replace("-", " ").title(),
            "category": cat, "regex": rx, "severity": sev, "score": score,
            "reason": desc, "mask": mask,
        })
        used.add(rid); added += 1

    out = {
        "version": 2,
        "note": "Named PII and secret patterns. Extensible: add an object and it is loaded automatically.",
        "attribution": "Provider secret patterns adapted from gitleaks (MIT License, https://github.com/gitleaks/gitleaks). PII patterns and scoring are original.",
        "signatures": entries,
    }
    OUT.write_text(json.dumps(out, indent=2), encoding="utf-8")
    print(f"core={len(CORE)} pii={len(PII)} generic={len(GENERIC)} gitleaks_added={added} dup_skipped={skipped_dup} bad_skipped={skipped_bad} TOTAL={len(entries)}")

if __name__ == "__main__":
    main()
