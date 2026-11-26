"""Heuristic URL analyzer for ScamShield (standard library only).

Extracts URLs from free text or analyzes a standalone URL and returns a
`url_score` (0 = safe, 100 = dangerous) with human-readable `url_reasons`.
"""

import ipaddress
import re
from urllib.parse import urlparse

# --------------------------------------------------------------------------- extraction
_BARE_TLDS = [
    "com", "net", "org", "in", "co", "io", "xyz", "top", "click", "link", "online", "info",
    "support", "work", "gq", "tk", "ml", "cf", "ga", "site", "club", "live", "shop", "vip",
    "icu", "buzz", "bid", "loan", "rest", "cyou", "cfd", "sbs", "app", "ly", "me",
]

URL_REGEX = re.compile(
    r"(?<![@\w.\-])"
    r"("
    r"(?:https?://|www\.)[^\s<>\"'`]+"
    r"|"
    r"(?:[a-z0-9\-]+\.)+(?:" + "|".join(_BARE_TLDS) + r")\b(?:[/:?#][^\s<>\"'`]*)?"
    r"|"
    r"\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?(?:/[^\s<>\"'`]*)?"
    r")",
    re.IGNORECASE,
)

_TRAILING_PUNCT = ".,;:!?)]}>'\""


def find_urls(text, limit=10):
    """Return [(url, start, end)] for unique URLs found in text.

    `url` is always the exact substring text[start:end].
    """
    found = []
    seen = set()
    for match in URL_REGEX.finditer(text or ""):
        start, end = match.start(1), match.end(1)
        raw = match.group(1)
        stripped = raw.rstrip(_TRAILING_PUNCT)
        end -= len(raw) - len(stripped)
        if len(stripped) < 4:
            continue
        key = stripped.lower()
        if key in seen:
            continue
        seen.add(key)
        found.append((stripped, start, end))
        if len(found) >= limit:
            break
    return found


def extract_urls(text, limit=10):
    """Return the list of URL strings found in text."""
    return [url for url, _, _ in find_urls(text, limit)]


# --------------------------------------------------------------------------- knowledge
SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "cutt.ly", "rb.gy", "shorturl.at",
    "ow.ly", "buff.ly", "tiny.cc", "s.id", "bit.do", "t.ly", "rebrand.ly", "lnkd.in", "shorte.st",
}

HIGH_RISK_TLDS = {
    "tk", "ml", "ga", "cf", "gq", "xyz", "top", "click", "icu", "buzz", "cyou", "cfd", "sbs",
    "zip", "mov", "loan", "bid", "rest",
}
MEDIUM_RISK_TLDS = {"link", "work", "support", "online", "site", "live", "vip", "club", "info", "shop", "store", "website", "fun"}

TWO_LEVEL_SUFFIXES = {
    "co.in", "co.uk", "com.au", "org.in", "gov.in", "ac.in", "net.in", "edu.in", "nic.in",
    "co.jp", "com.br", "co.za", "com.cn", "org.uk", "ac.uk", "gov.uk", "co.nz", "com.sg",
    "in.net",
}

# brand keyword -> (kind, official registered domains). kind: brand | bank | job
BRANDS = {
    "paypal": ("brand", {"paypal.com"}),
    "google": ("brand", {"google.com", "google.co.in", "gmail.com", "youtube.com", "googleapis.com", "gstatic.com"}),
    "microsoft": ("brand", {"microsoft.com", "live.com", "office.com", "outlook.com", "microsoftonline.com", "office365.com"}),
    "apple": ("brand", {"apple.com", "icloud.com"}),
    "amazon": ("brand", {"amazon.com", "amazon.in", "amazon.co.uk", "amazonaws.com", "primevideo.com"}),
    "netflix": ("brand", {"netflix.com"}),
    "facebook": ("brand", {"facebook.com", "fb.com", "messenger.com"}),
    "instagram": ("brand", {"instagram.com"}),
    "whatsapp": ("brand", {"whatsapp.com", "whatsapp.net"}),
    "twitter": ("brand", {"twitter.com", "x.com"}),
    "flipkart": ("brand", {"flipkart.com"}),
    "dhl": ("brand", {"dhl.com", "dhl.de"}),
    "fedex": ("brand", {"fedex.com"}),
    "sbi": ("bank", {"sbi.co.in", "onlinesbi.sbi", "onlinesbi.com", "sbicard.com"}),
    "hdfc": ("bank", {"hdfcbank.com", "hdfc.com", "hdfclife.com"}),
    "hdfcbank": ("bank", {"hdfcbank.com"}),
    "icici": ("bank", {"icicibank.com", "icicilombard.com", "iciciprulife.com"}),
    "icicibank": ("bank", {"icicibank.com"}),
    "axisbank": ("bank", {"axisbank.com"}),
    "kotak": ("bank", {"kotak.com", "kotakbank.com"}),
    "paytm": ("bank", {"paytm.com"}),
    "phonepe": ("bank", {"phonepe.com"}),
    "irs": ("bank", {"irs.gov"}),
    "incometax": ("bank", {"incometax.gov.in", "incometaxindia.gov.in"}),
    "binance": ("bank", {"binance.com"}),
    "coinbase": ("bank", {"coinbase.com"}),
    "metamask": ("bank", {"metamask.io"}),
    "linkedin": ("job", {"linkedin.com"}),
    "naukri": ("job", {"naukri.com"}),
    "indeed": ("job", {"indeed.com"}),
    "internshala": ("job", {"internshala.com"}),
    "foundit": ("job", {"foundit.in"}),
    "unstop": ("job", {"unstop.com"}),
    "tcs": ("job", {"tcs.com"}),
    "infosys": ("job", {"infosys.com"}),
    "wipro": ("job", {"wipro.com"}),
    "cognizant": ("job", {"cognizant.com"}),
    "accenture": ("job", {"accenture.com"}),
    "capgemini": ("job", {"capgemini.com"}),
}

ALL_OFFICIAL_DOMAINS = set()
for _kind, _domains in BRANDS.values():
    ALL_OFFICIAL_DOMAINS.update(_domains)

OFFICIAL_LABELS = {}
for _brand, (_kind, _domains) in BRANDS.items():
    for _d in _domains:
        _label = _d.split(".")[0]
        if len(_label) >= 5:
            OFFICIAL_LABELS[_label] = _kind

JOB_WORDS = {
    "hr", "career", "careers", "job", "jobs", "recruit", "recruitment", "recruiter", "hiring",
    "internship", "intern", "vacancy", "vacancies", "placement", "joining", "offerletter",
    "offer", "interview", "workfromhome", "wfh", "parttime",
}
BANK_WORDS = ["kyc", "otp", "banking", "netbanking", "refund", "wallet", "upi", "loan", "lottery", "reward", "cashback", "prize", "claim"]
GENERIC_WORDS = ["login", "signin", "verify", "secure", "update", "account", "confirm", "password", "unlock", "suspend", "billing", "support", "free", "bonus", "gift", "recover", "validate"]

_LEET = str.maketrans({"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "$": "s", "@": "a"})

EXECUTABLE_EXT_RE = re.compile(r"\.(exe|apk|scr|msi|bat|cmd|jar|rar|zip|7z|dmg|iso|vbs|ps1)(?:$|[?#])", re.IGNORECASE)
REDIRECT_PARAM_RE = re.compile(r"(?:^|[?&])(?:url|redirect|redir|next|goto|link|target|dest|continue)=https?", re.IGNORECASE)


# --------------------------------------------------------------------------- helpers
def registered_domain(host):
    labels = host.split(".")
    if len(labels) < 2:
        return host
    if len(labels) >= 3 and ".".join(labels[-2:]) in TWO_LEVEL_SUFFIXES:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def _levenshtein(a, b):
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)
    previous = list(range(len(b) + 1))
    for i, ca in enumerate(a, start=1):
        current = [i]
        for j, cb in enumerate(b, start=1):
            cost = 0 if ca == cb else 1
            current.append(min(previous[j] + 1, current[j - 1] + 1, previous[j - 1] + cost))
        previous = current
    return previous[-1]


def _is_ip(host):
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        pass
    return bool(re.fullmatch(r"\d{8,10}", host) or re.fullmatch(r"0x[0-9a-f]+", host, re.IGNORECASE))


def _slice_ci(raw, piece):
    """Return the exact (case-preserved) substring of raw that matches piece, or None."""
    if not piece:
        return None
    match = re.search(re.escape(piece), raw, re.IGNORECASE)
    return raw[match.start():match.end()] if match else None


# --------------------------------------------------------------------------- single URL
def analyze_url(raw_url):
    """Analyze one URL.

    Returns a dict with url, host, registered_domain, url_score (0-100),
    url_reasons (list of str), url_highlights (exact substrings of the URL)
    and signals (set-like list: brand, bank, job, shortener, ip, tld ...).
    Raises ValueError when the input cannot be parsed as a URL.
    """
    if not isinstance(raw_url, str) or not raw_url.strip():
        raise ValueError("URL must be a non-empty string.")
    raw = raw_url.strip()
    if len(raw) > 2048:
        raise ValueError("URL is too long (max 2048 characters).")
    if re.search(r"\s", raw):
        raise ValueError("URL must not contain whitespace.")

    has_scheme = re.match(r"^[a-z][a-z0-9+.\-]*://", raw, re.IGNORECASE) is not None
    candidate = raw if has_scheme else "http://" + raw

    try:
        parsed = urlparse(candidate)
        host = (parsed.hostname or "").lower().rstrip(".")
        port = parsed.port
    except ValueError:
        raise ValueError("Could not parse the URL.")

    if not host:
        raise ValueError("URL has no hostname.")
    is_ip = _is_ip(host)
    if "." not in host and not is_ip and ":" not in host:
        raise ValueError("Hostname must contain a domain such as example.com.")

    scheme = parsed.scheme.lower() if has_scheme else "none"
    findings = []
    highlights = []
    signals = set()

    def add(reason, points, pieces=(), signal=None):
        findings.append((points, reason))
        for piece in pieces:
            exact = _slice_ci(raw, piece)
            if exact and exact not in highlights:
                highlights.append(exact)
        if signal:
            signals.add(signal)

    reg_domain = host if is_ip else registered_domain(host)
    tld = "" if is_ip else host.rsplit(".", 1)[-1]
    subdomain_part = "" if is_ip or host == reg_domain else host[: -(len(reg_domain) + 1)]
    subdomain_count = len([s for s in subdomain_part.split(".") if s]) if subdomain_part else 0
    trusted = reg_domain in ALL_OFFICIAL_DOMAINS

    # ---- checks that apply to every URL
    if has_scheme and scheme not in ("http", "https"):
        add(f"Unusual URL scheme '{scheme}' instead of http/https.", 15, [scheme + "://"])
    if scheme == "http":
        add("Connection is not encrypted (HTTP instead of HTTPS).", 10, ["http://"], "no_https")
    if "@" in parsed.netloc:
        userinfo = parsed.netloc.split("@")[0] + "@"
        if "." in userinfo:
            add(
                f"Contains '{userinfo}' which looks like a website name, but browsers ignore everything before '@'. The real destination is {host}.",
                45,
                [userinfo],
                "at_symbol",
            )
        else:
            add("Contains an '@' symbol: everything before it is ignored by the browser, a common trick to disguise the real destination.", 25, [userinfo], "at_symbol")
    exe = EXECUTABLE_EXT_RE.search(parsed.path or "")
    if exe:
        add("Links directly to an executable or archive file, a common malware delivery method.", 25, [exe.group(0).rstrip("?#")], "download")
    if REDIRECT_PARAM_RE.search("?" + (parsed.query or "")):
        add("Contains another web address in a parameter, which can hide the final destination.", 10, [], "redirect")
    if port is not None and port not in (80, 443):
        add(f"Uses the unusual port {port}.", 10, [f":{port}"], "port")

    if trusted:
        add(f"{reg_domain} is a recognised official domain.", 0)
    else:
        if is_ip:
            add("Uses a raw IP address instead of a domain name; legitimate services rarely do this.", 30, [host], "ip")

        if reg_domain in SHORTENERS or host in SHORTENERS:
            add("Uses a URL shortener that hides the real destination.", 20, [host], "shortener")

        if "xn--" in host:
            add("Domain uses punycode (internationalised characters) that can imitate a real brand.", 25, ["xn--"], "punycode")

        if tld in HIGH_RISK_TLDS:
            add(f"The .{tld} domain ending is heavily abused for phishing and scams.", 20, ["." + tld], "tld")
        elif tld in MEDIUM_RISK_TLDS:
            add(f"The .{tld} domain ending is frequently used in scam campaigns.", 10, ["." + tld], "tld")

        if not is_ip:
            host_norm = host.translate(_LEET)
            impersonated = None
            for brand, (kind, officials) in BRANDS.items():
                if reg_domain in officials:
                    continue
                if len(brand) >= 6:
                    m = re.search(re.escape(brand), host_norm)
                else:
                    m = re.search(r"(?<![a-z0-9])" + re.escape(brand) + r"(?![a-z0-9])", host_norm)
                if m:
                    impersonated = (brand, kind, host[m.start():m.end()])
                    break

            if impersonated:
                brand, kind, piece = impersonated
                label = {"bank": "bank / payment", "job": "employer / job portal", "brand": "well-known"}[kind]
                add(
                    f"The domain imitates the {label} name '{brand}' but is not its official site ({reg_domain}).",
                    35,
                    [piece],
                    kind,
                )
                signals.add("brand_impersonation")
            else:
                main_label = reg_domain.split(".")[0]
                main_norm = main_label.translate(_LEET)
                for official, kind in OFFICIAL_LABELS.items():
                    if len(main_norm) >= 5 and main_norm != official and _levenshtein(main_norm, official) == 1:
                        add(
                            f"'{main_label}' is one character away from the well-known name '{official}' (typosquatting).",
                            30,
                            [main_label],
                            kind,
                        )
                        signals.add("brand_impersonation")
                        break

            host_tokens = [t for t in re.split(r"[.\-_]", host_norm) if t]
            job_host_hits = [t for t in host_tokens if t in JOB_WORDS]
            path_text = ((parsed.path or "") + " " + (parsed.query or "")).lower()
            job_path_hits = [w for w in JOB_WORDS if len(w) >= 4 and re.search(r"(?<![a-z])" + re.escape(w) + r"(?![a-z])", path_text)]
            if job_host_hits:
                add(
                    "Job / HR keywords (" + ", ".join(sorted(set(job_host_hits))[:4]) + ") in the domain of a site that is not an official employer.",
                    18,
                    list(set(job_host_hits)),
                    "job",
                )
            elif job_path_hits and trusted is False and subdomain_count + host.count("-") >= 1:
                add("Job / HR keywords in the link path on an unfamiliar domain.", 8, job_path_hits[:3], "job")

        if subdomain_count >= 3:
            add(f"Has {subdomain_count} subdomain levels, often used to bury the real domain.", 15)
        elif subdomain_count == 2:
            add("Has two subdomain levels.", 5)

        hyphens = host.count("-")
        if hyphens >= 3:
            add(f"The domain contains {hyphens} hyphens, typical of generated phishing domains.", 12, [])
        elif hyphens == 2:
            add("The domain contains multiple hyphens.", 6, [])

        if not is_ip:
            main_part = host.split(".")[-2] if "." in host else host
            digit_ratio = sum(ch.isdigit() for ch in main_part) / max(len(main_part), 1)
            if digit_ratio > 0.3:
                add("A high share of digits in the domain name suggests character substitution.", 8, [])

        if len(raw) > 120:
            add(f"Very long URL ({len(raw)} characters).", 12)
        elif len(raw) > 75:
            add(f"Long URL ({len(raw)} characters).", 8)

        search_space = (host + (parsed.path or "") + "?" + (parsed.query or "")).lower()
        bank_hits = [w for w in BANK_WORDS if w in search_space]
        generic_hits = [w for w in GENERIC_WORDS if w in search_space]
        all_hits = bank_hits + generic_hits
        if len(all_hits) >= 3:
            add("Contains several scam-style words: " + ", ".join(all_hits[:6]) + ".", 18, all_hits[:6], "bank" if bank_hits else None)
        elif len(all_hits) == 2:
            add("Contains scam-style words: " + ", ".join(all_hits) + ".", 12, all_hits, "bank" if bank_hits else None)
        elif len(all_hits) == 1:
            add(f"Contains the word '{all_hits[0]}', often seen in scam links.", 6, all_hits, "bank" if bank_hits else None)

        if len(re.findall(r"%[0-9a-fA-F]{2}", raw)) >= 3:
            add("Heavy percent-encoding can be used to hide the real content.", 8)

    score = int(max(0, min(100, sum(points for points, _ in findings))))
    findings.sort(key=lambda item: -item[0])
    reasons = [reason for points, reason in findings if points > 0]
    if not reasons:
        reasons = [reason for _, reason in findings] or ["No suspicious characteristics detected in this URL."]

    return {
        "url": raw,
        "host": host,
        "registered_domain": reg_domain,
        "url_score": score,
        "url_reasons": reasons,
        "url_highlights": highlights,
        "signals": sorted(signals),
        "is_official_domain": trusted,
    }


# --------------------------------------------------------------------------- text / standalone input
def analyze_text_urls(text, limit=10):
    """Analyze every URL found in free text.

    Returns {"urls": [...per-URL results...], "url_score": max score,
    "url_reasons": merged reasons}.
    """
    results = []
    for url, start, end in find_urls(text, limit):
        try:
            result = analyze_url(url)
        except ValueError:
            continue
        result["start"] = start
        result["end"] = end
        results.append(result)
    return _merge(results)


def analyze_input(text):
    """Analyze a standalone URL if the whole input is one, otherwise the URLs inside the text."""
    stripped = (text or "").strip()
    if stripped and not re.search(r"\s", stripped):
        whole = URL_REGEX.fullmatch(stripped)
        if whole is not None:
            try:
                result = analyze_url(stripped)
                start = text.find(stripped)
                result["start"] = start
                result["end"] = start + len(stripped)
                return _merge([result])
            except ValueError:
                pass
    return analyze_text_urls(text)


def _merge(results):
    if not results:
        return {"urls": [], "url_score": 0, "url_reasons": []}
    score = max(r["url_score"] for r in results)
    reasons = []
    multiple = len(results) > 1
    for r in results:
        for reason in r["url_reasons"]:
            entry = f"{r['host']}: {reason}" if multiple else reason
            if entry not in reasons:
                reasons.append(entry)
    return {"urls": results, "url_score": score, "url_reasons": reasons}
