SUSPICIOUS_SIGNATURES = {
    "sql injection": "SQL Injection",
    "union select": "SQL Injection",
    "brute force": "Brute Force",
    "nmap": "Port Scan",
    "malware": "Malware",
    "ransomware": "Malware",
    "xss": "Cross-Site Scripting",
}

HIGH_RISK_PORTS = {21, 22, 23, 3389, 445, 1433, 3306}

SPAM_KEYWORDS = {
    "winner": 18,
    "urgent": 12,
    "claim": 14,
    "free": 10,
    "lottery": 22,
    "cash prize": 24,
    "limited time": 16,
    "click here": 18,
    "verify your account": 26,
    "password expires": 20,
    "bank account": 20,
    "congratulations": 12,
    "gift card": 18,
    "crypto": 12,
}

TRUSTED_DOMAINS = {
    "amazon.com",
    "aws.amazon.com",
    "apple.com",
    "github.com",
    "google.com",
    "microsoft.com",
    "openai.com",
    "paypal.com",
    "wikipedia.org",
}

SUSPICIOUS_TLDS = {".zip", ".top", ".xyz", ".click", ".country", ".work", ".loan"}


def analyze_traffic(event):
    score = 0
    reasons = []
    attack_type = "Anomalous Traffic"

    port = int(event.get("port") or 0)
    packet_size = int(event.get("packet_size") or 0)
    request_count = int(event.get("request_count") or 0)
    signature = (event.get("payload_signature") or "").lower()

    if request_count > 250:
        score += 35
        reasons.append("high request volume")

    if packet_size > 1400:
        score += 15
        reasons.append("large packet size")

    if port in HIGH_RISK_PORTS:
        score += 20
        reasons.append(f"high-risk destination port {port}")

    for keyword, detected_type in SUSPICIOUS_SIGNATURES.items():
        if keyword in signature:
            score += 40
            attack_type = detected_type
            reasons.append(f"matched signature: {keyword}")
            break

    severity = "Low"
    if score >= 75:
        severity = "Critical"
    elif score >= 50:
        severity = "High"
    elif score >= 25:
        severity = "Medium"

    is_intrusion = score >= 25

    return {
        "is_intrusion": is_intrusion,
        "score": min(score, 100),
        "severity": severity,
        "attack_type": attack_type if is_intrusion else "Normal",
        "description": ", ".join(reasons) if reasons else "normal network behavior",
    }


def severity_from_score(score):
    if score >= 75:
        return "Critical"
    if score >= 50:
        return "High"
    if score >= 25:
        return "Medium"
    return "Low"


def analyze_email(subject, sender, body):
    text = f"{subject} {sender} {body}".lower()
    score = 0
    reasons = []

    for keyword, weight in SPAM_KEYWORDS.items():
        if keyword in text:
            score += weight
            reasons.append(f"contains '{keyword}'")

    if text.count("!") >= 3:
        score += 12
        reasons.append("excessive punctuation")

    if "http://" in text:
        score += 15
        reasons.append("contains non-secure link")

    if body.count("$") >= 2:
        score += 10
        reasons.append("money-focused wording")

    if sender and "@" in sender:
        domain = sender.split("@")[-1].lower()
        if any(char.isdigit() for char in domain):
            score += 12
            reasons.append("sender domain contains numbers")
        if domain.endswith(tuple(SUSPICIOUS_TLDS)):
            score += 20
            reasons.append("sender uses suspicious domain extension")

    score = min(score, 100)
    return {
        "classification": "Spam" if score >= 45 else "Not Spam",
        "score": score,
        "severity": severity_from_score(score),
        "signals": reasons or ["no strong spam indicators"],
    }


def normalize_domain(url):
    value = (url or "").strip().lower()
    value = value.removeprefix("https://").removeprefix("http://")
    value = value.split("/")[0].split("?")[0].split("#")[0]
    return value.removeprefix("www.")


def analyze_website(url, expected_domain=""):
    domain = normalize_domain(url)
    expected = normalize_domain(expected_domain)
    score = 0
    reasons = []

    if not domain:
        return {
            "classification": "Fake/Suspicious",
            "score": 100,
            "severity": "Critical",
            "domain": "",
            "signals": ["missing website URL"],
        }

    if url.startswith("http://"):
        score += 18
        reasons.append("does not use HTTPS")

    if any(char.isdigit() for char in domain):
        score += 10
        reasons.append("domain contains numbers")

    if domain.count("-") >= 2:
        score += 14
        reasons.append("domain has multiple hyphens")

    if domain.endswith(tuple(SUSPICIOUS_TLDS)):
        score += 25
        reasons.append("uses suspicious top-level domain")

    if expected and domain != expected:
        if domain.endswith(f".{expected}"):
            score += 8
            reasons.append("uses a subdomain of expected brand")
        elif expected.replace(".", "") in domain.replace("-", ""):
            score += 35
            reasons.append("imitates expected brand domain")
        else:
            score += 28
            reasons.append("does not match expected official domain")

    for trusted in TRUSTED_DOMAINS:
        if domain == trusted:
            score = max(0, score - 35)
            reasons.append("matches known trusted domain")
            break

    if len(domain) > 35:
        score += 10
        reasons.append("unusually long domain")

    score = min(max(score, 0), 100)
    return {
        "classification": "Fake/Suspicious" if score >= 40 else "Original/Likely Safe",
        "score": score,
        "severity": severity_from_score(score),
        "domain": domain,
        "signals": reasons or ["no strong fake-website indicators"],
    }
