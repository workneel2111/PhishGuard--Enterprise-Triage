import os
import re
import hashlib
import base64
import email
from email import policy
from urllib.parse import urlparse
import dns.resolver
import requests
from flask import Flask, render_template, request, jsonify
from dotenv import load_dotenv

load_dotenv()

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 10 * 1024 * 1024  # 10 MB max upload

# API Keys from environment variables
VT_API_KEY = os.getenv("VT_API_KEY", "")
GSB_API_KEY = os.getenv("GSB_API_KEY", "")
ABUSEIPDB_API_KEY = os.getenv("ABUSEIPDB_API_KEY", "")


# ---------------------------------------------------------
# 1. EXTRACTION & PARSING HELPERS
# ---------------------------------------------------------
def extract_urls(text):
    pattern = r'https?://[^\s<>"\'\)]+'
    urls = list(set(re.findall(pattern, text)))
    return [u.rstrip(".,;:") for u in urls]


def extract_originating_ip(received_headers):
    ip_pattern = r'\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b'
    for header in reversed(received_headers):
        ips = re.findall(ip_pattern, header)
        for ip in ips:
            if not (
                ip.startswith("10.")
                or ip.startswith("192.168.")
                or ip.startswith("127.")
                or ip.startswith("172.")
                or ip == "0.0.0.0"
            ):
                return ip
    return None


def extract_attachments(msg):
    attachments = []
    for part in msg.walk():
        if part.get_content_disposition() == "attachment":
            filename = part.get_filename() or "unnamed_attachment"
            payload = part.get_payload(decode=True)
            if payload:
                sha256_hash = hashlib.sha256(payload).hexdigest()
                attachments.append({
                    "filename": filename,
                    "size_kb": round(len(payload) / 1024, 2),
                    "sha256": sha256_hash,
                    "vt_hash_result": check_virustotal_hash(sha256_hash)
                })
    return attachments


# ---------------------------------------------------------
# 2. DNS AUTHENTICATION CHECKS (SPF & DMARC)
# ---------------------------------------------------------
def check_dns_security(domain):
    result = {
        "dmarc_exists": False,
        "dmarc_record": "Missing",
        "dmarc_policy": "none",
        "spf_exists": False,
        "spf_record": "Missing"
    }
    if not domain:
        return result

    # Check DMARC
    try:
        answers = dns.resolver.resolve(f"_dmarc.{domain}", "TXT")
        for rdata in answers:
            txt = rdata.to_text().strip('"')
            if "v=DMARC1" in txt:
                result["dmarc_exists"] = True
                result["dmarc_record"] = txt
                p_match = re.search(r'p=(none|quarantine|reject)', txt, re.IGNORECASE)
                if p_match:
                    result["dmarc_policy"] = p_match.group(1).lower()
    except Exception:
        pass

    # Check SPF
    try:
        answers = dns.resolver.resolve(domain, "TXT")
        for rdata in answers:
            txt = rdata.to_text().strip('"')
            if "v=spf1" in txt:
                result["spf_exists"] = True
                result["spf_record"] = txt
    except Exception:
        pass

    return result


# ---------------------------------------------------------
# 3. THREAT INTELLIGENCE API INTEGRATIONS
# ---------------------------------------------------------
def check_abuseipdb(ip):
    if not ip:
        return {"status": "No Public IP Found", "score": 0, "isp": "N/A", "country": "N/A"}
    if not ABUSEIPDB_API_KEY:
        return {"status": "API Key Not Configured", "score": 0, "isp": "N/A", "country": "N/A"}

    try:
        res = requests.get(
            "https://api.abuseipdb.com/api/v2/check",
            headers={"Accept": "application/json", "Key": ABUSEIPDB_API_KEY},
            params={"ipAddress": ip, "maxAgeInDays": "90"},
            timeout=6
        )
        data = res.json().get("data", {})
        return {
            "status": "Active",
            "score": data.get("abuseConfidenceScore", 0),
            "isp": data.get("isp", "Unknown"),
            "country": data.get("countryCode", "Unknown"),
            "reports": data.get("totalReports", 0)
        }
    except Exception as e:
        return {"status": f"Error: {str(e)}", "score": 0, "isp": "N/A", "country": "N/A"}


def check_google_safe_browsing(urls):
    if not urls:
        return {"status": "No URLs to Scan", "matches": []}
    if not GSB_API_KEY:
        return {"status": "API Key Not Configured", "matches": []}

    endpoint = f"https://safebrowsing.googleapis.com/v4/threatMatches:find?key={GSB_API_KEY}"
    payload = {
        "client": {"clientId": "soc-phishguard-triage", "clientVersion": "2.0.0"},
        "threatInfo": {
            "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION"],
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [{"url": u} for u in urls[:15]]
        }
    }
    try:
        res = requests.post(endpoint, json=payload, timeout=6)
        matches = res.json().get("matches", [])
        return {"status": "Active", "matches": matches}
    except Exception as e:
        return {"status": f"Error: {str(e)}", "matches": []}


def check_virustotal_url(url_to_scan):
    if not VT_API_KEY:
        return {"malicious": 0, "suspicious": 0, "status": "API Key Not Configured"}
    url_id = base64.urlsafe_b64encode(url_to_scan.encode()).decode().strip("=")
    try:
        res = requests.get(
            f"https://www.virustotal.com/api/v3/urls/{url_id}",
            headers={"x-apikey": VT_API_KEY},
            timeout=6
        )
        if res.status_code == 200:
            stats = res.json()["data"]["attributes"]["last_analysis_stats"]
            return {
                "malicious": stats.get("malicious", 0),
                "suspicious": stats.get("suspicious", 0),
                "status": "Scanned"
            }
        return {"malicious": 0, "suspicious": 0, "status": "Not Indexed in VT"}
    except Exception as e:
        return {"malicious": 0, "suspicious": 0, "status": f"Error: {str(e)}"}


def check_virustotal_hash(sha256_hash):
    if not VT_API_KEY:
        return {"malicious": 0, "status": "API Key Not Configured"}
    try:
        res = requests.get(
            f"https://www.virustotal.com/api/v3/files/{sha256_hash}",
            headers={"x-apikey": VT_API_KEY},
            timeout=6
        )
        if res.status_code == 200:
            stats = res.json()["data"]["attributes"]["last_analysis_stats"]
            return {"malicious": stats.get("malicious", 0), "status": "Scanned"}
        return {"malicious": 0, "status": "Unknown File Hash"}
    except Exception as e:
        return {"malicious": 0, "status": f"Error: {str(e)}"}


def check_urlhaus(url_to_scan):
    """Queries abuse.ch URLhaus API (No API key required)."""
    try:
        res = requests.post(
            "https://urlhaus-api.abuse.ch/v1/url/",
            data={"url": url_to_scan},
            timeout=5
        )
        data = res.json()
        if data.get("query_status") == "ok":
            return {"listed": True, "threat": data.get("threat", "Malware Distribution")}
        return {"listed": False, "threat": "Clean"}
    except Exception:
        return {"listed": False, "threat": "Lookup Unavailable"}


def check_openphish_feed(urls):
    """Checks URLs against OpenPhish community feed (No API key required)."""
    if not urls:
        return []
    try:
        res = requests.get("https://openphish.com/feed.txt", timeout=5)
        if res.status_code == 200:
            feed_urls = set(res.text.splitlines())
            return [u for u in urls if u in feed_urls]
    except Exception:
        pass
    return []


# ---------------------------------------------------------
# 4. SOC TRIAGE ORCHESTRATOR
# ---------------------------------------------------------
@app.route("/")
def index():
    return render_template("index.html")


@app.route("/analyze", methods=["POST"])
def analyze():
    raw_email = ""
    if "eml_file" in request.files and request.files["eml_file"].filename != "":
        raw_email = request.files["eml_file"].read().decode("utf-8", errors="replace")
    elif request.is_json:
        raw_email = request.json.get("raw_email", "")
    else:
        raw_email = request.form.get("raw_email", "")

    if not raw_email.strip():
        return jsonify({"error": "Provide raw email text or upload a .eml file."}), 400

    msg = email.message_from_string(raw_email, policy=policy.default)

    sender = msg.get("From", "")
    reply_to = msg.get("Reply-To", "")
    return_path = msg.get("Return-Path", "")
    subject = msg.get("Subject", "(No Subject)")
    auth_results = msg.get("Authentication-Results", "Not found in headers")
    received_headers = msg.get_all("Received", [])

    domain_match = re.search(r'@([\w.-]+)', sender)
    sender_domain = domain_match.group(1).lower() if domain_match else ""

    # Extract body
    body = ""
    if msg.is_multipart():
        for part in msg.walk():
            if part.get_content_type() in ["text/plain", "text/html"] and part.get_content_disposition() != "attachment":
                try:
                    body += part.get_content()
                except Exception:
                    pass
    else:
        try:
            body = msg.get_content()
        except Exception:
            body = str(msg.get_payload())

    # Run all security & threat intel checks
    dns_sec = check_dns_security(sender_domain)
    sender_ip = extract_originating_ip(received_headers)
    ip_rep = check_abuseipdb(sender_ip)
    urls = extract_urls(body)
    gsb_res = check_google_safe_browsing(urls)
    openphish_hits = check_openphish_feed(urls)
    attachments = extract_attachments(msg)

    url_intel = []
    vt_malicious_count = 0
    urlhaus_hits = 0

    for u in urls[:5]:  # Scan top 5 URLs
        vt = check_virustotal_url(u)
        uh = check_urlhaus(u)
        if vt["malicious"] > 0:
            vt_malicious_count += 1
        if uh["listed"]:
            urlhaus_hits += 1
        url_intel.append({
            "url": u,
            "domain": urlparse(u).netloc,
            "virustotal": vt,
            "urlhaus": uh,
            "openphish": u in openphish_hits
        })

    # Risk Scoring & MITRE ATT&CK Mapping
    risk_score = 0
    findings = []
    mitre_techniques = []

    # Check 1: Header Spoofing
    if reply_to and sender_domain and (sender_domain not in reply_to.lower()):
        risk_score += 25
        findings.append({
            "severity": "HIGH",
            "category": "Header Spoofing",
            "detail": f"From domain ({sender_domain}) does not match Reply-To ({reply_to}).",
            "awareness_tip": "Attackers often forge the display sender while routing replies to an external inbox."
        })
        mitre_techniques.append("T1566.002 - Phishing: Spearphishing Link / Header Manipulation")

    if return_path and sender_domain and (sender_domain not in return_path.lower()):
        risk_score += 15
        findings.append({
            "severity": "MEDIUM",
            "category": "Envelope Mismatch",
            "detail": f"Return-Path ({return_path}) differs from visible From domain ({sender_domain}).",
            "awareness_tip": "Check the actual email address behind the sender's display name."
        })

    # Check 2: DMARC / SPF / DKIM
    auth_lower = auth_results.lower()
    if any(fail in auth_lower for fail in ["dmarc=fail", "spf=fail", "dkim=fail", "spf=softfail"]):
        risk_score += 35
        findings.append({
            "severity": "CRITICAL",
            "category": "Authentication Failure",
            "detail": "Email failed SPF, DKIM, or DMARC verification in mail server headers.",
            "awareness_tip": "This email could not be verified as genuinely coming from the claimed organization."
        })
        mitre_techniques.append("T1566 - Phishing (Unauthenticated Sender)")

    if not dns_sec["dmarc_exists"] or dns_sec["dmarc_policy"] == "none":
        risk_score += 10
        findings.append({
            "severity": "LOW",
            "category": "Weak Domain Policy",
            "detail": f"Domain '{sender_domain}' has no strict DMARC enforcement (Policy: {dns_sec['dmarc_policy']}).",
            "awareness_tip": "Domains without DMARC 'reject' policies are easier for attackers to impersonate."
        })

    # Check 3: IP Reputation
    if ip_rep.get("score", 0) >= 25:
        risk_score += 30
        findings.append({
            "severity": "HIGH",
            "category": "Malicious Infrastructure",
            "detail": f"Originating IP {sender_ip} ({ip_rep['isp']}, {ip_rep['country']}) has an AbuseIPDB score of {ip_rep['score']}%.",
            "awareness_tip": "The server that sent this email has a documented history of spam or cyberattacks."
        })
        mitre_techniques.append("T1583.003 - Acquire Infrastructure: Virtual Private Server")

    # Check 4: Threat Intel URLs
    if gsb_res.get("matches") or vt_malicious_count > 0 or urlhaus_hits > 0 or openphish_hits:
        risk_score += 50
        findings.append({
            "severity": "CRITICAL",
            "category": "Confirmed Malicious URL",
            "detail": "One or more links were flagged by VirusTotal, Google Safe Browsing, URLhaus, or OpenPhish.",
            "awareness_tip": "Never click links in unexpected emails—always navigate to the official website manually."
        })
        mitre_techniques.append("T1566.002 - Spearphishing Link")

    # Check 5: Malicious Attachments
    for att in attachments:
        if att["vt_hash_result"].get("malicious", 0) > 0:
            risk_score += 50
            findings.append({
                "severity": "CRITICAL",
                "category": "Malicious Attachment",
                "detail": f"Attachment '{att['filename']}' (SHA-256: {att['sha256'][:16]}...) flagged by VirusTotal!",
                "awareness_tip": "Do not open or enable macros on unexpected attachments."
            })
            mitre_techniques.append("T1566.001 - Spearphishing Attachment")

    # Check 6: Social Engineering Triggers
    lures = ["urgent", "account suspended", "verify immediately", "password expire", "wire transfer", "overdue invoice", "unusual sign-in"]
    found_lures = [l for l in lures if l in (subject + " " + body).lower()]
    if found_lures:
        risk_score += 15
        findings.append({
            "severity": "MEDIUM",
            "category": "Social Engineering Lure",
            "detail": f"High-urgency manipulation keywords detected: {', '.join(found_lures)}.",
            "awareness_tip": "Phishing attacks create false urgency to rush you into making mistakes."
        })

    risk_score = min(risk_score, 100)
    mitre_techniques = list(set(mitre_techniques))

    if risk_score >= 50:
        verdict = "MALICIOUS / HIGH-RISK PHISHING"
        action = "DO NOT RESPOND, CLICK LINKS, OR DOWNLOAD ATTACHMENTS. Block sender domain/IP at perimeter gateway and purge from user mailboxes."
    elif risk_score >= 25:
        verdict = "SUSPICIOUS — MANUAL VERIFICATION REQUIRED"
        action = "Quarantine email and verify sender authenticity via out-of-band communication (phone/Teams) before releasing."
    else:
        verdict = "CLEAN / LOW RISK"
        action = "No malicious indicators found across active threat intelligence feeds. Standard user caution still applies."

    return jsonify({
        "verdict": verdict,
        "risk_score": risk_score,
        "action": action,
        "metadata": {
            "from": sender,
            "reply_to": reply_to or "None",
            "return_path": return_path or "None",
            "subject": subject,
            "sender_domain": sender_domain,
            "originating_ip": sender_ip or "Not Exposed"
        },
        "dns_security": dns_sec,
        "auth_headers": auth_results,
        "ip_reputation": ip_rep,
        "gsb_status": gsb_res["status"],
        "gsb_matches": len(gsb_res.get("matches", [])),
        "url_intel": url_intel,
        "attachments": attachments,
        "findings": findings,
        "mitre_techniques": mitre_techniques
    })


if __name__ == "__main__":
    app.run(debug=True, port=5000)