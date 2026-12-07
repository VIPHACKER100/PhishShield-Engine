"""
Header Analyzer — Detect email spoofing and header anomalies.
"""

import re
from src.utils.logger import logger


def parse_headers(raw_headers: str) -> dict:
    """Parse email header lines (stopping at blank separator, preserving multi-headers)."""
    headers: dict = {}
    received_hops: list[str] = []
    auth_results_list: list[str] = []
    last_key: str | None = None
    for line in raw_headers.splitlines():
        if not line.strip():
            break
        if line.startswith((" ", "\t")) and last_key is not None:
            headers[last_key] = f"{headers[last_key]} {line.strip()}".strip()
            if last_key == "received" and received_hops:
                received_hops[-1] = headers[last_key]
            elif last_key == "authentication-results" and auth_results_list:
                auth_results_list[-1] = headers[last_key]
        elif ":" in line:
            key, val = line.split(":", 1)
            last_key = key.strip().lower()
            clean_val = val.strip()
            headers[last_key] = clean_val
            if last_key == "received":
                received_hops.append(clean_val)
            elif last_key == "authentication-results":
                auth_results_list.append(clean_val)
    if received_hops:
        headers["received_hops"] = received_hops
    if auth_results_list:
        headers["authentication_results_list"] = auth_results_list
    return headers


def _extract_email_addr(header_val: str) -> str:
    angle = re.search(r"<([\w.+-]+@[\w.-]+)>", header_val)
    if angle:
        return angle.group(1).lower()
    match = re.search(r"[\w.+-]+@[\w.-]+", header_val)
    return match.group(0).lower() if match else header_val.strip().lower()


def analyze_headers(headers: dict) -> dict:
    """
    Check for common spoofing signals:
    - From vs Return-Path domain mismatch
    - Suspicious Reply-To mismatch
    - SPF/DKIM/DMARC authentication failures or missing auth headers
    """
    results = {
        "is_spoofed": False,
        "mismatched_domains": False,
        "suspicious_relay": False,
        "missing_security": False,
        "threats": [],
    }

    from_field = headers.get("from", "")
    return_path = headers.get("return-path", "")
    reply_to = headers.get("reply-to", "")

    # 1. From vs Return-Path check (extract actual bracketed address when present)
    if from_field and return_path:
        from_addr = _extract_email_addr(from_field)
        rp_addr = _extract_email_addr(return_path)
        from_domain = from_addr.rsplit("@", 1)[-1] if "@" in from_addr else ""
        rp_domain = rp_addr.rsplit("@", 1)[-1] if "@" in rp_addr else ""

        if from_domain and rp_domain and from_domain != rp_domain:
            results["is_spoofed"] = True
            results["mismatched_domains"] = True
            results["threats"].append("From domain mismatch with Return-Path")

    # 2. Reply-To sanity (compare actual email addresses)
    if reply_to and from_field:
        if _extract_email_addr(reply_to) != _extract_email_addr(from_field):
            results["is_spoofed"] = True
            results["threats"].append("Reply-To differs from From address")

    # 3. Check ALL Authentication-Results headers (SPF / DKIM / DMARC)
    auth_list = headers.get("authentication_results_list") or (
        [headers["authentication-results"]]
        if headers.get("authentication-results")
        else []
    )
    if not auth_list:
        results["missing_security"] = True
    else:
        combined_auth = "\n".join(a.lower() for a in auth_list)
        if "spf=fail" in combined_auth or "spf=softfail" in combined_auth:
            results["is_spoofed"] = True
            results["threats"].append("SPF authentication failed")
        if "dkim=fail" in combined_auth:
            results["is_spoofed"] = True
            results["threats"].append("DKIM authentication failed")
        if "dmarc=fail" in combined_auth:
            results["is_spoofed"] = True
            results["threats"].append("DMARC authentication failed")

    # 4. Check Received hops for suspicious relay patterns (including RFC1918 172.16-31)
    hops = headers.get("received_hops") or (
        [headers["received"]] if headers.get("received") else []
    )
    for hop in hops:
        hop_l = hop.lower()
        if "from unknown" in hop_l or re.search(
            r"\[(127\.0\.0\.1|10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+|172\.(?:1[6-9]|2\d|3[01])\.\d+\.\d+)\]",
            hop_l,
        ):
            results["suspicious_relay"] = True
            results["is_spoofed"] = True
            results["threats"].append(
                "Suspicious unverified or private-IP mail relay hop"
            )
            break

    return results
