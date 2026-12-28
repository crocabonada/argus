"""Eines de recon passiu (Capa 0). Cada eina: target (domini) -> dict."""
import re
import dns.resolver
import requests


def dns_records(target):
    out = {}
    for rtype in ("A", "MX", "NS", "TXT"):
        try:
            ans = dns.resolver.resolve(target, rtype, lifetime=10)
            out[rtype] = [r.to_text() for r in ans]
        except Exception:
            out[rtype] = []
    return {"tool": "dns", "target": target, "records": out}


def http_fingerprint(target):
    res = {"tool": "http_fingerprint", "target": target}
    for scheme in ("https", "http"):
        try:
            r = requests.get(f"{scheme}://{target}", timeout=10, allow_redirects=True)
            res["url"] = r.url
            res["status"] = r.status_code
            interessants = ("Server", "X-Powered-By", "Via", "X-Frame-Options",
                            "Strict-Transport-Security", "Content-Security-Policy")
            res["headers"] = {k: r.headers[k] for k in interessants if k in r.headers}
            m = re.search(r"<title[^>]*>(.*?)</title>", r.text, re.I | re.S)
            res["title"] = m.group(1).strip()[:120] if m else ""
            return res
        except Exception as e:
            res["error"] = type(e).__name__
    return res


def email_auth(target):
    res = {"tool": "email_auth", "target": target, "spf": None, "dmarc": None}
    try:
        for r in dns.resolver.resolve(target, "TXT", lifetime=10):
            txt = r.to_text().strip('"')
            if txt.startswith("v=spf1"):
                res["spf"] = txt
    except Exception:
        pass
    try:
        for r in dns.resolver.resolve("_dmarc." + target, "TXT", lifetime=10):
            txt = r.to_text().strip('"')
            if txt.startswith("v=DMARC1"):
                res["dmarc"] = txt
    except Exception:
        pass
    res["te_spf"] = bool(res["spf"])
    res["te_dmarc"] = bool(res["dmarc"])
    return res


TOOLS = {
    "dns": {"fn": dns_records,
            "desc": "Registres DNS (A, MX, NS, TXT) del domini."},
    "http_fingerprint": {"fn": http_fingerprint,
                         "desc": "Petició HTTP(S): estat, servidor, capçaleres de seguretat i títol."},
    "email_auth": {"fn": email_auth,
                   "desc": "Comprova SPF i DMARC (protecció contra suplantació de correu)."},
}
