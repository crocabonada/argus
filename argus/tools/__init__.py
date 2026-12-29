"""Eines de recon passiu. Cada eina: target (domini) -> dict.

Regla: "no existeix" i "no s'ha pogut comprovar" són coses diferents. Un error
de xarxa va al camp d'errors, mai es presenta com una mancança de l'objectiu.
"""
import re
import dns.resolver
import requests


def _resolve(name, rtype):
    """Retorna (registres, error). ([], None) = comprovat i no n'hi ha."""
    try:
        ans = dns.resolver.resolve(name, rtype, lifetime=10)
    except dns.resolver.NoAnswer:
        return [], None
    except Exception as e:
        return [], type(e).__name__
    if rtype == "TXT":  # un TXT llarg arriba partit en trossos: s'han d'unir
        return [b"".join(r.strings).decode("utf-8", "replace") for r in ans], None
    return [r.to_text() for r in ans], None


def dns_records(target):
    records, errors = {}, {}
    for rtype in ("A", "MX", "NS", "TXT"):
        records[rtype], err = _resolve(target, rtype)
        if err:
            errors[rtype] = err
    return {"tool": "dns", "target": target, "records": records, "errors": errors}


def page_info(status, headers, html):
    """Part comuna d'una resposta HTTP, vingui d'on vingui. headers: sense majúscules."""
    interessants = ("Server", "X-Powered-By", "Via", "X-Frame-Options",
                    "Strict-Transport-Security", "Content-Security-Policy")
    m = re.search(r"<title[^>]*>(.*?)</title>", html, re.I | re.S)
    res = {"status": status,
           "headers": {k: headers[k] for k in interessants if k in headers},
           "title": m.group(1).strip()[:120] if m else ""}
    if status >= 400:  # pàgina d'error: les capçaleres no són representatives
        res["errors"] = {"capçaleres": f"HTTP {status}"}
    return res


def http_fingerprint(target):
    res = {"tool": "http_fingerprint", "target": target, "errors": {}}
    for scheme in ("https", "http"):
        try:
            r = requests.get(f"{scheme}://{target}", timeout=10, allow_redirects=True)
        except Exception as e:
            res["errors"][scheme] = type(e).__name__
            continue
        res["url"] = r.url
        info = page_info(r.status_code, r.headers, r.text)
        res["errors"].update(info.pop("errors", {}))
        res.update(info)
        break
    return res


def email_auth(target):
    res = {"tool": "email_auth", "target": target, "spf": None, "dmarc": None,
           "dmarc_domain": None, "errors": {}}

    txts, err = _resolve(target, "TXT")
    if err:
        res["errors"]["spf"] = err
    res["spf"] = next((t for t in txts if t.lower().startswith("v=spf1")), None)

    # Un subdomini hereta el DMARC del domini pare: cal pujar abans de dir que no n'hi ha.
    labels = target.split(".")
    for i in range(len(labels) - 1):
        domain = ".".join(labels[i:])
        txts, err = _resolve("_dmarc." + domain, "TXT")
        if err and err != "NXDOMAIN":  # aquí NXDOMAIN vol dir "no publicat"
            res["errors"]["dmarc"] = err
            break
        res["dmarc"] = next((t for t in txts if t.lower().startswith("v=dmarc1")), None)
        if res["dmarc"]:
            res["dmarc_domain"] = domain
            break

    # True / False / None (None = no s'ha pogut comprovar)
    res["te_spf"] = None if "spf" in res["errors"] else bool(res["spf"])
    res["te_dmarc"] = None if "dmarc" in res["errors"] else bool(res["dmarc"])
    return res


TOOLS = {
    "dns": {"fn": dns_records,
            "desc": "Registres DNS (A, MX, NS, TXT) del domini."},
    "http_fingerprint": {"fn": http_fingerprint,
                         "desc": "Petició HTTP(S): estat, servidor, capçaleres de seguretat i títol."},
    "email_auth": {"fn": email_auth,
                   "desc": "Comprova SPF i DMARC (protecció contra suplantació de correu)."},
}


def default_step(steps, observations):
    """Pas per defecte: la primera eina que encara no s'ha usat."""
    used = {s["eina"] for s in steps}
    return next(((n, {}) for n in TOOLS if n not in used), None)


def before_end(steps):
    """Les eines passives no tenen cap pas obligatori abans d'acabar."""
    return None
