"""Eines de recon passiu. Cada eina: target (domini) -> dict.

Regla: "no existeix" i "no s'ha pogut comprovar" són coses diferents. Un error
de xarxa va al camp d'errors, mai es presenta com una mancança de l'objectiu.
"""
import ipaddress
import re
import socket
from urllib.parse import urlsplit

import dns.resolver
import requests

HOST = re.compile(r"[a-z0-9_]([a-z0-9_.-]*[a-z0-9])?")
MAX_SUBDOMAINS = 100  # que s'ensenyen a l'LLM
MAX_VISITS = 5        # subdominis que es poden visitar


class InternalAddress(Exception):
    pass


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


def _internal_ip(host):
    """La primera IP no pública a què apunta el host, o None."""
    # ponytail: no cobreix DNS rebinding (la IP pot canviar entre això i la petició)
    ips = {i[4][0].split("%")[0] for i in socket.getaddrinfo(host, None)}
    return next((ip for ip in sorted(ips) if not ipaddress.ip_address(ip).is_global), None)


def _get(url):
    """GET que segueix fins a 5 redireccions sense entrar mai a una adreça interna."""
    for _ in range(6):
        ip = _internal_ip(urlsplit(url).hostname)
        if ip:
            raise InternalAddress(ip)
        r = requests.get(url, timeout=10, allow_redirects=False)
        if not r.is_redirect:
            return r
        url = r.next.url
    raise requests.TooManyRedirects()


def http_fingerprint(target, host=None):
    host = host or target
    res = {"tool": "http_fingerprint", "target": target, "host": host, "errors": {}}
    for scheme in ("https", "http"):
        try:
            r = _get(f"{scheme}://{host}")
        except InternalAddress as e:
            res["internal_ip"] = str(e)
            res["errors"][scheme] = "apunta a una adreça interna; no s'hi entra"
            break
        except Exception as e:
            res["errors"][scheme] = type(e).__name__
            continue
        res["url"] = r.url
        # Si acaba en un altre domini, el que es veu no és de l'objectiu.
        final = urlsplit(r.url).hostname or ""
        res["external"] = final != target and not final.endswith("." + target)
        info = page_info(r.status_code, r.headers, r.text)
        res["errors"].update(info.pop("errors", {}))
        res.update(info)
        break
    return res


def _crtsh(target):
    r = requests.get("https://crt.sh/", params={"q": f"%.{target}", "output": "json"}, timeout=30)
    r.raise_for_status()
    return [n for c in r.json() for n in c["name_value"].split("\n")], False


def _certspotter(target):
    r = requests.get("https://api.certspotter.com/v1/issuances", timeout=30, params={
        "domain": target, "include_subdomains": "true", "expand": "dns_names"})
    r.raise_for_status()
    certs = r.json()
    return [n for c in certs for n in c["dns_names"]], len(certs) >= 100  # només la primera pàgina


def _hackertarget(target):
    r = requests.get("https://api.hackertarget.com/hostsearch/", params={"q": target}, timeout=30)
    r.raise_for_status()
    names = [line.split(",")[0] for line in r.text.splitlines() if "," in line]
    if not names:  # els errors arriben com a text amb codi 200
        raise ValueError(r.text[:80])
    return names, True  # no garanteix una llista completa


def subdomains(target):
    """Subdominis que surten en fonts públiques. No contacta amb l'objectiu."""
    res = {"tool": "subdomains", "target": target, "source": None, "total": 0,
           "subdomains": [], "errors": {}}
    for source in (_crtsh, _certspotter, _hackertarget):
        try:
            names, partial = source(target)
        except Exception as e:
            status = getattr(getattr(e, "response", None), "status_code", None)
            res["errors"][source.__name__.strip("_")] = f"HTTP {status}" if status else type(e).__name__
            continue
        found = {n.strip().lower() for n in names}
        # Els comodins (*.x) no són cap host concret.
        found = {n for n in found if n.endswith("." + target) and HOST.fullmatch(n)}
        res["source"], res["total"] = source.__name__.strip("_"), len(found)
        res["subdomains"] = sorted(found, key=lambda n: (n.count("."), n))[:MAX_SUBDOMAINS]
        res["errors"] = {}
        if partial or len(found) > MAX_SUBDOMAINS:
            res["errors"]["llista"] = "només se n'ha obtingut una part"
        break
    return res


def check_http_fingerprint(args, observations):
    host = args.get("host")
    if not host or (observations and host == observations[0].get("target")):
        return {}
    if not isinstance(host, str) or host not in {s for o in observations for s in o.get("subdomains", [])}:
        raise ValueError(f"{host!r} no és cap dels subdominis trobats")
    visited = {o["host"] for o in observations
               if o["tool"] == "http_fingerprint" and o.get("host", o["target"]) != o["target"]}
    if len(visited) >= MAX_VISITS:
        raise ValueError(f"ja s'han visitat {MAX_VISITS} subdominis, el màxim")
    return {"host": host}


def email_auth(target):
    res = {"tool": "email_auth", "target": target, "spf": None, "dmarc": None,
           "dmarc_domain": None, "errors": {}}

    txts, err = _resolve(target, "TXT")
    if err:
        res["errors"]["spf"] = err
    res["spf"] = next((t for t in txts if t.lower().startswith("v=spf1")), None)

    mx, err = _resolve(target, "MX")
    res["te_mx"] = None if err else bool(mx)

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
                         "check": check_http_fingerprint,
                         "desc": "Petició HTTP(S): estat, servidor, capçaleres de seguretat i títol. "
                                 'args: {} per al domini principal o {"host": "<subdomini trobat>"}. '
                                 f"Màxim {MAX_VISITS} subdominis: tria els més interessants per a la seguretat."},
    "email_auth": {"fn": email_auth,
                   "desc": "Comprova SPF i DMARC (protecció contra suplantació de correu)."},
    "subdomains": {"fn": subdomains,
                   "desc": "Llista subdominis a partir de fonts públiques, sense tocar l'objectiu."},
}


def default_step(steps, observations):
    """Pas per defecte: la primera eina que encara no s'ha usat."""
    used = {s["eina"] for s in steps}
    return next(((n, {}) for n in TOOLS if n not in used), None)


def before_end(steps):
    """Les eines passives no tenen cap pas obligatori abans d'acabar."""
    return None
