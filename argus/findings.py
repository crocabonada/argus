"""Troballes prioritzades. La severitat la posen regles fixes, no l'LLM:
la mateixa observació dona sempre la mateixa severitat."""
import re

SEVERITIES = ("high", "medium", "low", "info")


def _tags(record):
    """'v=DMARC1; p=none; pct=5' -> {'v': 'dmarc1', 'p': 'none', 'pct': '5'}"""
    parts = (p.split("=", 1) for p in record.split(";") if "=" in p)
    return {k.strip().lower(): v.strip().lower() for k, v in parts}


def _email(obs):
    if obs["te_spf"] is False:
        yield "medium", "Sense SPF", "cap registre v=spf1", \
            "No es declara quins servidors poden enviar correu en nom del domini."
    elif obs["te_spf"] and re.search(r"(^|\s)\+?all(\s|$)", obs["spf"], re.I):
        yield "high", "SPF permet qualsevol remitent", obs["spf"], \
            "Amb +all, qualsevol servidor passa la comprovació SPF."

    if obs["te_dmarc"] is False:
        yield "medium", "Sense DMARC", "cap registre v=DMARC1", \
            "No hi ha política contra la suplantació del domini."
    elif obs["te_dmarc"]:
        tags = _tags(obs["dmarc"])
        policy = tags.get("p")
        if obs["dmarc_domain"] != obs["target"]:  # heretat: mana sp si hi és
            policy = tags.get("sp", policy)
        pct = tags.get("pct", "100")
        if policy == "none":
            yield "low", "DMARC només en mode monitoratge", obs["dmarc"], \
                "p=none no bloqueja els correus suplantats."
        elif pct.isdigit() and int(pct) < 100:
            yield "low", "DMARC aplicat parcialment", obs["dmarc"], \
                f"La política només es demana per al {pct}% dels correus que fallen."


def _http(obs):
    https_error = obs["errors"].get("https")
    url = obs.get("url", "")
    if https_error == "SSLError":
        yield "medium", "Certificat o TLS no vàlid", https_error, \
            "No s'ha pogut validar la connexió HTTPS."
    elif https_error == "ConnectionError" and url.startswith("http://"):
        yield "medium", "Web sense HTTPS", url, "El trànsit viatja sense xifrar."

    # Una pàgina d'error (WAF, 403, 500) no representa la configuració real.
    if not url or obs["status"] >= 400:
        return
    headers = obs["headers"]
    csp = headers.get("Content-Security-Policy", "")
    if url.startswith("https://") and "Strict-Transport-Security" not in headers:
        yield "low", "Falta HSTS", url, "El navegador no queda obligat a usar HTTPS."
    if "X-Frame-Options" not in headers and "frame-ancestors" not in csp:
        yield "low", "Sense protecció contra clickjacking", url, \
            "Falten X-Frame-Options i CSP frame-ancestors."
    if not csp:
        yield "info", "Falta Content-Security-Policy", url, \
            "Manca una capa de defensa addicional contra XSS."
    for name in ("Server", "X-Powered-By"):
        if re.search(r"\d+\.\d+", headers.get(name, "")):
            yield "info", "Versió de programari exposada", f"{name}: {headers[name]}", \
                "Facilita buscar vulnerabilitats conegudes d'aquesta versió."


RULES = {"email_auth": _email, "http_fingerprint": _http}


def extract(observations):
    out = []
    for obs in observations:
        if "tool_error" in obs or obs.get("tool") not in RULES:
            continue
        for severity, title, value, note in RULES[obs["tool"]](obs):
            out.append({"severity": severity, "title": title, "value": value,
                        "note": note, "source": obs["tool"]})
    return sorted(out, key=lambda f: SEVERITIES.index(f["severity"]))
