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
        # Sense MX el domini no rep correu i segurament tampoc n'envia: pesa menys.
        yield "low" if obs.get("te_mx") is False else "medium", "Sense SPF", "cap registre v=spf1", \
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
    if obs.get("internal_ip"):
        yield "info", "Nom públic que apunta a una adreça interna", \
            f"{obs['host']} -> {obs['internal_ip']}", "Revela com és la xarxa interna."
    https_error = obs["errors"].get("https")
    url = obs.get("url", "")
    if https_error == "SSLError":
        yield "medium", "Certificat o TLS no vàlid", https_error, \
            "No s'ha pogut validar la connexió HTTPS."
    elif https_error == "ConnectionError" and url.startswith("http://"):
        yield "medium", "Web sense HTTPS", url, "El trànsit viatja sense xifrar."

    # Una pàgina d'error (WAF, 403, 500) o d'un altre domini no representa la configuració de l'objectiu.
    if not url or obs["status"] >= 400 or obs.get("external"):
        return
    headers = obs["headers"]
    csp = headers.get("Content-Security-Policy", "")
    # HSTS no s'aplica a adreces IP, que és el que mira http_port
    if obs["tool"] != "http_port" and url.startswith("https://") and "Strict-Transport-Security" not in headers:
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


_DB = ("low", "Base de dades accessible per xarxa", "Hauria d'acceptar només connexions internes.")
_RSH = ("medium", "Accés remot antic sense xifrar", "Els serveis r* confien en l'adreça d'origen i no xifren.")
RISKY = {
    "bindshell": ("high", "Consola remota oberta", "Dona accés al sistema sense autenticació."),
    "distccd": ("high", "distcc accessible", "Permet executar ordres a qui hi arribi si no es limita l'accés."),
    "drb": ("medium", "Ruby DRb accessible", "Sovint permet executar codi si no es limita l'accés."),
    "telnet": ("medium", "Telnet actiu", "Les credencials viatgen sense xifrar."),
    "login": _RSH, "shell": _RSH, "exec": _RSH,
    "ftp": ("low", "FTP sense xifrar", "Les credencials poden viatjar sense xifrar."),
    "vnc": ("low", "VNC accessible per xarxa", "Escriptori remot exposat."),
    "mysql": _DB, "postgresql": _DB, "redis": _DB, "mongodb": _DB, "ms-sql-s": _DB,
}


def _services(obs):
    for s in obs["services"]:
        # Sense confirmar, nmap només suposa el servei pel número de port.
        if s["confirmed"] and not s["tls"] and s["service"] in RISKY:
            severity, title, note = RISKY[s["service"]]
            yield severity, title, f"{s['port']}/{s['proto']} {s['version'] or s['service']}", note


def _cves(obs):
    for r in obs["results"]:
        if not r["total"]:
            continue
        worst = max(c["score"] for c in r["top"])
        exploited = any(c["exploited"] for c in r["top"])
        severity = "high" if exploited or worst >= 9 else "medium" if worst >= 7 else "low"
        ids = ", ".join(f"{c['id']} ({c['score']}{', explotada' if c['exploited'] else ''})" for c in r["top"])
        more = r["total"] - len(r["top"])
        yield severity, "Versió amb vulnerabilitats conegudes", \
            f"{r['service']}: {ids}{f' i {more} més' if more else ''}", \
            "Cal confirmar-ho: la distribució pot haver-les corregit sense canviar el número de versió."


RULES = {"cve_lookup": _cves, "email_auth": _email, "http_fingerprint": _http, "http_port": _http, "service_scan": _services}


def extract(observations):
    out, values = {}, {}
    for obs in observations:
        if "tool_error" in obs or obs.get("tool") not in RULES:
            continue
        for severity, title, value, note in RULES[obs["tool"]](obs):
            # El mateix problema en diversos hosts o ports és una sola troballa.
            key = (severity, title)
            out.setdefault(key, {"severity": severity, "title": title, "note": note, "source": obs["tool"]})
            values.setdefault(key, {})[value] = None  # dict: sense repetits i en ordre
            out[key]["value"] = " · ".join(values[key])
    return sorted(out.values(), key=lambda f: SEVERITIES.index(f["severity"]))
