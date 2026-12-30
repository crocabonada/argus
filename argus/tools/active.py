"""Eines actives (Capa 1): s'executen en una màquina Linux a part, per SSH, mai a Windows.

L'LLM només tria una eina i uns arguments. Cada `check` els valida i les ordres
es construeixen aquí, amb valors ja comprovats.
"""
import os
import shlex
import subprocess
import xml.etree.ElementTree as ET

from requests.structures import CaseInsensitiveDict

from argus import scope
from argus.tools import page_info

TIMEOUT = 900  # segons
MAX_PORTS = 100


class ToolError(Exception):
    pass


def ssh_command():
    host = os.environ.get("ARGUS_SSH_HOST", "")
    port = os.environ.get("ARGUS_SSH_PORT", "22")
    if not host or host.startswith("-") or not port.isdigit():
        raise ToolError("Falta ARGUS_SSH_HOST (usuari@host de la màquina Linux) o ARGUS_SSH_PORT no és vàlid")
    return ["ssh", "-p", port, "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", host]


def _remote(command):
    """Executa una ordre a la màquina Linux. El `timeout` remot evita deixar-hi escanejos orfes."""
    try:
        p = subprocess.run([*ssh_command(), f"timeout {TIMEOUT} {command}"],
                           capture_output=True, stdin=subprocess.DEVNULL, timeout=TIMEOUT + 30)
    except (OSError, subprocess.TimeoutExpired) as e:
        raise ToolError(type(e).__name__)
    if p.returncode:
        raise ToolError(f"codi {p.returncode}: {p.stderr.decode('utf-8', 'replace').strip()[:200]}")
    return p.stdout


def _nmap(target, *options):
    ip = scope.require(target)  # última porta abans de tocar la xarxa
    xml = _remote(shlex.join(["nmap", "-sT", "-Pn", "-n", *options, "-oX", "-", ip]))
    try:
        root = ET.fromstring(xml)
    except ET.ParseError:
        raise ToolError("nmap no ha retornat un XML vàlid")
    finished = root.find("runstats/finished")
    if finished is None or finished.get("exit") != "success":
        raise ToolError("nmap no ha acabat bé")
    return [p for p in root.iter("port") if p.find("state").get("state") == "open"]


def port_scan(target, abast):
    extra = ["-p-"] if abast == "tots" else ["--top-ports", "1000"]
    ports = _nmap(target, "-T4", *extra)
    return {"tool": "port_scan", "target": target, "abast": abast,
            "open_ports": sorted(int(p.get("portid")) for p in ports)}


def service_scan(target, ports):
    services = []
    for p in _nmap(target, "-sV", "-p", ",".join(map(str, ports))):
        s = p.find("service")
        cpe = next((c.text for c in p.iterfind("service/cpe") if (c.text or "").startswith("cpe:/a:")), None)
        s = {} if s is None else s.attrib
        services.append({
            "port": int(p.get("portid")), "proto": p.get("protocol"),
            "service": s.get("name", "desconegut")[:60],
            # text que controla l'objectiu: es retalla
            "version": " ".join(filter(None, (s.get("product"), s.get("version"))))[:120],
            "cpe": cpe and cpe[:200],
            "tls": s.get("tunnel") == "ssl",
            "confirmed": s.get("method") == "probed",  # si no, nmap només ho dedueix del port
        })
    return {"tool": "service_scan", "target": target, "ports": ports, "services": services}


def http_port(target, port, scheme):
    ip = scope.require(target)
    url = f"{scheme}://{ip}:{port}/"
    # Sense -L: una redirecció podria portar a una màquina no autoritzada.
    raw = _remote(shlex.join(["curl", "-ski", "-m", "15", url]) + " | head -c 200000")
    head, _, body = raw.decode("utf-8", "replace").partition("\r\n\r\n")
    status_line, *lines = head.split("\r\n")
    parts = status_line.split()
    if len(parts) < 2 or not parts[0].startswith("HTTP/") or not parts[1].isdigit():
        raise ToolError(f"sense resposta HTTP a {url}")
    headers = CaseInsensitiveDict(
        (k.strip(), v.strip()[:300]) for k, sep, v in (l.partition(":") for l in lines) if sep)
    return {"tool": "http_port", "target": target, "port": port, "url": url,
            "redirect": headers.get("Location"), "errors": {},
            **page_info(int(parts[1]), headers, body)}


def _open_ports(observations):
    return {p for o in observations for p in o.get("open_ports", [])}


def _services(observations):
    return {s["port"]: s for o in observations for s in o.get("services", [])}


def _check_port(port, observations):
    if type(port) is not int or port not in _open_ports(observations):
        raise ValueError(f"el port {port!r} no s'ha vist obert")
    return port


def check_port_scan(args, observations):
    abast = args.get("abast", "habituals")
    if abast not in ("habituals", "tots"):
        raise ValueError("abast ha de ser 'habituals' o 'tots'")
    return {"abast": abast}


def check_service_scan(args, observations):
    ports = args.get("ports")
    if not isinstance(ports, list) or not 1 <= len(ports) <= MAX_PORTS:
        raise ValueError(f"ports ha de ser una llista d'1 a {MAX_PORTS} ports")
    pending = {_check_port(p, observations) for p in ports} - set(_services(observations))
    if not pending:
        raise ValueError("aquests ports ja s'han escanejat; repetir-ho dona el mateix resultat")
    return {"ports": sorted(pending)}


def check_http_port(args, observations):
    port = _check_port(args.get("port"), observations)
    service = _services(observations).get(port)
    tls = service["tls"] if service else port in (443, 8443)
    return {"port": port, "scheme": "https" if tls else "http"}


TOOLS = {
    "port_scan": {"fn": port_scan, "check": check_port_scan,
                  "desc": 'Busca ports TCP oberts. args: {"abast": "habituals"} (1000 ports, ràpid) '
                          'o {"abast": "tots"} (65535 ports, lent).'},
    "service_scan": {"fn": service_scan, "check": check_service_scan,
                     "desc": 'Identifica servei i versió de ports oberts. args: {"ports": [22, 80]}.'},
    "http_port": {"fn": http_port, "check": check_http_port,
                  "desc": 'Estat, capçaleres i títol de la web d\'un port obert. args: {"port": 8080}.'},
}


def before_end(steps):
    """Pas obligatori abans d'acabar: sense mirar tots els ports, el recon és incomplet."""
    full = {"abast": "tots"}
    if any(s["eina"] == "port_scan" and s["args"] == full for s in steps):
        return None
    return "port_scan", full


def default_step(steps, observations):
    """Pas per defecte si l'LLM falla o proposa una cosa no vàlida."""
    used = {s["eina"] for s in steps}
    if "port_scan" not in used:
        return "port_scan", {"abast": "habituals"}
    tried = {p for s in steps if s["eina"] == "service_scan" for p in s["args"]["ports"]}
    pending = sorted(_open_ports(observations) - tried)
    if pending:
        return "service_scan", {"ports": pending[:MAX_PORTS]}
    seen = {s["args"]["port"] for s in steps if s["eina"] == "http_port"}
    for port, s in sorted(_services(observations).items()):
        if s["service"].startswith("http") and port not in seen:
            return "http_port", check_http_port({"port": port}, observations)
    return before_end(steps)
