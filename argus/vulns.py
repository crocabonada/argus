"""Vulnerabilitats conegudes (NVD) de les versions trobades. No hi intervé l'LLM.

Es demanen totes les del producte i la versió es comprova aquí: el fabricant que
diu nmap no sempre és el de la NVD, i la cerca de la NVD torna altres versions.
Només s'envia el nom del producte, mai l'objectiu.
"""
import re
import time
from itertools import zip_longest

import requests

URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
PAUSE = 6.5  # segons entre consultes: sense clau, la NVD en permet 5 cada 30 s
PAGE = 2000
SAME_VENDOR = {"mysql": "oracle"}  # Oracle va comprar MySQL i la NVD fa servir els dos noms
VERSION = re.compile(r"\d+(\.\d+)+([a-z]\d*)?")


def _key(version):
    """Parts comparables: 1.3.5rc1 < 1.3.5 < 1.3.5a < 1.3.5.1"""
    return [(2, int(t), "") if t.isdigit() else (0 if t in ("alpha", "beta", "rc", "pre", "dev") else 1, 0, t)
            for t in re.findall(r"\d+|[a-z]+", version.lower())]


def _cmp(a, b):
    for x, y in zip_longest(_key(a), _key(b), fillvalue=(1, 0, "")):
        if x != y:
            return -1 if x < y else 1
    return 0


def affects(match, product, version):
    """Aquest cpeMatch de la NVD inclou exactament aquest producte i versió?"""
    parts = re.split(r"(?<!\\):", match["criteria"])
    if not match.get("vulnerable") or parts[4] != product:
        return False
    exact, update = parts[5], parts[6]
    if exact not in ("*", "-"):
        if update == "*":  # qualsevol pedaç: 4.7 inclou 4.7p1
            return _cmp(version, exact) == 0 or _cmp(re.sub(r"p\d+$", "", version), exact) == 0
        return _cmp(version, exact + ("" if update == "-" else update)) == 0
    limits = [(k, match[k]) for k in ("versionStartIncluding", "versionStartExcluding",
                                      "versionEndIncluding", "versionEndExcluding") if k in match]
    ok = {"versionStartIncluding": lambda c: c >= 0, "versionStartExcluding": lambda c: c > 0,
          "versionEndIncluding": lambda c: c <= 0, "versionEndExcluding": lambda c: c < 0}
    # Sense cap límit no es pot saber quines versions hi entren: no es compta.
    return bool(limits) and all(ok[k](_cmp(version, v)) for k, v in limits)


def _fetch(product):
    """Totes les CVE del producte. Reintenta un cop, perquè la NVD falla sovint."""
    for last in (False, True):
        try:
            r = requests.get(URL, timeout=60, params={
                "virtualMatchString": f"cpe:2.3:a:*:{product}", "resultsPerPage": PAGE})
            r.raise_for_status()
            data = r.json()
            return [v["cve"] for v in data["vulnerabilities"]], data["totalResults"]
        except (requests.RequestException, ValueError, KeyError):
            if last:
                raise
            time.sleep(PAUSE)


def _score(cve):
    return max((m["cvssData"]["baseScore"] for k, ms in cve.get("metrics", {}).items()
                if k.startswith("cvssMetric") for m in ms), default=0)


def product_version(service):
    """(fabricant, producte, versió) o None si nmap no dona una versió concreta."""
    m = re.fullmatch(r"cpe:/a:([^:]+):([a-z0-9_.-]+):([^:]+)", service.get("cpe") or "")
    v = m and VERSION.match(m[3])
    # "8.3.0 - 8.3.7" és un rang. I si el text no diu la versió, la del CPE és aproximada (Ruby 1.8).
    if not v or " - " in service["version"] or v[0] not in service["version"]:
        return None
    return m[1], m[2], v[0]


def _matches(cve):
    """(cpeMatch, configuració, node) de la CVE."""
    return [(m, conf, n) for conf in cve.get("configurations", []) for n in conf["nodes"] for m in n["cpeMatch"]]


def _vendors(cves, vendor, product):
    """Fabricants que són el mateix programa: "http_server" és d'Apache, però també d'Akka."""
    seen = {p[3] for c in cves for m, _, _ in _matches(c)
            if (p := re.split(r"(?<!\\):", m["criteria"]))[4] == product}
    return {v for v in seen if v in (vendor, SAME_VENDOR.get(vendor)) or product in v} or seen


def _split(cves, vendor, product, version):
    """(CVE que hi encaixen, CVE que a més demanen un altre sistema o programa)."""
    vendors, direct, conditional = _vendors(cves, vendor, product), [], []
    for c in cves:
        hits = [(conf, n) for m, conf, n in _matches(c)
                if affects(m, product, version) and m["criteria"].split(":")[3] in vendors]
        if hits:
            alone = any(conf.get("operator") != "AND" or len(conf["nodes"]) == 1 and n.get("operator") != "AND"
                        for conf, n in hits)
            (direct if alone else conditional).append(
                {"id": c["id"], "score": _score(c), "exploited": "cisaExploitAdd" in c})
    for group in (direct, conditional):
        group.sort(key=lambda h: (not h["exploited"], -h["score"], h["id"]))
    return direct, conditional


def lookup(observations):
    res = {"tool": "cve_lookup", "results": [], "errors": {}}
    cache, unknown = {}, []
    for s in (s for o in observations for s in o.get("services", []) if s["confirmed"]):
        label = f"{s['port']}/{s['proto']} {s['version'] or s['service']}"
        found = product_version(s)
        if not found:
            unknown.append(label)
            continue
        vendor, product, version = found
        if product not in cache:
            if cache:
                time.sleep(PAUSE)
            try:
                cache[product] = _fetch(product)
            except Exception as e:
                cache[product] = type(e).__name__
        if isinstance(cache[product], str):
            res["errors"][label] = f"la NVD no ha respost ({cache[product]})"
            continue
        cves, total = cache[product]
        if not total:
            res["errors"][label] = f"la NVD no té cap producte '{product}'"
            continue
        if total > len(cves):
            res["errors"][label] = f"només s'han mirat {len(cves)} de {total} vulnerabilitats"
        hits, conditional = _split(cves, vendor, product, version)
        if conditional:
            res["errors"][f"{label}, només amb un altre sistema o programa concret"] = \
                ", ".join(h["id"] for h in conditional)
        res["results"].append({"service": label, "product": product, "version": version,
                               "total": len(hits), "top": hits[:3]})
    if unknown:
        res["errors"]["sense versió exacta"] = " · ".join(unknown)
    return res
