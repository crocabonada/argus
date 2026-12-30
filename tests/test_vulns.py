"""Una CVE d'una altra versió no pot sortir, i un dubte mai és "cap vulnerabilitat". Sense xarxa.

    .venv\\Scripts\\python.exe tests\\test_vulns.py
"""
import os
import sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from argus import findings, vulns


def match(version="*", update="*", product="p", vulnerable=True, vendor="algu", **limits):
    return {"vulnerable": vulnerable, "criteria": f"cpe:2.3:a:{vendor}:{product}:{version}:{update}:*:*:*:*:*:*", **limits}


def cve(id, score, m, **extra):
    return {"id": id, "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": score}}], "ssvcV203": [{}]},
            "configurations": [{"nodes": [{"cpeMatch": [m]}]}], **extra}


def servei(port, version, cpe, confirmed=True):
    return {"port": port, "proto": "tcp", "service": "x", "version": version, "cpe": cpe, "tls": False,
            "confirmed": confirmed}


def main():
    ordre = ["1.3.5rc1", "1.3.5", "1.3.5a", "1.3.5.1", "1.3.10"]
    assert all(vulns._cmp(a, b) < 0 for a, b in zip(ordre, ordre[1:]))

    si = [(match("2.3.4"), "2.3.4"), (match("4.7", "p1"), "4.7p1"), (match("4.7"), "4.7p1"),
          (match(versionEndExcluding="2.2.9"), "2.2.8"), (match(versionEndIncluding="2.2.8"), "2.2.8"),
          (match(versionStartIncluding="5.0.0", versionEndExcluding="5.0.52"), "5.0.51a")]
    no = [(match("2.4.49"), "2.2.8"), (match("4.7", "-"), "4.7p1"), (match("4.7", "p2"), "4.7p1"),
          (match(versionEndExcluding="2.2.8"), "2.2.8"), (match(versionStartIncluding="2.4.0"), "2.2.8"),
          (match(), "2.2.8"), (match("2.2.8", vulnerable=False), "2.2.8"), (match("2.2.8", product="q"), "2.2.8")]
    assert all(vulns.affects(m, "p", v) for m, v in si)
    assert not any(vulns.affects(m, "p", v) for m, v in no)

    # Només a Windows: s'aparta. D'un altre fabricant amb el mateix nom de producte: no compta.
    windows = cve("CVE-W", 10, match("1.0"))
    windows["configurations"][0]["operator"] = "AND"
    windows["configurations"][0]["nodes"].append({"cpeMatch": [match("-", product="windows", vulnerable=False)]})
    llista = [windows, cve("CVE-A", 5, match("1.0")), cve("CVE-X", 9, match("1.0", vendor="akka"))]
    directes, condicionades = vulns._split(llista, "algu", "p", "1.0")
    assert ([h["id"] for h in directes], [h["id"] for h in condicionades]) == (["CVE-A"], ["CVE-W"])
    assert len(vulns._split(llista, "desconegut", "p", "1.0")[0]) == 2, "fabricant desconegut: es miren tots"

    consultes = []
    dades = {"p": [cve("CVE-A", 7.5, match("1.0")), cve("CVE-B", 10, match("9.9")),
                   cve("CVE-C", 5, match("1.0"), cisaExploitAdd="2024-01-01")], "buit": []}

    def fetch(product):
        consultes.append(product)
        if product == "cau":
            raise vulns.requests.ConnectionError()
        return dades[product], len(dades[product])
    vulns._fetch, vulns.time.sleep = fetch, lambda s: None

    obs = [{"tool": "service_scan", "services": [
        servei(1, "P 1.0", "cpe:/a:altre:p:1.0"), servei(2, "P 1.0", "cpe:/a:altre:p:1.0-3ubuntu5"),
        servei(3, "Buit 1.0", "cpe:/a:x:buit:1.0"), servei(4, "Cau 1.0", "cpe:/a:x:cau:1.0"),
        servei(5, "P", "cpe:/a:x:p"), servei(6, "P 1.0 - 1.4", "cpe:/a:x:p:1.0"), servei(7, "", None),
        servei(8, "P 1.0", "cpe:/a:x:p:1.0", confirmed=False), servei(9, "P 1.0", "cpe:/a:x:p&x=1:1.0"),
        servei(10, "P RMI", "cpe:/a:x:p:1.0")]}]
    r = vulns.lookup(obs)
    assert consultes == ["p", "buit", "cau"], "una consulta per producte"
    assert [x["service"][0] for x in r["results"]] == ["1", "2"]
    assert [c["id"] for c in r["results"][0]["top"]] == ["CVE-C", "CVE-A"], "primer les que ja s'exploten"
    assert "no té cap producte" in r["errors"]["3/tcp Buit 1.0"] and "no ha respost" in r["errors"]["4/tcp Cau 1.0"]
    sense = r["errors"]["sense versió exacta"]
    assert all(f"{p}/tcp" in sense for p in (5, 6, 7, 9, 10)) and "8/tcp" not in sense

    (f,) = findings.extract([r])
    assert f["severity"] == "high" and "CVE-B" not in f["value"]
    print("OK: vulnerabilitats")


if __name__ == "__main__":
    main()
