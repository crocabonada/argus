"""Capa 1 contra dues màquines inventades. No obre cap connexió amb cap objectiu.

    .venv\\Scripts\\python.exe tests\\test_active.py            # LLM simulat
    .venv\\Scripts\\python.exe tests\\test_active.py --gemini   # decideix Gemini (gasta quota)
"""
import json
import os
import re
import sys
import tempfile
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from argus import brain, llm, report, scope
from argus.tools import active

WEB, FITXERS = "10.10.10.1", "10.10.10.2"
# ip -> {port: (servei, producte, versió)}
LAB = {
    WEB: {22: ("ssh", "OpenSSH", "8.9p1"), 8080: ("http", "Apache httpd", "2.4.52")},
    FITXERS: {21: ("ftp", "vsftpd", "3.0.3"), 23: ("telnet", "Linux telnetd", ""),
              445: ("netbios-ssn", "Samba smbd", "4.6.2")},
}
ordres = []


def fake_remote(command):
    ordres.append(command)
    ip = next(i for i in LAB if re.search(re.escape(i) + r"(\D|$)", command))
    if command.startswith("curl"):
        return (b"HTTP/1.1 302 Found\r\nServer: Apache/2.4.52\r\nLocation: http://8.8.8.8/\r\n\r\n"
                b"<title>Intranet</title>")
    detail = "-sV" in command
    wanted = re.search(r"-p (\S+)", command)
    ports = LAB[ip] if not wanted else {int(p): LAB[ip][int(p)] for p in wanted[1].split(",")}
    xml = "".join(
        f'<port protocol="tcp" portid="{n}"><state state="open"/><service name="{s}" '
        + (f'product="{prod}" version="{v}" method="probed"' if detail else 'method="table"') + "/></port>"
        for n, (s, prod, v) in ports.items())
    return f'<nmaprun><host><ports>{xml}</ports></host><runstats><finished exit="success"/></runstats></nmaprun>'.encode()


def rebutja(fn, *args, error=ValueError):
    try:
        fn(*args)
    except error:
        return
    raise AssertionError(f"havia de rebutjar {args}")


def eina(nom, **args):
    return json.dumps({"accio": "eina", "eina": nom, "args": args, "motiu": "prova"})


def cami(result):
    return [s["eina"] for s in result["steps"]]


def test_simulat():
    vistos = [{"open_ports": [22, 80]}]
    for dolent in ("80; rm -rf /", ["80; id"], ["-oN"], [True], [443], [], None):
        rebutja(active.check_service_scan, {"ports": dolent}, vistos)
    ja = vistos + [{"services": [{"port": 22}]}]
    assert active.check_service_scan({"ports": [22, 80]}, ja) == {"ports": [80]}
    rebutja(active.check_service_scan, {"ports": [22]}, ja)
    rebutja(active.check_port_scan, {"abast": "--script=exploit"}, [])
    rebutja(active.check_http_port, {"port": "80"}, vistos)

    # Fora de la llista: cap ordre surt cap a la Kali.
    for nom, args in (("port_scan", ("habituals",)), ("service_scan", ([80],)), ("http_port", (80, "http"))):
        rebutja(active.TOOLS[nom]["fn"], "10.10.10.99", *args, error=scope.NotAuthorized)
    assert ordres == []

    # L'LLM tria bé, repeteix un pas, s'inventa un port i torna a repetir.
    # Abans d'acabar, el codi l'obliga a mirar tots els ports.
    respostes = [eina("port_scan", abast="habituals"), eina("port_scan", abast="habituals"),
                 eina("http_port", port=9999), eina("http_port", port=8080), '{"accio":"fi"}', '{"resum":"bo","propers_passos":["x"]}']
    llm.ask = lambda prompt, provider=None: respostes.pop(0)
    r = brain.run(WEB, active=True)
    assert [s["origen"] for s in r["steps"]] == ["IA", "regla", "regla", "regla", "regla"], r["steps"]
    assert cami(r) == ["port_scan", "service_scan", "http_port", "port_scan", "cve_lookup"]
    assert r["steps"][-2]["args"] == {"abast": "tots"}
    assert (r["summary"], r["next_steps"]) == ("bo", ["x"])
    assert not any("8.8.8.8" in o for o in ordres), "no s'han de seguir redireccions"
    md = report.render_md(r)
    assert "Apache httpd 2.4.52" in md and "## Camí seguit" in md

    # Sense LLM: les regles fan el recon i no busquen webs on no n'hi ha.
    def caigut(prompt, provider=None):
        raise llm.LLMError("HTTP 503")
    llm.ask = caigut
    r = brain.run(FITXERS, active=True)
    assert cami(r) == ["port_scan", "service_scan", "port_scan", "cve_lookup"]
    assert [f["title"] for f in r["findings"]] == ["Telnet actiu", "FTP sense xifrar"]

    # Un escaneig fallit és un error, no "cap port obert".
    bo, active._remote = active._remote, lambda c: b"<nmaprun></nmaprun>"
    r = brain.run(WEB, active=True)
    active._remote = bo
    assert all("tool_error" in o for o in r["observations"]) and len(r["steps"]) == 2

    # Quan les regles ja no tenen res a fer, l'LLM pot corregir una proposta dolenta un sol cop.
    prompts = []
    respostes = [eina("port_scan", abast="tots"), eina("service_scan", ports=[21, 23, 445]),
                 eina("service_scan", ports=[21]), eina("http_port", port=445), '{"accio":"fi"}', '{"resum":"bo"}']
    llm.ask = lambda prompt, provider=None: prompts.append(prompt) or respostes.pop(0)
    r = brain.run(FITXERS, active=True)
    assert cami(r) == ["port_scan", "service_scan", "http_port", "cve_lookup"] and r["summary"] == "bo"
    assert "ja s'han escanejat" in prompts[3] and "descartat" not in prompts[4]
    llm.ask = caigut

    # Límits: temps i passos. L'informe ha de dir que el recon ha quedat a mitges.
    r = brain.run(WEB, active=True, max_seconds=0)
    assert r["steps"] == [] and "temps" in r["stopped"]
    r = brain.run(WEB, active=True, max_steps=1)
    assert len(r["steps"]) == 1 and "aturat" in report.render_md(r)

    # L'LLM rep l'abast autoritzat.
    vistos = []
    llm.ask = lambda prompt, provider=None: vistos.append(prompt) or '{"accio":"fi"}'
    brain.run(WEB, active=True)
    assert f"només {WEB}" in vistos[0]
    print("OK: actiu")


def test_gemini():
    for ip in LAB:
        r = brain.run(ip, active=True)
        print(f"\n{ip}  llm_error={r['llm_error']}")
        for s in r["steps"]:
            print(f"  [{s['origen']}] {s['eina']} {s['args']} - {s['motiu']}")


def main():
    active._remote = fake_remote
    with tempfile.TemporaryDirectory() as d:
        scope.PATH = os.path.join(d, "authorized.txt")
        with open(scope.PATH, "w", encoding="utf-8") as f:
            f.write(f"# lab\n{WEB}  # web\n{FITXERS}\n")
        test_gemini() if "--gemini" in sys.argv else test_simulat()


if __name__ == "__main__":
    main()
