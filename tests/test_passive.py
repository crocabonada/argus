"""Subdominis i visites web del mode passiu. Sense xarxa.

    .venv\\Scripts\\python.exe tests\\test_passive.py
"""
import os
import sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import requests

from argus import findings, tools

IPS = {"exemple.com": "93.184.216.34", "intern.exemple.com": "192.168.1.1", "trampa.exemple.com": "93.184.216.34",
       "admin.exemple.com": "93.184.216.34", "video.com": "93.184.216.34"}
visitats = []


def fake_get(url, **kw):
    visitats.append(url)
    r = requests.Response()
    r.url, r.status_code, r._content = url, 200, b"<title>ok</title>"
    # trampa: redirigeix cap a dins de la xarxa de qui executa ARGUS. admin: a un altre domini.
    desti = {"trampa": "http://intern.exemple.com/", "admin": "https://video.com/"}.get(url.split("/")[2].split(".")[0])
    if desti:
        r.status_code, r.headers["Location"] = 302, desti
        r._next = requests.Request("GET", r.headers["Location"]).prepare()
    return r


def cau(target):
    raise requests.ConnectionError()


def main():
    tools.socket.getaddrinfo = lambda host, port: [(0, 0, 0, "", (IPS[host], 0))]
    tools.requests.get = fake_get
    assert tools.http_fingerprint("exemple.com")["title"] == "ok"
    for host in ("intern.exemple.com", "trampa.exemple.com"):
        r = tools.http_fingerprint("exemple.com", host)
        assert r["internal_ip"] == "192.168.1.1" and "url" not in r
        assert findings.extract([r])[0]["title"] == "Nom públic que apunta a una adreça interna"
    r = tools.http_fingerprint("exemple.com", "admin.exemple.com")
    assert r["external"] and findings.extract([r]) == [], "la web d'un tercer no és cap troballa"
    assert findings.extract([tools.http_fingerprint("exemple.com")]), "la de l'objectiu sí"
    assert not any("intern" in u for u in visitats), "no s'ha d'entrar a cap adreça interna"

    # Fora comodins, dominis d'altri i noms que només s'hi assemblen. Si una font cau, s'usa l'altra.
    noms = ["*.exemple.com", "Dev.exemple.com", "exemple.com", "altre.com", "xexemple.com", "a b.exemple.com"]
    tools._crtsh = cau
    cau.__name__ = "_crtsh"
    bona = lambda target: (noms, True)
    bona.__name__ = "_certspotter"
    tools._certspotter = bona
    r = tools.subdomains("exemple.com")
    assert r["subdomains"] == ["dev.exemple.com"] and r["source"] == "certspotter" and r["errors"]["llista"]
    tools._certspotter = cau
    tools.requests.get = lambda url, **kw: type("R", (), {
        "text": "a.exemple.com,1.2.3.4\nb.exemple.com,1.2.3.4", "raise_for_status": lambda self: None})()
    assert tools.subdomains("exemple.com")["subdomains"] == ["a.exemple.com", "b.exemple.com"]
    tools.requests.get = lambda url, **kw: type("R", (), {
        "text": "API count exceeded", "raise_for_status": lambda self: None})()
    r = tools.subdomains("exemple.com")
    assert r["source"] is None and r["errors"], "si cauen totes, és un error i no 'cap subdomini'"

    # L'LLM només pot visitar subdominis trobats, i com a màxim MAX_VISITS.
    obs = [{"tool": "subdomains", "target": "exemple.com", "subdomains": [f"s{i}.exemple.com" for i in range(9)]}]
    check = tools.check_http_fingerprint
    assert check({}, obs) == check({"host": "exemple.com"}, obs) == {}
    assert check({"host": "s1.exemple.com"}, obs) == {"host": "s1.exemple.com"}
    plens = obs + [{"tool": "http_fingerprint", "target": "exemple.com", "host": f"s{i}.exemple.com"}
                   for i in range(tools.MAX_VISITS)]
    for host, o in (("altre.com", obs), ("192.168.1.1", obs), (["x"], obs), ("s8.exemple.com", plens)):
        try:
            check({"host": host}, o)
        except ValueError:
            continue
        raise AssertionError(f"havia de rebutjar {host}")
    print("OK: passiu")


if __name__ == "__main__":
    main()
