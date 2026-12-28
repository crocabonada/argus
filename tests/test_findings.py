"""Un error de xarxa mai pot acabar com a troballa. Sense xarxa.

    .venv\\Scripts\\python.exe tests\\test_findings.py
"""
import os
import sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from argus import findings, tools


def email(answers, target="exemple.com"):
    """answers: nom -> (registres, error). La resta de noms no existeixen."""
    tools._resolve = lambda name, rtype: answers.get(name, ([], "NXDOMAIN"))
    obs = tools.email_auth(target)
    return [(f["severity"], f["title"]) for f in findings.extract([obs])]


def http(**kw):
    obs = {"tool": "http_fingerprint", "errors": {}, "status": 200, "headers": {}, **kw}
    return [f["title"] for f in findings.extract([obs])]


def main():
    spf = (["v=spf1 -all"], None)
    timeout = ([], "LifetimeTimeout")

    # Comprovat i absent -> troballa. Timeout -> res.
    assert email({"exemple.com": ([], None)}) == [("medium", "Sense SPF"), ("medium", "Sense DMARC")]
    assert email({"exemple.com": timeout, "_dmarc.exemple.com": timeout}) == []

    # DMARC: herència del domini pare, sp, monitoratge i pct.
    pare = {"www.exemple.com": spf, "_dmarc.exemple.com": (["v=DMARC1; p=reject"], None)}
    assert email(pare, "www.exemple.com") == []
    pare["_dmarc.exemple.com"] = (["v=DMARC1; p=reject; sp=none"], None)
    assert email(pare, "www.exemple.com") == [("low", "DMARC només en mode monitoratge")]
    parcial = {"exemple.com": spf, "_dmarc.exemple.com": (["v=DMARC1; p=quarantine; pct=5"], None)}
    assert email(parcial) == [("low", "DMARC aplicat parcialment")]

    # SPF +all és el més greu i surt primer.
    assert email({"exemple.com": (["v=spf1 +all"], None)})[0][0] == "high"
    assert email({"exemple.com": (["v=spf1 ~all"], None)}) == [("medium", "Sense DMARC")]

    # HTTP
    assert "Web sense HTTPS" in http(url="http://exemple.com/", errors={"https": "ConnectionError"})
    assert "Web sense HTTPS" not in http(url="http://exemple.com/", errors={"https": "ConnectTimeout"})
    assert http(url="https://exemple.com/", status=403) == []
    assert "Sense protecció contra clickjacking" not in http(
        url="https://exemple.com/", headers={"Content-Security-Policy": "frame-ancestors 'none'"})
    assert findings.extract([{"tool": "email_auth", "tool_error": "x"}]) == []
    print("OK: troballes")


if __name__ == "__main__":
    main()
