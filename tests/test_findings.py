"""Un error de xarxa mai pot acabar com a troballa. Sense xarxa.

    .venv\\Scripts\\python.exe tests\\test_findings.py
"""
import os
import sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from argus import findings, tools


def email(answers, target="exemple.com", mx=(["10 mail."], None)):
    """answers: nom -> (registres, error). La resta de noms no existeixen."""
    tools._resolve = lambda name, rtype: mx if rtype == "MX" else answers.get(name, ([], "NXDOMAIN"))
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

    assert email({"exemple.com": ([], None)}, mx=([], None))[1] == ("low", "Sense SPF")
    assert ("medium", "Sense SPF") in email({"exemple.com": ([], None)}, mx=timeout)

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

    amb_punts = {"tool": "email_auth", "target": "exemple.com", "te_spf": None, "te_dmarc": True,
                 "dmarc": "v=DMARC1; p=none", "dmarc_domain": "exemple.com"}
    assert findings.extract([amb_punts])[0]["value"] == "v=DMARC1; p=none"

    # El mateix problema en dos hosts surt un sol cop, amb totes dues evidències.
    dos = [{"tool": "http_fingerprint", "errors": {}, "status": 200, "url": f"https://{h}.exemple.com/",
            "headers": {"X-Frame-Options": "DENY", "Content-Security-Policy": "x"}} for h in ("a", "b")]
    (f,) = findings.extract(dos)
    assert f["title"] == "Falta HSTS" and "//a." in f["value"] and "//b." in f["value"]
    print("OK: troballes")


if __name__ == "__main__":
    main()
