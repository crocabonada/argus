"""Autorització de l'escaneig actiu. La decideix aquest codi, mai l'LLM."""
import ipaddress
import os

PATH = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                    "targets", "authorized.txt")


class NotAuthorized(Exception):
    pass


def require(target):
    """Retorna la IPv4 normalitzada o peta si no és a la llista (una IP per línia)."""
    ip = str(ipaddress.IPv4Address(target))
    try:
        with open(PATH, encoding="utf-8") as f:
            allowed = {line.split("#")[0].strip() for line in f}
    except FileNotFoundError:
        allowed = set()
    if ip not in allowed:
        raise NotAuthorized(f"{ip} no és a targets/authorized.txt")
    return ip
