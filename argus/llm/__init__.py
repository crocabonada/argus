"""Capa LLM agnòstica. Capa 0: Gemini via REST (només stdlib)."""
import os
import json
import urllib.request
import urllib.error

_ENV_LOADED = False


def _load_env(path=".env"):
    global _ENV_LOADED
    if _ENV_LOADED or not os.path.exists(path):
        _ENV_LOADED = True
        return
    for line in open(path, encoding="utf-8"):
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            k, v = line.split("=", 1)
            os.environ.setdefault(k.strip(), v.strip())
    _ENV_LOADED = True


def ask(prompt, provider=None):
    """Envia un prompt a l'LLM i retorna el text de resposta."""
    _load_env()
    provider = provider or os.environ.get("ARGUS_LLM_PROVIDER", "gemini")
    if provider == "gemini":
        return _gemini(prompt)
    raise NotImplementedError(f"proveïdor '{provider}' encara no implementat (Capa 0 només Gemini)")


def _gemini(prompt, model="gemini-flash-lite-latest"):
    key = os.environ.get("GEMINI_API_KEY")
    if not key:
        raise RuntimeError("Falta GEMINI_API_KEY (posa-la a .env)")
    url = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent"
    body = json.dumps({"contents": [{"parts": [{"text": prompt}]}]}).encode("utf-8")
    req = urllib.request.Request(
        url, data=body,
        headers={"x-goog-api-key": key, "Content-Type": "application/json"},
    )
    with urllib.request.urlopen(req, timeout=60) as r:
        data = json.load(r)
    return data["candidates"][0]["content"]["parts"][0]["text"]
