"""Capa LLM agnòstica. Capa 0: Gemini via REST (només stdlib)."""
import os
import json
import time
import urllib.request
import urllib.error

_ENV_LOADED = False
RETRY_WAITS = (2, 6)  # segons d'espera abans de cada reintent


class LLMError(Exception):
    """L'LLM no ha respost bé (quota, caiguda, resposta buida o bloquejada)."""


def load_env(path=".env"):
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
    """Envia un prompt que demana JSON i retorna el text de resposta."""
    load_env()
    provider = provider or os.environ.get("ARGUS_LLM_PROVIDER", "gemini")
    if provider == "gemini":
        return _gemini(prompt)
    raise NotImplementedError(f"proveïdor '{provider}' encara no implementat (Capa 0 només Gemini)")


def _quota(body):
    """(segons d'espera que demana Gemini o None, quota diària esgotada?) d'un error 429."""
    try:
        details = json.loads(body)["error"]["details"]
        delay = next((d["retryDelay"] for d in details if "retryDelay" in d), None)
        ids = [v.get("quotaId", "") for d in details for v in d.get("violations", [])]
        return delay and min(float(delay.rstrip("s")) + 1, 65), any("PerDay" in i for i in ids)
    except (ValueError, KeyError, TypeError, AttributeError):
        return None, False


def _gemini(prompt, model="gemini-flash-lite-latest"):
    key = os.environ.get("GEMINI_API_KEY")
    if not key:
        raise RuntimeError("Falta GEMINI_API_KEY (posa-la a .env)")
    url = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent"
    body = json.dumps({
        "contents": [{"parts": [{"text": prompt}]}],
        "generationConfig": {"responseMimeType": "application/json"},
    }).encode("utf-8")
    req = urllib.request.Request(
        url, data=body,
        headers={"x-goog-api-key": key, "Content-Type": "application/json"},
    )
    for wait in (*RETRY_WAITS, None):
        try:
            with urllib.request.urlopen(req, timeout=60) as r:
                data = json.load(r)
            # Gemini pot partir una mateixa resposta en diversos trossos
            parts = data["candidates"][0]["content"]["parts"]
            return "".join(p["text"] for p in parts if "text" in p and not p.get("thought"))
        except urllib.error.HTTPError as e:
            error, transitori = f"HTTP {e.code}", e.code == 429 or e.code >= 500
            if e.code == 429:
                delay, esgotada = _quota(e.read())
                if esgotada:
                    error, transitori = "quota diària esgotada", False
                elif delay and wait is not None:
                    wait = delay
        except OSError as e:  # inclou URLError i timeouts
            error, transitori = type(e).__name__, True
        except (KeyError, IndexError, ValueError):
            error, transitori = "resposta buida o no vàlida", False
        if not transitori or wait is None:
            raise LLMError(f"Gemini: {error}")
        time.sleep(wait)
