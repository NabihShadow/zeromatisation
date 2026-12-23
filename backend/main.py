# main.py — ZeroTomatisation Backend (FastAPI) : IA, voix, vidéo, montage FFmpeg, Telegram, publication
# Les clés restent ICI (variables d'environnement OU coffre chiffré géré depuis l'app). Le navigateur n'envoie qu'un jeton Firebase.
#
# pip install fastapi uvicorn httpx firebase-admin python-multipart cryptography   (+ le programme ffmpeg installé)
#
# Variables OBLIGATOIRES : OWNER_EMAIL, ALLOWED_ORIGINS, PUBLIC_BASE_URL, FRONTEND_URL,
#                          SECRETS_MASTER (longue chaîne aléatoire : chiffre les clés saisies dans l'app)
# Variables optionnelles : OAUTH_STATE_SECRET, APP_ID, GEMINI_MODEL, DATA_DIR, MAX_UPLOAD_MB
# Les clés (Gemini, ElevenLabs, Higgsfield, Telegram, YouTube, TikTok) peuvent être soit en variables d'environnement
# (même nom que dans l'app), soit saisies dans l'app > « Automatisation » (stockées chiffrées côté serveur).
import asyncio
import base64
import hashlib
import hmac
import json
import math
import os
import re
import secrets as pysecrets
import shutil
import tempfile
import time
import unicodedata
import uuid
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from urllib.parse import urlencode

import firebase_admin
import httpx
from cryptography.fernet import Fernet, InvalidToken
from fastapi import FastAPI, File, Form, Header, HTTPException, Request, Response, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, HTMLResponse
from firebase_admin import auth as fb_auth, firestore
from pydantic import BaseModel, Field

if not firebase_admin._apps:
    firebase_admin.initialize_app()

APP_ID = os.environ.get("APP_ID", "zerotomatisation-v2")
OWNER_EMAIL = os.environ["OWNER_EMAIL"].lower()
ALLOWED_ORIGINS = [o.strip() for o in os.environ.get("ALLOWED_ORIGINS", "").split(",") if o.strip()]
PUBLIC_BASE_URL = os.environ.get("PUBLIC_BASE_URL", "").rstrip("/")
FRONTEND_URL = os.environ.get("FRONTEND_URL", "")
MAX_UPLOAD_BYTES = int(os.environ.get("MAX_UPLOAD_MB", "300")) * 1024 * 1024
DATA_DIR = os.environ.get("DATA_DIR") or os.path.join(tempfile.gettempdir(), "zt")
HF_BASE = "https://api.higgsfield.ai"
ELEVEN_BASE = "https://api.elevenlabs.io"
SUBTITLE_STYLE = "FontSize=13,Bold=1,Outline=2,Shadow=0,Alignment=2,MarginV=45"


@asynccontextmanager
async def lifespan(_app):
    _load_jobs()
    yield


app = FastAPI(title="ZeroTomatisation Backend", lifespan=lifespan)
app.add_middleware(
    CORSMiddleware,
    allow_origins=ALLOWED_ORIGINS,
    allow_methods=["GET", "POST"],
    allow_headers=["Authorization", "Content-Type"],
)

_db = None


def get_db():
    global _db
    if _db is None:
        _db = firestore.client()
    return _db


def now_iso():
    return datetime.now(timezone.utc).isoformat()


def pub_path(col):
    return f"artifacts/{APP_ID}/public/data/{col}"


def list_collection(path):
    try:
        return [d.to_dict() | {"id": d.id} for d in get_db().collection(path).stream()]
    except Exception:
        return []


# --------------------------------------------------------------------------- Auth
def _auth(authorization):
    """Vérifie le jeton Firebase (signé par Google) puis la liste blanche Firestore. Retourne (email, rôle)."""
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Jeton manquant")
    try:
        decoded = fb_auth.verify_id_token(authorization[7:])
    except Exception:
        raise HTTPException(status_code=401, detail="Jeton invalide")
    email = (decoded.get("email") or "").lower()
    if not email or not decoded.get("email_verified"):
        raise HTTPException(status_code=403, detail="E-mail non vérifié")
    if email == OWNER_EMAIL:
        return email, "Super Admin"
    snap = get_db().document(f"{pub_path('authorized_accounts')}/{email}").get()
    data = (snap.to_dict() or {}) if snap.exists else {}
    if data.get("status") != "active":
        raise HTTPException(status_code=403, detail="Accès refusé")
    return email, data.get("role") or "Opérateur"


def require_member(authorization, write=False):
    email, role = _auth(authorization)
    if write and role == "Lecteur":
        raise HTTPException(status_code=403, detail="Rôle Lecteur : action en lecture seule")
    return email


def require_owner(authorization):
    email, _ = _auth(authorization)
    if email != OWNER_EMAIL:
        raise HTTPException(status_code=403, detail="Réservé au propriétaire")
    return email


# --------------------------------------------------------------------------- Coffre de clés chiffré (côté serveur)
SECRET_FIELDS = {
    "ANTHROPIC_API_KEY": "Claude / Anthropic (cerveau principal : histoires, prompts, contrôle qualité)",
    "GEMINI_API_KEY": "Google Gemini (cerveau : histoires, prompts, choix de voix)",
    "ELEVENLABS_API_KEY": "ElevenLabs (voix-off)",
    "ELEVENLABS_VOICE_ID": "ElevenLabs : voix par défaut (optionnel, sinon l'agent choisit)",
    "HIGGSFIELD_KEY_ID": "Higgsfield : API Key ID",
    "HIGGSFIELD_KEY_SECRET": "Higgsfield : API Key Secret",
    "TELEGRAM_BOT_TOKEN": "Telegram : token du bot (@BotFather)",
    "YT_CLIENT_ID": "YouTube : OAuth Client ID",
    "YT_CLIENT_SECRET": "YouTube : OAuth Client Secret",
    "TIKTOK_CLIENT_KEY": "TikTok : Client Key",
    "TIKTOK_CLIENT_SECRET": "TikTok : Client Secret",
}
_store_cache = None


def _fernet():
    master = os.environ.get("SECRETS_MASTER", "")
    if not master:
        return None
    return Fernet(base64.urlsafe_b64encode(hashlib.sha256(master.encode()).digest()))


def _load_store(force=False):
    global _store_cache
    if _store_cache is not None and not force:
        return _store_cache
    out = {}
    f = _fernet()
    try:
        snap = get_db().document("zt_server_secrets/store").get()
        raw = (snap.to_dict() or {}) if snap.exists else {}
        for k, tok in raw.items():
            if f and k in SECRET_FIELDS:
                try:
                    out[k] = f.decrypt(tok.encode()).decode()
                except InvalidToken:
                    pass
    except Exception:
        out = {}
    _store_cache = out
    return out


def cfg(name, default=""):
    """Valeur d'une clé : variable d'environnement d'abord, sinon coffre chiffré."""
    v = os.environ.get(name, "")
    if v:
        return v
    return _load_store().get(name, default)


def _validate_secret(name, value):
    if name == "ELEVENLABS_VOICE_ID":
        if value.startswith("sk_"):
            return "Ceci est une clé API ElevenLabs, pas un Voice ID. Le Voice ID ressemble à pNInz6obpgDQGcFmaJgB."
        if not re.fullmatch(r"[A-Za-z0-9]{10,40}", value):
            return "Voice ID invalide (10 à 40 lettres/chiffres)."
    if name == "ANTHROPIC_API_KEY" and not value.startswith("sk-ant-"):
        return "Une clé Claude commence par sk-ant- (console.anthropic.com > API keys)."
    if name == "GEMINI_API_KEY" and not value.startswith("AIza"):
        return "Une clé Gemini commence par AIza."
    if name == "ELEVENLABS_API_KEY" and value.startswith("AIza"):
        return "Ceci ressemble à une clé Google, pas ElevenLabs."
    if name == "TELEGRAM_BOT_TOKEN" and not re.fullmatch(r"\d{6,}:[A-Za-z0-9_-]{30,}", value):
        return "Token Telegram invalide (format 123456:ABC…)."
    return ""


@app.get("/api/secrets")
async def secrets_status(authorization: str = Header(default=None)):
    require_owner(authorization)
    out = {}
    for name, label in SECRET_FIELDS.items():
        env = bool(os.environ.get(name))
        val = cfg(name)
        out[name] = {
            "label": label,
            "set": bool(val),
            "source": "env" if env else ("app" if val else ""),
            "hint": ("…" + val[-4:]) if val and len(val) >= 12 else ("••••" if val else ""),
        }
    return {"fields": out, "storeEnabled": _fernet() is not None}


class SecretsBody(BaseModel):
    values: dict[str, str]


@app.post("/api/secrets")
async def secrets_save(body: SecretsBody, authorization: str = Header(default=None)):
    """Enregistre (ou supprime avec "") des clés. Les valeurs ne sont JAMAIS renvoyées au navigateur."""
    global _store_cache
    require_owner(authorization)
    f = _fernet()
    if not f:
        raise HTTPException(status_code=503, detail="SECRETS_MASTER non défini sur le serveur")
    ref = get_db().document("zt_server_secrets/store")
    snap = ref.get()
    raw = dict((snap.to_dict() or {}) if snap.exists else {})
    for name, value in body.values.items():
        if name not in SECRET_FIELDS:
            raise HTTPException(status_code=400, detail=f"Clé inconnue : {name}")
        value = (value or "").strip()
        if len(value) > 600:
            raise HTTPException(status_code=400, detail=f"{name} : valeur trop longue")
        if value == "":
            raw.pop(name, None)
            continue
        err = _validate_secret(name, value)
        if err:
            raise HTTPException(status_code=400, detail=f"{name} : {err}")
        raw[name] = f.encrypt(value.encode()).decode()
    ref.set(raw)
    _store_cache = None
    return await secrets_status(authorization)


# --------------------------------------------------------------------------- Réglages d'automatisation
DEFAULT_SETTINGS = {
    "voice_mode": "auto",  # auto = l'agent choisit la voix ; fixed = ELEVENLABS_VOICE_ID
    "video_mode": "video",  # mode par défaut si confirm_cost = False : video | kenburns
    "video_model": "kling-video/v3/standard/text-to-video",
    "image_model": "higgsfield-ai/soul/standard",
    "video_resolution": "",
    "price_per_second_usd": 0.112,  # tarif Kling 3.0 annoncé par Higgsfield : à ajuster selon votre modèle
    "price_per_image_usd": 0.05,  # estimation à ajuster
    "confirm_cost": True,
    "monthly_cap_usd": 120,
    "yt_privacy": "private",
    "tt_privacy": "SELF_ONLY",
    "duration_seconds": 63,
    "gemini_model": os.environ.get("GEMINI_MODEL", "gemini-2.5-flash"),
    "llm_provider": "auto",  # auto = Claude si la clé existe, sinon Gemini
    "claude_model": os.environ.get("CLAUDE_MODEL", "claude-sonnet-5-5"),
}
SETTING_ENUMS = {
    "voice_mode": ("auto", "fixed"),
    "llm_provider": ("auto", "claude", "gemini"),
    "video_mode": ("video", "kenburns"),
    "yt_privacy": ("private", "unlisted", "public"),
    "tt_privacy": ("SELF_ONLY", "MUTUAL_FOLLOW_FRIENDS", "FOLLOWER_OF_CREATOR", "PUBLIC_TO_EVERYONE"),
}
MODEL_ID_RE = re.compile(r"[A-Za-z0-9._\-]+(/[A-Za-z0-9._\-]+){1,5}")


def get_settings():
    s = dict(DEFAULT_SETTINGS)
    try:
        snap = get_db().document("zt_server_config/settings").get()
        if snap.exists:
            s.update({k: v for k, v in (snap.to_dict() or {}).items() if k in DEFAULT_SETTINGS})
    except Exception:
        pass
    return s


@app.get("/api/settings")
async def settings_get(authorization: str = Header(default=None)):
    require_member(authorization)
    return get_settings()


class SettingsBody(BaseModel):
    values: dict


@app.post("/api/settings")
async def settings_save(body: SettingsBody, authorization: str = Header(default=None)):
    require_owner(authorization)
    cur = get_settings()
    for k, v in body.values.items():
        if k not in DEFAULT_SETTINGS:
            raise HTTPException(status_code=400, detail=f"Réglage inconnu : {k}")
        if k in SETTING_ENUMS and v not in SETTING_ENUMS[k]:
            raise HTTPException(status_code=400, detail=f"{k} : valeur invalide")
        if k in ("video_model", "image_model") and not MODEL_ID_RE.fullmatch(str(v)):
            raise HTTPException(status_code=400, detail=f"{k} : identifiant de modèle invalide")
        if k == "claude_model" and not re.fullmatch(r"[A-Za-z0-9._\-]{3,60}", str(v)):
            raise HTTPException(status_code=400, detail="claude_model invalide")
        if k == "gemini_model" and not re.fullmatch(r"[A-Za-z0-9._\-]{3,60}", str(v)):
            raise HTTPException(status_code=400, detail="gemini_model invalide")
        if k == "video_resolution" and v not in ("", "480p", "720p", "1080p"):
            raise HTTPException(status_code=400, detail="video_resolution invalide")
        if k in ("price_per_second_usd", "price_per_image_usd", "monthly_cap_usd", "duration_seconds"):
            try:
                v = float(v)
            except (TypeError, ValueError):
                raise HTTPException(status_code=400, detail=f"{k} : nombre attendu")
            if not (0 <= v <= 100000):
                raise HTTPException(status_code=400, detail=f"{k} hors limites")
            if k == "duration_seconds":
                v = int(max(20, min(120, v)))
        if k == "confirm_cost":
            v = bool(v)
        cur[k] = v
    get_db().document("zt_server_config/settings").set(cur)
    return cur


# --------------------------------------------------------------------------- Gemini
GEMINI_FREE_TIER_HELP = (
    "Gemini : le niveau gratuit n'est pas disponible pour ce projet Google. Activez la facturation sur le projet "
    "de la clé (aistudio.google.com > API keys > Set up billing) puis réessayez."
)


async def gemini_call(payload, model=None):
    key = cfg("GEMINI_API_KEY")
    if not key:
        raise HTTPException(status_code=503, detail="GEMINI_API_KEY non configurée")
    model = model or get_settings()["gemini_model"]
    url = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent"
    last = None
    for attempt in range(3):
        async with httpx.AsyncClient(timeout=120) as client:
            r = await client.post(url, json=payload, headers={"x-goog-api-key": key})
        if r.status_code == 200:
            return r
        last = r
        if r.status_code == 403 and "free tier" in (r.text or "").lower():
            raise HTTPException(status_code=402, detail=GEMINI_FREE_TIER_HELP)
        if r.status_code not in (429, 500, 502, 503, 504):
            break
        await asyncio.sleep(2 * (attempt + 1))
    raise HTTPException(status_code=502, detail=f"Gemini HTTP {last.status_code}: {(last.text or '')[:200]}")


CLAUDE_HELP = "Claude : vérifiez la clé (console.anthropic.com) et que le compte a du crédit (Billing)."


def _json_schema(sch):
    """Schéma style Gemini (types en majuscules) -> JSON Schema standard."""
    if isinstance(sch, dict):
        out = {}
        for k, v in sch.items():
            if k == "type" and isinstance(v, str):
                out[k] = v.lower()
            elif k in ("properties",) and isinstance(v, dict):
                out[k] = {a: _json_schema(b) for a, b in v.items()}
            else:
                out[k] = _json_schema(v)
        return out
    if isinstance(sch, list):
        return [_json_schema(x) for x in sch]
    return sch


def llm_provider():
    p = get_settings().get("llm_provider", "auto")
    if p == "auto":
        return "claude" if cfg("ANTHROPIC_API_KEY") else "gemini"
    return p


async def claude_json(system, user, schema, temperature=0.9):
    key = cfg("ANTHROPIC_API_KEY")
    if not key:
        raise HTTPException(status_code=503, detail="ANTHROPIC_API_KEY non configurée")
    body = {
        "model": get_settings().get("claude_model") or "claude-sonnet-5-5",
        "max_tokens": 8000,
        "temperature": min(float(temperature), 1.0),
        "system": system,
        "messages": [{"role": "user", "content": user}],
        "tools": [{"name": "rendre_resultat", "description": "Renvoie le résultat structuré.", "input_schema": _json_schema(schema)}],
        "tool_choice": {"type": "tool", "name": "rendre_resultat"},
    }
    headers = {"x-api-key": key, "anthropic-version": "2023-06-01", "content-type": "application/json"}
    last = None
    for attempt in range(3):
        async with httpx.AsyncClient(timeout=180) as client:
            r = await client.post("https://api.anthropic.com/v1/messages", json=body, headers=headers)
        if r.status_code == 200:
            for blk in r.json().get("content", []):
                if blk.get("type") == "tool_use":
                    return blk.get("input")
            return None
        last = r
        if r.status_code in (401, 402, 403):
            raise HTTPException(status_code=402, detail=f"{CLAUDE_HELP} (HTTP {r.status_code}: {(r.text or '')[:160]})")
        if r.status_code not in (429, 500, 502, 503, 529):
            break
        await asyncio.sleep(2 * (attempt + 1))
    raise HTTPException(status_code=502, detail=f"Claude HTTP {last.status_code}: {(last.text or '')[:200]}")


async def llm_json(system, user, schema, temperature=0.9):
    """Cerveau unique du pipeline : Claude (si clé) ou Gemini, avec repli automatique si l'un est en panne."""
    first = llm_provider()
    order = [first] + [x for x in ("claude", "gemini") if x != first and cfg("ANTHROPIC_API_KEY" if x == "claude" else "GEMINI_API_KEY")]
    err = None
    for prov in order:
        try:
            return await (claude_json if prov == "claude" else gemini_json)(system, user, schema, temperature)
        except HTTPException as e:
            err = e
    raise err


async def gemini_json(system, user, schema, temperature=0.9):
    r = await gemini_call({
        "contents": [{"role": "user", "parts": [{"text": user}]}],
        "systemInstruction": {"parts": [{"text": system}]},
        "generationConfig": {"temperature": temperature, "responseMimeType": "application/json", "responseSchema": schema},
    })
    try:
        text = r.json()["candidates"][0]["content"]["parts"][0]["text"]
        return json.loads(text)
    except Exception:
        return None


@app.post("/api/gemini")
async def gemini_proxy(request: Request, authorization: str = Header(default=None)):
    require_member(authorization, write=True)
    if not cfg("GEMINI_API_KEY"):
        raise HTTPException(status_code=503, detail="GEMINI_API_KEY non configurée")
    payload = await request.json()
    model = get_settings()["gemini_model"]
    url = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent"
    async with httpx.AsyncClient(timeout=120) as client:
        r = await client.post(url, json=payload, headers={"x-goog-api-key": cfg("GEMINI_API_KEY")})
    return Response(content=r.content, status_code=r.status_code, media_type="application/json")


# --------------------------------------------------------------------------- ElevenLabs
class VoiceRequest(BaseModel):
    text: str = Field(min_length=1, max_length=5000)
    voice_id: str | None = None


async def eleven_tts(text, voice_id):
    key = cfg("ELEVENLABS_API_KEY")
    if not key:
        raise HTTPException(status_code=503, detail="ELEVENLABS_API_KEY non configurée")
    if not voice_id or not re.fullmatch(r"[A-Za-z0-9]{10,40}", voice_id):
        raise HTTPException(status_code=400, detail="voice_id manquant ou invalide")
    async with httpx.AsyncClient(timeout=180) as client:
        r = await client.post(
            f"{ELEVEN_BASE}/v1/text-to-speech/{voice_id}",
            params={"output_format": "mp3_44100_128"},
            headers={"xi-api-key": key, "Content-Type": "application/json"},
            json={"text": text, "model_id": os.environ.get("ELEVENLABS_MODEL", "eleven_multilingual_v2")},
        )
    if r.status_code != 200:
        raise HTTPException(status_code=502, detail=f"ElevenLabs HTTP {r.status_code}: {r.text[:160]}")
    return r.content


@app.post("/api/voice")
async def voice_proxy(body: VoiceRequest, authorization: str = Header(default=None)):
    """Voix-off ElevenLabs (mp3). Les balises <break time="1.2s" /> du texte sont conservées."""
    require_member(authorization, write=True)
    audio = await eleven_tts(body.text, body.voice_id or cfg("ELEVENLABS_VOICE_ID"))
    return Response(content=audio, media_type="audio/mpeg")


async def eleven_voices():
    key = cfg("ELEVENLABS_API_KEY")
    if not key:
        raise HTTPException(status_code=503, detail="ELEVENLABS_API_KEY non configurée")
    async with httpx.AsyncClient(timeout=60) as client:
        r = await client.get(f"{ELEVEN_BASE}/v2/voices", params={"page_size": 100}, headers={"xi-api-key": key})
    if r.status_code != 200:
        raise HTTPException(status_code=502, detail=f"ElevenLabs voices HTTP {r.status_code}: {r.text[:160]}")
    out = []
    for v in r.json().get("voices", []):
        out.append({
            "voice_id": v.get("voice_id"),
            "name": v.get("name"),
            "category": v.get("category"),
            "labels": v.get("labels") or {},
            "description": (v.get("description") or "")[:160],
            "preview_url": v.get("preview_url"),
        })
    return out


@app.get("/api/voices")
async def voices_list(authorization: str = Header(default=None)):
    require_member(authorization)
    return {"voices": await eleven_voices()}


async def choose_voices(story, voices):
    """L'agent Gemini choisit la voix la plus adaptée parmi celles réellement disponibles. Retourne une liste ordonnée."""
    ids = [v["voice_id"] for v in voices if v.get("voice_id")]
    if not ids:
        raise HTTPException(status_code=502, detail="Aucune voix disponible sur ce compte ElevenLabs")
    compact = "\n".join(
        f"{v['voice_id']} | {v['name']} | {v.get('category')} | {', '.join(f'{k}:{x}' for k, x in (v.get('labels') or {}).items())} | {v.get('description', '')}"
        for v in voices[:80]
    )
    schema = {"type": "OBJECT", "properties": {"voice_id": {"type": "STRING"}, "reason": {"type": "STRING"}}, "required": ["voice_id", "reason"]}
    pick = None
    try:
        res = await llm_json(
            "Tu es directeur sonore. Choisis la voix de narration la plus adaptée (voix posée, crédible, capable de parler français "
            "avec le ton de l'histoire). Réponds uniquement avec un voice_id présent dans la liste.",
            f"Histoire : {story.get('title')} — {story.get('hook')}\nStyle : récit réaliste, tension, narration française.\n\nVOIX DISPONIBLES :\n{compact}",
            schema,
            temperature=0.3,
        )
        pick = (res or {}).get("voice_id")
    except HTTPException:
        pick = None
    order = [pick] if pick in ids else []
    order += [i for i in ids if i not in order][:4]  # repli : si la voix est refusée (plan gratuit), on essaie les suivantes
    return order


# --------------------------------------------------------------------------- Jetons OAuth (YouTube / TikTok)
PROVIDERS = {
    "youtube": {
        "auth_url": "https://accounts.google.com/o/oauth2/v2/auth",
        "token_url": "https://oauth2.googleapis.com/token",
        "scope": "https://www.googleapis.com/auth/youtube.upload",
    },
    "tiktok": {
        "auth_url": "https://www.tiktok.com/v2/auth/authorize/",
        "token_url": "https://open.tiktokapis.com/v2/oauth/token/",
        "scope": "user.info.basic,video.publish",
    },
}


def _state_secret():
    return os.environ.get("OAUTH_STATE_SECRET") or os.environ.get("SECRETS_MASTER", "")


def _client_creds(provider):
    if provider == "youtube":
        return cfg("YT_CLIENT_ID"), cfg("YT_CLIENT_SECRET")
    return cfg("TIKTOK_CLIENT_KEY"), cfg("TIKTOK_CLIENT_SECRET")


def _configured(provider):
    cid, secret = _client_creds(provider)
    return bool(cid and secret and PUBLIC_BASE_URL and _state_secret())


def _token_doc(provider):
    # Collection racine absente des règles Firestore : le navigateur ne peut pas la lire.
    return get_db().document(f"zt_server_tokens/{provider}")


def _get_refresh_token(provider):
    snap = _token_doc(provider).get()
    return (snap.to_dict() or {}).get("refresh_token") if snap.exists else None


def _redirect_uri(provider):
    return f"{PUBLIC_BASE_URL}/oauth/{provider}/callback"


def _sign_state(provider):
    body = base64.urlsafe_b64encode(json.dumps({"p": provider, "exp": int(time.time()) + 600}).encode()).decode()
    sig = hmac.new(_state_secret().encode(), body.encode(), hashlib.sha256).hexdigest()
    return f"{body}.{sig}"


def _check_state(state, provider):
    try:
        body, sig = state.rsplit(".", 1)
        good = hmac.new(_state_secret().encode(), body.encode(), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(sig, good):
            return False
        data = json.loads(base64.urlsafe_b64decode(body.encode()))
        return data.get("p") == provider and data.get("exp", 0) >= time.time()
    except Exception:
        return False


@app.get("/api/publish/status")
async def publish_status(authorization: str = Header(default=None)):
    require_member(authorization)
    out = {
        "gemini": bool(cfg("GEMINI_API_KEY")),
        "elevenlabs": bool(cfg("ELEVENLABS_API_KEY")),
        "maxUploadMb": MAX_UPLOAD_BYTES // (1024 * 1024),
    }
    for p in PROVIDERS:
        out[p] = {"configured": _configured(p), "connected": bool(_configured(p) and _get_refresh_token(p))}
    return out


@app.post("/api/oauth/{provider}/start")
async def oauth_start(provider: str, authorization: str = Header(default=None)):
    require_owner(authorization)
    if provider not in PROVIDERS:
        raise HTTPException(status_code=404, detail="Fournisseur inconnu")
    if not _configured(provider):
        raise HTTPException(status_code=503, detail="Client OAuth / PUBLIC_BASE_URL / SECRETS_MASTER non configurés")
    cid, _ = _client_creds(provider)
    cfg_p = PROVIDERS[provider]
    params = {"response_type": "code", "redirect_uri": _redirect_uri(provider), "scope": cfg_p["scope"], "state": _sign_state(provider)}
    if provider == "youtube":
        params.update({"client_id": cid, "access_type": "offline", "prompt": "consent"})
    else:
        params.update({"client_key": cid})
    return {"url": f"{cfg_p['auth_url']}?{urlencode(params)}"}


@app.get("/oauth/{provider}/callback")
async def oauth_callback(provider: str, code: str = "", state: str = "", error: str = ""):
    if provider not in PROVIDERS or not _configured(provider):
        raise HTTPException(status_code=404, detail="Introuvable")
    if error or not code or not _check_state(state, provider):
        return HTMLResponse("<h3>Connexion refusée ou expirée.</h3><p>Relancez depuis l'application.</p>", status_code=400)
    cid, secret = _client_creds(provider)
    form = {"code": code, "grant_type": "authorization_code", "redirect_uri": _redirect_uri(provider)}
    if provider == "youtube":
        form.update({"client_id": cid, "client_secret": secret})
    else:
        form.update({"client_key": cid, "client_secret": secret})
    async with httpx.AsyncClient(timeout=30) as client:
        r = await client.post(PROVIDERS[provider]["token_url"], data=form)
    data = r.json() if r.status_code == 200 else {}
    refresh = data.get("refresh_token")
    if not refresh:
        return HTMLResponse(f"<h3>Échec de l'échange du code (HTTP {r.status_code}).</h3>", status_code=502)
    _token_doc(provider).set({"refresh_token": refresh, "updatedAt": int(time.time())})
    back = f'<p><a href="{FRONTEND_URL}">Retour à l\'application</a></p>' if FRONTEND_URL else ""
    return HTMLResponse(f"<h3>{provider.capitalize()} connecté ✓</h3><p>Vous pouvez fermer cet onglet.</p>{back}")


async def _access_token(provider):
    refresh = _get_refresh_token(provider)
    if not refresh:
        raise HTTPException(status_code=409, detail=f"{provider} non connecté : cliquez sur « Connecter » dans l'app")
    cid, secret = _client_creds(provider)
    form = {"grant_type": "refresh_token", "refresh_token": refresh, "client_secret": secret}
    form["client_id" if provider == "youtube" else "client_key"] = cid
    async with httpx.AsyncClient(timeout=30) as client:
        r = await client.post(PROVIDERS[provider]["token_url"], data=form)
    data = r.json() if r.status_code == 200 else {}
    if not data.get("access_token"):
        raise HTTPException(status_code=502, detail=f"Jeton {provider} refusé (HTTP {r.status_code}) : reconnectez le compte")
    if data.get("refresh_token") and data["refresh_token"] != refresh:  # TikTok peut renouveler le refresh token
        _token_doc(provider).set({"refresh_token": data["refresh_token"], "updatedAt": int(time.time())})
    return data["access_token"]


# --------------------------------------------------------------------------- Publication
def _check_project(project_id):
    """Garde-fou côté serveur : on ne publie que ce qui est validé."""
    if not re.fullmatch(r"[A-Za-z0-9_\-]{4,80}", project_id or ""):
        raise HTTPException(status_code=400, detail="project_id invalide")
    snap = get_db().document(f"{pub_path('video_projects')}/{project_id}").get()
    proj = (snap.to_dict() or {}) if snap.exists else {}
    if proj.get("status") != "approved":
        raise HTTPException(status_code=409, detail="Projet non validé")
    if not proj.get("aigcLabeled"):
        raise HTTPException(status_code=409, detail="Label IA (AIGC) non activé sur ce projet")
    return proj


async def _save_upload(file: UploadFile):
    tmp = tempfile.NamedTemporaryFile(delete=False, suffix=".mp4")
    size = 0
    head = b""
    try:
        while True:
            chunk = await file.read(1024 * 1024)
            if not chunk:
                break
            if not head:
                head = chunk[:16]
            size += len(chunk)
            if size > MAX_UPLOAD_BYTES:
                raise HTTPException(status_code=413, detail=f"Fichier trop gros (max {MAX_UPLOAD_BYTES // (1024 * 1024)} Mo)")
            tmp.write(chunk)
    except Exception:
        tmp.close()
        os.unlink(tmp.name)
        raise
    tmp.close()
    if size == 0 or b"ftyp" not in head:
        os.unlink(tmp.name)
        raise HTTPException(status_code=400, detail="Fichier vide ou ce n'est pas un MP4")
    return tmp.name, size


async def _iter_file(path, start=0, length=None, step=1024 * 1024):
    with open(path, "rb") as f:
        f.seek(start)
        left = length
        while left is None or left > 0:
            data = f.read(step if left is None else min(step, left))
            if not data:
                break
            if left is not None:
                left -= len(data)
            yield data


async def yt_upload(path, size, title, description, privacy, synthetic):
    if not _configured("youtube"):
        raise HTTPException(status_code=503, detail="YouTube non configuré (clés Client ID/Secret)")
    token = await _access_token("youtube")
    desc = description if "#shorts" in (title + description).lower() else f"{description}\n\n#Shorts".strip()
    meta = {
        "snippet": {"title": title[:100], "description": desc[:4900], "categoryId": "22"},
        "status": {"privacyStatus": privacy, "selfDeclaredMadeForKids": False, "containsSyntheticMedia": bool(synthetic)},
    }
    async with httpx.AsyncClient(timeout=None) as client:
        init = await client.post(
            "https://www.googleapis.com/upload/youtube/v3/videos",
            params={"uploadType": "resumable", "part": "snippet,status"},
            headers={"Authorization": f"Bearer {token}", "X-Upload-Content-Length": str(size), "X-Upload-Content-Type": "video/mp4"},
            json=meta,
        )
        if init.status_code != 200 or not init.headers.get("Location"):
            raise HTTPException(status_code=502, detail=f"YouTube init HTTP {init.status_code}: {init.text[:200]}")
        put = await client.put(
            init.headers["Location"], content=_iter_file(path), headers={"Content-Length": str(size), "Content-Type": "video/mp4"}
        )
    if put.status_code not in (200, 201):
        raise HTTPException(status_code=502, detail=f"YouTube upload HTTP {put.status_code}: {put.text[:200]}")
    vid = put.json().get("id")
    return {"ok": True, "videoId": vid, "url": f"https://youtube.com/shorts/{vid}", "privacy": privacy}


TIKTOK_PRIVACY = ("SELF_ONLY", "MUTUAL_FOLLOW_FRIENDS", "FOLLOWER_OF_CREATOR", "PUBLIC_TO_EVERYONE")


async def tiktok_upload(path, size, caption, privacy, aigc):
    if not _configured("tiktok"):
        raise HTTPException(status_code=503, detail="TikTok non configuré (Client Key/Secret)")
    token = await _access_token("tiktok")
    auth_h = {"Authorization": f"Bearer {token}", "Content-Type": "application/json; charset=UTF-8"}
    base = "https://open.tiktokapis.com/v2/post/publish"
    async with httpx.AsyncClient(timeout=None) as client:
        ci = await client.post(f"{base}/creator_info/query/", headers=auth_h)
        options = ((ci.json().get("data") or {}).get("privacy_level_options") or []) if ci.status_code == 200 else []
        if options and privacy not in options:
            raise HTTPException(status_code=400, detail=f"Confidentialité non autorisée pour ce compte. Options : {', '.join(options)}")
        # Règles TikTok : <= 64 Mo en 1 bloc ; sinon blocs de 32 Mo (le dernier absorbe le reste).
        if size <= 64 * 1024 * 1024:
            chunk, total = size, 1
        else:
            chunk = 32 * 1024 * 1024
            total = size // chunk
        init = await client.post(
            f"{base}/video/init/",
            headers=auth_h,
            json={
                "post_info": {"title": caption[:2200], "privacy_level": privacy, "disable_duet": False,
                              "disable_comment": False, "disable_stitch": False, "is_aigc": bool(aigc)},
                "source_info": {"source": "FILE_UPLOAD", "video_size": size, "chunk_size": chunk, "total_chunk_count": total},
            },
        )
        idata = init.json() if init.content else {}
        err = idata.get("error") or {}
        if init.status_code != 200 or err.get("code") not in (None, "ok"):
            code = err.get("code", f"http_{init.status_code}")
            if code == "unaudited_client_can_only_post_to_private_accounts":
                raise HTTPException(status_code=403, detail="TikTok : app non auditée → publication possible uniquement en « Moi uniquement ». Demandez l'audit TikTok.")
            raise HTTPException(status_code=502, detail=f"TikTok init : {code} {err.get('message', '')[:160]}")
        publish_id = idata["data"]["publish_id"]
        upload_url = idata["data"]["upload_url"]
        for i in range(total):
            start = i * chunk
            end = size - 1 if i == total - 1 else start + chunk - 1
            length = end - start + 1
            put = await client.put(
                upload_url,
                content=_iter_file(path, start, length),
                headers={"Content-Type": "video/mp4", "Content-Length": str(length), "Content-Range": f"bytes {start}-{end}/{size}"},
            )
            if put.status_code not in (200, 201, 206):
                raise HTTPException(status_code=502, detail=f"TikTok upload bloc {i + 1}/{total} HTTP {put.status_code}")
        status, reason, post_id = "PROCESSING_UPLOAD", "", None
        for _ in range(10):
            st = await client.post(f"{base}/status/fetch/", headers=auth_h, json={"publish_id": publish_id})
            sd = (st.json().get("data") or {}) if st.status_code == 200 else {}
            status = sd.get("status", status)
            reason = sd.get("fail_reason", "")
            ids = sd.get("publicaly_available_post_id") or []
            post_id = ids[0] if ids else None
            if status in ("PUBLISH_COMPLETE", "FAILED"):
                break
            await asyncio.sleep(3)
    if status == "FAILED":
        raise HTTPException(status_code=502, detail=f"TikTok a refusé la vidéo : {reason or 'raison inconnue'}")
    return {"ok": True, "publishId": publish_id, "status": status, "postId": post_id, "privacy": privacy}


@app.post("/api/publish/youtube")
async def publish_youtube(
    authorization: str = Header(default=None),
    project_id: str = Form(...),
    title: str = Form(..., max_length=100),
    description: str = Form("", max_length=4900),
    privacy: str = Form("private"),
    synthetic: bool = Form(True),
    file: UploadFile = File(...),
):
    require_member(authorization, write=True)
    if privacy not in ("private", "unlisted", "public"):
        raise HTTPException(status_code=400, detail="privacy invalide")
    _check_project(project_id)
    if not _configured("youtube"):
        raise HTTPException(status_code=503, detail="YouTube non configuré (Client ID/Secret)")
    await _access_token("youtube")  # échoue tôt (409) si le compte n'est pas connecté
    path, size = await _save_upload(file)
    try:
        return await yt_upload(path, size, title, description, privacy, synthetic)
    finally:
        os.unlink(path)


@app.post("/api/publish/tiktok")
async def publish_tiktok(
    authorization: str = Header(default=None),
    project_id: str = Form(...),
    caption: str = Form(..., max_length=2200),
    privacy: str = Form("SELF_ONLY"),
    aigc: bool = Form(True),
    file: UploadFile = File(...),
):
    require_member(authorization, write=True)
    if privacy not in TIKTOK_PRIVACY:
        raise HTTPException(status_code=400, detail="privacy invalide")
    _check_project(project_id)
    if not _configured("tiktok"):
        raise HTTPException(status_code=503, detail="TikTok non configuré (Client Key/Secret)")
    await _access_token("tiktok")
    path, size = await _save_upload(file)
    try:
        return await tiktok_upload(path, size, caption, privacy, aigc)
    finally:
        os.unlink(path)


# --------------------------------------------------------------------------- Aides texte / durées / sous-titres
def strip_accents(s):
    return "".join(c for c in unicodedata.normalize("NFD", s) if unicodedata.category(c) != "Mn")


def tokens(text):
    t = re.sub(r"[^a-z0-9\s]", " ", strip_accents((text or "").lower()))
    return {w for w in t.split() if len(w) > 3}


def concept_similarity(candidate, registry):
    ct = tokens(candidate)
    best, closest = 0.0, None
    for st in registry:
        rt = tokens(f"{st.get('title', '')} {st.get('subject', '')} {st.get('conceptSignature', '')} {st.get('hook', '')}")
        if not ct or not rt:
            continue
        inter = len(ct & rt)
        sim = inter / (len(ct) + len(rt) - inter)
        if sim > best:
            best, closest = sim, st.get("title")
    return round(best * 100), closest


def parse_end_seconds(tc):
    m = re.findall(r"(\d{1,2}):(\d{2})", tc or "")
    if not m:
        return None
    mm, ss = m[-1]
    return int(mm) * 60 + int(ss)


def clean_speech(text):
    t = re.sub(r"\[\s*SILENCE[^\]]*\]", " ", text or "", flags=re.I)
    t = re.sub(r"<break[^>]*>", " ", t, flags=re.I)
    t = re.sub(r"[«»\"]", "", t)
    return re.sub(r"\s+", " ", t).strip()


def build_voice_text(scenes):
    def conv(m):
        sec = float(m.group(1) or 1)
        return f' <break time="{min(3.0, max(0.2, sec)):g}s" /> '

    parts = [re.sub(r"\[\s*SILENCE\s*([\d.]*)\s*s?\s*\]", conv, s.get("voiceoverFr", ""), flags=re.I) for s in scenes]
    return re.sub(r"[ \t]+", " ", " ".join(parts)).strip()[:4900]


def plan_durations(scenes, total):
    """Répartit la durée totale entre les scènes au prorata du texte (mots + silences)."""
    weights = []
    for s in scenes:
        raw = s.get("voiceoverFr", "")
        silences = sum(float(x or 1) for x in re.findall(r"\[\s*SILENCE\s*([\d.]*)\s*s?\s*\]", raw, flags=re.I))
        weights.append(max(3.0, len(clean_speech(raw).split()) + silences * 2.5))
    s_sum = sum(weights)
    durs = [max(2.0, total * w / s_sum) for w in weights]
    k = total / sum(durs)
    return [round(d * k, 3) for d in durs]


def fmt_srt(t):
    ms = int(round(t * 1000))
    return f"{ms // 3600000:02d}:{ms // 60000 % 60:02d}:{ms // 1000 % 60:02d},{ms % 1000:03d}"


def build_srt(scenes, durs):
    cues, t = [], 0.0
    for sc, d in zip(scenes, durs):
        words = clean_speech(sc.get("voiceoverFr", "")).split()
        if words:
            parts = math.ceil(len(words) / 6)
            size = math.ceil(len(words) / parts)
            chunks = [words[i:i + size] for i in range(0, len(words), size)]
            tw = len(words)
            cur = t
            for ch in chunks:
                span = d * len(ch) / tw
                cues.append((cur, cur + span, " ".join(ch)))
                cur += span
        t += d
    return "\n".join(f"{i}\n{fmt_srt(a)} --> {fmt_srt(b)}\n{txt}\n" for i, (a, b, txt) in enumerate(cues, 1))


# --------------------------------------------------------------------------- FFmpeg
async def run_cmd(cmd, cwd=None):
    proc = await asyncio.create_subprocess_exec(
        *cmd, cwd=cwd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT
    )
    out, _ = await proc.communicate()
    return proc.returncode, out.decode(errors="replace")


async def probe_duration(path):
    rc, out = await run_cmd(["ffprobe", "-v", "error", "-show_entries", "format=duration", "-of", "csv=p=0", path])
    try:
        return float(out.strip().splitlines()[-1])
    except Exception:
        raise RuntimeError(f"ffprobe illisible : {out[-200:]}")


async def build_segment(src, kind, dur, out, cwd, idx):
    common = ["-c:v", "libx264", "-preset", "veryfast", "-crf", "20", "-pix_fmt", "yuv420p", "-an", out]
    if kind == "video":
        vf = (f"scale=1080:1920:force_original_aspect_ratio=increase,crop=1080:1920,fps=30,"
              f"tpad=stop_mode=clone:stop_duration={dur:.2f},trim=duration={dur:.3f},setpts=PTS-STARTPTS,format=yuv420p")
        cmd = ["ffmpeg", "-y", "-i", src, "-vf", vf] + common
    else:
        frames = max(2, int(dur * 30))
        zoom = ("z='min(zoom+0.0007,1.2)'" if idx % 2 == 0 else "z='if(eq(on,0),1.2,max(zoom-0.0007,1.0))'")
        vf = (f"scale=1620:2880:force_original_aspect_ratio=increase,crop=1620:2880,"
              f"zoompan={zoom}:x='iw/2-(iw/zoom/2)':y='ih/2-(ih/zoom/2)':d={frames}:s=1080x1920:fps=30,format=yuv420p")
        cmd = ["ffmpeg", "-y", "-loop", "1", "-i", src, "-vf", vf, "-t", f"{dur:.3f}"] + common
    rc, log = await run_cmd(cmd, cwd=cwd)
    if rc != 0:
        raise RuntimeError(f"FFmpeg segment {idx + 1} : {log[-300:]}")


async def montage(job_dir, sources, kind, scenes, voice_path):
    """sources : fichiers (clips ou images) dans l'ordre des scènes. Retourne (chemin final.mp4, durée)."""
    total = await probe_duration(voice_path) + 0.4
    durs = plan_durations(scenes, total)
    with open(os.path.join(job_dir, "subs.srt"), "w", encoding="utf-8") as f:
        f.write(build_srt(scenes, durs))
    lines = []
    for i, (src, d) in enumerate(zip(sources, durs)):
        seg = f"seg_{i:02d}.mp4"
        await build_segment(os.path.basename(src), kind, d, seg, job_dir, i)
        lines.append(f"file '{seg}'")
    with open(os.path.join(job_dir, "list.txt"), "w") as f:
        f.write("\n".join(lines) + "\n")
    cmd = ["ffmpeg", "-y", "-f", "concat", "-safe", "0", "-i", "list.txt", "-i", os.path.basename(voice_path),
           "-vf", f"subtitles=subs.srt:force_style='{SUBTITLE_STYLE}'", "-map", "0:v", "-map", "1:a",
           "-c:v", "libx264", "-preset", "veryfast", "-crf", "23", "-pix_fmt", "yuv420p", "-c:a", "aac", "-b:a", "160k",
           "-t", f"{total:.3f}", "-movflags", "+faststart", "final.mp4"]
    rc, log = await run_cmd(cmd, cwd=job_dir)
    if rc != 0:
        raise RuntimeError(f"FFmpeg montage : {log[-300:]}")
    return os.path.join(job_dir, "final.mp4"), total


# --------------------------------------------------------------------------- Higgsfield (images / vidéo)
def hf_auth():
    kid, sec = cfg("HIGGSFIELD_KEY_ID"), cfg("HIGGSFIELD_KEY_SECRET")
    if not kid or not sec:
        raise RuntimeError("Clés Higgsfield manquantes (API Key ID + Secret)")
    return {"Authorization": f"Key {kid}:{sec}", "Content-Type": "application/json"}


async def hf_generate(model, payload, timeout_s=900):
    headers = hf_auth()
    async with httpx.AsyncClient(timeout=60, follow_redirects=True) as client:
        r = await client.post(f"{HF_BASE}/{model}", headers={**headers, "Idempotency-Key": uuid.uuid4().hex}, json=payload)
        if r.status_code != 200:
            raise RuntimeError(f"Higgsfield submit HTTP {r.status_code}: {r.text[:200]}")
        rid = (r.json() or {}).get("request_id")
        if not rid:
            raise RuntimeError("Higgsfield : request_id absent de la réponse")
        waited = 0
        while waited < timeout_s:
            st = await client.get(f"{HF_BASE}/requests/{rid}/status", headers=headers)
            data = st.json() if st.status_code == 200 else {}
            status = data.get("status")
            if status == "completed":
                url = (data.get("video") or {}).get("url") or next((i.get("url") for i in data.get("images") or []), None)
                if not url:
                    raise RuntimeError("Higgsfield : terminé mais aucune URL de média")
                return url
            if status in ("failed", "nsfw", "cancelled"):
                raise RuntimeError(f"Higgsfield : génération {status} (non facturée)")
            await asyncio.sleep(5)
            waited += 5
    raise RuntimeError("Higgsfield : délai dépassé (15 min)")


async def download(url, dest):
    async with httpx.AsyncClient(timeout=300, follow_redirects=True) as client:
        r = await client.get(url)
    if r.status_code != 200 or not r.content:
        raise RuntimeError(f"Téléchargement du média HTTP {r.status_code}")
    with open(dest, "wb") as f:
        f.write(r.content)


# --------------------------------------------------------------------------- Telegram
def tg_secret():
    token = cfg("TELEGRAM_BOT_TOKEN")
    return hmac.new((_state_secret() or "x").encode(), f"tg:{token}".encode(), hashlib.sha256).hexdigest()[:32]


async def tg(method, **payload):
    token = cfg("TELEGRAM_BOT_TOKEN")
    if not token:
        return None
    async with httpx.AsyncClient(timeout=60) as client:
        r = await client.post(f"https://api.telegram.org/bot{token}/{method}", json=payload)
    try:
        return r.json()
    except Exception:
        return None


async def tg_send(chat_id, text, buttons=None):
    payload = {"chat_id": chat_id, "text": text[:4000]}
    if buttons:
        payload["reply_markup"] = {"inline_keyboard": buttons}
    return await tg("sendMessage", **payload)


async def tg_send_video(chat_id, path, caption):
    token = cfg("TELEGRAM_BOT_TOKEN")
    if not token:
        return
    send_path = path
    if os.path.getsize(path) > 49 * 1024 * 1024:  # limite Telegram : on envoie une copie légère pour la validation
        send_path = os.path.join(os.path.dirname(path), "preview.mp4")
        await run_cmd(["ffmpeg", "-y", "-i", path, "-vf", "scale=540:960", "-crf", "30", "-preset", "veryfast", send_path])
    with open(send_path, "rb") as f:
        async with httpx.AsyncClient(timeout=300) as client:
            await client.post(
                f"https://api.telegram.org/bot{token}/sendVideo",
                data={"chat_id": str(chat_id), "caption": caption[:1000], "supports_streaming": "true"},
                files={"video": ("video.mp4", f, "video/mp4")},
            )


def paired_chats():
    try:
        snap = get_db().document("zt_server_config/telegram").get()
        return list((snap.to_dict() or {}).get("chat_ids", [])) if snap.exists else []
    except Exception:
        return []


@app.get("/api/telegram/status")
async def telegram_status(authorization: str = Header(default=None)):
    require_member(authorization)
    return {"configured": bool(cfg("TELEGRAM_BOT_TOKEN")), "paired": len(paired_chats()), "webhookUrl": f"{PUBLIC_BASE_URL}/telegram/webhook/…"}


@app.post("/api/telegram/setup")
async def telegram_setup(authorization: str = Header(default=None)):
    require_owner(authorization)
    if not cfg("TELEGRAM_BOT_TOKEN"):
        raise HTTPException(status_code=503, detail="TELEGRAM_BOT_TOKEN non configuré")
    if not PUBLIC_BASE_URL or not _state_secret():
        raise HTTPException(status_code=503, detail="PUBLIC_BASE_URL / SECRETS_MASTER manquants")
    me = await tg("getMe")
    if not me or not me.get("ok"):
        raise HTTPException(status_code=502, detail="Token Telegram refusé par Telegram")
    res = await tg("setWebhook", url=f"{PUBLIC_BASE_URL}/telegram/webhook/{tg_secret()}", secret_token=tg_secret(),
                   allowed_updates=["message", "callback_query"])
    if not res or not res.get("ok"):
        raise HTTPException(status_code=502, detail=f"setWebhook refusé : {(res or {}).get('description', '')}")
    return {"ok": True, "bot": (me.get("result") or {}).get("username")}


@app.post("/api/telegram/pair-code")
async def telegram_pair_code(authorization: str = Header(default=None)):
    require_owner(authorization)
    code = pysecrets.token_hex(3).upper()
    get_db().document("zt_server_config/pairing").set({"code": code, "exp": int(time.time()) + 600})
    return {"code": code, "expiresInSec": 600}


@app.post("/telegram/webhook/{secret}")
async def telegram_webhook(secret: str, request: Request):
    ok = hmac.compare_digest(secret, tg_secret()) and hmac.compare_digest(
        request.headers.get("x-telegram-bot-api-secret-token", ""), tg_secret()
    )
    if not cfg("TELEGRAM_BOT_TOKEN") or not ok:
        raise HTTPException(status_code=403, detail="Interdit")
    upd = await request.json()
    uid = upd.get("update_id")
    if uid in _seen_updates:
        return {"ok": True}
    _seen_updates.append(uid)
    del _seen_updates[:-300]
    _spawn(handle_update(upd))  # réponse immédiate à Telegram, traitement en arrière-plan
    return {"ok": True}


_seen_updates = []
HELP = (
    "Bienvenue ! Envoyez-moi une idée de vidéo (ex : « un marin oublié sur une île pendant 29 ans »).\n"
    "Je prépare l'histoire, vous montre le coût estimé, puis je génère voix + images/vidéo, je monte et je vous demande validation.\n\n"
    "/etat : derniers jobs\n/annuler : arrêter le job en cours"
)


async def handle_update(upd):
    try:
        if "callback_query" in upd:
            await handle_callback(upd["callback_query"])
            return
        msg = upd.get("message") or {}
        chat_id = (msg.get("chat") or {}).get("id")
        text = (msg.get("text") or "").strip()
        if chat_id is None or not text:
            return
        if text.startswith("/pair"):
            code = text.split(maxsplit=1)[1].strip().upper() if len(text.split()) > 1 else ""
            snap = get_db().document("zt_server_config/pairing").get()
            pd = (snap.to_dict() or {}) if snap.exists else {}
            if code and pd.get("code") == code and pd.get("exp", 0) >= time.time():
                ids = paired_chats()
                if chat_id not in ids:
                    ids.append(chat_id)
                get_db().document("zt_server_config/telegram").set({"chat_ids": ids})
                get_db().document("zt_server_config/pairing").set({"code": "", "exp": 0})
                await tg_send(chat_id, "✅ Appairé ! " + HELP)
            else:
                await tg_send(chat_id, "Code invalide ou expiré. Générez-en un nouveau dans l'app > Automatisation.")
            return
        if chat_id not in paired_chats():
            await tg_send(chat_id, "Accès refusé. Appairez ce chat : /pair CODE (code généré dans l'app).")
            return
        if text in ("/start", "/aide", "/help"):
            await tg_send(chat_id, HELP)
        elif text == "/etat":
            rows = sorted(JOBS.values(), key=lambda j: j["createdAt"], reverse=True)[:5]
            await tg_send(chat_id, "\n".join(f"{j['id']} — {j.get('title') or j['idea'][:30]} — {j['status']}" for j in rows) or "Aucun job.")
        elif text == "/annuler":
            running = [j for j in JOBS.values() if j["status"] in ACTIVE_STATUSES]
            for j in running:
                j["cancel"] = True
                if j["status"].startswith("awaiting"):
                    j["status"] = "cancelled"
                    _save_job(j)
            await tg_send(chat_id, f"Annulation demandée ({len(running)} job).")
        elif len(text) < 8:
            await tg_send(chat_id, "Décrivez un peu plus votre idée (au moins une phrase).")
        else:
            running = [j for j in JOBS.values() if j["status"] in ("story", "voice", "clips", "montage", "publishing")]
            if running:
                await tg_send(chat_id, "Un job est déjà en cours de production. Attendez sa fin ou /annuler.")
                return
            job = new_job(text, chat_id, "telegram")
            await tg_send(chat_id, f"👍 Idée reçue (job {job['id']}). J'écris l'histoire…")
            _spawn(phase_story(job))
    except Exception as e:  # ne jamais faire planter le webhook
        try:
            chat = ((upd.get("message") or {}).get("chat") or {}).get("id")
            if chat:
                await tg_send(chat, f"⚠️ Erreur interne : {str(e)[:200]}")
        except Exception:
            pass


async def handle_callback(cb):
    chat_id = ((cb.get("message") or {}).get("chat") or {}).get("id")
    data = cb.get("data") or ""
    await tg("answerCallbackQuery", callback_query_id=cb.get("id"))
    if chat_id not in paired_chats():
        return
    parts = data.split(":")
    job = JOBS.get(parts[1]) if len(parts) > 1 else None
    if not job:
        await tg_send(chat_id, "Job introuvable (le serveur a peut-être redémarré).")
        return
    err = await apply_action(job, parts[0], parts[2] if len(parts) > 2 else "")
    if err:
        await tg_send(chat_id, err)


# --------------------------------------------------------------------------- Jobs (pipeline complet)
JOBS = {}
TASKS = set()
ACTIVE_STATUSES = ("story", "awaiting_cost", "voice", "clips", "montage", "awaiting_approval", "publishing")
_prod_lock = None


def _spawn(coro):
    t = asyncio.create_task(coro)
    TASKS.add(t)
    t.add_done_callback(TASKS.discard)
    return t


def _lock():
    global _prod_lock
    if _prod_lock is None:
        _prod_lock = asyncio.Lock()
    return _prod_lock


def _public(job):
    return {k: v for k, v in job.items() if k not in ("dir", "cancel", "story")}


def _save_job(job):
    job["updatedAt"] = now_iso()
    try:
        get_db().document(f"zt_jobs/{job['id']}").set(_public(job))
    except Exception:
        pass


def _load_jobs():
    try:
        for d in get_db().collection("zt_jobs").stream():
            j = d.to_dict()
            if j.get("status") in ("story", "voice", "clips", "montage", "publishing"):
                j["status"] = "interrupted"
                j["error"] = "Serveur redémarré pendant le job."
            j["dir"] = os.path.join(DATA_DIR, j["id"])
            JOBS[j["id"]] = j
    except Exception:
        pass


def new_job(idea, chat_id, source):
    jid = uuid.uuid4().hex[:8]
    job = {"id": jid, "idea": idea[:600], "chatId": chat_id, "source": source, "status": "story", "title": "", "mode": "",
           "log": [], "estimates": {}, "results": {}, "error": "", "projectId": "", "createdAt": now_iso(),
           "dir": os.path.join(DATA_DIR, jid)}
    os.makedirs(job["dir"], exist_ok=True)
    JOBS[jid] = job
    # on ne garde que les 40 derniers en mémoire
    for old in sorted(JOBS.values(), key=lambda j: j["createdAt"])[:-40]:
        JOBS.pop(old["id"], None)
    _save_job(job)
    return job


def jlog(job, msg):
    job["log"].append(f"{datetime.now().strftime('%H:%M:%S')} {msg}")
    job["log"] = job["log"][-40:]
    _save_job(job)


class JobCancelled(Exception):
    pass


def check_cancel(job):
    if job.get("cancel"):
        raise JobCancelled()


async def notify(job, text, buttons=None):
    targets = [job["chatId"]] if job.get("chatId") else paired_chats()
    for cid in targets:
        try:
            await tg_send(cid, text, buttons)
        except Exception:
            pass


STORY_SCHEMA = {
    "type": "OBJECT",
    "properties": {
        "title": {"type": "STRING"}, "subject": {"type": "STRING"}, "conceptSignature": {"type": "STRING"},
        "hook": {"type": "STRING"}, "realContextNote": {"type": "STRING"},
        "factsToVerify": {"type": "ARRAY", "items": {"type": "STRING"}},
        "characterAnchorEn": {"type": "STRING"}, "fullStoryFr": {"type": "STRING"},
        "scenes": {"type": "ARRAY", "items": {"type": "OBJECT", "properties": {
            "sceneNumber": {"type": "INTEGER"}, "timecode": {"type": "STRING"}, "camera": {"type": "STRING"},
            "videoPromptEn": {"type": "STRING"}, "voiceoverFr": {"type": "STRING"}, "soundAndSilence": {"type": "STRING"}},
            "required": ["sceneNumber", "timecode", "camera", "videoPromptEn", "voiceoverFr", "soundAndSilence"]}},
        "tiktokFr": {"type": "OBJECT", "properties": {"title": {"type": "STRING"}, "caption": {"type": "STRING"},
                     "hashtags": {"type": "STRING"}, "bestTime": {"type": "STRING"}},
                     "required": ["title", "caption", "hashtags", "bestTime"]},
        "youtubeShorts": {"type": "OBJECT", "properties": {"title": {"type": "STRING"}, "description": {"type": "STRING"},
                          "loopHook": {"type": "STRING"}}, "required": ["title", "description", "loopHook"]},
    },
    "required": ["title", "subject", "conceptSignature", "hook", "realContextNote", "factsToVerify", "characterAnchorEn",
                 "fullStoryFr", "scenes", "tiktokFr", "youtubeShorts"],
}


def memory_rules(limit=12):
    """Règles validées par l'humain (promotedRule) + derniers échecs, injectés dans le prompt de l'agent."""
    try:
        mem = list_collection(pub_path("memories"))
    except Exception:
        return ""
    rules = [m for m in mem if m.get("promotedRule")]
    fails = sorted([m for m in mem if m.get("layer") == "failure"], key=lambda m: str(m.get("createdAt")), reverse=True)[:4]
    lines = [f"- RÈGLE : {m.get('title')} — {str(m.get('content'))[:220]}" for m in rules[:limit]]
    lines += [f"- ÉCHEC RÉCENT À ÉVITER : {str(m.get('content'))[:160]}" for m in fails]
    return "\n".join(lines)


async def generate_story(idea, duration, registry):
    lessons = memory_rules()
    forbidden = "\n".join(f"{i + 1}. [{s.get('title')}] — {(s.get('subject') or '')[:110]}" for i, s in enumerate(registry[:150]))
    end_tc = f"{duration // 60:02d}:{duration % 60:02d}"
    system = f"""Tu es l'agent "Story & Prompt Architect" de ZeroTomatisation.
Écris une HISTOIRE RÉALISTE COMPLÈTE (fait réel vérifiable ou récit réaliste crédible, jamais cliché) et son découpage pour génération vidéo IA + voix-off française.
RÈGLES : 1) ANTI-RÉPÉTITION : n'utilise jamais un sujet de la LISTE INTERDITE. 2) Durée totale exactement {duration} secondes, 8 scènes de 6 à 9 secondes, timecodes MM:SS-MM:SS contigus, dernière scène finissant à {end_tc}.
3) Chaque scène : "videoPromptEn" en ANGLAIS précis (cadrage, lumière 35mm photoréaliste, mouvement de caméra lent, aucun geste complexe des doigts, vertical 9:16, même personnage et tenue décrits à l'identique via characterAnchorEn).
4) Narration FR captivante : hook choc dans les 2 premières secondes, au moins un silence [SILENCE 1.2s], fin qui boucle sur le début.
5) VÉRACITÉ : n'invente jamais date, nom, lieu ou chiffre ; liste dans "factsToVerify" chaque affirmation à vérifier par un humain ; si c'est une fiction, dis-le dans "realContextNote"."""
    if lessons:
        system += "\n\n=== MÉMOIRE DU PROJET (à respecter) ===\n" + lessons
    base = f"Idée / direction de l'utilisateur : {idea}\n\n=== LISTE INTERDITE ===\n{forbidden or 'Aucune'}\n\nRéponds uniquement en JSON conforme au schéma."
    best, feedback = None, ""
    for _ in range(3):
        parsed = await llm_json(system, base + feedback, STORY_SCHEMA)
        if not parsed or not isinstance(parsed.get("scenes"), list):
            feedback = "\n\nCORRECTION : JSON invalide, respecte exactement le schéma."
            continue
        sim, closest = concept_similarity(f"{parsed.get('title')} {parsed.get('subject')} {parsed.get('conceptSignature')} {parsed.get('hook')}", registry)
        problems = []
        n = len(parsed["scenes"])
        if n < 6 or n > 10:
            problems.append(f"{n} scènes au lieu de 8")
        ends = [e for e in (parse_end_seconds(s.get("timecode")) for s in parsed["scenes"]) if e is not None]
        if ends and abs(max(ends) - duration) > 3:
            problems.append(f"durée {max(ends)}s au lieu de {duration}s")
        if sim >= 25:
            problems.append(f"trop proche de « {closest} » ({sim}%)")
        cand = (parsed, sim, problems)
        if best is None or len(problems) < len(best[2]):
            best = cand
        if not problems:
            break
        feedback = f"\n\nCORRECTION (proposition rejetée) : {' ; '.join(problems)}. Propose une histoire DIFFÉRENTE."
    if not best:
        raise RuntimeError("Gemini n'a renvoyé aucun JSON exploitable après 3 tentatives")
    return best


def month_spend():
    key = now_iso()[:7]
    return sum(float(c.get("amountUsd") or 0) for c in list_collection(pub_path("cost_entries")) if str(c.get("createdAt", "")).startswith(key))


def add_cost(label, amount):
    get_db().document(f"{pub_path('cost_entries')}/{uuid.uuid4().hex}").set(
        {"label": label, "category": "Vidéo IA", "amountUsd": round(float(amount), 2), "createdAt": now_iso()})


async def phase_story(job):
    """Histoire + registre anti-doublon + projet visible dans l'app, puis estimation du coût."""
    try:
        s = get_settings()
        jlog(job, "Gemini : écriture de l'histoire…")
        registry = list_collection(pub_path("story_registry"))
        registry.sort(key=lambda x: str(x.get("createdAt", "")), reverse=True)
        story, sim, problems = await generate_story(job["idea"], int(s["duration_seconds"]), registry)
        check_cancel(job)
        job["story"] = story
        job["title"] = story["title"]
        scenes = story["scenes"]
        record = {**story, "niche": "Telegram", "style": "Cinéma 35mm", "targetModel": "Higgsfield",
                  "durationSeconds": int(s["duration_seconds"]), "noveltyScore": max(0, 100 - sim),
                  "qualityWarnings": problems, "createdAt": now_iso()}
        get_db().document(f"{pub_path('story_registry')}/{job['id']}").set(record)
        pid = f"tg_{job['id']}"
        get_db().document(f"{pub_path('video_projects')}/{pid}").set({
            "topic": story["subject"], "duration": int(s["duration_seconds"]), "title": story["tiktokFr"]["title"],
            "tiktokCaption": story["tiktokFr"]["caption"], "hashtags": story["tiktokFr"]["hashtags"],
            "bestTime": story["tiktokFr"]["bestTime"], "youtubeTitle": story["youtubeShorts"]["title"],
            "youtubeDescription": story["youtubeShorts"]["description"], "youtubeLoopHook": story["youtubeShorts"]["loopHook"],
            "targetModel": "Higgsfield", "estimatedCost": 0,
            "shots": [{"time": sc["timecode"], "plan": sc["camera"], "visual": sc["videoPromptEn"],
                       "dialogue": sc["voiceoverFr"], "sound": sc["soundAndSilence"]} for sc in scenes],
            "niche": "Telegram", "characterAnchorEn": story["characterAnchorEn"], "stages": {},
            "factsToVerify": story["factsToVerify"], "factChecked": False, "aigcLabeled": False,
            "status": "pending_approval", "source": "telegram", "createdAt": now_iso()})
        job["projectId"] = pid
        total = int(s["duration_seconds"])
        durs = [min(15, max(4, math.ceil(d))) for d in plan_durations(scenes, total)]
        job["estimates"] = {
            "video": round(sum(durs) * float(s["price_per_second_usd"]), 2),
            "kenburns": round(len(scenes) * float(s["price_per_image_usd"]), 2),
            "spentThisMonth": round(month_spend(), 2), "cap": float(s["monthly_cap_usd"]),
        }
        facts = "\n".join(f"• {f}" for f in story["factsToVerify"][:8]) or "—"
        jlog(job, f"Histoire prête : {story['title']}")
        if s["confirm_cost"]:
            job["status"] = "awaiting_cost"
            _save_job(job)
            e = job["estimates"]
            await notify(job, f"📖 {story['title']}\n\n{story['hook']}\n\nÀ vérifier :\n{facts}\n\n💰 Coût estimé (à vérifier sur votre console Higgsfield) :\n"
                              f"🎬 Vidéo : ~${e['video']}\n🖼️ Images animées : ~${e['kenburns']}\nDépensé ce mois : ${e['spentThisMonth']} / ${e['cap']}",
                         [[{"text": f"🎬 Vidéo ~${e['video']}", "callback_data": f"m:{job['id']}:video"},
                           {"text": f"🖼️ Images ~${e['kenburns']}", "callback_data": f"m:{job['id']}:kenburns"}],
                          [{"text": "✖ Annuler", "callback_data": f"x:{job['id']}"}]])
        else:
            await start_produce(job, s["video_mode"])
    except JobCancelled:
        job["status"] = "cancelled"
        _save_job(job)
    except Exception as e:
        await fail_job(job, e)


async def fail_job(job, e):
    detail = e.detail if isinstance(e, HTTPException) else str(e)
    job["status"] = "failed"
    job["error"] = str(detail)[:400]
    jlog(job, f"ÉCHEC : {job['error']}")
    try:  # mémoire d'échecs : la prochaine génération en tient compte
        get_db().document(f"{pub_path('memories')}/fail_{job['id']}").set({
            "layer": "failure", "title": f"Échec job {job['id']} ({job.get('status')})", "content": job["error"],
            "promotedRule": False, "ruleVersion": 1, "createdAt": now_iso()})
    except Exception:
        pass
    await notify(job, f"❌ Échec ({job['id']}) : {job['error']}")


async def start_produce(job, mode):
    s = get_settings()
    cost = job["estimates"].get(mode, 0)
    if job["estimates"].get("spentThisMonth", 0) + cost > float(s["monthly_cap_usd"]):
        job["status"] = "failed"
        job["error"] = f"Plafond mensuel ${s['monthly_cap_usd']} dépassé (dépensé {job['estimates'].get('spentThisMonth')} + estimé {cost})."
        _save_job(job)
        await notify(job, "⛔ " + job["error"])
        return
    job["mode"] = mode
    job["status"] = "voice"
    _save_job(job)
    _spawn(phase_produce(job))


async def phase_produce(job):
    try:
        async with _lock():  # une seule production à la fois (protège le budget)
            s = get_settings()
            story, scenes, d = job["story"], job["story"]["scenes"], job["dir"]
            os.makedirs(d, exist_ok=True)
            # 1) voix-off : l'agent choisit la voix parmi celles disponibles
            jlog(job, "ElevenLabs : choix de la voix et synthèse…")
            if s["voice_mode"] == "fixed" and cfg("ELEVENLABS_VOICE_ID"):
                order = [cfg("ELEVENLABS_VOICE_ID")]
                names = {}
            else:
                voices = await eleven_voices()
                names = {v["voice_id"]: v["name"] for v in voices}
                order = await choose_voices(story, voices)
            text, audio, used = build_voice_text(scenes), None, None
            for vid in order:
                try:
                    audio = await eleven_tts(text, vid)
                    used = vid
                    break
                except HTTPException as e:
                    jlog(job, f"Voix {names.get(vid, vid)} refusée ({str(e.detail)[:80]}) → suivante")
            if not audio:
                raise RuntimeError("Aucune voix utilisable avec ce compte ElevenLabs (plan gratuit : seules les voix par défaut passent par l'API).")
            voice_path = os.path.join(d, "voice.mp3")
            with open(voice_path, "wb") as f:
                f.write(audio)
            job["results"]["voice"] = names.get(used, used)
            jlog(job, f"Voix retenue : {job['results']['voice']}")
            check_cancel(job)
            # 2) clips ou images (Higgsfield), 3 en parallèle
            job["status"] = "clips"
            _save_job(job)
            total = await probe_duration(voice_path) + 0.4
            durs = plan_durations(scenes, total)
            kind = "video" if job["mode"] == "video" else "image"
            sem = asyncio.Semaphore(3)
            done = []

            async def one(i, sc):
                async with sem:
                    check_cancel(job)
                    prompt = sc["videoPromptEn"]
                    if story.get("characterAnchorEn") and story["characterAnchorEn"][:40] not in prompt:
                        prompt = f"{prompt} Character: {story['characterAnchorEn']}"
                    if kind == "video":
                        pl = {"prompt": prompt, "aspect_ratio": "9:16", "duration": min(15, max(4, math.ceil(durs[i])))}
                        if s["video_resolution"]:
                            pl["resolution"] = s["video_resolution"]
                        model = s["video_model"]
                    else:
                        pl = {"prompt": prompt, "aspect_ratio": "9:16"}
                        model = s["image_model"]
                    last = None
                    for attempt in range(2):
                        try:
                            url = await hf_generate(model, pl)
                            dest = os.path.join(d, f"src_{i:02d}.{'mp4' if kind == 'video' else 'jpg'}")
                            await download(url, dest)
                            done.append(i)
                            jlog(job, f"Scène {len(done)}/{len(scenes)} générée")
                            return dest
                        except Exception as e:  # une relance (les échecs ne sont pas facturés par Higgsfield)
                            last = e
                    raise RuntimeError(f"Scène {i + 1} : {last}")

            sources = await asyncio.gather(*[one(i, sc) for i, sc in enumerate(scenes)])
            spent = job["estimates"].get(job["mode"], 0)
            add_cost(f"Higgsfield {kind} ({job['id']}) — estimé", spent)
            # 3) montage FFmpeg
            job["status"] = "montage"
            _save_job(job)
            jlog(job, "FFmpeg : montage 9:16 + voix + sous-titres…")
            final, dur = await montage(d, sources, kind, scenes, voice_path)
            job["results"]["duration"] = round(dur, 1)
            job["results"]["sizeMb"] = round(os.path.getsize(final) / 1048576, 1)
        # 4) validation humaine
        job["status"] = "awaiting_approval"
        _save_job(job)
        jlog(job, "Vidéo prête : validation requise")
        s = get_settings()
        facts = "\n".join(f"• {f}" for f in story["factsToVerify"][:8]) or "—"
        for cid in ([job["chatId"]] if job.get("chatId") else paired_chats()):
            await tg_send_video(cid, final, f"{story['tiktokFr']['title']}\n({job['results']['duration']}s)")
        await notify(job, f"✅ Vidéo prête.\n\nVérifiez ces faits avant de publier :\n{facts}\n\nPublication : YouTube={s['yt_privacy']} • TikTok={s['tt_privacy']}\n"
                          "Label IA envoyé automatiquement aux deux plateformes.",
                     [[{"text": "✅ Publier", "callback_data": f"p:{job['id']}"},
                       {"text": "❌ Refuser", "callback_data": f"r:{job['id']}"}]])
    except JobCancelled:
        job["status"] = "cancelled"
        _save_job(job)
    except Exception as e:
        await fail_job(job, e)


async def apply_action(job, action, arg=""):
    """Actions communes Telegram + web. Retourne un message d'erreur ou ''."""
    st = job["status"]
    if action == "m":
        if st != "awaiting_cost":
            return "Ce job n'attend pas de choix de mode."
        if arg not in ("video", "kenburns"):
            return "Mode inconnu."
        await start_produce(job, arg)
        return ""
    if action == "x":
        job["cancel"] = True
        if st in ("awaiting_cost", "awaiting_approval"):
            job["status"] = "cancelled"
            _save_job(job)
        return ""
    if action == "r":
        if st != "awaiting_approval":
            return "Rien à refuser."
        job["status"] = "rejected"
        _save_job(job)
        get_db().document(f"{pub_path('video_projects')}/{job['projectId']}").set({"status": "rejected"}, merge=True)
        await notify(job, "Vidéo refusée, rien n'a été publié.")
        return ""
    if action == "p":
        if st != "awaiting_approval":
            return "Cette vidéo n'attend pas de validation."
        job["status"] = "publishing"
        _save_job(job)
        _spawn(phase_publish(job))
        return ""
    return "Action inconnue."


async def phase_publish(job):
    try:
        s, story = get_settings(), job["story"]
        # la validation humaine donne les 3 conditions du garde-fou : approuvé + label IA + faits vérifiés
        get_db().document(f"{pub_path('video_projects')}/{job['projectId']}").set(
            {"status": "approved", "aigcLabeled": True, "factChecked": True, "decidedAt": now_iso()}, merge=True)
        _check_project(job["projectId"])
        final = os.path.join(job["dir"], "final.mp4")
        if not os.path.exists(final):
            raise RuntimeError("Fichier final introuvable (serveur redémarré ? fournissez un DATA_DIR persistant).")
        size = os.path.getsize(final)
        lines, stages, extra = [], {}, {}
        if _configured("youtube") and _get_refresh_token("youtube"):
            try:
                r = await yt_upload(final, size, story["youtubeShorts"]["title"],
                                    f"{story['youtubeShorts']['description']}\n\n{story['tiktokFr']['hashtags']}", s["yt_privacy"], True)
                job["results"]["youtube"] = r["url"]
                extra["youtubeUrl"] = r["url"]
                if r["privacy"] == "public":
                    stages["shorts"] = True
                lines.append(f"YouTube ({r['privacy']}) : {r['url']}")
            except HTTPException as e:
                lines.append(f"YouTube ✖ {e.detail}")
        else:
            lines.append("YouTube : non connecté (app > Automatisation).")
        if _configured("tiktok") and _get_refresh_token("tiktok"):
            try:
                cap = f"{story['tiktokFr']['title']}\n{story['tiktokFr']['caption']} {story['tiktokFr']['hashtags']}"
                r = await tiktok_upload(final, size, cap, s["tt_privacy"], True)
                job["results"]["tiktok"] = r["status"]
                extra["tiktokPublishId"] = r["publishId"]
                if r["privacy"] == "PUBLIC_TO_EVERYONE":
                    stages["tiktok"] = True
                lines.append(f"TikTok ({r['privacy']}) : {r['status']}")
            except HTTPException as e:
                lines.append(f"TikTok ✖ {e.detail}")
        else:
            lines.append("TikTok : non connecté (app > Automatisation).")
        if stages or extra:
            get_db().document(f"{pub_path('video_projects')}/{job['projectId']}").set({"stages": stages, **extra}, merge=True)
        job["status"] = "done"
        jlog(job, "Publication terminée")
        priv = any("(private)" in l or "SELF_ONLY" in l for l in lines)
        await notify(job, "🚀 Résultat :\n" + "\n".join(lines) + ("\n\nℹ️ Envoyée en privé : passez-la en public depuis l'app YouTube/TikTok (tant que l'audit n'est pas passé)." if priv else ""))
    except Exception as e:
        await fail_job(job, e)


# --------------------------------------------------------------------------- API web des jobs
class JobBody(BaseModel):
    idea: str = Field(min_length=8, max_length=600)


class JobActionBody(BaseModel):
    action: str
    arg: str = ""


@app.get("/api/automation/status")
async def automation_status(authorization: str = Header(default=None)):
    require_member(authorization)
    return {
        "ffmpeg": bool(shutil.which("ffmpeg") and shutil.which("ffprobe")),
        "keys": {k: bool(cfg(k)) for k in SECRET_FIELDS},
        "telegram": {"configured": bool(cfg("TELEGRAM_BOT_TOKEN")), "paired": len(paired_chats())},
        "youtube": {"configured": _configured("youtube"), "connected": bool(_configured("youtube") and _get_refresh_token("youtube"))},
        "tiktok": {"configured": _configured("tiktok"), "connected": bool(_configured("tiktok") and _get_refresh_token("tiktok"))},
        "spentThisMonth": round(month_spend(), 2),
    }


@app.post("/api/jobs")
async def jobs_create(body: JobBody, authorization: str = Header(default=None)):
    require_member(authorization, write=True)
    if not shutil.which("ffmpeg"):
        raise HTTPException(status_code=503, detail="FFmpeg n'est pas installé sur le serveur")
    if any(j["status"] in ("story", "voice", "clips", "montage", "publishing") for j in JOBS.values()):
        raise HTTPException(status_code=409, detail="Un job est déjà en production")
    job = new_job(body.idea, None, "web")
    _spawn(phase_story(job))
    return _public(job)


@app.get("/api/jobs")
async def jobs_list(authorization: str = Header(default=None)):
    require_member(authorization)
    return {"jobs": [_public(j) for j in sorted(JOBS.values(), key=lambda j: j["createdAt"], reverse=True)[:15]]}


@app.post("/api/jobs/{job_id}/action")
async def jobs_action(job_id: str, body: JobActionBody, authorization: str = Header(default=None)):
    require_member(authorization, write=True)
    job = JOBS.get(job_id)
    if not job:
        raise HTTPException(status_code=404, detail="Job introuvable")
    err = await apply_action(job, body.action, body.arg)
    if err:
        raise HTTPException(status_code=409, detail=err)
    return _public(job)


@app.get("/api/jobs/{job_id}/video")
async def jobs_video(job_id: str, authorization: str = Header(default=None)):
    require_member(authorization)
    job = JOBS.get(job_id)
    path = os.path.join(job["dir"], "final.mp4") if job else ""
    if not job or not os.path.exists(path):
        raise HTTPException(status_code=404, detail="Vidéo introuvable")
    return FileResponse(path, media_type="video/mp4", filename=f"{job_id}.mp4")
