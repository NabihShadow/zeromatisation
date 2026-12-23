import React, { useState, useEffect, useCallback, useMemo, useRef } from 'react';
import { initializeApp, getApps } from 'firebase/app';
import {
  getAuth,
  GoogleAuthProvider,
  signInWithPopup,
  signOut,
  onAuthStateChanged,
} from 'firebase/auth';
import {
  getFirestore,
  doc,
  setDoc,
  addDoc,
  updateDoc,
  deleteDoc,
  getDoc,
  onSnapshot,
  collection,
} from 'firebase/firestore';
import {
  AlertTriangle,
  ArrowRight,
  Bookmark,
  Bot,
  Check,
  CheckCircle2,
  ChevronLeft,
  ChevronRight,
  Clock,
  Copy,
  Cpu,
  Database,
  DollarSign,
  Download,
  Eye,
  EyeOff,
  FileCode,
  Film,
  Flame,
  Globe,
  Heart,
  KeyRound,
  LayoutDashboard,
  Lock,
  LogOut,
  Menu,
  MessageCircle,
  Pause,
  Play,
  RefreshCw,
  RotateCcw,
  Send,
  Share2,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Trash2,
  TrendingUp,
  Unlock,
  Upload,
  UserPlus,
  Users,
  Video,
  Volume2,
  Wand2,
  X,
  XCircle,
} from 'lucide-react';

// ============================================================================
// 1. FIREBASE INITIALIZATION (STRICT PATHS & AUTH-FIRST ARCHITECTURE)
//    Note: Zero localStorage usage — Firestore is the source of truth with
//    in-memory state fallback when Firebase config is absent in sandbox.
// ============================================================================
let firebaseEnabled = false;
let auth = null;
let db = null;

try {
  const rawConfig =
    typeof __firebase_config !== 'undefined' && __firebase_config
      ? typeof __firebase_config === 'string'
        ? JSON.parse(__firebase_config)
        : __firebase_config
      : null;

  if (rawConfig && rawConfig.apiKey && rawConfig.projectId) {
    const firebaseApp = getApps().length ? getApps()[0] : initializeApp(rawConfig);
    auth = getAuth(firebaseApp);
    db = getFirestore(firebaseApp);
    firebaseEnabled = true;
  }
} catch (err) {
  console.warn('Mode mémoire session actif (Firebase non injecté):', err);
  firebaseEnabled = false;
}

const appId = typeof __app_id !== 'undefined' ? __app_id : 'zerotomatisation-v2';

// RULE 1: Strict Firestore paths under /artifacts/{appId}/public/data/{collection}
const pubCol = (name) => collection(db, 'artifacts', appId, 'public', 'data', name);
const pubDoc = (name, id) => doc(db, 'artifacts', appId, 'public', 'data', name, id);

// ============================================================================
// 2. CRYPTOGRAPHY HELPERS (PBKDF2 + AES-256-GCM VAULT)
// ============================================================================

function bufToBase64(buffer) {
  let binary = '';
  const bytes = new Uint8Array(buffer);
  for (let i = 0; i < bytes.byteLength; i++) binary += String.fromCharCode(bytes[i]);
  return btoa(binary);
}

function base64ToBuf(base64) {
  const binary = atob(base64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

async function deriveAesKey(passphrase, saltBytes) {
  const enc = new TextEncoder();
  const keyMaterial = await window.crypto.subtle.importKey(
    'raw',
    enc.encode(passphrase),
    { name: 'PBKDF2' },
    false,
    ['deriveKey']
  );
  return window.crypto.subtle.deriveKey(
    {
      name: 'PBKDF2',
      salt: saltBytes,
      iterations: 150000,
      hash: 'SHA-256',
    },
    keyMaterial,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  );
}

async function encryptVaultData(dataObj, passphrase) {
  if (!window.crypto || !window.crypto.subtle) {
    throw new Error('Web Crypto API indisponible dans ce navigateur (HTTPS requis).');
  }
  const salt = window.crypto.getRandomValues(new Uint8Array(16));
  const iv = window.crypto.getRandomValues(new Uint8Array(12));
  const key = await deriveAesKey(passphrase, salt);
  const encoded = new TextEncoder().encode(JSON.stringify(dataObj));
  const cipherBuf = await window.crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, encoded);
  return {
    encrypted: true,
    algorithm: 'AES-256-GCM',
    salt: bufToBase64(salt),
    iv: bufToBase64(iv),
    ciphertext: bufToBase64(cipherBuf),
    updatedAt: new Date().toISOString(),
  };
}

async function decryptVaultData(payload, passphrase) {
  const salt = base64ToBuf(payload.salt);
  const iv = base64ToBuf(payload.iv);
  const ciphertext = base64ToBuf(payload.ciphertext);
  const key = await deriveAesKey(passphrase, salt);
  const plainBuf = await window.crypto.subtle.decrypt({ name: 'AES-GCM', iv }, key, ciphertext);
  return JSON.parse(new TextDecoder().decode(plainBuf));
}

// Anti-Repetition Text Similarity Utility (Jaccard + Token Normalization)
function normalizeTokens(text) {
  return new Set(
    (text || '')
      .toLowerCase()
      .normalize('NFD')
      .replace(/[\u0300-\u036f]/g, '')
      .replace(/[^a-z0-9\s]/g, ' ')
      .split(/\s+/)
      .filter((w) => w.length > 3)
  );
}

function computeConceptSimilarity(candidateText, existingStories) {
  const candTokens = normalizeTokens(candidateText);
  if (candTokens.size === 0 || existingStories.length === 0) {
    return { maxSimilarity: 0, closestTitle: null };
  }
  let maxSim = 0;
  let closestTitle = null;
  for (const st of existingStories) {
    const refText = `${st.title || ''} ${st.subject || ''} ${st.conceptSignature || ''} ${st.hook || ''}`;
    const refTokens = normalizeTokens(refText);
    if (refTokens.size === 0) continue;
    let intersection = 0;
    for (const t of candTokens) {
      if (refTokens.has(t)) intersection++;
    }
    const union = candTokens.size + refTokens.size - intersection;
    const sim = union > 0 ? intersection / union : 0;
    if (sim > maxSim) {
      maxSim = sim;
      closestTitle = st.title;
    }
  }
  return { maxSimilarity: Math.round(maxSim * 100), closestTitle };
}

// Propriétaire (Super Admin). Un e-mail n'est pas un secret : l'accès réel est vérifié par Google
// (Firebase Auth) ET imposé côté serveur par les Firestore Rules (voir Kit Backend > firestore.rules).
const OWNER_EMAIL = 'islampro169@gmail.com';

// ============================================================================
// 3. LEAN v2.0 DOMAIN DEFAULTS (TRIMMED FROM 12 AGENTS TO 4 HIGH-IMPACT MODULES)
// ============================================================================
const DEFAULT_GEMINI_MODEL = 'gemini-3-flash-preview'; // modifiable dans le Vault (les noms "preview" changent)
// Similarité Jaccard (%) à partir de laquelle une idée est jugée trop proche d'une idée déjà archivée
const SIMILARITY_LIMIT = 25;

const EMPTY_VAULT = {
  geminiKey: '',
  geminiModel: DEFAULT_GEMINI_MODEL,
  elevenLabsVoiceId: '',
  backendBridgeUrl: '',
};

// Upgraded Lean Architecture: 4 high-ROI modules instead of 12 bloated LLM agents
const LEAN_CORE_MODULES = [
  {
    id: 'story_architect',
    name: '1. AI Story & Prompt Architect',
    short: 'Story & Prompts',
    role: 'Écrit des histoires réalistes complètes, découpe en prompts cinéma (EN) + voix-off (FR), et garantit 0% répétition via le Registre d’Idées.',
    active: true,
    category: 'Création & Anti-Doublon',
    replaces: 'Remplace Prompt Engineer + Research redondant',
    effect: 'OFF → la génération d’histoires est désactivée.',
  },
  {
    id: 'production_director',
    name: '2. Production & Continuity Director',
    short: 'Direction & Continuité',
    role: 'Verrouille la Bible Personnages, gère le rythme 63s (>60s TikTok FR + YouTube Shorts), les silences intentionnels et la direction sonore.',
    active: true,
    category: 'Réalisation 9:16',
    replaces: 'Fusionne Film Director + Sound Designer + Continuity',
    effect: 'OFF → plus de contrôle automatique de la durée / des timecodes (pas de relance auto).',
  },
  {
    id: 'risk_compliance',
    name: '3. Preflight Risk & AIGC Compliance',
    short: 'Risque & AIGC',
    role: 'Audit preflight 6 étapes avant appel payant + Vérification Label IA (TikTok AIGC & YouTube Contenu Modifié) anti-shadowban.',
    active: true,
    category: 'Qualité & Conformité',
    replaces: 'Fusionne Risk Prevention + Quality Control',
    effect: 'OFF → la validation n’exige plus le label AIGC ni la vérification des faits.',
  },
  {
    id: 'cost_memory',
    name: '4. Cost, ROI & Failure Memory (Déterministe)',
    short: 'ROI & Mémoire',
    role: 'Code déterministe (0 token gaspillé) : suit coûts réels, régénérations, règles anti-erreurs et rentabilité TikTok FR + YouTube Shorts.',
    active: true,
    category: 'Finance & Mémoire',
    replaces: 'Remplace Cost Optimizer + Memory + Performance Agents',
    effect: 'OFF → les règles mémoire ne sont plus injectées dans le prompt (le plafond budget reste toujours actif).',
  },
];

// ============================================================================
// PRODUCTION HELPERS (purs, testables) : timecodes, sous-titres SRT, voix-off, FFmpeg, audit de prompts
// ============================================================================
const STAGES = [
  { id: 'clips', label: 'Clips générés' },
  { id: 'voice', label: 'Voix-off' },
  { id: 'montage', label: 'Montage 9:16' },
  { id: 'tiktok', label: 'Publié TikTok FR' },
  { id: 'shorts', label: 'Publié Shorts' },
];

const SAFE_PROMPT_SUFFIX =
  'vertical 9:16, photorealistic 35mm film look, stable camera, consistent facial identity, natural lighting';

const pad2 = (n) => String(n).padStart(2, '0');

function slugify(text) {
  return (
    String(text || 'video')
      .toLowerCase()
      .normalize('NFD')
      .replace(/[\u0300-\u036f]/g, '')
      .replace(/[^a-z0-9]+/g, '-')
      .replace(/^-+|-+$/g, '')
      .slice(0, 40) || 'video'
  );
}

// "00:12-00:19" ou "12-19s" => [12, 19] ; null si non exploitable
function parseSceneRange(timecode) {
  const s = String(timecode || '');
  const clock = [...s.matchAll(/(\d{1,2}):(\d{2})/g)].map((m) => Number(m[1]) * 60 + Number(m[2]));
  if (clock.length >= 2) return [clock[0], clock[clock.length - 1]];
  const nums = (s.match(/\d+(?:[.,]\d+)?/g) || []).map((n) => Number(n.replace(',', '.')));
  if (nums.length >= 2) return [nums[0], nums[nums.length - 1]];
  return null;
}

function formatSrtTime(sec) {
  const ms = Math.max(0, Math.round(sec * 1000));
  const h = Math.floor(ms / 3600000);
  const m = Math.floor((ms % 3600000) / 60000);
  const s = Math.floor((ms % 60000) / 1000);
  return `${pad2(h)}:${pad2(m)}:${pad2(s)},${String(ms % 1000).padStart(3, '0')}`;
}

// Retire les marqueurs de silence / balises pause : ce qui reste est le texte réellement prononcé
function cleanSpeech(text) {
  return String(text || '')
    .replace(/\[\s*SILENCE[^\]]*\]/gi, ' ')
    .replace(/<break[^>]*>/gi, ' ')
    .replace(/[«»"]/g, '')
    .replace(/\s+/g, ' ')
    .trim();
}

function wrapTwoLines(text, max = 26) {
  const words = text.split(' ');
  const lines = [];
  let cur = '';
  words.forEach((w) => {
    if ((cur + ' ' + w).trim().length > max && cur) {
      lines.push(cur);
      cur = w;
    } else {
      cur = (cur + ' ' + w).trim();
    }
  });
  if (cur) lines.push(cur);
  return lines.join('\n');
}

// scenes : [{ timecode, text }] ; totalSec sert de repli si un timecode est illisible
function buildSrt(scenes, totalSec = 63) {
  const list = scenes || [];
  const fallbackLen = list.length ? totalSec / list.length : totalSec;
  let cursor = 0;
  let idx = 1;
  const out = [];
  list.forEach((sc) => {
    const range = parseSceneRange(sc.timecode);
    const start = range ? range[0] : cursor;
    const end = range && range[1] > range[0] ? range[1] : start + fallbackLen;
    cursor = end;
    const words = cleanSpeech(sc.text).split(' ').filter(Boolean);
    if (!words.length) return;
    // blocs de ~6 mots, durée répartie au prorata du nombre de caractères
    const chunks = [];
    const parts = Math.ceil(words.length / 6);
    const size = Math.ceil(words.length / parts); // blocs équilibrés (évite un bloc d'un seul mot)
    for (let i = 0; i < words.length; i += size) chunks.push(words.slice(i, i + size).join(' '));
    const totalChars = chunks.reduce((a, c) => a + c.length, 0) || 1;
    let t = start;
    chunks.forEach((chunk) => {
      const dur = ((end - start) * chunk.length) / totalChars;
      out.push(`${idx++}\n${formatSrtTime(t)} --> ${formatSrtTime(t + dur - 0.04)}\n${wrapTwoLines(chunk)}\n`);
      t += dur;
    });
  });
  return out.join('\n');
}

// Texte envoyé à ElevenLabs : [SILENCE 1.2s] => <break time="1.2s" /> (max 3s par balise)
function buildVoiceText(scenes) {
  return (scenes || [])
    .map((sc) =>
      String(sc.text || '')
        .replace(/\[\s*SILENCE\s*([\d.,]*)\s*s?\s*\]/gi, (_, n) => {
          const sec = Math.min(3, Math.max(0.3, Number(String(n).replace(',', '.')) || 1));
          return ` <break time="${sec}s" /> `;
        })
        .replace(/[«»]/g, '')
        .replace(/\s+/g, ' ')
        .trim()
    )
    .filter(Boolean)
    .join(' ');
}

function buildPromptsText(title, targetModel, anchor, scenes) {
  const head = [
    `PROMPTS VIDÉO — ${title}`,
    `Modèle cible : ${targetModel || 'au choix'}`,
    `Nommez chaque fichier généré clip01.mp4, clip02.mp4… (ordre des scènes).`,
    anchor ? `\nANCRE PERSONNAGE (à coller en début de chaque prompt si le modèle perd le visage) :\n${anchor}` : '',
    '',
  ].join('\n');
  const body = (scenes || [])
    .map(
      (sc, i) =>
        `[Scène ${i + 1} | ${sc.timecode}] -> clip${pad2(i + 1)}.mp4\n${sc.prompt}\n(Suffixe stabilité conseillé : ${SAFE_PROMPT_SUFFIX})`
    )
    .join('\n\n');
  return `${head}\n${body}\n`;
}

// Commande FFmpeg robuste : clips de formats différents => recadrés 1080x1920, concat, sous-titres incrustés, voix-off
function buildFfmpegCommand(sceneCount, durationSec = 63) {
  const n = Math.max(1, sceneCount);
  const idxs = Array.from({ length: n }, (_, i) => i);
  const inputs = idxs.map((i) => `-i clip${pad2(i + 1)}.mp4`).join(' ');
  const prep = idxs
    .map(
      (i) =>
        `[${i}:v]scale=1080:1920:force_original_aspect_ratio=increase,crop=1080:1920,setsar=1,fps=30,format=yuv420p[v${i}]`
    )
    .join(';');
  const concat = `${idxs.map((i) => `[v${i}]`).join('')}concat=n=${n}:v=1:a=0[vc]`;
  const subs =
    "[vc]subtitles=sous-titres.srt:force_style='FontSize=13,Bold=1,Outline=2,Shadow=0,Alignment=2,MarginV=45'[vout]";
  return `ffmpeg -y ${inputs} -i voix-off.mp3 -filter_complex "${prep};${concat};${subs}" -map "[vout]" -map ${n}:a -t ${durationSec} -c:v libx264 -preset veryfast -crf 20 -pix_fmt yuv420p -c:a aac -b:a 160k -movflags +faststart final-9x16.mp4`;
}

function buildFfmpegGuide(sceneCount, durationSec) {
  return [
    'ASSEMBLAGE 9:16 AVEC FFMPEG (https://ffmpeg.org — gratuit)',
    '',
    '1) Mettez dans UN dossier :',
    `   - clip01.mp4 … clip${pad2(Math.max(1, sceneCount))}.mp4  (un clip par scène, dans l'ordre)`,
    '   - voix-off.mp3        (générée dans le Studio ou ailleurs)',
    '   - sous-titres.srt     (téléchargé depuis le Studio)',
    '',
    '2) Ouvrez un terminal dans ce dossier et lancez :',
    '',
    buildFfmpegCommand(sceneCount, durationSec),
    '',
    `Résultat : final-9x16.mp4 (1080x1920, ${durationSec}s max, sous-titres incrustés).`,
    'Si la vidéo se termine avant la voix, regénérez ou rallongez un clip. Pour des sous-titres plus petits : FontSize=13 -> 10 ; plus haut : MarginV=45 -> 70.',
    'Alternative sans ligne de commande : importez les mêmes fichiers dans CapCut (le .srt s\'importe comme sous-titres).',
    '',
  ].join('\n');
}

function downloadText(filename, content, mime = 'text/plain') {
  const blob = new Blob([content], { type: `${mime};charset=utf-8` });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

// Audit déterministe d'un prompt vidéo (0 token) : les causes classiques de régénération coûteuse
function auditScenePrompt(prompt, durationSec) {
  const p = String(prompt || '');
  let score = 5;
  const issues = [];
  if (p.trim().length < 40) {
    score += 25;
    issues.push('Prompt trop court : ajoutez lumière, focale et cadrage.');
  }
  if (p.length > 700) {
    score += 10;
    issues.push('Prompt très long : les modèles vidéo ignorent souvent la fin.');
  }
  if (durationSec != null && durationSec > 8) {
    score += 30;
    issues.push(`Plan de ${durationSec}s : risque de morphing du visage, découpez en 2 clips de 5-6s.`);
  }
  if (/\b(hands?|fingers?|typing|writing|gripping|pointing|waving|clapping|juggling)\b/i.test(p)) {
    score += 20;
    issues.push('Mains / doigts en action : anomalies anatomiques fréquentes, préférez un plan moyen ou des mains hors champ.');
  }
  if (/\b(whip pan|fast|rapid|running|sprint|chase|fight|explosion|spinning|drifting)\b/i.test(p)) {
    score += 15;
    issues.push('Mouvement rapide : préférez un dolly lent et un sujet stable.');
  }
  if (/\b(crowd|group of|dozens|many people|army|soldiers)\b/i.test(p)) {
    score += 15;
    issues.push('Foule / groupe : l’identité des visages dérive, limitez à 1-2 personnages nets.');
  }
  if (/\b(text|letters|sign reading|headline|caption|subtitle|logo|handwritten)\b/i.test(p)) {
    score += 10;
    issues.push('Texte lisible à l’image : les modèles vidéo le déforment, incrustez-le au montage.');
  }
  if (!/9:16|vertical|portrait/i.test(p)) {
    score += 5;
    issues.push('Cadrage vertical 9:16 non précisé.');
  }
  score = Math.min(98, score);
  return { score, issues, level: score < 35 ? 'ok' : score < 65 ? 'warn' : 'high' };
}


const RISK_TONES = {
  ok: 'bg-emerald-500/15 border-emerald-500/40 text-emerald-300',
  warn: 'bg-amber-500/15 border-amber-500/40 text-amber-300',
  high: 'bg-rose-500/15 border-rose-500/40 text-rose-300',
};

function pickVaultFields(obj) {
  return Object.fromEntries(Object.keys(EMPTY_VAULT).map((k) => [k, (obj && obj[k]) ?? EMPTY_VAULT[k]]));
}

// Badge de risque par scène (audit déterministe, 0 token)
function SceneRiskBadge({ scene, enabled }) {
  if (!enabled) return null;
  const range = parseSceneRange(scene.timecode);
  const duration = range ? Math.round((range[1] - range[0]) * 10) / 10 : null;
  const audit = auditScenePrompt(scene.videoPromptEn, duration);
  return (
    <div className="space-y-1">
      <span className={`inline-block px-2 py-0.5 rounded border text-[10px] font-mono ${RISK_TONES[audit.level]}`}>
        Risque de régénération : {audit.score}/100
      </span>
      {audit.issues.map((iss, i) => (
        <div key={i} className="text-[10px] text-amber-200/90">
          • {iss}
        </div>
      ))}
    </div>
  );
}

const INITIAL_MEMORIES = [
  {
    id: 'mem-boot-1',
    layer: 'user',
    title: 'Format obligatoire 61–65s (Double monétisation TikTok FR + Shorts)',
    content: 'Toutes les vidéos doivent dépasser 60 secondes pour activer le TikTok Creator Rewards Program (FR) tout en restant 100% compatibles YouTube Shorts.',
    promotedRule: true,
    ruleVersion: 1,
    createdAt: new Date().toISOString(),
  },
  {
    id: 'mem-boot-2',
    layer: 'failure',
    title: 'Anomalie mains/doigts sur mouvement rapide (Higgsfield/Kling)',
    content: 'Cause: prompt caméra complexe avec interaction mains en gros plan | Correction: plans moyens stables (50mm), dolly lent, mains hors champ ou geste simple.',
    promotedRule: true,
    ruleVersion: 2,
    createdAt: new Date().toISOString(),
  },
  {
    id: 'mem-boot-3',
    layer: 'quality',
    title: 'Label Contenu IA (AIGC) obligatoire anti-shadowban',
    content: 'Activer systématiquement le marqueur contenu généré par IA sur TikTok FR et la case Contenu Modifié sur YouTube Shorts pour tout personnage photoréaliste.',
    promotedRule: true,
    ruleVersion: 1,
    createdAt: new Date().toISOString(),
  },
];

const STORY_NICHES = [
  { id: 'histoires_vraies', label: 'Histoires Vraies Incroyables (Faits réels méconnus)' },
  { id: 'survie_reelle', label: 'Survie Réelle & Exploits Humains' },
  { id: 'mysteres_histoire', label: 'Énigmes Historiques Vérifiées & Archives' },
  { id: 'psychologie_reelle', label: 'Expériences Psychologiques & Comportement Humain' },
  { id: 'erreurs_geantes', label: 'Décisions / Erreurs Qui Ont Changé L’Histoire' },
  { id: 'science_choc', label: 'Découvertes Scientifiques & Destins Réels' },
];

const STORY_STYLES = [
  { id: 'cinema_35mm', label: 'Cinéma 35mm Photoréaliste (A24 / Fincher)' },
  { id: 'docu_sombre', label: 'Documentaire Immersif Sombre (Netflix Style)' },
  { id: 'biopic_emotion', label: 'Biopic Émotionnel Lumière Naturelle' },
  { id: 'thriller_historique', label: 'Thriller Historique Haute Tension' },
];

// ============================================================================
// 4. GEMINI API ENGINE (EXPONENTIAL BACKOFF + STRUCTURED JSON OUTPUT)
// ============================================================================
const GEMINI_RETRY_DELAYS = [1000, 2000, 4000];
const fatalError = (message) => Object.assign(new Error(message), { fatal: true });

async function getFirebaseIdToken() {
  try {
    return auth && auth.currentUser ? await auth.currentUser.getIdToken() : null;
  } catch {
    return null;
  }
}

// Mode recommandé : bridgeUrl (backend proxy) => la clé Gemini ne quitte jamais le serveur.
// Mode direct (dev) : la clé est envoyée en en-tête (jamais dans l'URL).
async function callGeminiWithBackoff({ payload, apiKey = '', model = DEFAULT_GEMINI_MODEL, bridgeUrl = '' }) {
  const bridge = (bridgeUrl || '').trim().replace(/\/+$/, '');
  const cleanKey = (apiKey || '').trim();
  const headers = { 'Content-Type': 'application/json' };
  let apiUrl;

  if (bridge) {
    const token = await getFirebaseIdToken();
    if (!token) throw fatalError('Session Firebase expirée : reconnectez-vous.');
    apiUrl = `${bridge}/api/gemini`;
    headers.Authorization = `Bearer ${token}`;
  } else {
    const modelId = encodeURIComponent((model || DEFAULT_GEMINI_MODEL).trim());
    apiUrl = `https://generativelanguage.googleapis.com/v1beta/models/${modelId}:generateContent`;
    if (cleanKey) headers['x-goog-api-key'] = cleanKey;
    else apiUrl += '?key='; // environnement Canvas : la clé est injectée par l'hôte
  }

  let lastErr = null;
  for (let attempt = 0; attempt <= GEMINI_RETRY_DELAYS.length; attempt++) {
    try {
      const response = await fetch(apiUrl, {
        method: 'POST',
        headers,
        body: JSON.stringify(payload),
      });

      if (response.ok) {
        const result = await response.json();
        const text = result?.candidates?.[0]?.content?.parts?.[0]?.text;
        if (text) return text;
        const blocked = result?.promptFeedback?.blockReason;
        if (blocked) throw fatalError(`Requête bloquée par Gemini (${blocked}).`);
        lastErr = new Error('Réponse Gemini vide.');
      } else if (response.status === 429 || response.status >= 500) {
        lastErr = new Error(`HTTP ${response.status}`);
      } else {
        const errBody = await response.text().catch(() => '');
        if (response.status === 403 && /free tier/i.test(errBody)) {
          throw fatalError('Gemini : le niveau gratuit n’est pas disponible pour ce projet Google. Activez la facturation (aistudio.google.com > API keys), ou utilisez une clé Claude dans l’onglet Automatisation.');
        }
        throw fatalError(`API ${response.status}: ${errBody.slice(0, 140)}`);
      }
    } catch (err) {
      if (err.fatal) throw err; // 400/401/403… : inutile de réessayer
      lastErr = err;
    }
    if (attempt < GEMINI_RETRY_DELAYS.length) {
      await new Promise((r) => setTimeout(r, GEMINI_RETRY_DELAYS[attempt]));
    }
  }
  throw lastErr || new Error('Échec de connexion à Gemini.');
}

// Extrait la fin (en secondes) d'un timecode de scène : "00:12-00:19", "12-19s"…
function parseSceneEndSeconds(timecode) {
  const s = String(timecode || '');
  const clock = [...s.matchAll(/(\d{1,2}):(\d{2})/g)];
  if (clock.length) {
    const m = clock[clock.length - 1];
    return Number(m[1]) * 60 + Number(m[2]);
  }
  const nums = s.match(/\d+(?:[.,]\d+)?/g);
  return nums && nums.length ? Math.round(Number(nums[nums.length - 1].replace(',', '.'))) : null;
}

// ============================================================================
// 5. MAIN APPLICATION COMPONENT
// ============================================================================
export default function App() {
  // Firebase Auth (Google Sign-In) : l'identité est prouvée par Google, l'autorisation par la liste blanche
  const [fbUser, setFbUser] = useState(null);
  const [authReady, setAuthReady] = useState(!firebaseEnabled);
  const [sessionUser, setSessionUser] = useState(null);
  const isReadOnly = sessionUser?.role === 'Lecteur';
  const readOnlyRef = useRef(false);
  useEffect(() => {
    readOnlyRef.current = isReadOnly;
  }, [isReadOnly]);
  const [authorizedAccounts, setAuthorizedAccounts] = useState([]);
  const [loginError, setLoginError] = useState('');
  const [isLoggingIn, setIsLoggingIn] = useState(false);

  // Inactivity Auto-Lock (activité suivie dans une ref : aucun re-render à chaque mouvement de souris)
  const [timeoutMinutes, setTimeoutMinutes] = useState(15);
  const [idleSecondsLeft, setIdleSecondsLeft] = useState(15 * 60);
  const lastActivityRef = useRef(Date.now());
  const loginLoggedForRef = useRef(null);
  const signOutRef = useRef(null);
  const vaultCipherRef = useRef(null);

  // Navigation & UI State
  const [activeTab, setActiveTab] = useState('dashboard');
  const [vaultSubTab, setVaultSubTab] = useState('accounts');
  const [sidebarOpen, setSidebarOpen] = useState(true);
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const [toast, setToast] = useState(null);

  // Core Data Collections (Firestore-backed, zero localStorage)
  const [costEntries, setCostEntries] = useState([]);
  const [memories, setMemories] = useState(INITIAL_MEMORIES);
  const [storyRegistry, setStoryRegistry] = useState([]);
  const [projects, setProjects] = useState([]);
  const [characters, setCharacters] = useState([]);
  const [auditLogs, setAuditLogs] = useState([]);
  const [modules, setModules] = useState(LEAN_CORE_MODULES);
  const [budgetCap, setBudgetCap] = useState(120);

  // Vault State (decrypted strictly in RAM only)
  const [vaultDoc, setVaultDoc] = useState(null);
  const [vaultSecrets, setVaultSecrets] = useState(EMPTY_VAULT);
  const [vaultUnlocked, setVaultUnlocked] = useState(true);

  const showToast = useCallback((message, type = 'info') => {
    const id = Date.now();
    setToast({ message, type, id });
    setTimeout(() => {
      setToast((prev) => (prev && prev.id === id ? null : prev));
    }, 4200);
  }, []);

  // Unified Firestore + In-Memory Persistence Helpers
  const persistDoc = useCallback(
    async (colName, docId, payload, localSetter) => {
      if (localSetter) {
        localSetter((prev) => {
          const exists = prev.some((x) => x.id === docId);
          return exists
            ? prev.map((x) => (x.id === docId ? { ...x, ...payload, id: docId } : x))
            : [{ ...payload, id: docId }, ...prev];
        });
      }
      if (firebaseEnabled && fbUser) {
        try {
          await setDoc(pubDoc(colName, docId), payload, { merge: true });
        } catch (err) {
          console.warn(`Firestore write (${colName}):`, err);
        }
      }
    },
    [fbUser]
  );

  const createDoc = useCallback(
    async (colName, payload, localSetter) => {
      if (readOnlyRef.current) {
        showToast('Rôle Lecteur : modification impossible (lecture seule).', 'error');
        return null;
      }
      const tempId = `${colName}_${Date.now()}_${Math.random().toString(36).slice(2, 7)}`;
      if (firebaseEnabled && fbUser) {
        try {
          const ref = await addDoc(pubCol(colName), payload);
          return ref.id;
        } catch (err) {
          console.warn(`Firestore add (${colName}):`, err);
        }
      }
      if (localSetter) {
        localSetter((prev) => [{ id: tempId, ...payload }, ...prev]);
      }
      return tempId;
    },
    [fbUser, showToast]
  );

  const patchDoc = useCallback(
    async (colName, docId, updates, localSetter) => {
      if (readOnlyRef.current) {
        showToast('Rôle Lecteur : modification impossible (lecture seule).', 'error');
        return ;
      }
      if (localSetter) {
        localSetter((prev) => prev.map((x) => (x.id === docId ? { ...x, ...updates } : x)));
      }
      if (firebaseEnabled && fbUser) {
        try {
          await updateDoc(pubDoc(colName, docId), updates);
        } catch (err) {
          console.warn(`Firestore update (${colName}):`, err);
        }
      }
    },
    [fbUser, showToast]
  );

  const removeDoc = useCallback(
    async (colName, docId, localSetter) => {
      if (readOnlyRef.current) {
        showToast('Rôle Lecteur : modification impossible (lecture seule).', 'error');
        return ;
      }
      if (localSetter) {
        localSetter((prev) => prev.filter((x) => x.id !== docId));
      }
      if (firebaseEnabled && fbUser) {
        try {
          await deleteDoc(pubDoc(colName, docId));
        } catch (err) {
          console.warn(`Firestore delete (${colName}):`, err);
        }
      }
    },
    [fbUser, showToast]
  );

  const logAudit = useCallback(
    async (eventType, action, details = '', actorEmail = '') => {
      const entry = {
        eventType,
        action,
        details,
        actorEmail: actorEmail || sessionUser?.email || 'system',
        timestamp: new Date().toISOString(),
      };
      await createDoc('audit_logs', entry, setAuditLogs);
    },
    [createDoc, sessionUser]
  );

  // --------------------------------------------------------------------------
  // EFFECT 1: FIREBASE AUTH (GOOGLE) + LISTE BLANCHE
  //   - Aucune session "maison" : l'identité vient d'un jeton signé par Google.
  //   - L'autorisation est relue dans Firestore ET imposée par les Firestore Rules.
  // --------------------------------------------------------------------------
  useEffect(() => {
    if (!firebaseEnabled || !auth) {
      setAuthReady(true);
      return;
    }
    const unsub = onAuthStateChanged(auth, async (u) => {
      if (!u || u.isAnonymous) {
        setFbUser(null);
        setSessionUser(null);
        setAuthReady(true);
        return;
      }
      const email = (u.email || '').toLowerCase();
      try {
        if (!u.emailVerified) throw new Error('adresse e-mail Google non vérifiée');
        const isOwner = email === OWNER_EMAIL;
        let role = isOwner ? 'Super Admin' : null;
        if (!isOwner) {
          const snap = await getDoc(pubDoc('authorized_accounts', email));
          if (snap.exists() && snap.data().status === 'active') role = snap.data().role || 'Opérateur';
        }
        if (!role) throw new Error(`${email || 'ce compte'} n’est pas dans la liste blanche`);
        setFbUser(u);
        setSessionUser({ id: email, email, role, protected: isOwner, isOwner });
        setLoginError('');
      } catch (err) {
        setLoginError(`Accès refusé : ${err.message}.`);
        setFbUser(null);
        setSessionUser(null);
        await signOut(auth).catch(() => {});
      } finally {
        setAuthReady(true);
      }
    });
    return () => unsub();
  }, []);

  // --------------------------------------------------------------------------
  // EFFECT 2: JOURNAL DE CONNEXION + lastLogin (une seule fois par session)
  // --------------------------------------------------------------------------
  useEffect(() => {
    if (!sessionUser) {
      loginLoggedForRef.current = null;
      return;
    }
    if (loginLoggedForRef.current === sessionUser.email) return;
    loginLoggedForRef.current = sessionUser.email;
    lastActivityRef.current = Date.now();
    const now = new Date().toISOString();
    if (firebaseEnabled && fbUser) {
      const data = sessionUser.isOwner
        ? { email: sessionUser.email, role: 'Super Admin', status: 'active', protected: true, addedBy: 'SYSTEM', lastLogin: now }
        : { lastLogin: now };
      setDoc(pubDoc('authorized_accounts', sessionUser.email), data, { merge: true }).catch(() => {});
    }
    logAudit('LOGIN_SUCCESS', 'Connexion réussie', `Rôle: ${sessionUser.role}`, sessionUser.email);
    showToast(`Bienvenue ${sessionUser.email} (${sessionUser.role})`, 'success');
  }, [sessionUser, fbUser, logAudit, showToast]);

  // --------------------------------------------------------------------------
  // EFFECT 3: LOAD WORKSPACE COLLECTIONS AFTER SESSION AUTH
  // --------------------------------------------------------------------------
  useEffect(() => {
    if (!sessionUser || !firebaseEnabled || !fbUser) return;

    const unsubs = [];

    unsubs.push(
      onSnapshot(
        pubDoc('system_security', 'platform_config'),
        (snap) => {
          if (snap.exists()) {
            const d = snap.data();
            if (d.budgetCap) setBudgetCap(d.budgetCap);
          }
        },
        () => {}
      )
    );

    // La liste des comptes (et le coffre / l'audit) ne sont lisibles que par le Super Admin (Firestore Rules)
    if (sessionUser.isOwner) {
      unsubs.push(
        onSnapshot(
          pubCol('authorized_accounts'),
          (snap) => {
            const list = snap.docs.map((d) => ({ id: d.id, ...d.data() }));
            list.sort((a, b) =>
              a.protected ? -1 : b.protected ? 1 : (b.createdAt || '').localeCompare(a.createdAt || '')
            );
            setAuthorizedAccounts(list);
          },
          () => {}
        )
      );
    }

    unsubs.push(
      onSnapshot(
        pubCol('cost_entries'),
        (snap) => {
          const list = snap.docs.map((d) => ({ id: d.id, ...d.data() }));
          list.sort((a, b) => (b.createdAt || '').localeCompare(a.createdAt || ''));
          setCostEntries(list);
        },
        () => {}
      )
    );

    unsubs.push(
      onSnapshot(
        pubCol('story_registry'),
        (snap) => {
          const list = snap.docs.map((d) => ({ id: d.id, ...d.data() }));
          list.sort((a, b) => (b.createdAt || '').localeCompare(a.createdAt || ''));
          setStoryRegistry(list);
        },
        () => {}
      )
    );

    unsubs.push(
      onSnapshot(
        pubCol('memories'),
        (snap) => {
          const list = snap.docs.map((d) => ({ id: d.id, ...d.data() }));
          if (list.length === 0) {
            // Les règles de départ sont réellement créées dans Firestore (sinon "Activer/Rollback" échouait)
            INITIAL_MEMORIES.forEach((m) => setDoc(pubDoc('memories', m.id), m).catch(() => {}));
            setMemories(INITIAL_MEMORIES);
          } else {
            list.sort((a, b) => (b.createdAt || '').localeCompare(a.createdAt || ''));
            setMemories(list);
          }
        },
        () => {}
      )
    );

    unsubs.push(
      onSnapshot(
        pubCol('video_projects'),
        (snap) => {
          const list = snap.docs.map((d) => ({ id: d.id, ...d.data() }));
          list.sort((a, b) => (b.createdAt || '').localeCompare(a.createdAt || ''));
          setProjects(list);
        },
        () => {}
      )
    );

    unsubs.push(
      onSnapshot(
        pubCol('characters'),
        (snap) => setCharacters(snap.docs.map((d) => ({ id: d.id, ...d.data() }))),
        () => {}
      )
    );

    if (sessionUser.isOwner) {
      unsubs.push(
        onSnapshot(
          pubCol('audit_logs'),
          (snap) => {
            const list = snap.docs.map((d) => ({ id: d.id, ...d.data() }));
            list.sort((a, b) => (b.timestamp || '').localeCompare(a.timestamp || ''));
            setAuditLogs(list);
          },
          () => {}
        )
      );

      unsubs.push(
        onSnapshot(
          pubDoc('vault_secrets', 'primary'),
          (snap) => {
            if (snap.exists() && snap.data().encrypted) {
              const data = snap.data();
              setVaultDoc(data);
              // Ne reverrouille PAS le coffre pour notre propre sauvegarde / déverrouillage
              if (vaultCipherRef.current !== data.ciphertext) {
                setVaultSecrets(EMPTY_VAULT);
                setVaultUnlocked(false);
              }
            } else {
              setVaultDoc(null);
              setVaultSecrets(EMPTY_VAULT);
              setVaultUnlocked(true);
            }
          },
          () => {}
        )
      );
    }

    return () => unsubs.forEach((u) => u());
  }, [fbUser, sessionUser]);

  // --------------------------------------------------------------------------
  // AUTHENTICATION HANDLERS (GOOGLE SIGN-IN)
  // --------------------------------------------------------------------------
  const handleGoogleLogin = async () => {
    if (!firebaseEnabled || !auth) return;
    setLoginError('');
    setIsLoggingIn(true);
    try {
      const provider = new GoogleAuthProvider();
      provider.setCustomParameters({ prompt: 'select_account' });
      await signInWithPopup(auth, provider);
    } catch (err) {
      if (err?.code !== 'auth/popup-closed-by-user' && err?.code !== 'auth/cancelled-popup-request') {
        setLoginError(`Connexion Google impossible (${err?.code || err?.message}).`);
      }
    } finally {
      setIsLoggingIn(false);
    }
  };

  // Mode démo : uniquement quand Firebase n'est pas injecté (rien n'est persisté, aucune API sécurisée)
  const enterDemoMode = () => {
    if (firebaseEnabled) return;
    setSessionUser({ id: 'demo', email: 'demo@local', role: 'Démo (mémoire locale)', protected: false, isOwner: true });
  };

  const handleExportAll = () => {
    const data = {
      exportedAt: new Date().toISOString(),
      appId,
      stories: storyRegistry,
      projects,
      memories,
      characters,
      costEntries,
    };
    downloadText(
      `zerotomatisation-sauvegarde-${new Date().toISOString().slice(0, 10)}.json`,
      JSON.stringify(data, null, 2),
      'application/json'
    );
    logAudit('VAULT', 'Export des données (sans secrets)', `${storyRegistry.length} histoires, ${projects.length} projets`);
  };

  const handleSignOut = useCallback(
    async (reason) => {
      const idle = reason === 'idle';
      const email = sessionUser?.email || '';
      try {
        await logAudit(
          'LOGOUT',
          idle ? 'Verrouillage automatique par inactivité' : 'Déconnexion manuelle',
          idle ? `Session expirée (${timeoutMinutes} min)` : 'Session fermée par l’utilisateur',
          email
        );
      } catch {
        // ignoré : la déconnexion doit toujours aboutir
      }
      // Purge de toutes les données sensibles en mémoire
      setVaultSecrets(EMPTY_VAULT);
      setVaultDoc(null);
      setVaultUnlocked(true);
      vaultCipherRef.current = null;
      setStoryRegistry([]);
      setProjects([]);
      setCharacters([]);
      setCostEntries([]);
      setAuditLogs([]);
      setAuthorizedAccounts([]);
      setMemories(INITIAL_MEMORIES);
      setActiveTab('dashboard');
      setSessionUser(null);
      setFbUser(null);
      if (idle) setLoginError('Session verrouillée automatiquement par inactivité.');
      if (firebaseEnabled && auth) await signOut(auth).catch(() => {});
    },
    [sessionUser, timeoutMinutes, logAudit]
  );
  signOutRef.current = handleSignOut;

  // --------------------------------------------------------------------------
  // INACTIVITY AUTO-LOCK (sans effet de bord dans un updater, sans setState par mousemove)
  // --------------------------------------------------------------------------
  useEffect(() => {
    if (!sessionUser) return;
    lastActivityRef.current = Date.now();
    setIdleSecondsLeft(timeoutMinutes * 60);

    const markActive = () => {
      lastActivityRef.current = Date.now();
    };
    const events = ['mousemove', 'keydown', 'click', 'touchstart'];
    events.forEach((ev) => window.addEventListener(ev, markActive, { passive: true }));

    const timer = setInterval(() => {
      const left = Math.ceil(timeoutMinutes * 60 - (Date.now() - lastActivityRef.current) / 1000);
      if (left <= 0) {
        clearInterval(timer);
        if (signOutRef.current) signOutRef.current('idle');
        return;
      }
      setIdleSecondsLeft(left);
    }, 1000);

    return () => {
      events.forEach((ev) => window.removeEventListener(ev, markActive));
      clearInterval(timer);
    };
  }, [sessionUser, timeoutMinutes]);

  // Computed Real-Time Metrics (dépenses RÉELLES saisies dans le journal des dépenses)
  const metrics = useMemo(() => {
    const monthKey = new Date().toISOString().slice(0, 7);
    const monthlySpend = Number(
      costEntries
        .filter((c) => (c.createdAt || '').startsWith(monthKey))
        .reduce((acc, c) => acc + (Number(c.amountUsd) || 0), 0)
        .toFixed(2)
    );
    return {
      monthlySpend,
      pendingApprovals: projects.filter((p) => p.status === 'pending_approval').length,
      approvedCount: projects.filter((p) => p.status === 'approved').length,
      activeModules: modules.filter((m) => m.active).length,
      storiesCount: storyRegistry.length,
      circuitTripped: monthlySpend >= budgetCap,
    };
  }, [costEntries, projects, modules, storyRegistry, budgetCap]);

  const flags = useMemo(() => Object.fromEntries(modules.map((m) => [m.id, m.active])), [modules]);

  // --------------------------------------------------------------------------
  // GATE 1: LOADING
  // --------------------------------------------------------------------------
  if (!authReady) {
    return (
      <div className="min-h-screen bg-[#070B14] text-slate-200 flex items-center justify-center">
        <div className="flex flex-col items-center gap-4">
          <div className="w-12 h-12 rounded-xl bg-indigo-500/20 border border-indigo-500/40 flex items-center justify-center animate-pulse">
            <Shield className="w-6 h-6 text-indigo-400" />
          </div>
          <p className="text-sm font-mono text-slate-400">Initialisation ZeroTomatisation v2.0...</p>
        </div>
      </div>
    );
  }

  // --------------------------------------------------------------------------
  // GATE 2: ACCÈS (GOOGLE SIGN-IN + LISTE BLANCHE)
  // --------------------------------------------------------------------------
  if (!sessionUser) {
    return (
      <div className="min-h-screen bg-[#070B14] text-slate-200 flex items-center justify-center p-4 relative overflow-hidden">
        <div className="absolute inset-0 bg-[radial-gradient(ellipse_at_top,_var(--tw-gradient-stops))] from-indigo-900/30 via-[#070B14] to-[#070B14]" />
        <div className="relative max-w-md w-full bg-[#0F172A]/95 backdrop-blur-xl border border-slate-800 rounded-2xl p-8 shadow-2xl">
          <div className="flex items-center gap-3 mb-6">
            <div className="w-11 h-11 rounded-xl bg-gradient-to-br from-indigo-500 via-purple-600 to-cyan-500 flex items-center justify-center shadow-lg shadow-indigo-500/30 font-black text-white text-xl">
              Z
            </div>
            <div>
              <h1 className="text-xl font-bold text-white tracking-tight">ZeroTomatisation v2</h1>
              <p className="text-xs text-cyan-400 font-mono">TikTok FR • YouTube Shorts • Privé</p>
            </div>
          </div>

          <div className="bg-slate-950/80 border border-slate-800/80 rounded-xl p-3.5 mb-6 flex items-start gap-2.5">
            <Lock className="w-4 h-4 text-emerald-400 shrink-0 mt-0.5" />
            <p className="text-xs text-slate-400 leading-relaxed">
              Accès réservé : connexion Google (jeton vérifié par Firebase Auth) + liste blanche appliquée côté
              serveur par les Firestore Rules. Mot de passe, 2FA et anti-brute-force sont gérés par Google.
            </p>
          </div>

          {loginError && (
            <div className="mb-4 p-3 rounded-xl bg-rose-500/10 border border-rose-500/30 text-rose-300 text-xs flex items-start gap-2">
              <ShieldAlert className="w-4 h-4 text-rose-400 shrink-0 mt-0.5" />
              <span>{loginError}</span>
            </div>
          )}

          {firebaseEnabled ? (
            <button
              onClick={handleGoogleLogin}
              disabled={isLoggingIn}
              className="w-full py-3.5 px-4 rounded-xl bg-gradient-to-r from-indigo-600 via-purple-600 to-cyan-600 hover:from-indigo-500 hover:to-cyan-500 text-white font-semibold text-sm flex items-center justify-center gap-2 transition shadow-lg shadow-indigo-900/40 disabled:opacity-50"
            >
              <Globe className="w-4 h-4" />
              {isLoggingIn ? 'Connexion en cours...' : 'Se connecter avec Google'}
            </button>
          ) : (
            <div className="space-y-3">
              <div className="p-3.5 rounded-xl bg-amber-950/40 border border-amber-500/40 text-amber-200 text-xs leading-relaxed">
                Firebase n’est pas injecté dans cet environnement : <strong>mode démo local</strong>. Rien n’est
                persisté et aucune donnée réelle n’est protégée.
              </div>
              <button
                onClick={enterDemoMode}
                className="w-full py-3 px-4 rounded-xl bg-slate-800 hover:bg-slate-700 border border-slate-700 text-white font-semibold text-sm"
              >
                Entrer en mode démo
              </button>
            </div>
          )}

          <p className="mt-5 text-center text-[11px] text-slate-500 font-mono">
            Google Sign-In • Firestore Rules • Zero LocalStorage
          </p>
        </div>
      </div>
    );
  }

  // --------------------------------------------------------------------------
  // MAIN AUTHENTICATED PLATFORM SHELL
  // --------------------------------------------------------------------------
  const isSuperAdmin = Boolean(sessionUser.isOwner);
  const activeAccountsCount = authorizedAccounts.filter((a) => a.status !== 'suspended').length;
  const navItems = [
    { id: 'dashboard', label: 'Tableau de Bord', icon: LayoutDashboard },
    { id: 'story_architect', label: 'Story & Prompt Architect', icon: Wand2, badge: metrics.storiesCount || 'NEW' },
    { id: 'studio', label: 'Studio TikTok FR & Shorts', icon: Video, badge: metrics.pendingApprovals || null },
    { id: 'memory', label: 'Mémoire & Risk Preflight', icon: Database },
    isSuperAdmin ? { id: 'automation', label: 'Automatisation vidéo auto', icon: Send } : null,
    isSuperAdmin
      ? { id: 'vault', label: 'Sécurité, Comptes & API', icon: KeyRound, badge: activeAccountsCount || null }
      : null,
  ].filter(Boolean);

  const idleMins = Math.floor(idleSecondsLeft / 60);
  const idleSecs = String(idleSecondsLeft % 60).padStart(2, '0');

  return (
    <div className="min-h-screen bg-[#070B14] text-slate-200 flex flex-col lg:flex-row">
      {/* Toast Notification */}
      {toast && (
        <div
          className={`fixed bottom-5 right-5 z-50 px-4 py-3 rounded-xl shadow-2xl border backdrop-blur-md text-xs font-medium flex items-center gap-2.5 max-w-sm ${
            toast.type === 'success'
              ? 'bg-emerald-950/95 border-emerald-500/50 text-emerald-200'
              : toast.type === 'error'
              ? 'bg-rose-950/95 border-rose-500/50 text-rose-200'
              : 'bg-slate-900/95 border-indigo-500/40 text-indigo-200'
          }`}
        >
          {toast.type === 'success' ? (
            <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
          ) : toast.type === 'error' ? (
            <AlertTriangle className="w-4 h-4 text-rose-400 shrink-0" />
          ) : (
            <Sparkles className="w-4 h-4 text-cyan-400 shrink-0" />
          )}
          <span>{toast.message}</span>
        </div>
      )}

      {/* Mobile Top Header */}
      <div className="lg:hidden flex items-center justify-between px-4 py-3 bg-[#0B1120] border-b border-slate-800 sticky top-0 z-30">
        <div className="flex items-center gap-2.5">
          <div className="w-8 h-8 rounded-lg bg-gradient-to-br from-indigo-500 via-purple-600 to-cyan-500 flex items-center justify-center font-black text-white">
            Z
          </div>
          <span className="font-bold text-white text-sm">ZeroTomatisation v2</span>
        </div>
        <button
          onClick={() => setMobileMenuOpen(!mobileMenuOpen)}
          className="p-2 rounded-lg bg-slate-900 border border-slate-800 text-slate-300"
        >
          {mobileMenuOpen ? <X className="w-5 h-5" /> : <Menu className="w-5 h-5" />}
        </button>
      </div>

      {/* Mobile Drawer */}
      {mobileMenuOpen && (
        <div className="lg:hidden fixed inset-0 z-40 bg-black/70" onClick={() => setMobileMenuOpen(false)}>
          <div
            className="w-72 h-full bg-[#0B1120] border-r border-slate-800 p-4 flex flex-col justify-between"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="space-y-1.5">
              {navItems.map((item) => {
                const Icon = item.icon;
                const active = activeTab === item.id;
                return (
                  <button
                    key={item.id}
                    onClick={() => {
                      setActiveTab(item.id);
                      setMobileMenuOpen(false);
                    }}
                    className={`w-full flex items-center justify-between px-3.5 py-2.5 rounded-xl text-xs font-medium transition ${
                      active
                        ? 'bg-gradient-to-r from-indigo-600/30 to-purple-600/20 border border-indigo-500/40 text-white'
                        : 'text-slate-400 hover:bg-slate-900 hover:text-white'
                    }`}
                  >
                    <span className="flex items-center gap-3">
                      <Icon className={`w-4 h-4 ${active ? 'text-cyan-400' : 'text-slate-500'}`} />
                      {item.label}
                    </span>
                    {item.badge ? (
                      <span className="px-1.5 py-0.5 rounded-md bg-indigo-500/20 text-indigo-300 text-[10px] font-mono">
                        {item.badge}
                      </span>
                    ) : null}
                  </button>
                );
              })}
            </div>
            <button
              onClick={handleSignOut}
              className="w-full py-2.5 rounded-xl bg-rose-950/40 border border-rose-500/30 text-rose-300 text-xs font-semibold flex items-center justify-center gap-2"
            >
              <LogOut className="w-4 h-4" /> Déconnexion
            </button>
          </div>
        </div>
      )}

      {/* Desktop Sidebar */}
      <aside
        className={`hidden lg:flex flex-col bg-[#0B1120] border-r border-slate-800/80 transition-all duration-200 shrink-0 ${
          sidebarOpen ? 'w-64' : 'w-20'
        }`}
      >
        <div className="p-4 border-b border-slate-800/80 flex items-center justify-between">
          <div className="flex items-center gap-3 overflow-hidden">
            <div className="w-9 h-9 rounded-xl bg-gradient-to-br from-indigo-500 via-purple-600 to-cyan-500 flex items-center justify-center font-black text-white text-lg shrink-0 shadow-lg shadow-indigo-500/20">
              Z
            </div>
            {sidebarOpen && (
              <div className="truncate">
                <div className="font-bold text-white text-sm tracking-tight">ZeroTomatisation</div>
                <div className="text-[10px] text-cyan-400 font-mono">v2.0 • TikTok FR + Shorts</div>
              </div>
            )}
          </div>
          <button
            onClick={() => setSidebarOpen(!sidebarOpen)}
            className="p-1.5 rounded-lg hover:bg-slate-800 text-slate-400"
            title="Réduire / Étendre"
          >
            <Menu className="w-4 h-4" />
          </button>
        </div>

        <nav className="flex-1 p-3 space-y-1.5 overflow-y-auto">
          {navItems.map((item) => {
            const Icon = item.icon;
            const active = activeTab === item.id;
            return (
              <button
                key={item.id}
                onClick={() => setActiveTab(item.id)}
                className={`w-full flex items-center justify-between px-3 py-2.5 rounded-xl text-xs font-medium transition ${
                  active
                    ? 'bg-gradient-to-r from-indigo-600/30 via-purple-600/20 to-transparent border border-indigo-500/40 text-white shadow-inner'
                    : 'text-slate-400 hover:bg-slate-900/80 hover:text-slate-200 border border-transparent'
                }`}
              >
                <span className="flex items-center gap-3 truncate">
                  <Icon className={`w-4 h-4 shrink-0 ${active ? 'text-cyan-400' : 'text-slate-500'}`} />
                  {sidebarOpen && <span className="truncate">{item.label}</span>}
                </span>
                {sidebarOpen && item.badge ? (
                  <span
                    className={`px-1.5 py-0.5 rounded-md text-[10px] font-mono ${
                      item.badge === 'NEW'
                        ? 'bg-emerald-500/20 border border-emerald-500/40 text-emerald-300'
                        : 'bg-indigo-500/20 border border-indigo-500/30 text-indigo-300'
                    }`}
                  >
                    {item.badge}
                  </span>
                ) : null}
              </button>
            );
          })}
        </nav>

        {sidebarOpen && (
          <div className="mx-3 mb-3 p-3 rounded-xl bg-gradient-to-br from-indigo-950/70 to-slate-950 border border-indigo-500/30 space-y-1">
            <div className="flex items-center gap-1.5 text-cyan-300 text-[11px] font-semibold">
              <Globe className="w-3.5 h-3.5" /> TikTok FR + YT Shorts
            </div>
            <div className="text-[10px] text-slate-400 leading-relaxed">
              Format 63s (9:16) : 1 export vidéo = 2 plateformes (TikTok FR + Shorts).
            </div>
          </div>
        )}

        <div className="p-3 border-t border-slate-800/80 space-y-2">
          {sidebarOpen && (
            <div className="px-3 py-2 rounded-xl bg-slate-900/90 border border-slate-800 flex items-center gap-2.5">
              <div className="w-2 h-2 rounded-full bg-emerald-400 animate-pulse shrink-0" />
              <div className="truncate">
                <div className="text-[11px] font-semibold text-white truncate">{sessionUser.role}</div>
                <div className="text-[10px] font-mono text-slate-400 truncate">{sessionUser.email}</div>
              </div>
            </div>
          )}
          <button
            onClick={handleSignOut}
            className="w-full flex items-center justify-center gap-2 px-3 py-2 rounded-xl bg-slate-900 hover:bg-rose-950/50 border border-slate-800 hover:border-rose-500/30 text-slate-400 hover:text-rose-300 text-xs font-medium transition"
          >
            <LogOut className="w-4 h-4 shrink-0" />
            {sidebarOpen && <span>Déconnexion</span>}
          </button>
        </div>
      </aside>

      {/* Main Content Area */}
      <main className="flex-1 min-w-0 flex flex-col">
        <header className="hidden lg:flex items-center justify-between px-6 py-3.5 bg-[#0B1120]/85 backdrop-blur-md border-b border-slate-800/80 sticky top-0 z-20">
          <div className="flex items-center gap-3">
            <h2 className="text-base font-semibold text-white">
              {navItems.find((n) => n.id === activeTab)?.label}
            </h2>
            <span className="px-2.5 py-0.5 rounded-md bg-emerald-500/10 border border-emerald-500/30 text-emerald-400 text-[11px] font-mono flex items-center gap-1.5">
              <span className="w-1.5 h-1.5 rounded-full bg-emerald-400 animate-pulse" />
              Architecture Lean 4 Modules • {sessionUser.email}
            </span>
          </div>
          <div className="flex items-center gap-3 text-xs font-mono">
            <span className="px-2.5 py-1 rounded-lg bg-slate-900 border border-slate-800 text-slate-400 flex items-center gap-1.5">
              <Clock className="w-3.5 h-3.5 text-amber-400" /> Auto-lock: {idleMins}:{idleSecs}
            </span>
            {metrics.circuitTripped ? (
              <span className="px-2.5 py-1 rounded-lg bg-rose-500/15 border border-rose-500/40 text-rose-300 flex items-center gap-1.5">
                <AlertTriangle className="w-3.5 h-3.5" /> Budget Cap (${metrics.monthlySpend}/${budgetCap})
              </span>
            ) : (
              <span className="text-slate-400">
                Dépensé: <span className="text-emerald-400">${metrics.monthlySpend}</span> / ${budgetCap}
              </span>
            )}
            <button
              onClick={handleSignOut}
              className="px-3 py-1 rounded-lg bg-rose-500/10 hover:bg-rose-500/20 border border-rose-500/30 text-rose-300 flex items-center gap-1.5 transition"
            >
              <LogOut className="w-3.5 h-3.5" /> Déconnexion
            </button>
          </div>
        </header>

        <div className="flex-1 p-4 lg:p-6 overflow-y-auto">
          {activeTab === 'dashboard' && (
            <DashboardModule
              metrics={metrics}
              budgetCap={budgetCap}
              projects={projects}
              modules={modules}
              setModules={setModules}
              vaultSecrets={vaultSecrets}
              onNavigate={(tab, sub) => {
                if (tab === 'vault' && !isSuperAdmin) {
                  showToast('Section réservée au Super Admin.', 'error');
                  return;
                }
                setActiveTab(tab);
                if (sub) setVaultSubTab(sub);
              }}
            />
          )}

          {activeTab === 'story_architect' && (
            <StoryArchitectModule
              flags={flags}
              storyRegistry={storyRegistry}
              setStoryRegistry={setStoryRegistry}
              characters={characters}
              memories={memories}
              vaultSecrets={vaultSecrets}
              createDoc={createDoc}
              removeDoc={removeDoc}
              readOnly={isReadOnly}
              onSendToStudio={async (story) => {
                await createDoc(
                  'video_projects',
                  {
                    topic: story.subject,
                    duration: story.durationSeconds || 63,
                    title: story.tiktokFr?.title || story.title,
                    tiktokCaption: story.tiktokFr?.caption || '',
                    hashtags: story.tiktokFr?.hashtags || '#histoirevraie #tiktokfr #storytime',
                    bestTime: story.tiktokFr?.bestTime || '19h30 CET (Paris)',
                    youtubeTitle: story.youtubeShorts?.title || story.title,
                    youtubeDescription: story.youtubeShorts?.description || '',
                    youtubeLoopHook: story.youtubeShorts?.loopHook || '',
                    targetModel: story.targetModel || 'Higgsfield',
                    estimatedCost: Number(((story.scenes?.length || 10) * 0.45 + 0.5).toFixed(2)),
                    shots: (story.scenes || []).map((sc) => ({
                      time: sc.timecode,
                      plan: sc.camera,
                      visual: sc.videoPromptEn,
                      dialogue: sc.voiceoverFr,
                      sound: sc.soundAndSilence,
                    })),
                    niche: story.niche || '',
                    characterAnchorEn: story.characterAnchorEn || '',
                    stages: {},
                    factsToVerify: story.factsToVerify || [],
                    factChecked: false,
                    aigcLabeled: false,
                    status: 'pending_approval',
                    createdAt: new Date().toISOString(),
                  },
                  setProjects
                );
                showToast('Histoire envoyée au Studio TikTok FR + YouTube Shorts !', 'success');
                setActiveTab('studio');
              }}
              showToast={showToast}
            />
          )}

          {activeTab === 'studio' && (
            <DualPlatformStudioModule
              flags={flags}
              costEntries={costEntries}
              setCostEntries={setCostEntries}
              circuitTripped={metrics.circuitTripped}
              readOnly={isReadOnly}
              isOwner={Boolean(sessionUser?.isOwner)}
              projects={projects}
              setProjects={setProjects}
              characters={characters}
              setCharacters={setCharacters}
              memories={memories}
              budgetCap={budgetCap}
              vaultSecrets={vaultSecrets}
              createDoc={createDoc}
              patchDoc={patchDoc}
              removeDoc={removeDoc}
              logAudit={logAudit}
              showToast={showToast}
            />
          )}

          {activeTab === 'memory' && (
            <MemoryAndRiskModule
              memories={memories}
              setMemories={setMemories}
              characters={characters}
              createDoc={createDoc}
              patchDoc={patchDoc}
              removeDoc={removeDoc}
              showToast={showToast}
            />
          )}

          {activeTab === 'automation' && isSuperAdmin && (
            <AutomationModule backendBase={(vaultSecrets.backendBridgeUrl || '').trim().replace(/\/+$/, '')} readOnly={isReadOnly} showToast={showToast} />
          )}

          {activeTab === 'vault' && isSuperAdmin && (
            <VaultAndSecurityModule
              sessionUser={sessionUser}
              authorizedAccounts={authorizedAccounts}
              setAuthorizedAccounts={setAuthorizedAccounts}
              vaultSubTab={vaultSubTab}
              setVaultSubTab={setVaultSubTab}
              budgetCap={budgetCap}
              setBudgetCap={setBudgetCap}
              timeoutMinutes={timeoutMinutes}
              setTimeoutMinutes={setTimeoutMinutes}
              vaultCipherRef={vaultCipherRef}
              persistDoc={persistDoc}
              onExportAll={handleExportAll}
              vaultDoc={vaultDoc}
              setVaultDoc={setVaultDoc}
              vaultSecrets={vaultSecrets}
              setVaultSecrets={setVaultSecrets}
              vaultUnlocked={vaultUnlocked}
              setVaultUnlocked={setVaultUnlocked}
              auditLogs={auditLogs}
              createDoc={createDoc}
              patchDoc={patchDoc}
              removeDoc={removeDoc}
              logAudit={logAudit}
              showToast={showToast}
            />
          )}
        </div>
      </main>
    </div>
  );
}

// ============================================================================
// MODULE 1: TABLEAU DE BORD (HONEST TELEMETRY + LEAN 4-MODULE CONTROL)
// ============================================================================
function DashboardModule({
  metrics,
  budgetCap,
  projects,
  modules,
  setModules,
  vaultSecrets,
  onNavigate,
}) {
  const aiReady = Boolean(vaultSecrets.geminiKey || vaultSecrets.backendBridgeUrl);
  const healthLayers = [
    {
      name: 'AI Story & Prompt Architect (Gemini)',
      detail: vaultSecrets.backendBridgeUrl
        ? 'Appels via Backend Proxy sécurisé'
        : vaultSecrets.geminiKey
        ? 'Clé Gemini en mémoire (mode direct : dev uniquement)'
        : 'Clé Gemini (Vault) ou Backend Proxy requis — Canvas : clé hôte si vide',
      status: aiReady ? 'PRÊT' : 'CLÉ REQUISE',
      ok: aiReady,
    },
    {
      name: 'Authentification (Google Sign-In + Firestore Rules)',
      detail: firebaseEnabled
        ? 'Google Auth actif — déployez firestore.rules (Kit Backend) pour verrouiller la base'
        : 'Firebase absent : mode démo local (aucune donnée persistée)',
      status: firebaseEnabled ? 'GOOGLE AUTH' : 'MODE DÉMO',
      ok: firebaseEnabled,
    },
    {
      name: 'Backend Proxy (FastAPI : Gemini + Voix-off ElevenLabs)',
      detail: vaultSecrets.backendBridgeUrl || 'Optionnel : Kit Backend dans Sécurité (clés API côté serveur)',
      status: vaultSecrets.backendBridgeUrl ? 'RELIÉ' : 'KIT PRÊT',
      ok: Boolean(vaultSecrets.backendBridgeUrl),
    },
  ];

  const kpis = [
    {
      label: 'Histoires Inédites Créées',
      value: String(metrics.storiesCount),
      sub: 'Registre Anti-Répétition 100% actif',
      icon: Wand2,
      accent: 'from-indigo-500 to-purple-600',
    },
    {
      label: 'Vidéos Validées (FR + Shorts)',
      value: `${metrics.approvedCount}`,
      sub: `${metrics.pendingApprovals} en attente de validation`,
      icon: Video,
      accent: 'from-rose-500 to-pink-600',
    },
    {
      label: 'Dépenses Réelles (mois)',
      value: `$${metrics.monthlySpend.toFixed(2)}`,
      sub: `Plafond : $${budgetCap} (journal des dépenses du Studio)`,
      icon: DollarSign,
      accent: 'from-amber-500 to-orange-600',
    },
    {
      label: 'Architecture Lean Active',
      value: `${metrics.activeModules} / 4`,
      sub: `Backend Proxy ${vaultSecrets.backendBridgeUrl ? 'relié' : 'non relié'}`,
      icon: Cpu,
      accent: 'from-emerald-500 to-teal-600',
    },
  ];

  return (
    <div className="space-y-6 max-w-7xl mx-auto">
      {/* Quick CTA Banner for the new Story & Prompt Architect */}
      <div className="p-5 rounded-2xl bg-gradient-to-r from-indigo-950/90 via-purple-950/70 to-slate-900 border border-indigo-500/40 flex flex-wrap items-center justify-between gap-4">
        <div className="space-y-1 max-w-2xl">
          <div className="flex items-center gap-2 text-xs font-mono text-cyan-300">
            <Sparkles className="w-4 h-4" /> UPGRADE v2.0 APPLIQUÉ — ZERO OVER-ENGINEERING
          </div>
          <h3 className="text-base font-bold text-white">
            Prêt à générer une histoire réaliste 100% inédite pour TikTok FR (&gt;60s) + YouTube Shorts ?
          </h3>
          <p className="text-xs text-slate-300">
            L’architecture a été allégée de 12 agents coûteux à 4 modules ciblés. Chaque idée générée est enregistrée
            dans le Registre Anti-Répétition pour ne jamais être réutilisée.
          </p>
        </div>
        <button
          onClick={() => onNavigate('story_architect')}
          className="px-5 py-3 rounded-xl bg-gradient-to-r from-indigo-600 to-cyan-600 hover:from-indigo-500 hover:to-cyan-500 text-white text-xs font-bold flex items-center gap-2 shadow-lg shadow-indigo-900/50 transition"
        >
          <Wand2 className="w-4 h-4" /> Ouvrir Story & Prompt Architect
        </button>
      </div>

      {/* KPI Cards */}
      <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
        {kpis.map((kpi, i) => {
          const Icon = kpi.icon;
          return (
            <div
              key={i}
              className="bg-[#0F172A] border border-slate-800/90 rounded-2xl p-5 flex items-start gap-4 hover:border-indigo-500/40 transition"
            >
              <div
                className={`w-11 h-11 rounded-xl bg-gradient-to-br ${kpi.accent} flex items-center justify-center shrink-0 shadow-lg`}
              >
                <Icon className="w-5 h-5 text-white" />
              </div>
              <div className="min-w-0">
                <div className="text-xs text-slate-400">{kpi.label}</div>
                <div className="text-2xl font-bold text-white tracking-tight mt-0.5">{kpi.value}</div>
                <div className="text-[11px] text-slate-500 mt-1 truncate">{kpi.sub}</div>
              </div>
            </div>
          );
        })}
      </div>

      {/* Main Grid */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        {/* Lean 4 Modules Control */}
        <div className="lg:col-span-7 bg-[#0F172A] border border-slate-800 rounded-2xl p-5 space-y-3">
          <div className="flex items-center justify-between">
            <h3 className="text-sm font-semibold text-white flex items-center gap-2">
              <Bot className="w-4 h-4 text-indigo-400" /> Architecture Lean : 4 Modules Cœur (vs 12 Agents)
            </h3>
            <span className="text-[11px] font-mono text-emerald-400">12 agents → 4 modules</span>
          </div>
          <div className="space-y-2.5">
            {modules.map((mod) => (
              <div
                key={mod.id}
                className="p-3.5 rounded-xl bg-slate-950/80 border border-slate-800 flex items-start justify-between gap-3"
              >
                <div>
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="text-xs font-bold text-white">{mod.name}</span>
                    <span className="px-1.5 py-0.5 rounded bg-indigo-500/15 text-indigo-300 text-[10px] font-mono">
                      {mod.category}
                    </span>
                  </div>
                  <p className="text-[11px] text-slate-400 mt-1 leading-relaxed">{mod.role}</p>
                  <div className="text-[10px] font-mono text-emerald-400/80 mt-1">✓ {mod.replaces}</div>
                  <div className="text-[10px] text-slate-500 mt-0.5">{mod.effect}</div>
                </div>
                <button
                  onClick={() =>
                    setModules((prev) =>
                      prev.map((m) => (m.id === mod.id ? { ...m, active: !m.active } : m))
                    )
                  }
                  className={`px-2.5 py-1 rounded-lg text-[10px] font-mono font-semibold shrink-0 transition ${
                    mod.active
                      ? 'bg-emerald-500/15 border border-emerald-500/40 text-emerald-300'
                      : 'bg-slate-800 border border-slate-700 text-slate-500'
                  }`}
                >
                  {mod.active ? 'ACTIF' : 'OFF'}
                </button>
              </div>
            ))}
          </div>
        </div>

        {/* System Health & Quick Security Links */}
        <div className="lg:col-span-5 bg-[#0F172A] border border-slate-800 rounded-2xl p-5 flex flex-col justify-between gap-4">
          <div>
            <h3 className="text-sm font-semibold text-white mb-4 flex items-center gap-2">
              <ShieldCheck className="w-4 h-4 text-cyan-400" /> Santé du système
            </h3>
            <div className="space-y-2.5">
              {healthLayers.map((layer, idx) => (
                <div
                  key={idx}
                  className="p-3 rounded-xl bg-slate-950/70 border border-slate-800/80 flex items-start justify-between gap-3"
                >
                  <div className="min-w-0">
                    <div className="text-xs font-semibold text-slate-200 truncate">{layer.name}</div>
                    <div className="text-[11px] text-slate-500 mt-0.5 truncate">{layer.detail}</div>
                  </div>
                  <span
                    className={`shrink-0 px-2 py-0.5 rounded-md text-[10px] font-mono border ${
                      layer.ok
                        ? 'bg-emerald-500/10 border-emerald-500/30 text-emerald-400'
                        : 'bg-amber-500/10 border-amber-500/30 text-amber-300'
                    }`}
                  >
                    {layer.status}
                  </span>
                </div>
              ))}
            </div>
          </div>

          <div className="grid grid-cols-2 gap-2">
            <button
              onClick={() => onNavigate('studio')}
              className="py-2.5 px-3 rounded-xl bg-rose-600/20 hover:bg-rose-600/30 border border-rose-500/40 text-rose-200 text-xs font-semibold flex items-center justify-center gap-1.5 transition"
            >
              <TrendingUp className="w-3.5 h-3.5" /> Simulateur ROI
            </button>
            <button
              onClick={() => onNavigate('vault', 'blueprint')}
              className="py-2.5 px-3 rounded-xl bg-cyan-600/20 hover:bg-cyan-600/30 border border-cyan-500/40 text-cyan-200 text-xs font-semibold flex items-center justify-center gap-1.5 transition"
            >
              <FileCode className="w-3.5 h-3.5" /> Kit Backend
            </button>
            <button
              onClick={() => onNavigate('vault', 'accounts')}
              className="py-2.5 px-3 rounded-xl bg-indigo-600/20 hover:bg-indigo-600/30 border border-indigo-500/40 text-indigo-200 text-xs font-semibold flex items-center justify-center gap-1.5 transition"
            >
              <UserPlus className="w-3.5 h-3.5" /> + Compte Gmail
            </button>
            <button
              onClick={() => onNavigate('vault', 'keys')}
              className="py-2.5 px-3 rounded-xl bg-emerald-600/20 hover:bg-emerald-600/30 border border-emerald-500/40 text-emerald-200 text-xs font-semibold flex items-center justify-center gap-1.5 transition"
            >
              <KeyRound className="w-3.5 h-3.5" /> Clés API
            </button>
          </div>
        </div>
      </div>

      {/* Pipeline en cours */}
      {(() => {
        const inProgress = projects.filter(
          (p) => p.status !== 'rejected' && !(p.stages?.tiktok && p.stages?.shorts)
        );
        if (inProgress.length === 0) return null;
        return (
          <div className="bg-[#0F172A] border border-slate-800 rounded-2xl p-5">
            <div className="flex items-center justify-between mb-3">
              <h3 className="text-sm font-semibold text-white flex items-center gap-2">
                <Film className="w-4 h-4 text-emerald-400" /> Pipeline en cours ({inProgress.length})
              </h3>
              <button
                onClick={() => onNavigate('studio')}
                className="text-xs text-cyan-400 hover:text-cyan-300 flex items-center gap-1"
              >
                Ouvrir le Studio <ArrowRight className="w-3 h-3" />
              </button>
            </div>
            <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
              {inProgress.slice(0, 3).map((p) => {
                const done = STAGES.filter((s) => p.stages?.[s.id]).length;
                const next = STAGES.find((s) => !p.stages?.[s.id]);
                return (
                  <div key={p.id} className="p-3 rounded-xl bg-slate-950 border border-slate-800 space-y-2">
                    <div className="text-xs font-semibold text-white truncate">{p.title}</div>
                    <div className="w-full h-1.5 bg-slate-800 rounded-full overflow-hidden">
                      <div className="h-full bg-emerald-500" style={{ width: `${(done / STAGES.length) * 100}%` }} />
                    </div>
                    <div className="text-[10px] font-mono text-slate-400">
                      {done}/{STAGES.length} • prochaine étape : {next ? next.label : '—'}
                    </div>
                  </div>
                );
              })}
            </div>
          </div>
        );
      })()}
    </div>
  );
}

// ============================================================================
// MODULE 2 (NEW): AI STORY & PROMPT ARCHITECT + ANTI-REPETITION ENGINE
// ============================================================================
function StoryArchitectModule({
  storyRegistry,
  setStoryRegistry,
  characters,
  memories,
  vaultSecrets,
  createDoc,
  removeDoc,
  onSendToStudio,
  readOnly,
  flags,
  showToast,
}) {
  const [niche, setNiche] = useState(STORY_NICHES[0].id);
  const [style, setStyle] = useState(STORY_STYLES[0].id);
  const [targetModel, setTargetModel] = useState('Higgsfield');
  const [durationSeconds, setDurationSeconds] = useState(63);
  const [customAngle, setCustomAngle] = useState('');
  const [selectedCharacterId, setSelectedCharacterId] = useState('');
  const [generating, setGenerating] = useState(false);
  const [activeStory, setActiveStory] = useState(null);
  const [errorMsg, setErrorMsg] = useState('');
  const [attemptInfo, setAttemptInfo] = useState('');

  const copyText = (text, label) => {
    navigator.clipboard?.writeText(text)?.then(() => {
      showToast(`${label} copié !`, 'success');
    });
  };

  const storyOn = !flags || flags.story_architect !== false;

  const handleGenerateStory = async (forceSurprise = false) => {
    if (readOnly) {
      showToast('Rôle Lecteur : génération désactivée (elle consomme des tokens).', 'error');
      return;
    }
    if (!storyOn) {
      setErrorMsg('Le module « AI Story & Prompt Architect » est désactivé dans le Tableau de Bord.');
      return;
    }
    setGenerating(true);
    setErrorMsg('');
    setAttemptInfo('');

    try {
      const selectedNicheLabel = STORY_NICHES.find((n) => n.id === niche)?.label || niche;
      const selectedStyleLabel = STORY_STYLES.find((s) => s.id === style)?.label || style;
      const charObj = characters.find((c) => c.id === selectedCharacterId);
      const useMemoryRules = !flags || flags.cost_memory !== false;
      const checkDuration = !flags || flags.production_director !== false;
      const activeFailureRules = useMemoryRules
        ? memories
            .filter((m) => m.promotedRule)
            .map((m) => `- ${m.title}: ${m.content}`)
            .join('\n')
        : '';
      const endTc = `${String(Math.floor(durationSeconds / 60)).padStart(2, '0')}:${String(
        durationSeconds % 60
      ).padStart(2, '0')}`;

      // Liste noire anti-répétition compacte (150 idées les plus récentes ; le contrôle Jaccard couvre tout le registre)
      const forbiddenList = storyRegistry
        .slice(0, 150)
        .map((st, idx) => `${idx + 1}. [${st.title}] — ${(st.subject || '').slice(0, 110)}`)
        .join('\n');

      const systemInstruction = `Tu es l'Agent "AI Story & Prompt Architect" de ZeroTomatisation.
Ta mission : écrire une HISTOIRE RÉALISTE COMPLÈTE (fait réel vérifiable, événement humain authentique ou récit réaliste ultra-crédible, jamais cliché ni vu 1000 fois sur TikTok) + un découpage cinématographique complet prêt pour la génération vidéo IA (${targetModel}) et voix-off française (ElevenLabs).

RÈGLES ABSOLUES :
1. ANTI-RÉPÉTITION STRICTE : Tu ne dois JAMAIS réutiliser un sujet, personnage historique, angle, twist ou concept figurant dans la LISTE INTERDITE ci-dessous. Invente ou choisis une histoire totalement fraîche, originale et différente.
2. FORMAT MONÉTISABLE : Durée totale exactement ${durationSeconds} secondes (optimisé pour TikTok Creator Rewards FR >60s ET YouTube Shorts 9:16). Découpe en 8 scènes cohérentes de 6 à 9 secondes.
3. PROMPTS VIDÉO PARFAITS (${targetModel}) : Chaque scène doit avoir un "videoPromptEn" en ANGLAIS ultra-précis (cadrage, lumière 35mm, focale, texture peau réaliste, mouvement caméra lent et faisable, cohérence vêtement/visage, AUCUN geste complexe des doigts, format vertical 9:16).
4. NARRATION CAPTIVANTE (FR) : Hook choc dans les 2 premières secondes, tension narrative progressive, au moins 1 silence intentionnel marqué [SILENCE 1.2s] pour l'émotion/suspense, et une fin mémorable qui boucle naturellement sur le début (Loop Hook pour YouTube Shorts).
5. RÈGLES MÉMOIRE ACTIVES À RESPECTER :
${activeFailureRules || '- Plans stables, réalisme photographique, continuité stricte.'}
6. VÉRACITÉ : n'invente JAMAIS de date, de nom, de lieu ou de chiffre. En cas de doute, reste prudent et général plutôt qu'inexact. Liste dans "factsToVerify" chaque affirmation factuelle (dates, noms, chiffres, lieux) qu'un humain doit vérifier avant publication. Si le récit est une fiction réaliste et non un fait réel, dis-le clairement dans "realContextNote".
7. TIMECODES : champ "timecode" au format MM:SS-MM:SS, scènes contiguës, la dernière scène se termine exactement à ${endTc}.`;

      const baseUserPrompt = `Catégorie : ${selectedNicheLabel}
Style visuel : ${selectedStyleLabel}
Modèle vidéo cible : ${targetModel}
Durée cible : ${durationSeconds} secondes (9:16 vertical)
${charObj ? `Personnage / Narrateur imposé (Bible Continuité) : ${charObj.name}, ${charObj.age}, ${charObj.traits}, coiffure: ${charObj.hair}, tenue: ${charObj.outfit}, voix: ${charObj.voice}` : 'Personnage principal : crée un personnage photoréaliste cohérent (âge, traits, tenue fixe) décrit précisément pour maintenir la continuité sur les 8 scènes.'}
${!forceSurprise && customAngle.trim() ? `Idée ou direction souhaitée par l'utilisateur : ${customAngle.trim()}` : 'Mode SURPRISE 100% INÉDITE : choisis toi-même une histoire réaliste fascinante et méconnue.'}

=== LISTE INTERDITE (IDÉES DÉJÀ UTILISÉES — INTERDICTION ABSOLUE DE RÉPÉTER) ===
${forbiddenList || 'Aucune idée encore enregistrée — première création du registre.'}

Génère la réponse uniquement en JSON structuré respectant exactement le schéma demandé.`;

      const responseSchema = {
        type: 'OBJECT',
        properties: {
          title: { type: 'STRING' },
          subject: { type: 'STRING' },
          conceptSignature: { type: 'STRING' },
          hook: { type: 'STRING' },
          realContextNote: { type: 'STRING' },
          factsToVerify: { type: 'ARRAY', items: { type: 'STRING' } },
          characterAnchorEn: { type: 'STRING' },
          fullStoryFr: { type: 'STRING' },
          scenes: {
            type: 'ARRAY',
            items: {
              type: 'OBJECT',
              properties: {
                sceneNumber: { type: 'INTEGER' },
                timecode: { type: 'STRING' },
                camera: { type: 'STRING' },
                videoPromptEn: { type: 'STRING' },
                voiceoverFr: { type: 'STRING' },
                soundAndSilence: { type: 'STRING' },
              },
              required: ['sceneNumber', 'timecode', 'camera', 'videoPromptEn', 'voiceoverFr', 'soundAndSilence'],
            },
          },
          tiktokFr: {
            type: 'OBJECT',
            properties: {
              title: { type: 'STRING' },
              caption: { type: 'STRING' },
              hashtags: { type: 'STRING' },
              bestTime: { type: 'STRING' },
            },
            required: ['title', 'caption', 'hashtags', 'bestTime'],
          },
          youtubeShorts: {
            type: 'OBJECT',
            properties: {
              title: { type: 'STRING' },
              description: { type: 'STRING' },
              loopHook: { type: 'STRING' },
            },
            required: ['title', 'description', 'loopHook'],
          },
        },
        required: [
          'title',
          'subject',
          'conceptSignature',
          'hook',
          'realContextNote',
          'factsToVerify',
          'characterAnchorEn',
          'fullStoryFr',
          'scenes',
          'tiktokFr',
          'youtubeShorts',
        ],
      };

      // Jusqu'à 3 tentatives : on relance automatiquement si doublon, durée fausse ou structure incomplète
      const MAX_ATTEMPTS = 3;
      let best = null;
      let feedback = '';

      for (let attempt = 1; attempt <= MAX_ATTEMPTS; attempt++) {
        setAttemptInfo(`Tentative ${attempt}/${MAX_ATTEMPTS}`);
        const rawText = await callGeminiWithBackoff({
          apiKey: vaultSecrets.geminiKey || '',
          model: vaultSecrets.geminiModel || DEFAULT_GEMINI_MODEL,
          bridgeUrl: vaultSecrets.backendBridgeUrl || '',
          payload: {
            contents: [{ role: 'user', parts: [{ text: baseUserPrompt + feedback }] }],
            systemInstruction: { parts: [{ text: systemInstruction }] },
            generationConfig: {
              temperature: 0.9,
              responseMimeType: 'application/json',
              responseSchema,
            },
          },
        });

        let parsed = null;
        try {
          parsed = JSON.parse(rawText);
        } catch {
          feedback = '\n\nCORRECTION OBLIGATOIRE : la réponse précédente n’était pas un JSON valide. Respecte exactement le schéma.';
          continue;
        }

        // Layer 2 Anti-Repetition Verification (Jaccard sur TOUT le registre)
        const simCheck = computeConceptSimilarity(
          `${parsed.title} ${parsed.subject} ${parsed.conceptSignature} ${parsed.hook}`,
          storyRegistry
        );

        const problems = [];
        const scenes = Array.isArray(parsed.scenes) ? parsed.scenes : [];
        if (scenes.length < 6 || scenes.length > 10) {
          problems.push(`${scenes.length} scènes au lieu de 8 (6 à 10 acceptées)`);
        }
        const ends = scenes.map((s) => parseSceneEndSeconds(s.timecode)).filter((n) => n !== null);
        const lastEnd = ends.length ? Math.max(...ends) : null;
        if (checkDuration && lastEnd !== null && Math.abs(lastEnd - durationSeconds) > 3) {
          problems.push(`durée totale ${lastEnd}s au lieu de ${durationSeconds}s`);
        }
        if (simCheck.maxSimilarity >= SIMILARITY_LIMIT) {
          problems.push(`idée trop proche de « ${simCheck.closestTitle} » (${simCheck.maxSimilarity}%)`);
        }

        const candidate = { parsed, simCheck, problems, lastEnd };
        if (
          !best ||
          candidate.problems.length < best.problems.length ||
          (candidate.problems.length === best.problems.length &&
            candidate.simCheck.maxSimilarity < best.simCheck.maxSimilarity)
        ) {
          best = candidate;
        }
        if (problems.length === 0) break;
        feedback = `\n\nCORRECTION OBLIGATOIRE (la proposition précédente est rejetée) : ${problems.join(
          ' ; '
        )}. Propose une histoire DIFFÉRENTE qui respecte toutes les règles.`;
      }

      if (!best) throw new Error('Gemini n’a renvoyé aucun JSON exploitable après 3 tentatives.');

      const { parsed, simCheck, problems, lastEnd } = best;
      const storyRecord = {
        ...parsed,
        niche: selectedNicheLabel,
        style: selectedStyleLabel,
        targetModel,
        durationSeconds,
        computedDurationSeconds: lastEnd,
        noveltyScore: Math.max(0, 100 - simCheck.maxSimilarity),
        qualityWarnings: problems,
        createdAt: new Date().toISOString(),
      };

      const savedId = await createDoc('story_registry', storyRecord, setStoryRegistry);
      setActiveStory({ id: savedId, ...storyRecord });
      setCustomAngle('');
      showToast(
        problems.length
          ? `Histoire archivée avec ${problems.length} avertissement(s) — voir le détail ci-dessous.`
          : `Histoire inédite générée (Score Originalité : ${storyRecord.noveltyScore}%) & archivée !`,
        problems.length ? 'info' : 'success'
      );
    } catch (err) {
      setErrorMsg(
        `Impossible de générer via Gemini (${err.message}). Déverrouillez le Vault (clé Gemini) ou configurez le Backend Proxy dans Sécurité & API.`
      );
    } finally {
      setGenerating(false);
      setAttemptInfo('');
    }
  };

  return (
    <div className="space-y-6 max-w-7xl mx-auto">
      {/* Top Generator Form */}
      <div className="bg-[#0F172A] border border-indigo-500/30 rounded-2xl p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h3 className="text-base font-bold text-white flex items-center gap-2">
              <Wand2 className="w-5 h-5 text-cyan-400" /> AI Story & Prompt Architect (Anti-Répétition)
            </h3>
            <p className="text-xs text-slate-400 mt-0.5">
              Écrit une histoire réaliste complète + 8 prompts vidéo cinéma en anglais + voix-off FR + Fiches TikTok FR &
              YouTube Shorts. Chaque idée est verrouillée dans le Registre ({storyRegistry.length} déjà archivée(s)).
            </p>
          </div>
          <span className="px-3 py-1 rounded-full bg-emerald-500/15 border border-emerald-500/40 text-emerald-300 text-xs font-mono flex items-center gap-1.5">
            <ShieldCheck className="w-3.5 h-3.5" /> Anti-Doublon Actif ({storyRegistry.length} idées protégées)
          </span>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-4 gap-3 text-xs">
          <div>
            <label className="text-slate-400 block mb-1">Niche / Type d’histoire réaliste</label>
            <select
              value={niche}
              onChange={(e) => setNiche(e.target.value)}
              className="w-full bg-slate-950 border border-slate-700 rounded-xl px-3 py-2.5 text-white"
            >
              {STORY_NICHES.map((n) => (
                <option key={n.id} value={n.id}>
                  {n.label}
                </option>
              ))}
            </select>
          </div>

          <div>
            <label className="text-slate-400 block mb-1">Direction Artistique</label>
            <select
              value={style}
              onChange={(e) => setStyle(e.target.value)}
              className="w-full bg-slate-950 border border-slate-700 rounded-xl px-3 py-2.5 text-white"
            >
              {STORY_STYLES.map((s) => (
                <option key={s.id} value={s.id}>
                  {s.label}
                </option>
              ))}
            </select>
          </div>

          <div>
            <label className="text-slate-400 block mb-1">Générateur Vidéo Cible</label>
            <select
              value={targetModel}
              onChange={(e) => setTargetModel(e.target.value)}
              className="w-full bg-slate-950 border border-slate-700 rounded-xl px-3 py-2.5 text-white"
            >
              <option value="Higgsfield">Higgsfield (Cinéma)</option>
              <option value="Kling 2.0">Kling 2.0 (Réalisme humain)</option>
              <option value="Runway Gen-4">Runway Gen-4</option>
              <option value="Veo 3">Google Veo</option>
            </select>
          </div>

          <div>
            <label className="text-slate-400 block mb-1">Durée (61–65s = TikTok FR + Shorts)</label>
            <input
              type="number"
              min={30}
              max={120}
              value={durationSeconds}
              onChange={(e) => setDurationSeconds(Number(e.target.value))}
              className="w-full bg-slate-950 border border-slate-700 rounded-xl px-3 py-2.5 text-white font-mono"
            />
          </div>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-3 gap-3 text-xs">
          <div className="md:col-span-2">
            <label className="text-slate-400 block mb-1">
              Direction / Thème souhaité (optionnel — laissez vide pour 100% surprise)
            </label>
            <input
              value={customAngle}
              onChange={(e) => setCustomAngle(e.target.value)}
              placeholder="Ex: Un marin japonais oublié sur une île, ou un braquage réel incroyable..."
              className="w-full bg-slate-950 border border-slate-700 rounded-xl px-3.5 py-2.5 text-white"
            />
          </div>
          <div>
            <label className="text-slate-400 block mb-1">Personnage (Bible Continuité)</label>
            <select
              value={selectedCharacterId}
              onChange={(e) => setSelectedCharacterId(e.target.value)}
              className="w-full bg-slate-950 border border-slate-700 rounded-xl px-3 py-2.5 text-white"
            >
              <option value="">Auto (Créer personnage réaliste dédié)</option>
              {characters.map((c) => (
                <option key={c.id} value={c.id}>
                  {c.name} ({c.age})
                </option>
              ))}
            </select>
          </div>
        </div>

        {!storyOn && (
          <div className="p-3 rounded-xl bg-amber-950/40 border border-amber-500/40 text-amber-200 text-xs">
            Module « AI Story & Prompt Architect » désactivé — réactivez-le dans le Tableau de Bord.
          </div>
        )}
        {errorMsg && (
          <div className="p-3 rounded-xl bg-rose-950/50 border border-rose-500/40 text-rose-200 text-xs flex items-center gap-2">
            <AlertTriangle className="w-4 h-4 shrink-0 text-rose-400" />
            {errorMsg}
          </div>
        )}

        <div className="flex flex-wrap items-center gap-3 pt-1">
          <button
            onClick={() => handleGenerateStory(false)}
            disabled={generating || !storyOn}
            className="px-5 py-2.5 rounded-xl bg-gradient-to-r from-indigo-600 via-purple-600 to-cyan-600 hover:from-indigo-500 hover:to-cyan-500 text-white text-xs font-bold flex items-center gap-2 shadow-lg shadow-indigo-900/40 disabled:opacity-50"
          >
            {generating ? <RefreshCw className="w-4 h-4 animate-spin" /> : <Sparkles className="w-4 h-4" />}
            {generating
              ? `Écriture de l’histoire & Prompts... ${attemptInfo}`
              : 'Générer Histoire + Prompts Complets'}
          </button>

          <button
            onClick={() => handleGenerateStory(true)}
            disabled={generating || !storyOn}
            className="px-4 py-2.5 rounded-xl bg-slate-800 hover:bg-slate-700 border border-slate-700 text-cyan-300 text-xs font-semibold flex items-center gap-2 disabled:opacity-50"
          >
            <Flame className="w-4 h-4 text-amber-400" /> Idée 100% Surprise (Jamais Faite)
          </button>
        </div>
      </div>

      {/* Main Split: Active Generated Story & Prompts + Historical Anti-Repetition Registry */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-6">
        {/* Active Story Workspace */}
        <div className="xl:col-span-8 space-y-4">
          {!activeStory ? (
            <div className="p-10 rounded-2xl bg-[#0F172A] border border-slate-800 text-center space-y-3">
              <Wand2 className="w-10 h-10 text-indigo-400 mx-auto opacity-80" />
              <h4 className="text-sm font-bold text-white">Prêt pour votre prochaine histoire réaliste virale</h4>
              <p className="text-xs text-slate-400 max-w-md mx-auto leading-relaxed">
                Cliquez sur <strong>Générer Histoire + Prompts</strong> ou sélectionnez une histoire dans votre
                Registre Anti-Répétition à droite. Chaque scène inclut le prompt anglais optimisé pour {targetModel}, la
                voix-off française et les silences cinématographiques.
              </p>
            </div>
          ) : (
            <div className="bg-[#0F172A] border border-slate-800 rounded-2xl p-5 space-y-5">
              {/* Header & Actions */}
              <div className="flex flex-wrap items-start justify-between gap-3 pb-4 border-b border-slate-800">
                <div className="space-y-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="px-2 py-0.5 rounded bg-emerald-500/15 border border-emerald-500/40 text-emerald-300 text-[10px] font-mono">
                      ORIGINALITÉ : {activeStory.noveltyScore ?? 100}% INÉDITE
                    </span>
                    <span className="px-2 py-0.5 rounded bg-cyan-500/15 border border-cyan-500/30 text-cyan-300 text-[10px] font-mono">
                      {activeStory.durationSeconds || 63}s • {activeStory.targetModel}
                    </span>
                  </div>
                  <h4 className="text-lg font-bold text-white">{activeStory.title}</h4>
                  <p className="text-xs text-slate-400">{activeStory.realContextNote}</p>
                </div>

                <button
                  onClick={() => onSendToStudio(activeStory)}
                  className="px-4 py-2.5 rounded-xl bg-emerald-600 hover:bg-emerald-500 text-white text-xs font-bold flex items-center gap-2 shrink-0"
                >
                  <Send className="w-3.5 h-3.5" /> Envoyer au Studio FR + Shorts
                </button>
              </div>

              {activeStory.overlapWarning && (
                <div className="p-3 rounded-xl bg-amber-950/40 border border-amber-500/40 text-amber-200 text-xs">
                  ⚠️ {activeStory.overlapWarning} — Cliquez sur « Idée 100% Surprise » pour régénérer un angle neuf.
                </div>
              )}

              {(activeStory.qualityWarnings || []).length > 0 && (
                <div className="p-3 rounded-xl bg-amber-950/40 border border-amber-500/40 text-amber-200 text-xs space-y-0.5">
                  <div className="font-bold">Avertissements qualité (après relances automatiques) :</div>
                  {activeStory.qualityWarnings.map((w, i) => (
                    <div key={i}>• {w}</div>
                  ))}
                </div>
              )}

              {(activeStory.factsToVerify || []).length > 0 && (
                <div className="p-3 rounded-xl bg-sky-950/30 border border-sky-500/30 text-xs text-sky-100 space-y-1">
                  <div className="font-bold">À vérifier avant publication (faits générés par IA, non garantis) :</div>
                  <ul className="list-disc pl-5 space-y-0.5 text-sky-200/90">
                    {activeStory.factsToVerify.map((f, i) => (
                      <li key={i}>{f}</li>
                    ))}
                  </ul>
                </div>
              )}

              {/* Character Anchor + Complete Story Narrative */}
              <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                <div className="p-3.5 rounded-xl bg-slate-950 border border-slate-800 space-y-1.5">
                  <div className="flex items-center justify-between">
                    <span className="text-[10px] font-mono text-indigo-300 uppercase">
                      Ancrage Personnage (Continuité EN)
                    </span>
                    <button
                      onClick={() => copyText(activeStory.characterAnchorEn, 'Ancrage Personnage')}
                      className="text-[10px] text-cyan-400 hover:text-cyan-300 flex items-center gap-1"
                    >
                      <Copy className="w-3 h-3" /> Copier
                    </button>
                  </div>
                  <p className="text-xs text-slate-300 leading-relaxed">{activeStory.characterAnchorEn}</p>
                </div>

                <div className="p-3.5 rounded-xl bg-slate-950 border border-slate-800 space-y-1.5">
                  <div className="flex items-center justify-between">
                    <span className="text-[10px] font-mono text-emerald-300 uppercase">
                      Histoire Complète & Script Voix-Off (FR)
                    </span>
                    <button
                      onClick={() => copyText(activeStory.fullStoryFr, 'Script Voix-Off FR')}
                      className="text-[10px] text-cyan-400 hover:text-cyan-300 flex items-center gap-1"
                    >
                      <Copy className="w-3 h-3" /> Copier Script
                    </button>
                  </div>
                  <p className="text-xs text-slate-300 leading-relaxed max-h-32 overflow-y-auto">
                    {activeStory.fullStoryFr}
                  </p>
                </div>
              </div>

              {/* Dual-Platform Metadata Cards (TikTok FR + YouTube Shorts) */}
              <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                <div className="p-3.5 rounded-xl bg-slate-950 border border-pink-500/30 space-y-1.5">
                  <div className="flex items-center justify-between">
                    <span className="text-[11px] font-bold text-pink-300 flex items-center gap-1.5">
                      <Video className="w-3.5 h-3.5" /> Pack TikTok FR (Creator Rewards &gt;60s)
                    </span>
                    <button
                      onClick={() =>
                        copyText(
                          `${activeStory.tiktokFr?.title}\n\n${activeStory.tiktokFr?.caption}\n\n${activeStory.tiktokFr?.hashtags}`,
                          'Fiche TikTok FR'
                        )
                      }
                      className="text-[10px] text-pink-300 hover:text-white flex items-center gap-1"
                    >
                      <Copy className="w-3 h-3" /> Copier
                    </button>
                  </div>
                  <div className="text-xs font-semibold text-white">{activeStory.tiktokFr?.title}</div>
                  <div className="text-[11px] text-slate-400">{activeStory.tiktokFr?.caption}</div>
                  <div className="text-[11px] font-mono text-cyan-400">{activeStory.tiktokFr?.hashtags}</div>
                  <div className="text-[10px] text-slate-500">Horaire FR : {activeStory.tiktokFr?.bestTime}</div>
                </div>

                <div className="p-3.5 rounded-xl bg-slate-950 border border-red-500/30 space-y-1.5">
                  <div className="flex items-center justify-between">
                    <span className="text-[11px] font-bold text-red-300 flex items-center gap-1.5">
                      <Film className="w-3.5 h-3.5" /> Pack YouTube Shorts (Même Vidéo 9:16)
                    </span>
                    <button
                      onClick={() =>
                        copyText(
                          `${activeStory.youtubeShorts?.title}\n\n${activeStory.youtubeShorts?.description}`,
                          'Fiche YouTube Shorts'
                        )
                      }
                      className="text-[10px] text-red-300 hover:text-white flex items-center gap-1"
                    >
                      <Copy className="w-3 h-3" /> Copier
                    </button>
                  </div>
                  <div className="text-xs font-semibold text-white">{activeStory.youtubeShorts?.title}</div>
                  <div className="text-[11px] text-slate-400">{activeStory.youtubeShorts?.description}</div>
                  <div className="text-[11px] text-amber-300 italic">
                    Loop Hook : « {activeStory.youtubeShorts?.loopHook} »
                  </div>
                </div>
              </div>

              {/* Scene-by-Scene Prompts */}
              <div className="space-y-3">
                <div className="flex items-center justify-between">
                  <h5 className="text-xs font-bold text-white uppercase tracking-wider">
                    Découpage Cinématographique ({activeStory.scenes?.length || 0} Scènes — Prompts Prêts à Copier)
                  </h5>
                  <button
                    onClick={() =>
                      copyText(
                        (activeStory.scenes || [])
                          .map(
                            (s) =>
                              `[Scène ${s.sceneNumber} | ${s.timecode}]\nPROMPT (${activeStory.targetModel}): ${s.videoPromptEn}\nVOIX FR: ${s.voiceoverFr}\nSON: ${s.soundAndSilence}`
                          )
                          .join('\n\n'),
                        'Tous les prompts'
                      )
                    }
                    className="px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-cyan-300 text-[11px] font-semibold flex items-center gap-1.5"
                  >
                    <Copy className="w-3.5 h-3.5" /> Tout Copier (Prompts + Voix)
                  </button>
                </div>

                <div className="space-y-2.5">
                  {(activeStory.scenes || []).map((sc, idx) => (
                    <div
                      key={idx}
                      className="p-3.5 rounded-xl bg-slate-950 border border-slate-800 hover:border-indigo-500/40 transition space-y-2"
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="flex items-center gap-2 font-mono text-[11px]">
                          <span className="px-2 py-0.5 rounded bg-indigo-500/20 text-indigo-300 font-bold">
                            Scène {sc.sceneNumber}
                          </span>
                          <span className="text-cyan-400">{sc.timecode}</span>
                          <span className="text-slate-400">• {sc.camera}</span>
                        </div>
                        <button
                          onClick={() => copyText(sc.videoPromptEn, `Prompt Scène ${sc.sceneNumber}`)}
                          className="px-2.5 py-1 rounded-lg bg-indigo-600/20 hover:bg-indigo-600/40 text-indigo-200 text-[10px] font-mono flex items-center gap-1"
                        >
                          <Copy className="w-3 h-3" /> Copier Prompt EN
                        </button>
                      </div>

                      <div className="p-2.5 rounded-lg bg-[#0B1120] border border-slate-800/90 font-mono text-[11px] text-cyan-100 leading-relaxed">
                        {sc.videoPromptEn}
                      </div>

                      <SceneRiskBadge scene={sc} enabled={!flags || flags.risk_compliance !== false} />

                      <div className="grid grid-cols-1 sm:grid-cols-2 gap-2 text-xs">
                        <div className="text-slate-200">
                          <span className="text-[10px] font-mono text-slate-500 block">VOIX-OFF FR :</span>
                          « {sc.voiceoverFr} »
                        </div>
                        <div className="text-emerald-300/90">
                          <span className="text-[10px] font-mono text-slate-500 block">SON & SILENCES :</span>
                          {sc.soundAndSilence}
                        </div>
                      </div>
                    </div>
                  ))}
                </div>
              </div>
            </div>
          )}
        </div>

        {/* Anti-Repetition History Registry */}
        <div className="xl:col-span-4 bg-[#0F172A] border border-slate-800 rounded-2xl p-5 flex flex-col">
          <div className="flex items-center justify-between mb-3">
            <h4 className="text-sm font-bold text-white flex items-center gap-2">
              <Database className="w-4 h-4 text-emerald-400" /> Registre Anti-Répétition
            </h4>
            <span className="text-[11px] font-mono text-slate-400">{storyRegistry.length} idées</span>
          </div>
          <p className="text-[11px] text-slate-400 mb-4 leading-relaxed">
            Toutes les idées ci-dessous sont automatiquement injectées dans la liste noire de l’IA pour ne{' '}
            <strong className="text-white">jamais</strong> être répétées.
          </p>

          <div className="space-y-2.5 flex-1 max-h-[680px] overflow-y-auto pr-1">
            {storyRegistry.length === 0 ? (
              <div className="p-6 rounded-xl bg-slate-950 border border-slate-800 text-center text-xs text-slate-500">
                Aucune histoire enregistrée. Générez votre première histoire inédite !
              </div>
            ) : (
              storyRegistry.map((st) => (
                <div
                  key={st.id}
                  onClick={() => setActiveStory(st)}
                  className={`p-3 rounded-xl border cursor-pointer transition space-y-1 ${
                    activeStory?.id === st.id
                      ? 'bg-indigo-950/50 border-indigo-500/60'
                      : 'bg-slate-950/90 border-slate-800 hover:border-slate-700'
                  }`}
                >
                  <div className="flex items-start justify-between gap-2">
                    <div className="text-xs font-bold text-white line-clamp-2">{st.title}</div>
                    <button
                      onClick={(e) => {
                        e.stopPropagation();
                        removeDoc('story_registry', st.id, setStoryRegistry);
                        if (activeStory?.id === st.id) setActiveStory(null);
                      }}
                      className="text-slate-600 hover:text-rose-400 shrink-0"
                      title="Retirer du registre"
                    >
                      <Trash2 className="w-3.5 h-3.5" />
                    </button>
                  </div>
                  <div className="text-[10px] text-slate-400 line-clamp-2">{st.subject}</div>
                  <div className="flex items-center justify-between text-[10px] font-mono pt-1">
                    <span className="text-emerald-400">Originalité {st.noveltyScore ?? 100}%</span>
                    <span className="text-slate-500">{new Date(st.createdAt).toLocaleDateString()}</span>
                  </div>
                </div>
              ))
            )}
          </div>
        </div>
      </div>
    </div>
  );
}

// ============================================================================
// MODULE 3: DUAL-PLATFORM STUDIO (TIKTOK FR >60s + YOUTUBE SHORTS + REAL ROI)
// ============================================================================
const PREVIEW_MOODS = [
  'from-rose-950 via-slate-950 to-black',
  'from-emerald-950 via-slate-950 to-black',
  'from-indigo-950 via-slate-950 to-black',
  'from-amber-950 via-slate-950 to-black',
  'from-sky-950 via-slate-950 to-black',
];

// Aperçu téléphone 9:16 : sous-titres par scène, badge IA, overlay TikTok / Shorts, écoute avec la voix du navigateur
function PhonePreview({ proj }) {
  const shots = proj.shots || [];
  const [platform, setPlatform] = useState('tiktok');
  const [idx, setIdx] = useState(0);
  const [auto, setAuto] = useState(false);
  const [liked, setLiked] = useState(false);
  const [speaking, setSpeaking] = useState(false);
  const canSpeak = typeof window !== 'undefined' && 'speechSynthesis' in window;

  useEffect(() => {
    setIdx(0);
    setAuto(false);
    setSpeaking(false);
    if (canSpeak) window.speechSynthesis.cancel();
  }, [proj.id, canSpeak]);

  useEffect(() => {
    if (!auto || shots.length < 2) return undefined;
    const timer = setInterval(() => setIdx((i) => (i + 1) % shots.length), 3500);
    return () => clearInterval(timer);
  }, [auto, shots.length]);

  useEffect(
    () => () => {
      if (typeof window !== 'undefined' && 'speechSynthesis' in window) window.speechSynthesis.cancel();
    },
    []
  );

  const toggleSpeech = () => {
    if (!canSpeak) return;
    if (speaking) {
      window.speechSynthesis.cancel();
      setSpeaking(false);
      return;
    }
    const text = shots.map((s) => cleanSpeech(s.dialogue)).join(' ... ');
    const u = new SpeechSynthesisUtterance(text);
    u.lang = 'fr-FR';
    u.rate = 0.96;
    u.onend = () => setSpeaking(false);
    u.onerror = () => setSpeaking(false);
    window.speechSynthesis.cancel();
    window.speechSynthesis.speak(u);
    setSpeaking(true);
  };

  const shot = shots[idx] || { time: '', dialogue: '', plan: '' };
  return (
    <div className="flex flex-col items-center gap-4">
      <div className="flex p-1 rounded-2xl bg-[#0F172A] border border-slate-800 w-full max-w-[320px]">
        {[
          { id: 'tiktok', l: 'TikTok FR' },
          { id: 'shorts', l: 'YouTube Shorts' },
        ].map((p) => (
          <button
            key={p.id}
            onClick={() => setPlatform(p.id)}
            className={`flex-1 py-2 rounded-xl text-xs font-bold transition ${
              platform === p.id ? 'bg-gradient-to-r from-pink-600 to-rose-600 text-white' : 'text-slate-400 hover:text-white'
            }`}
          >
            {p.l}
          </button>
        ))}
      </div>

      <div
        data-testid="phone"
        className={`relative w-[300px] aspect-[9/16] rounded-[2.4rem] border-[7px] border-slate-800 bg-gradient-to-b ${
          PREVIEW_MOODS[idx % PREVIEW_MOODS.length]
        } shadow-2xl overflow-hidden flex flex-col justify-between p-4`}
      >
        <div className="space-y-2">
          <div className="w-24 h-4 bg-black rounded-full mx-auto" />
          <div className="flex gap-1">
            {shots.map((_, i) => (
              <div key={i} className="flex-1 h-1 rounded-full bg-white/25 overflow-hidden">
                <div className={`h-full bg-white ${i < idx ? 'w-full' : i === idx ? 'w-3/4' : 'w-0'}`} />
              </div>
            ))}
          </div>
          <div className="flex items-center justify-between text-[10px] font-mono text-white/80">
            <span className="px-2 py-0.5 rounded bg-black/50">
              Scène {Math.min(idx + 1, shots.length || 1)}/{shots.length || 1} • {shot.time}
            </span>
            <span className="px-2 py-0.5 rounded bg-black/50">9:16</span>
          </div>
        </div>

        <div className="my-auto text-center space-y-3 px-1">
          {shot.plan && (
            <div className="inline-block px-2.5 py-0.5 rounded-full bg-black/45 border border-white/15 text-[9px] font-mono text-cyan-200">
              {shot.plan}
            </div>
          )}
          <div className="p-3 rounded-2xl bg-black/55 border border-white/10">
            <p className="text-sm font-extrabold text-white leading-snug">« {cleanSpeech(shot.dialogue)} »</p>
          </div>
          {proj.aigcLabeled && (
            <div className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full bg-black/75 border border-amber-400/50 text-amber-200 text-[10px] font-semibold">
              <ShieldCheck className="w-3 h-3 text-amber-300" />
              {platform === 'tiktok' ? 'Contenu généré par IA (AIGC)' : 'Contenu modifié ou synthétique'}
            </div>
          )}
        </div>

        <div className="flex items-end justify-between gap-2 text-white">
          <div className="flex-1 min-w-0 space-y-1">
            {platform === 'tiktok' ? (
              <>
                <div className="text-xs font-bold">@zerotomatisation.fr</div>
                <p className="text-[11px] leading-tight line-clamp-2 text-white/90">{proj.tiktokCaption}</p>
                <div className="text-[10px] font-mono text-cyan-300 truncate">{proj.hashtags}</div>
              </>
            ) : (
              <>
                <div className="text-xs font-bold">@ZeroTomatisation</div>
                <p className="text-[11px] font-semibold leading-tight line-clamp-2">{proj.youtubeTitle}</p>
                <div className="text-[10px] text-amber-200 italic truncate">{proj.youtubeLoopHook}</div>
              </>
            )}
          </div>
          <div className="flex flex-col items-center gap-3 text-[10px]">
            <button onClick={() => setLiked(!liked)} className="flex flex-col items-center" aria-label="Aimer">
              <Heart className={`w-6 h-6 ${liked ? 'text-rose-500 fill-rose-500' : 'text-white'}`} />
            </button>
            <MessageCircle className="w-6 h-6" />
            <Bookmark className="w-6 h-6" />
            <Share2 className="w-6 h-6" />
          </div>
        </div>
      </div>

      <div className="flex items-center gap-2">
        <button
          onClick={() => setIdx((i) => (i - 1 + Math.max(1, shots.length)) % Math.max(1, shots.length))}
          className="p-2 rounded-xl bg-slate-900 border border-slate-800 text-slate-300"
          aria-label="Scène précédente"
        >
          <ChevronLeft className="w-4 h-4" />
        </button>
        <button
          onClick={() => setAuto(!auto)}
          className="px-4 py-2 rounded-xl bg-slate-900 border border-slate-700 text-xs font-semibold text-white flex items-center gap-1.5"
        >
          {auto ? <Pause className="w-3.5 h-3.5 text-cyan-400" /> : <Play className="w-3.5 h-3.5 text-cyan-400" />}
          {auto ? 'Pause' : 'Auto-play scènes'}
        </button>
        <button
          onClick={() => setIdx((i) => (i + 1) % Math.max(1, shots.length))}
          className="p-2 rounded-xl bg-slate-900 border border-slate-800 text-slate-300"
          aria-label="Scène suivante"
        >
          <ChevronRight className="w-4 h-4" />
        </button>
      </div>
      {canSpeak && (
        <button
          onClick={toggleSpeech}
          className="px-4 py-2 rounded-xl bg-indigo-600/30 hover:bg-indigo-600/50 text-indigo-100 text-xs font-semibold flex items-center gap-1.5"
        >
          <Volume2 className="w-3.5 h-3.5" />
          {speaking ? 'Arrêter l’écoute' : 'Écouter le script (voix du navigateur, gratuit)'}
        </button>
      )}
    </div>
  );
}

function DualPlatformStudioModule({
  projects,
  setProjects,
  characters,
  setCharacters,
  memories,
  budgetCap,
  vaultSecrets,
  createDoc,
  patchDoc,
  removeDoc,
  logAudit,
  flags,
  costEntries,
  setCostEntries,
  circuitTripped,
  readOnly,
  isOwner,
  showToast,
}) {
  const [subTab, setSubTab] = useState('approvals');
  const [pubStatus, setPubStatus] = useState(null);
  const [pubState, setPubState] = useState({});
  const [previewId, setPreviewId] = useState(null);
  const backendBase = (vaultSecrets.backendBridgeUrl || '').trim().replace(/\/+$/, '');
  const pubOf = (id) => ({
    file: null,
    yt: true,
    tt: true,
    ytPrivacy: 'private',
    ttPrivacy: 'SELF_ONLY',
    busy: false,
    results: {},
    ...(pubState[id] || {}),
  });
  const setPub = (id, patch) => setPubState((prev) => ({ ...prev, [id]: { ...(prev[id] || {}), ...patch } }));

  const loadPubStatus = async () => {
    if (!backendBase) return;
    const token = await getFirebaseIdToken();
    if (!token) return;
    try {
      const res = await fetch(`${backendBase}/api/publish/status`, { headers: { Authorization: `Bearer ${token}` } });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      setPubStatus(await res.json());
    } catch (err) {
      setPubStatus({ error: err.message });
    }
  };

  useEffect(() => {
    if (subTab === 'approvals' && backendBase) loadPubStatus();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [subTab, backendBase]);

  const handleConnect = async (provider) => {
    const token = await getFirebaseIdToken();
    if (!token || !backendBase) {
      showToast('Backend non relié ou session expirée.', 'error');
      return;
    }
    try {
      const res = await fetch(`${backendBase}/api/oauth/${provider}/start`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${token}` },
      });
      const js = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(js.detail || `HTTP ${res.status}`);
      window.open(js.url, '_blank', 'noopener');
      showToast('Autorisez le compte dans le nouvel onglet, puis cliquez sur « Actualiser ».', 'info');
    } catch (err) {
      showToast(`Connexion impossible : ${err.message}`, 'error');
    }
  };

  const handlePublish = async (proj) => {
    const p = pubOf(proj.id);
    const complianceOn = !flags || flags.risk_compliance !== false;
    if (readOnly) {
      showToast('Rôle Lecteur : publication désactivée.', 'error');
      return;
    }
    if (!backendBase) {
      showToast('Reliez d’abord le Backend Proxy (Sécurité > Kit Backend).', 'error');
      return;
    }
    if (proj.status !== 'approved' || (complianceOn && !proj.aigcLabeled)) {
      showToast('La vidéo doit être approuvée avec le Label IA (AIGC) activé.', 'error');
      return;
    }
    if (!p.file) {
      showToast('Choisissez d’abord le fichier final .mp4 (le montage 9:16).', 'error');
      return;
    }
    if (!p.yt && !p.tt) {
      showToast('Cochez au moins une plateforme.', 'error');
      return;
    }
    const token = await getFirebaseIdToken();
    if (!token) {
      showToast('Session Firebase expirée : reconnectez-vous.', 'error');
      return;
    }
    const post = async (path, fields) => {
      const fd = new FormData();
      Object.entries(fields).forEach(([k, v]) => fd.append(k, String(v)));
      fd.append('file', p.file);
      const res = await fetch(`${backendBase}${path}`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${token}` },
        body: fd,
      });
      const text = await res.text();
      let js = null;
      try {
        js = JSON.parse(text);
      } catch {
        js = null;
      }
      if (!res.ok) {
        const d = js && js.detail;
        throw new Error(typeof d === 'string' ? d : d ? JSON.stringify(d) : `HTTP ${res.status}`);
      }
      return js;
    };

    setPub(proj.id, { busy: true, results: {} });
    const results = {};
    const stages = { ...(proj.stages || {}) };
    const extra = {};
    if (p.yt) {
      try {
        const r = await post('/api/publish/youtube', {
          project_id: proj.id,
          title: (proj.youtubeTitle || proj.title || '').slice(0, 100),
          description: `${proj.youtubeDescription || ''}\n\n${proj.hashtags || ''}`.trim().slice(0, 4900),
          privacy: p.ytPrivacy,
          synthetic: true,
        });
        results.yt = { ok: true, url: r.url, privacy: r.privacy };
        extra.youtubeUrl = r.url;
        if (r.privacy === 'public') stages.shorts = true;
      } catch (err) {
        results.yt = { ok: false, error: err.message };
      }
    }
    if (p.tt) {
      try {
        const r = await post('/api/publish/tiktok', {
          project_id: proj.id,
          caption: `${proj.title || ''}\n${proj.tiktokCaption || ''} ${proj.hashtags || ''}`.trim().slice(0, 2200),
          privacy: p.ttPrivacy,
          aigc: true,
        });
        results.tt = { ok: true, status: r.status, privacy: r.privacy, postId: r.postId };
        extra.tiktokPublishId = r.publishId;
        if (r.privacy === 'PUBLIC_TO_EVERYONE') stages.tiktok = true;
      } catch (err) {
        results.tt = { ok: false, error: err.message };
      }
    }
    setPub(proj.id, { busy: false, results });
    if (Object.keys(extra).length) {
      await patchDoc('video_projects', proj.id, { stages, ...extra }, setProjects);
      logAudit('PUBLISH', 'Vidéo envoyée aux plateformes', proj.title);
    }
    const allOk = Object.values(results).every((r) => r.ok);
    showToast(
      allOk
        ? 'Envoi terminé. Si la vidéo est en privé, passez-la en public depuis l’app de la plateforme (voir l’encadré).'
        : 'Au moins un envoi a échoué : voir le détail sous le bouton.',
      allOk ? 'success' : 'error'
    );
  };

  const [voiceUrls, setVoiceUrls] = useState({});
  const [voiceBusyId, setVoiceBusyId] = useState(null);
  const [costForm, setCostForm] = useState({ label: '', category: 'Vidéo IA', amount: '' });
  const [charForm, setCharForm] = useState({
    name: '',
    age: '',
    traits: '',
    hair: '',
    outfit: '',
    voice: '',
  });

  // Realistic Dual-Platform Unit Economics & ROI Simulator (EUR / USD)
  const [videosPerMonth, setVideosPerMonth] = useState(20);
  const [clipsPerVideo, setClipsPerVideo] = useState(8);
  const [costPerClipUsd, setCostPerClipUsd] = useState(0.55);
  const [retryRatePct, setRetryRatePct] = useState(35); // Honest default (35% retries)
  const [avgTiktokFrViews, setAvgTiktokFrViews] = useState(35000);
  const [tiktokFrRpmEur, setTiktokFrRpmEur] = useState(0.55);
  const [avgShortsViews, setAvgShortsViews] = useState(20000);
  const [shortsRpmEur, setShortsRpmEur] = useState(0.07);
  const [qualifiedRatioPct, setQualifiedRatioPct] = useState(55);

  const economics = useMemo(() => {
    const rawClipCost = clipsPerVideo * costPerClipUsd;
    const voiceAndLlm = 0.65;
    const costPerVideoUsd = Number(((rawClipCost + voiceAndLlm) * (1 + retryRatePct / 100)).toFixed(2));
    const monthlyCostUsd = Number((costPerVideoUsd * videosPerMonth).toFixed(2));
    const monthlyCostEur = Number((monthlyCostUsd * 0.92).toFixed(2));

    // TikTok FR Creator Rewards pays on qualified views (~55% of total views >5s on >60s videos)
    const qualifiedTiktokPerVid = avgTiktokFrViews * (qualifiedRatioPct / 100);
    const revTiktokMonthlyEur = Number(((qualifiedTiktokPerVid / 1000) * tiktokFrRpmEur * videosPerMonth).toFixed(2));
    const revShortsMonthlyEur = Number(((avgShortsViews / 1000) * shortsRpmEur * videosPerMonth).toFixed(2));
    const totalRevMonthlyEur = Number((revTiktokMonthlyEur + revShortsMonthlyEur).toFixed(2));
    const netProfitEur = Number((totalRevMonthlyEur - monthlyCostEur).toFixed(2));

    // Break-even total TikTok FR views needed per video (ignoring Shorts bonus)
    const breakEvenViewsPerVid = Math.ceil(
      (costPerVideoUsd * 0.92) / (((qualifiedRatioPct / 100) / 1000) * Math.max(0.05, tiktokFrRpmEur))
    );

    return {
      costPerVideoUsd,
      monthlyCostUsd,
      monthlyCostEur,
      revTiktokMonthlyEur,
      revShortsMonthlyEur,
      totalRevMonthlyEur,
      netProfitEur,
      breakEvenViewsPerVid,
    };
  }, [
    videosPerMonth,
    clipsPerVideo,
    costPerClipUsd,
    retryRatePct,
    avgTiktokFrViews,
    tiktokFrRpmEur,
    avgShortsViews,
    shortsRpmEur,
    qualifiedRatioPct,
  ]);

  const handleSaveCharacter = async (e) => {
    e.preventDefault();
    if (!charForm.name.trim()) return;
    await createDoc('characters', { ...charForm, createdAt: new Date().toISOString() }, setCharacters);
    setCharForm({ name: '', age: '', traits: '', hair: '', outfit: '', voice: '' });
    showToast('Personnage ajouté à la Bible de Continuité.', 'success');
  };

  const handleToggleAigc = async (proj) => {
    await patchDoc('video_projects', proj.id, { aigcLabeled: !proj.aigcLabeled }, setProjects);
  };

  const projectScenes = (proj) =>
    (proj.shots || []).map((s) => ({ timecode: s.time, text: s.dialogue, prompt: s.visual }));

  const handleToggleStage = async (proj, stageId) => {
    if ((stageId === 'tiktok' || stageId === 'shorts') && proj.status !== 'approved') {
      showToast('Validez d’abord la vidéo (bouton « Valider ») avant de la marquer comme publiée.', 'error');
      return;
    }
    const next = { ...(proj.stages || {}), [stageId]: !proj.stages?.[stageId] };
    await patchDoc('video_projects', proj.id, { stages: next }, setProjects);
  };

  const handleDownloadPack = (proj, kind) => {
    const scenes = projectScenes(proj);
    const slug = slugify(proj.title);
    const dur = proj.duration || 63;
    if (kind === 'prompts') {
      downloadText(`${slug}-prompts.txt`, buildPromptsText(proj.title, proj.targetModel, proj.characterAnchorEn, scenes));
    } else if (kind === 'script') {
      downloadText(
        `${slug}-voix-off.txt`,
        scenes.map((s, i) => `[Scène ${i + 1} | ${s.timecode}]\n${s.text}`).join('\n\n') + '\n'
      );
    } else if (kind === 'srt') {
      downloadText('sous-titres.srt', buildSrt(scenes, dur), 'application/x-subrip');
    } else if (kind === 'ffmpeg') {
      downloadText('assemblage-ffmpeg.txt', buildFfmpegGuide(scenes.length, dur));
    }
  };

  const handleGenerateVoice = async (proj) => {
    if (readOnly) {
      showToast('Rôle Lecteur : la voix-off consomme des crédits, action désactivée.', 'error');
      return;
    }
    const base = (vaultSecrets.backendBridgeUrl || '').trim().replace(/\/+$/, '');
    if (!base) {
      showToast('Voix-off : reliez le Backend Proxy (la clé ElevenLabs reste côté serveur). Voir Sécurité > Kit Backend.', 'error');
      return;
    }
    if (circuitTripped) {
      showToast('Budget mensuel atteint : voix-off bloquée (modifiez le plafond dans Sécurité).', 'error');
      return;
    }
    const token = await getFirebaseIdToken();
    if (!token) {
      showToast('Session Firebase expirée : reconnectez-vous.', 'error');
      return;
    }
    setVoiceBusyId(proj.id);
    try {
      const res = await fetch(`${base}/api/voice`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${token}` },
        body: JSON.stringify({
          text: buildVoiceText(projectScenes(proj)),
          voice_id: vaultSecrets.elevenLabsVoiceId || undefined,
        }),
      });
      if (!res.ok) throw new Error(`HTTP ${res.status} ${(await res.text()).slice(0, 140)}`);
      const url = URL.createObjectURL(await res.blob());
      setVoiceUrls((prev) => {
        if (prev[proj.id]) URL.revokeObjectURL(prev[proj.id]);
        return { ...prev, [proj.id]: url };
      });
      showToast('Voix-off générée. Pensez à enregistrer la dépense dans « Performance & Dépenses ».', 'success');
    } catch (err) {
      showToast(`Voix-off impossible : ${err.message}`, 'error');
    } finally {
      setVoiceBusyId(null);
    }
  };

  const handleAddCost = async (e) => {
    e.preventDefault();
    const amount = Number(costForm.amount);
    if (!costForm.label.trim() || !(amount > 0)) {
      showToast('Indiquez un libellé et un montant supérieur à 0.', 'error');
      return;
    }
    await createDoc(
      'cost_entries',
      {
        label: costForm.label.trim(),
        category: costForm.category,
        amountUsd: Number(amount.toFixed(2)),
        createdAt: new Date().toISOString(),
      },
      setCostEntries
    );
    setCostForm({ ...costForm, label: '', amount: '' });
    showToast('Dépense enregistrée.', 'success');
  };

  const handleSavePerf = async (proj, field, value) => {
    const n = Math.max(0, Number(value) || 0);
    if ((Number(proj[field]) || 0) === n) return;
    await patchDoc('video_projects', proj.id, { [field]: n }, setProjects);
  };

  const perf = useMemo(() => {
    const monthKey = new Date().toISOString().slice(0, 7);
    const sum = (arr) => arr.reduce((a, c) => a + (Number(c.amountUsd) || 0), 0);
    const monthSpend = sum(costEntries.filter((c) => (c.createdAt || '').startsWith(monthKey)));
    const totalSpend = sum(costEntries);
    const published = projects.filter((p) => p.stages?.tiktok || p.stages?.shorts);
    const revenue = projects.reduce((a, p) => a + (Number(p.revenueEur) || 0), 0);
    const byNiche = {};
    published.forEach((p) => {
      const k = p.niche || 'Non classé';
      byNiche[k] = byNiche[k] || { niche: k, count: 0, tt: 0, ys: 0, rev: 0 };
      byNiche[k].count += 1;
      byNiche[k].tt += Number(p.tiktokViews) || 0;
      byNiche[k].ys += Number(p.shortsViews) || 0;
      byNiche[k].rev += Number(p.revenueEur) || 0;
    });
    return {
      monthSpend,
      totalSpend,
      published,
      revenue,
      net: revenue - totalSpend * 0.92,
      costPerVideo: published.length ? totalSpend / published.length : 0,
      niches: Object.values(byNiche).sort((a, b) => b.rev - a.rev || b.tt - a.tt),
    };
  }, [costEntries, projects]);

  const handleToggleFact = async (proj) => {
    await patchDoc('video_projects', proj.id, { factChecked: !proj.factChecked }, setProjects);
  };

  const handleProjectDecision = async (proj, decision) => {
    const complianceOn = !flags || flags.risk_compliance !== false;
    if (decision === 'approved' && complianceOn) {
      if (!proj.aigcLabeled) {
        showToast(
          'Activez d’abord la case « Label Contenu IA (AIGC) » pour protéger votre compte TikTok FR contre le shadowban.',
          'error'
        );
        return;
      }
      if ((proj.factsToVerify || []).length > 0 && !proj.factChecked) {
        showToast('Cochez « J’ai vérifié ces faits » : une histoire générée par IA peut contenir des erreurs.', 'error');
        return;
      }
    }
    await patchDoc(
      'video_projects',
      proj.id,
      { status: decision, decidedAt: new Date().toISOString() },
      setProjects
    );
    logAudit(
      'APPROVAL',
      decision === 'approved' ? 'Vidéo approuvée (TikTok FR + YT Shorts)' : 'Vidéo refusée',
      proj.title
    );
    showToast(
      decision === 'approved'
        ? 'Validée ! Publiez avec les boutons Copier, puis cochez « Publié » dans le pipeline.'
        : 'Vidéo refusée — aucune publication déclenchée.',
      decision === 'approved' ? 'success' : 'info'
    );
  };

  const copyText = (text, label) => {
    navigator.clipboard?.writeText(text)?.then(() => showToast(`${label} copié !`, 'success'));
  };

  return (
    <div className="space-y-5 max-w-7xl mx-auto">
      <div className="flex flex-wrap gap-2">
        {[
          {
            id: 'approvals',
            label: `File Validation & Double Publication (${
              projects.filter((p) => p.status === 'pending_approval').length
            })`,
            icon: ShieldCheck,
          },
          { id: 'preview', label: 'Aperçu 9:16', icon: Video },
          { id: 'roi', label: 'Simulateur Coûts & ROI (TikTok FR + Shorts)', icon: TrendingUp },
          { id: 'performance', label: 'Performance & Dépenses réelles', icon: DollarSign },
          { id: 'characters', label: `Bible Personnages (${characters.length})`, icon: Users },
        ].map((t) => {
          const Icon = t.icon;
          return (
            <button
              key={t.id}
              onClick={() => setSubTab(t.id)}
              className={`px-4 py-2 rounded-xl text-xs font-semibold flex items-center gap-2 transition ${
                subTab === t.id
                  ? 'bg-indigo-600 text-white'
                  : 'bg-[#0F172A] border border-slate-800 text-slate-400 hover:text-white'
              }`}
            >
              <Icon className="w-3.5 h-3.5" /> {t.label}
            </button>
          );
        })}
      </div>

      {/* SUB-TAB 1: APPROVAL QUEUE WITH AIGC ANTI-SHADOWBAN GATE & DUAL PACKAGING */}
      {subTab === 'approvals' && (
        <div className="space-y-4">
          {projects.length === 0 ? (
            <div className="p-8 rounded-2xl bg-[#0F172A] border border-slate-800 text-center space-y-2">
              <Film className="w-8 h-8 text-slate-600 mx-auto" />
              <div className="text-sm font-semibold text-white">Aucune vidéo dans la file d’attente</div>
              <p className="text-xs text-slate-400">
                Créez une histoire inédite dans <strong>Story & Prompt Architect</strong> puis cliquez sur « Envoyer au
                Studio FR + Shorts ».
              </p>
            </div>
          ) : (
            projects.map((proj) => {
              const isCreatorRewardsEligible = (proj.duration || 63) >= 61;
              return (
                <div key={proj.id} className="bg-[#0F172A] border border-slate-800 rounded-2xl p-5 space-y-4">
                  <div className="flex flex-wrap items-start justify-between gap-3">
                    <div className="space-y-1">
                      <div className="flex flex-wrap items-center gap-2">
                        <h4 className="text-sm font-bold text-white">{proj.title}</h4>
                        <span
                          className={`px-2 py-0.5 rounded text-[10px] font-mono ${
                            proj.status === 'approved'
                              ? 'bg-emerald-500/15 text-emerald-400'
                              : proj.status === 'rejected'
                              ? 'bg-rose-500/15 text-rose-400'
                              : 'bg-amber-500/15 text-amber-300'
                          }`}
                        >
                          {proj.status === 'pending_approval'
                            ? 'ATTENTE VALIDATION'
                            : proj.status === 'approved'
                            ? 'APPROUVÉE (FR + SHORTS)'
                            : 'REFUSÉE'}
                        </span>
                        <span
                          className={`px-2 py-0.5 rounded text-[10px] font-mono ${
                            isCreatorRewardsEligible
                              ? 'bg-emerald-500/10 border border-emerald-500/30 text-emerald-300'
                              : 'bg-rose-500/10 border border-rose-500/30 text-rose-300'
                          }`}
                        >
                          {proj.duration || 63}s •{' '}
                          {isCreatorRewardsEligible ? '✓ Durée ≥61s (condition Creator Rewards)' : '⚠ <61s : hors Creator Rewards'}
                        </span>
                      </div>
                      <div className="text-xs text-slate-400 font-mono">
                        Modèle : {proj.targetModel || 'Higgsfield'} • Coût estimé : ${proj.estimatedCost}
                      </div>
                    </div>

                    {proj.status === 'pending_approval' && (
                      <div className="flex flex-wrap items-center gap-2">
                        <button
                          onClick={() => handleProjectDecision(proj, 'rejected')}
                          className="px-3.5 py-2 rounded-xl bg-rose-950/60 border border-rose-500/40 text-rose-200 text-xs font-semibold flex items-center gap-1.5"
                        >
                          <XCircle className="w-4 h-4" /> Refuser
                        </button>
                        <button
                          onClick={() => handleProjectDecision(proj, 'approved')}
                          className="px-4 py-2 rounded-xl bg-emerald-600 hover:bg-emerald-500 text-white text-xs font-bold flex items-center gap-1.5"
                        >
                          <CheckCircle2 className="w-4 h-4" /> Valider (TikTok FR + YT Shorts)
                        </button>
                      </div>
                    )}
                  </div>

                  {/* Pipeline de production */}
                  <div className="p-3 rounded-xl bg-slate-950 border border-slate-800 space-y-3">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className="text-[11px] font-bold text-white">Pipeline de production</span>
                      <span className="text-[10px] font-mono text-slate-400">
                        {STAGES.filter((s) => proj.stages?.[s.id]).length}/{STAGES.length} étapes
                      </span>
                    </div>
                    <div className="grid grid-cols-2 md:grid-cols-5 gap-2">
                      {STAGES.map((s) => {
                        const done = Boolean(proj.stages?.[s.id]);
                        return (
                          <button
                            key={s.id}
                            onClick={() => handleToggleStage(proj, s.id)}
                            className={`px-2.5 py-2 rounded-lg border text-[11px] font-semibold flex items-center gap-1.5 transition ${
                              done
                                ? 'bg-emerald-500/15 border-emerald-500/40 text-emerald-300'
                                : 'bg-slate-900 border-slate-800 text-slate-400 hover:text-white'
                            }`}
                          >
                            <CheckCircle2 className={`w-3.5 h-3.5 shrink-0 ${done ? 'text-emerald-400' : 'text-slate-600'}`} />
                            {s.label}
                          </button>
                        );
                      })}
                    </div>
                    <div className="flex flex-wrap items-center gap-2 text-[10px] font-mono">
                      <span className="text-slate-500">Pack :</span>
                      {[
                        { k: 'prompts', l: 'Prompts' },
                        { k: 'script', l: 'Voix-off' },
                        { k: 'srt', l: 'Sous-titres .srt' },
                        { k: 'ffmpeg', l: 'Assemblage FFmpeg' },
                      ].map((b) => (
                        <button
                          key={b.k}
                          onClick={() => handleDownloadPack(proj, b.k)}
                          className="px-2 py-1 rounded-lg bg-slate-800 hover:bg-slate-700 text-cyan-300 flex items-center gap-1"
                        >
                          <Download className="w-3 h-3" /> {b.l}
                        </button>
                      ))}
                      <button
                        onClick={() => handleGenerateVoice(proj)}
                        disabled={voiceBusyId === proj.id}
                        className="px-2 py-1 rounded-lg bg-indigo-600/30 hover:bg-indigo-600/50 text-indigo-100 flex items-center gap-1 disabled:opacity-50"
                      >
                        <Volume2 className="w-3 h-3" />
                        {voiceBusyId === proj.id ? 'Génération...' : 'Générer la voix-off (ElevenLabs)'}
                      </button>
                    </div>
                    {voiceUrls[proj.id] && (
                      <div className="flex flex-wrap items-center gap-3">
                        <audio controls src={voiceUrls[proj.id]} className="h-8" />
                        <a
                          href={voiceUrls[proj.id]}
                          download="voix-off.mp3"
                          className="text-[10px] font-mono text-cyan-400 hover:text-cyan-300"
                        >
                          Télécharger voix-off.mp3
                        </a>
                      </div>
                    )}
                  </div>

                  {/* Publication automatique via API officielles */}
                  {proj.status === 'approved' &&
                    (() => {
                      const p = pubOf(proj.id);
                      const badge = (prov) => {
                        const s = pubStatus && pubStatus[prov];
                        if (!s) return { t: '…', c: 'bg-slate-800 text-slate-400' };
                        if (!s.configured) return { t: 'NON CONFIGURÉ (serveur)', c: 'bg-rose-500/15 text-rose-300' };
                        if (!s.connected) return { t: 'À CONNECTER', c: 'bg-amber-500/15 text-amber-300' };
                        return { t: 'CONNECTÉ ✓', c: 'bg-emerald-500/15 text-emerald-300' };
                      };
                      return (
                        <div className="p-3 rounded-xl bg-slate-950 border border-fuchsia-500/30 space-y-3">
                          <div className="flex flex-wrap items-center justify-between gap-2">
                            <span className="text-[11px] font-bold text-white flex items-center gap-1.5">
                              <Upload className="w-3.5 h-3.5 text-fuchsia-400" /> Publication via API officielles
                            </span>
                            <button onClick={loadPubStatus} className="text-[10px] font-mono text-cyan-400 hover:text-cyan-300">
                              Actualiser
                            </button>
                          </div>
                          {!backendBase ? (
                            <p className="text-[11px] text-amber-300">
                              Reliez le Backend Proxy (Sécurité &gt; Kit Backend, champ « URL du backend ») pour publier depuis ici.
                            </p>
                          ) : (
                            <>
                              {pubStatus?.error && (
                                <p className="text-[11px] text-rose-300">Backend injoignable : {pubStatus.error}</p>
                              )}
                              <div className="grid grid-cols-1 md:grid-cols-2 gap-2 text-[11px]">
                                {[
                                  { k: 'youtube', l: 'YouTube Shorts' },
                                  { k: 'tiktok', l: 'TikTok' },
                                ].map((pl) => {
                                  const b = badge(pl.k);
                                  return (
                                    <div key={pl.k} className="flex items-center justify-between gap-2 p-2 rounded-lg bg-slate-900 border border-slate-800">
                                      <span className="font-semibold text-white">{pl.l}</span>
                                      <span className="flex items-center gap-2">
                                        <span className={`px-1.5 py-0.5 rounded text-[9px] font-mono ${b.c}`}>{b.t}</span>
                                        {isOwner && pubStatus?.[pl.k]?.configured && (
                                          <button
                                            onClick={() => handleConnect(pl.k)}
                                            className="px-2 py-0.5 rounded bg-slate-800 hover:bg-slate-700 text-cyan-300 text-[10px]"
                                          >
                                            {pubStatus[pl.k].connected ? 'Reconnecter' : 'Connecter'}
                                          </button>
                                        )}
                                      </span>
                                    </div>
                                  );
                                })}
                              </div>
                              <label className="block text-[11px] text-slate-300 space-y-1">
                                <span>Fichier final montage 9:16 (.mp4, max {pubStatus?.maxUploadMb || 300} Mo)</span>
                                <input
                                  type="file"
                                  accept="video/mp4"
                                  data-testid={`pubfile-${proj.id}`}
                                  onChange={(e) => setPub(proj.id, { file: e.target.files?.[0] || null })}
                                  className="block w-full text-[11px] text-slate-300 file:mr-3 file:px-3 file:py-1.5 file:rounded-lg file:border-0 file:bg-slate-800 file:text-cyan-300"
                                />
                              </label>
                              <div className="grid grid-cols-1 md:grid-cols-2 gap-2 text-[11px]">
                                <div className="flex items-center gap-2">
                                  <input type="checkbox" checked={p.yt} onChange={(e) => setPub(proj.id, { yt: e.target.checked })} className="accent-red-500" />
                                  <span className="text-slate-300">Shorts :</span>
                                  <select
                                    value={p.ytPrivacy}
                                    onChange={(e) => setPub(proj.id, { ytPrivacy: e.target.value })}
                                    className="bg-slate-900 border border-slate-700 rounded px-1.5 py-1 text-white"
                                  >
                                    <option value="private">Privé</option>
                                    <option value="unlisted">Non répertorié</option>
                                    <option value="public">Public</option>
                                  </select>
                                </div>
                                <div className="flex items-center gap-2">
                                  <input type="checkbox" checked={p.tt} onChange={(e) => setPub(proj.id, { tt: e.target.checked })} className="accent-pink-500" />
                                  <span className="text-slate-300">TikTok :</span>
                                  <select
                                    value={p.ttPrivacy}
                                    onChange={(e) => setPub(proj.id, { ttPrivacy: e.target.value })}
                                    className="bg-slate-900 border border-slate-700 rounded px-1.5 py-1 text-white"
                                  >
                                    <option value="SELF_ONLY">Moi uniquement</option>
                                    <option value="MUTUAL_FOLLOW_FRIENDS">Amis</option>
                                    <option value="PUBLIC_TO_EVERYONE">Public</option>
                                  </select>
                                </div>
                              </div>
                              <p className="text-[10px] text-slate-500 leading-relaxed">
                                Tant que votre projet n’a pas passé l’audit de la plateforme, YouTube force les vidéos en privé et TikTok
                                n’accepte que « Moi uniquement ». La vidéo est alors bien envoyée, mais à vous de la passer en public depuis
                                l’app. Le Label IA est envoyé automatiquement aux deux plateformes.
                              </p>
                              <button
                                onClick={() => handlePublish(proj)}
                                disabled={p.busy}
                                className="px-4 py-2 rounded-xl bg-gradient-to-r from-fuchsia-600 to-indigo-600 hover:from-fuchsia-500 hover:to-indigo-500 text-white text-xs font-bold flex items-center gap-2 disabled:opacity-50"
                              >
                                <Upload className="w-3.5 h-3.5" />
                                {p.busy ? 'Envoi en cours (ne fermez pas la page)…' : 'Publier maintenant'}
                              </button>
                              {p.results.yt && (
                                <div className={`text-[11px] ${p.results.yt.ok ? 'text-emerald-300' : 'text-rose-300'}`}>
                                  YouTube :{' '}
                                  {p.results.yt.ok ? (
                                    <a href={p.results.yt.url} target="_blank" rel="noreferrer" className="underline">
                                      envoyé ({p.results.yt.privacy}) — ouvrir
                                    </a>
                                  ) : (
                                    p.results.yt.error
                                  )}
                                </div>
                              )}
                              {p.results.tt && (
                                <div className={`text-[11px] ${p.results.tt.ok ? 'text-emerald-300' : 'text-rose-300'}`}>
                                  TikTok :{' '}
                                  {p.results.tt.ok
                                    ? `envoyé (${p.results.tt.privacy}) — statut ${p.results.tt.status}`
                                    : p.results.tt.error}
                                </div>
                              )}
                            </>
                          )}
                        </div>
                      );
                    })()}

                  {/* Fact-check gate (histoires générées par IA) */}
                  {(proj.factsToVerify || []).length > 0 && (
                    <div className="p-3 rounded-xl bg-sky-950/30 border border-sky-500/30 text-xs text-sky-100 space-y-2">
                      <div className="font-bold">Faits à vérifier avant publication (générés par IA, non garantis) :</div>
                      <ul className="list-disc pl-5 space-y-0.5 text-sky-200/90">
                        {proj.factsToVerify.map((f, i) => (
                          <li key={i}>{f}</li>
                        ))}
                      </ul>
                      <label className="flex items-center gap-2 cursor-pointer">
                        <input
                          type="checkbox"
                          checked={Boolean(proj.factChecked)}
                          onChange={() => handleToggleFact(proj)}
                          className="rounded"
                        />
                        <span>J’ai vérifié ces faits auprès de sources fiables.</span>
                      </label>
                    </div>
                  )}

                  {/* Mandatory AIGC Compliance Checkbox */}
                  <label className="flex items-center gap-2.5 p-3 rounded-xl bg-amber-950/30 border border-amber-500/30 cursor-pointer text-xs text-amber-200">
                    <input
                      type="checkbox"
                      checked={Boolean(proj.aigcLabeled)}
                      onChange={() => handleToggleAigc(proj)}
                      className="rounded"
                    />
                    <span>
                      <strong>Conformité Anti-Shadowban :</strong> Je confirme l’activation du label{' '}
                      <em>« Contenu généré par IA (AIGC) »</em> sur TikTok FR et <em>« Contenu modifié »</em> sur
                      YouTube Shorts.
                    </span>
                  </label>

                  {/* Dual Platform Ready-to-Publish Packs */}
                  <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-xs">
                    <div className="p-3 rounded-xl bg-slate-950 border border-pink-500/25 space-y-1">
                      <div className="flex justify-between items-center">
                        <span className="font-bold text-pink-300">TikTok FR (Heure Paris)</span>
                        <button
                          onClick={() =>
                            copyText(`${proj.title}\n${proj.tiktokCaption || ''}\n${proj.hashtags}`, 'Pack TikTok FR')
                          }
                          className="text-[10px] text-cyan-400 flex items-center gap-1"
                        >
                          <Copy className="w-3 h-3" /> Copier
                        </button>
                      </div>
                      <div className="text-slate-300">{proj.tiktokCaption || proj.title}</div>
                      <div className="font-mono text-[11px] text-cyan-400">{proj.hashtags}</div>
                      <div className="text-[10px] text-slate-500">Créneau optimal : {proj.bestTime}</div>
                    </div>

                    <div className="p-3 rounded-xl bg-slate-950 border border-red-500/25 space-y-1">
                      <div className="flex justify-between items-center">
                        <span className="font-bold text-red-300 flex items-center gap-1">
                          <Film className="w-3.5 h-3.5" /> YouTube Shorts (Même Export 9:16)
                        </span>
                        <button
                          onClick={() =>
                            copyText(
                              `${proj.youtubeTitle || proj.title}\n\n${proj.youtubeDescription || ''} #Shorts`,
                              'Pack YouTube Shorts'
                            )
                          }
                          className="text-[10px] text-cyan-400 flex items-center gap-1"
                        >
                          <Copy className="w-3 h-3" /> Copier
                        </button>
                      </div>
                      <div className="text-white font-semibold">{proj.youtubeTitle || proj.title}</div>
                      <div className="text-slate-400">{proj.youtubeDescription || 'Publication synchronisée #Shorts'}</div>
                      {proj.youtubeLoopHook && (
                        <div className="text-[10px] text-amber-300 italic">Loop : « {proj.youtubeLoopHook} »</div>
                      )}
                    </div>
                  </div>
                </div>
              );
            })
          )}
        </div>
      )}

      {/* SUB-TAB 2: HONEST DUAL-PLATFORM UNIT ECONOMICS & ROI SIMULATOR */}
      {subTab === 'preview' && (
        <div className="space-y-4">
          {projects.length === 0 ? (
            <div className="p-8 rounded-2xl bg-[#0F172A] border border-slate-800 text-center text-xs text-slate-400">
              Envoyez d’abord une histoire au Studio pour la prévisualiser.
            </div>
          ) : (
            <>
              <div className="flex flex-wrap items-center gap-2">
                <span className="text-xs text-slate-400">Vidéo :</span>
                {projects.map((p) => (
                  <button
                    key={p.id}
                    onClick={() => setPreviewId(p.id)}
                    className={`px-3 py-1.5 rounded-xl text-xs border ${
                      (previewId || projects[0].id) === p.id
                        ? 'bg-indigo-600/30 border-indigo-400 text-white'
                        : 'bg-slate-950 border-slate-800 text-slate-400 hover:text-white'
                    }`}
                  >
                    {(p.title || '').length > 34 ? `${p.title.slice(0, 34)}…` : p.title}
                  </button>
                ))}
              </div>
              <PhonePreview proj={projects.find((p) => p.id === previewId) || projects[0]} />
            </>
          )}
        </div>
      )}

      {subTab === 'roi' && (
        <div className="bg-[#0F172A] border border-slate-800 rounded-2xl p-6 space-y-6">
          <div>
            <h3 className="text-sm font-bold text-white flex items-center gap-2">
              <TrendingUp className="w-4 h-4 text-emerald-400" /> Simulateur Financier Réaliste — TikTok FR (&gt;60s) +
              YouTube Shorts
            </h3>
            <p className="text-xs text-slate-400 mt-1">
              Simulation basée sur des <strong className="text-slate-200">hypothèses modifiables</strong> (RPM, % de
              vues qualifiées, taux de régénération 35%) — pas sur des chiffres garantis. Vérifiez les conditions
              actuelles du TikTok Creator Rewards et du Programme Partenaire YouTube (seuils d’abonnés/vues, contenu
              original) : les contenus IA produits en masse et répétitifs peuvent être non monétisés.
            </p>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4 text-xs">
            <div>
              <label className="text-slate-400 block mb-1">Vidéos / mois</label>
              <input
                type="number"
                value={videosPerMonth}
                onChange={(e) => setVideosPerMonth(Math.max(1, Number(e.target.value)))}
                className="w-full bg-slate-950 border border-slate-700 rounded-xl px-3 py-2 font-mono text-white"
              />
            </div>
            <div>
              <label className="text-slate-400 block mb-1">Plans vidéo / vidéo (63s)</label>
              <input
                type="number"
                value={clipsPerVideo}
                onChange={(e) => setClipsPerVideo(Math.max(1, Number(e.target.value)))}
                className="w-full bg-slate-950 border border-slate-700 rounded-xl px-3 py-2 font-mono text-white"
              />
            </div>
            <div>
              <label className="text-slate-400 block mb-1">Coût réel / plan ($)</label>
              <input
                type="number"
                step="0.05"
                value={costPerClipUsd}
                onChange={(e) => setCostPerClipUsd(Math.max(0.05, Number(e.target.value)))}
                className="w-full bg-slate-950 border border-slate-700 rounded-xl px-3 py-2 font-mono text-white"
              />
            </div>
            <div>
              <label className="text-slate-400 block mb-1">Régénérations / échecs (%)</label>
              <input
                type="number"
                value={retryRatePct}
                onChange={(e) => setRetryRatePct(Math.max(0, Number(e.target.value)))}
                className="w-full bg-slate-950 border border-slate-700 rounded-xl px-3 py-2 font-mono text-white"
              />
            </div>
            <div>
              <label className="text-slate-400 block mb-1">Vues moyennes / vidéo (TikTok FR)</label>
              <input
                type="number"
                step="5000"
                value={avgTiktokFrViews}
                onChange={(e) => setAvgTiktokFrViews(Math.max(0, Number(e.target.value)))}
                className="w-full bg-slate-950 border border-slate-700 rounded-xl px-3 py-2 font-mono text-white"
              />
            </div>
            <div>
              <label className="text-slate-400 block mb-1">RPM TikTok FR (€ / 1k qualifiées)</label>
              <input
                type="number"
                step="0.05"
                value={tiktokFrRpmEur}
                onChange={(e) => setTiktokFrRpmEur(Math.max(0.05, Number(e.target.value)))}
                className="w-full bg-slate-950 border border-slate-700 rounded-xl px-3 py-2 font-mono text-white"
              />
            </div>
            <div>
              <label className="text-slate-400 block mb-1">% vues qualifiées TikTok (hypothèse)</label>
              <input
                type="number"
                min={1}
                max={100}
                value={qualifiedRatioPct}
                onChange={(e) => setQualifiedRatioPct(Math.min(100, Math.max(1, Number(e.target.value))))}
                className="w-full bg-slate-950 border border-slate-700 rounded-xl px-3 py-2 font-mono text-white"
              />
            </div>
            <div>
              <label className="text-slate-400 block mb-1">Vues moyennes / vidéo (YT Shorts)</label>
              <input
                type="number"
                step="5000"
                value={avgShortsViews}
                onChange={(e) => setAvgShortsViews(Math.max(0, Number(e.target.value)))}
                className="w-full bg-slate-950 border border-slate-700 rounded-xl px-3 py-2 font-mono text-white"
              />
            </div>
            <div>
              <label className="text-slate-400 block mb-1">RPM YouTube Shorts (€ / 1k)</label>
              <input
                type="number"
                step="0.01"
                value={shortsRpmEur}
                onChange={(e) => setShortsRpmEur(Math.max(0.01, Number(e.target.value)))}
                className="w-full bg-slate-950 border border-slate-700 rounded-xl px-3 py-2 font-mono text-white"
              />
            </div>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
            <div className="p-4 rounded-xl bg-slate-950 border border-slate-800">
              <div className="text-xs text-slate-400">Coût Réel / Mois</div>
              <div className="text-2xl font-bold text-amber-400 font-mono mt-1">{economics.monthlyCostEur} €</div>
              <div className="text-[11px] text-slate-500 mt-0.5">
                (${economics.costPerVideoUsd}/vidéo • Plafond ${budgetCap})
              </div>
            </div>

            <div className="p-4 rounded-xl bg-slate-950 border border-slate-800">
              <div className="text-xs text-slate-400">Revenus TikTok FR + Shorts</div>
              <div className="text-2xl font-bold text-cyan-400 font-mono mt-1">{economics.totalRevMonthlyEur} €</div>
              <div className="text-[11px] text-slate-500 mt-0.5">
                TikTok FR: {economics.revTiktokMonthlyEur}€ • Shorts: +{economics.revShortsMonthlyEur}€
              </div>
            </div>

            <div className="p-4 rounded-xl bg-slate-950 border border-slate-800">
              <div className="text-xs text-slate-400">Résultat Net Estimé / Mois</div>
              <div
                className={`text-2xl font-bold font-mono mt-1 ${
                  economics.netProfitEur >= 0 ? 'text-emerald-400' : 'text-rose-400'
                }`}
              >
                {economics.netProfitEur >= 0 ? '+' : ''}
                {economics.netProfitEur} €
              </div>
              <div className="text-[11px] text-slate-500 mt-0.5">
                {economics.netProfitEur >= 0 ? 'Scénario rentable' : 'Déficitaire — réduire coût ou améliorer hook'}
              </div>
            </div>

            <div className="p-4 rounded-xl bg-slate-950 border border-indigo-500/30">
              <div className="text-xs text-slate-400">Seuil Rentabilité (Break-Even)</div>
              <div className="text-2xl font-bold text-indigo-300 font-mono mt-1">
                {economics.breakEvenViewsPerVid.toLocaleString()}
              </div>
              <div className="text-[11px] text-slate-500 mt-0.5">vues TikTok FR / vidéo pour couvrir l’API (hors revenus Shorts)</div>
            </div>
          </div>
        </div>
      )}

      {/* SUB-TAB: PERFORMANCE & DÉPENSES RÉELLES */}
      {subTab === 'performance' && (
        <div className="space-y-5">
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
            {[
              { label: 'Dépenses réelles (ce mois)', value: `$${perf.monthSpend.toFixed(2)}`, sub: `Plafond $${budgetCap}`, tone: 'text-amber-400' },
              { label: 'Dépenses réelles (total)', value: `$${perf.totalSpend.toFixed(2)}`, sub: `${perf.published.length} vidéo(s) publiée(s)`, tone: 'text-amber-400' },
              { label: 'Revenus saisis (total)', value: `${perf.revenue.toFixed(2)} €`, sub: 'à saisir à la main (revenus réels)', tone: 'text-cyan-400' },
              {
                label: 'Résultat net réel',
                value: `${perf.net >= 0 ? '+' : ''}${perf.net.toFixed(2)} €`,
                sub: `≈ $${perf.costPerVideo.toFixed(2)} / vidéo publiée (USD→EUR ≈ 0,92)`,
                tone: perf.net >= 0 ? 'text-emerald-400' : 'text-rose-400',
              },
            ].map((k, i) => (
              <div key={i} className="p-4 rounded-xl bg-[#0F172A] border border-slate-800">
                <div className="text-xs text-slate-400">{k.label}</div>
                <div className={`text-2xl font-bold font-mono mt-1 ${k.tone}`}>{k.value}</div>
                <div className="text-[11px] text-slate-500 mt-0.5">{k.sub}</div>
              </div>
            ))}
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
            <div className="lg:col-span-5 bg-[#0F172A] border border-slate-800 rounded-2xl p-5 space-y-3">
              <h3 className="text-sm font-bold text-white">Journal des dépenses réelles</h3>
              <p className="text-[11px] text-slate-400 leading-relaxed">
                Notez ici ce que vous payez vraiment (crédits vidéo, voix, API). Ce total alimente le plafond mensuel
                (circuit breaker) et le résultat net.
              </p>
              <form onSubmit={handleAddCost} className="grid grid-cols-6 gap-2 text-xs">
                <input
                  value={costForm.label}
                  onChange={(e) => setCostForm({ ...costForm, label: e.target.value })}
                  placeholder="Ex: Crédits Kling"
                  className="col-span-6 bg-slate-950 border border-slate-700 rounded-lg px-3 py-2 text-white"
                />
                <select
                  value={costForm.category}
                  onChange={(e) => setCostForm({ ...costForm, category: e.target.value })}
                  className="col-span-3 bg-slate-950 border border-slate-700 rounded-lg px-2 py-2 text-white"
                >
                  <option>Vidéo IA</option>
                  <option>Voix-off</option>
                  <option>LLM / API</option>
                  <option>Autre</option>
                </select>
                <input
                  type="number"
                  step="0.01"
                  min="0"
                  value={costForm.amount}
                  onChange={(e) => setCostForm({ ...costForm, amount: e.target.value })}
                  placeholder="USD"
                  className="col-span-2 bg-slate-950 border border-slate-700 rounded-lg px-2 py-2 font-mono text-white"
                />
                <button type="submit" className="col-span-1 rounded-lg bg-indigo-600 text-white font-bold">
                  +
                </button>
              </form>
              <div className="space-y-1.5 max-h-72 overflow-y-auto">
                {costEntries.length === 0 ? (
                  <div className="text-xs text-slate-500 text-center py-4">Aucune dépense enregistrée.</div>
                ) : (
                  costEntries.map((c) => (
                    <div
                      key={c.id}
                      className="px-3 py-2 rounded-lg bg-slate-950 border border-slate-800 flex items-center justify-between gap-2 text-[11px]"
                    >
                      <div className="min-w-0">
                        <div className="text-slate-200 truncate">{c.label}</div>
                        <div className="text-slate-500 font-mono">
                          {c.category} • {new Date(c.createdAt).toLocaleDateString()}
                        </div>
                      </div>
                      <div className="flex items-center gap-2 shrink-0">
                        <span className="font-mono text-amber-300">${Number(c.amountUsd).toFixed(2)}</span>
                        <button
                          onClick={() => removeDoc('cost_entries', c.id, setCostEntries)}
                          className="text-slate-600 hover:text-rose-400"
                        >
                          <Trash2 className="w-3.5 h-3.5" />
                        </button>
                      </div>
                    </div>
                  ))
                )}
              </div>
            </div>

            <div className="lg:col-span-7 space-y-4">
              <div className="bg-[#0F172A] border border-slate-800 rounded-2xl p-5 space-y-3">
                <h3 className="text-sm font-bold text-white">Performance par niche (vidéos publiées)</h3>
                {perf.niches.length === 0 ? (
                  <div className="text-xs text-slate-500">
                    Marquez des vidéos comme « Publié » dans le pipeline, puis saisissez leurs vues et revenus
                    ci-dessous : vous saurez quelle niche rapporte vraiment.
                  </div>
                ) : (
                  <div className="overflow-x-auto">
                    <table className="w-full text-[11px]">
                      <thead>
                        <tr className="text-left text-slate-500 font-mono">
                          <th className="py-1 pr-2">Niche</th>
                          <th className="px-2">Vidéos</th>
                          <th className="px-2">Vues TikTok moy.</th>
                          <th className="px-2">Vues Shorts moy.</th>
                          <th className="px-2">Revenu €</th>
                          <th className="pl-2">€ / vidéo</th>
                        </tr>
                      </thead>
                      <tbody>
                        {perf.niches.map((n) => (
                          <tr key={n.niche} className="border-t border-slate-800 text-slate-200">
                            <td className="py-1.5 pr-2 max-w-[220px] truncate">{n.niche}</td>
                            <td className="px-2 font-mono">{n.count}</td>
                            <td className="px-2 font-mono">{Math.round(n.tt / n.count).toLocaleString()}</td>
                            <td className="px-2 font-mono">{Math.round(n.ys / n.count).toLocaleString()}</td>
                            <td className="px-2 font-mono text-cyan-300">{n.rev.toFixed(2)}</td>
                            <td className="pl-2 font-mono text-emerald-300">{(n.rev / n.count).toFixed(2)}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </div>

              <div className="bg-[#0F172A] border border-slate-800 rounded-2xl p-5 space-y-3">
                <h3 className="text-sm font-bold text-white">Résultats réels par vidéo publiée</h3>
                {perf.published.length === 0 ? (
                  <div className="text-xs text-slate-500">Aucune vidéo marquée comme publiée pour l’instant.</div>
                ) : (
                  perf.published.map((p) => (
                    <div key={p.id} className="p-3 rounded-xl bg-slate-950 border border-slate-800 space-y-2">
                      <div className="text-xs font-semibold text-white truncate">{p.title}</div>
                      <div className="grid grid-cols-3 gap-2 text-[11px]">
                        {[
                          { f: 'tiktokViews', l: 'Vues TikTok' },
                          { f: 'shortsViews', l: 'Vues Shorts' },
                          { f: 'revenueEur', l: 'Revenu (€)' },
                        ].map((x) => (
                          <label key={x.f} className="space-y-1">
                            <span className="text-slate-500 block">{x.l}</span>
                            <input
                              key={`${p.id}-${x.f}-${p[x.f] ?? ''}`}
                              type="number"
                              min="0"
                              step="any"
                              defaultValue={p[x.f] ?? ''}
                              onBlur={(e) => handleSavePerf(p, x.f, e.target.value)}
                              className="w-full bg-slate-900 border border-slate-700 rounded-lg px-2 py-1.5 font-mono text-white"
                            />
                          </label>
                        ))}
                      </div>
                    </div>
                  ))
                )}
              </div>
            </div>
          </div>
        </div>
      )}

      {/* SUB-TAB 3: CHARACTER CONTINUITY BIBLE */}
      {subTab === 'characters' && (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
          <form
            onSubmit={handleSaveCharacter}
            className="lg:col-span-5 bg-[#0F172A] border border-slate-800 rounded-2xl p-5 space-y-3"
          >
            <h3 className="text-sm font-bold text-white">Nouveau Personnage Photoréaliste</h3>
            {[
              { k: 'name', p: 'Nom du personnage / narrateur' },
              { k: 'age', p: 'Âge apparent (ex: 34 ans)' },
              { k: 'traits', p: 'Traits visage, regard, expression constante' },
              { k: 'hair', p: 'Coiffure précise' },
              { k: 'outfit', p: 'Tenue & accessoires verrouillés' },
              { k: 'voice', p: 'Profil vocal ElevenLabs (ton, débit, émotion)' },
            ].map((f) => (
              <input
                key={f.k}
                value={charForm[f.k]}
                onChange={(e) => setCharForm({ ...charForm, [f.k]: e.target.value })}
                placeholder={f.p}
                className="w-full bg-slate-950 border border-slate-700 rounded-xl px-3.5 py-2 text-xs text-white"
              />
            ))}
            <button type="submit" className="w-full py-2.5 rounded-xl bg-indigo-600 text-white text-xs font-bold">
              Enregistrer dans la Bible
            </button>
          </form>

          <div className="lg:col-span-7 grid grid-cols-1 sm:grid-cols-2 gap-4 content-start">
            {characters.length === 0 ? (
              <div className="sm:col-span-2 p-8 rounded-2xl bg-[#0F172A] border border-slate-800 text-center text-xs text-slate-500">
                Aucun personnage enregistré. Ajoutez-en un pour le réutiliser directement dans Story & Prompt Architect.
              </div>
            ) : (
              characters.map((c) => (
                <div key={c.id} className="p-4 rounded-2xl bg-[#0F172A] border border-slate-800 space-y-1.5">
                  <div className="flex justify-between">
                    <div className="font-bold text-white text-sm">{c.name}</div>
                    <button
                      onClick={() => removeDoc('characters', c.id, setCharacters)}
                      className="text-slate-500 hover:text-rose-400"
                    >
                      <Trash2 className="w-3.5 h-3.5" />
                    </button>
                  </div>
                  <div className="text-[11px] text-cyan-400 font-mono">{c.age}</div>
                  <div className="text-xs text-slate-300">{c.traits}</div>
                  <div className="text-[11px] text-slate-400">Tenue : {c.outfit}</div>
                  <div className="text-[11px] text-slate-400 flex items-center gap-1">
                    <Volume2 className="w-3 h-3 text-indigo-400" /> {c.voice}
                  </div>
                </div>
              ))
            )}
          </div>
        </div>
      )}
    </div>
  );
}

// ============================================================================
// MODULE 5: MEMORY & 6-STEP PREFLIGHT RISK ENGINE
// ============================================================================
// ============================================================================
// AUTOMATISATION : clés serveur, réglages, Telegram, jobs de production
// ============================================================================
const KEY_GROUPS = [
  { title: 'Cerveau IA', names: ['ANTHROPIC_API_KEY', 'GEMINI_API_KEY'], help: 'Claude (sk-ant-…) est utilisé en priorité ; Gemini (AIza…) sert de secours.' },
  { title: 'Voix', names: ['ELEVENLABS_API_KEY', 'ELEVENLABS_VOICE_ID'], help: 'Voice ID facultatif : sans lui, l’agent choisit la voix dans votre compte. Le Voice ID n’est PAS la clé API.' },
  { title: 'Images & vidéo (Higgsfield)', names: ['HIGGSFIELD_KEY_ID', 'HIGGSFIELD_KEY_SECRET'], help: 'Console API Higgsfield. L’API exige un solde prépayé séparé de l’abonnement du site.' },
  { title: 'Telegram', names: ['TELEGRAM_BOT_TOKEN'], help: 'Créez un bot avec @BotFather et collez le token.' },
  { title: 'YouTube', names: ['YT_CLIENT_ID', 'YT_CLIENT_SECRET'], help: 'Google Cloud > Identifiants OAuth (application Web).' },
  { title: 'TikTok', names: ['TIKTOK_CLIENT_KEY', 'TIKTOK_CLIENT_SECRET'], help: 'developers.tiktok.com > votre app > Content Posting API.' },
];
const JOB_LABELS = {
  story: 'Histoire en cours…', awaiting_cost: 'Choix du mode (coût)', voice: 'Voix…', clips: 'Images / clips…', montage: 'Montage FFmpeg…',
  awaiting_approval: 'En attente de VOTRE validation', publishing: 'Publication…', done: 'Terminé', failed: 'Échec', rejected: 'Refusé',
};

function AutomationModule({ backendBase, readOnly, showToast }) {
  const [keys, setKeys] = useState(null);
  const [drafts, setDrafts] = useState({});
  const [settings, setSettings] = useState(null);
  const [status, setStatus] = useState(null);
  const [tg, setTg] = useState(null);
  const [pair, setPair] = useState(null);
  const [jobs, setJobs] = useState([]);
  const [idea, setIdea] = useState('');
  const [busy, setBusy] = useState('');
  const [videoUrls, setVideoUrls] = useState({});
  const [err, setErr] = useState('');

  const api = useCallback(
    async (path, opts = {}) => {
      const token = await getFirebaseIdToken();
      if (!token) throw new Error('Session expirée : reconnectez-vous.');
      const res = await fetch(`${backendBase}${path}`, {
        ...opts,
        headers: { Authorization: `Bearer ${token}`, ...(opts.body ? { 'Content-Type': 'application/json' } : {}) },
      });
      if (opts.raw && res.ok) return res;
      const js = await res.json().catch(() => ({}));
      if (!res.ok) {
        const d = js.detail;
        throw new Error(typeof d === 'string' ? d : d ? JSON.stringify(d) : `HTTP ${res.status}`);
      }
      return js;
    },
    [backendBase]
  );

  const loadAll = useCallback(async () => {
    if (!backendBase) return;
    setErr('');
    try {
      const [k, s, st, t] = await Promise.all([api('/api/secrets'), api('/api/settings'), api('/api/automation/status'), api('/api/telegram/status')]);
      setKeys(k);
      setSettings(s);
      setStatus(st);
      setTg(t);
    } catch (e) {
      setErr(e.message);
    }
  }, [api, backendBase]);

  const loadJobs = useCallback(async () => {
    if (!backendBase) return;
    try {
      setJobs((await api('/api/jobs')).jobs || []);
    } catch {
      /* silencieux : le panneau d'erreur principal s'occupe des problèmes de connexion */
    }
  }, [api, backendBase]);

  useEffect(() => {
    loadAll();
    loadJobs();
    const t = setInterval(loadJobs, 5000);
    return () => clearInterval(t);
  }, [loadAll, loadJobs]);

  const saveKeys = async () => {
    const values = {};
    Object.entries(drafts).forEach(([k, v]) => {
      if (v !== undefined && v !== '') values[k] = v.trim();
    });
    if (!Object.keys(values).length) {
      showToast('Rien à enregistrer.', 'info');
      return;
    }
    setBusy('keys');
    try {
      setKeys(await api('/api/secrets', { method: 'POST', body: JSON.stringify({ values }) }));
      setDrafts({});
      showToast('Clés enregistrées (chiffrées côté serveur).', 'success');
      loadAll();
    } catch (e) {
      showToast(e.message, 'error');
    }
    setBusy('');
  };

  const clearKey = async (name) => {
    if (!window.confirm(`Supprimer ${name} du serveur ?`)) return;
    try {
      setKeys(await api('/api/secrets', { method: 'POST', body: JSON.stringify({ values: { [name]: '' } }) }));
      loadAll();
    } catch (e) {
      showToast(e.message, 'error');
    }
  };

  const saveSettings = async () => {
    setBusy('settings');
    try {
      setSettings(await api('/api/settings', { method: 'POST', body: JSON.stringify({ values: settings }) }));
      showToast('Réglages enregistrés.', 'success');
    } catch (e) {
      showToast(e.message, 'error');
    }
    setBusy('');
  };

  const setupTelegram = async () => {
    setBusy('tg');
    try {
      const r = await api('/api/telegram/setup', { method: 'POST' });
      showToast(`Webhook Telegram actif (@${r.bot}).`, 'success');
      loadAll();
    } catch (e) {
      showToast(e.message, 'error');
    }
    setBusy('');
  };

  const getPairCode = async () => {
    try {
      setPair(await api('/api/telegram/pair-code', { method: 'POST' }));
    } catch (e) {
      showToast(e.message, 'error');
    }
  };

  const submitIdea = async () => {
    if (idea.trim().length < 8) {
      showToast('Idée trop courte (8 caractères minimum).', 'error');
      return;
    }
    setBusy('idea');
    try {
      await api('/api/jobs', { method: 'POST', body: JSON.stringify({ idea: idea.trim() }) });
      setIdea('');
      loadJobs();
    } catch (e) {
      showToast(e.message, 'error');
    }
    setBusy('');
  };

  const jobAction = async (id, action, arg = '') => {
    try {
      await api(`/api/jobs/${id}/action`, { method: 'POST', body: JSON.stringify({ action, arg }) });
      loadJobs();
    } catch (e) {
      showToast(e.message, 'error');
    }
  };

  const loadVideo = async (id) => {
    try {
      const res = await api(`/api/jobs/${id}/video`, { raw: true });
      const blob = await res.blob();
      setVideoUrls((v) => ({ ...v, [id]: URL.createObjectURL(blob) }));
    } catch (e) {
      showToast(e.message, 'error');
    }
  };

  if (!backendBase) {
    return (
      <div className="bg-slate-900/60 border border-amber-500/30 rounded-xl p-5 text-sm text-amber-200 space-y-2">
        <p className="font-semibold">Backend non relié</p>
        <p className="text-slate-400 text-xs">
          Déployez main.py (onglet Kit Backend de « Sécurité, Comptes & API »), puis collez son URL dans le champ « Backend Proxy URL » du coffre. Les clés ne
          se saisissent qu’ici, jamais dans le navigateur.
        </p>
      </div>
    );
  }

  const inputCls = 'w-full bg-slate-950 border border-slate-700 rounded-lg px-3 py-2 text-xs font-mono text-white';
  const setS = (k, v) => setSettings((s) => ({ ...s, [k]: v }));

  return (
    <div className="space-y-6">
      {err && <div className="bg-red-500/10 border border-red-500/30 text-red-300 text-xs rounded-lg p-3">Backend injoignable ou accès refusé : {err}</div>}

      <section className="bg-slate-900/60 border border-slate-800 rounded-xl p-5 space-y-3">
        <div className="flex items-center justify-between">
          <h3 className="text-sm font-bold text-white flex items-center gap-2">
            <Send className="w-4 h-4 text-cyan-400" /> Nouvelle idée (ou envoyez-la à votre bot Telegram)
          </h3>
          <button onClick={() => { loadAll(); loadJobs(); }} className="text-slate-400 hover:text-white" title="Actualiser">
            <RefreshCw className="w-4 h-4" />
          </button>
        </div>
        <textarea
          value={idea}
          onChange={(e) => setIdea(e.target.value)}
          rows={2}
          maxLength={600}
          placeholder="Ex : un gardien de phare écossais qui découvre un message impossible…"
          className={inputCls}
        />
        <div className="flex items-center gap-3">
          <button disabled={readOnly || busy === 'idea'} onClick={submitIdea} className="px-4 py-2 rounded-lg bg-cyan-600 hover:bg-cyan-500 disabled:opacity-40 text-white text-xs font-semibold">
            Lancer la production
          </button>
          <span className="text-[11px] text-slate-500">Rien n’est publié sans votre validation explicite pour cette vidéo.</span>
        </div>
        {status && (
          <p className="text-[11px] text-slate-500">
            FFmpeg serveur : {status.ffmpeg ? 'OK' : 'ABSENT'} · Dépensé ce mois : ${status.spentThisMonth} · YouTube : {status.youtube?.connected ? 'connecté' : 'non connecté'} · TikTok :{' '}
            {status.tiktok?.connected ? 'connecté' : 'non connecté'} · Telegram : {status.telegram?.paired ? `${status.telegram.paired} chat(s) appairé(s)` : 'non appairé'}
          </p>
        )}
      </section>

      <section className="space-y-3">
        <h3 className="text-sm font-bold text-white">Productions</h3>
        {jobs.length === 0 && <p className="text-xs text-slate-500">Aucune production pour l’instant.</p>}
        {jobs.map((j) => (
          <div key={j.id} className="bg-slate-900/60 border border-slate-800 rounded-xl p-4 space-y-2">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <p className="text-xs text-white font-semibold">{j.title || j.idea}</p>
              <span className={`text-[10px] px-2 py-0.5 rounded-full border ${j.status === 'failed' ? 'border-red-500/40 text-red-300' : j.status === 'awaiting_approval' ? 'border-amber-500/40 text-amber-300' : 'border-slate-600 text-slate-300'}`}>
                {JOB_LABELS[j.status] || j.status}
              </span>
            </div>
            {j.error && <p className="text-[11px] text-red-300">{j.error}</p>}
            {j.status === 'awaiting_cost' && j.estimates && (
              <div className="flex flex-wrap gap-2 items-center text-[11px] text-slate-300">
                <span>Coût estimé : vidéo IA ≈ ${j.estimates.video} · images animées ≈ ${j.estimates.kenburns}</span>
                <button disabled={readOnly} onClick={() => jobAction(j.id, 'm', 'video')} className="px-2 py-1 rounded bg-cyan-700 text-white">Vidéo IA</button>
                <button disabled={readOnly} onClick={() => jobAction(j.id, 'm', 'kenburns')} className="px-2 py-1 rounded bg-slate-700 text-white">Images animées (éco)</button>
                <button disabled={readOnly} onClick={() => jobAction(j.id, 'x')} className="px-2 py-1 rounded bg-slate-800 text-slate-300">Annuler</button>
              </div>
            )}
            {j.status === 'awaiting_approval' && (
              <div className="space-y-2">
                {videoUrls[j.id] ? (
                  <video src={videoUrls[j.id]} controls className="max-h-96 rounded-lg border border-slate-700" />
                ) : (
                  <button onClick={() => loadVideo(j.id)} className="px-2 py-1 rounded bg-slate-700 text-white text-[11px]">Voir la vidéo</button>
                )}
                <p className="text-[11px] text-amber-300">Vérifiez les faits à contrôler (liste envoyée sur Telegram) avant d’approuver : l’IA peut se tromper.</p>
                <div className="flex gap-2">
                  <button disabled={readOnly} onClick={() => jobAction(j.id, 'p')} className="px-3 py-1.5 rounded bg-emerald-600 text-white text-xs font-semibold">✅ Approuver et publier</button>
                  <button disabled={readOnly} onClick={() => jobAction(j.id, 'r')} className="px-3 py-1.5 rounded bg-red-700 text-white text-xs">Refuser</button>
                </div>
              </div>
            )}
            <details className="text-[10px] text-slate-500">
              <summary className="cursor-pointer">Journal ({(j.log || []).length})</summary>
              <pre className="whitespace-pre-wrap mt-1">{(j.log || []).slice(-25).join('\n')}</pre>
            </details>
          </div>
        ))}
      </section>

      <section className="bg-slate-900/60 border border-slate-800 rounded-xl p-5 space-y-4">
        <h3 className="text-sm font-bold text-white flex items-center gap-2">
          <KeyRound className="w-4 h-4 text-amber-400" /> Clés API (stockées chiffrées sur le serveur, jamais relues par le navigateur)
        </h3>
        {keys && !keys.storeEnabled && <p className="text-[11px] text-red-300">SECRETS_MASTER absent sur le serveur : l’enregistrement ici est désactivé (utilisez les variables d’environnement).</p>}
        {KEY_GROUPS.map((g) => (
          <div key={g.title} className="space-y-2">
            <p className="text-xs font-semibold text-slate-200">{g.title}</p>
            <p className="text-[11px] text-slate-500">{g.help}</p>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              {g.names.map((n) => {
                const f = keys?.fields?.[n];
                const isId = n === 'ELEVENLABS_VOICE_ID';
                const bad = isId && (drafts[n] || '').startsWith('sk_');
                return (
                  <div key={n} className="space-y-1">
                    <label className="text-[11px] text-slate-400 flex justify-between">
                      <span>{f?.label || n}</span>
                      <span className={f?.set ? 'text-emerald-400' : 'text-slate-600'}>
                        {f?.set ? `✔ ${f.source === 'env' ? 'serveur (env)' : 'enregistrée'} ${f.hint}` : 'vide'}
                      </span>
                    </label>
                    <div className="flex gap-1">
                      <input
                        type={isId ? 'text' : 'password'}
                        autoComplete="off"
                        value={drafts[n] || ''}
                        onChange={(e) => setDrafts({ ...drafts, [n]: e.target.value })}
                        placeholder={f?.set ? 'Laisser vide pour conserver' : 'Coller ici'}
                        className={inputCls}
                      />
                      {f?.set && f.source === 'app' && (
                        <button onClick={() => clearKey(n)} className="text-slate-500 hover:text-red-400 px-1" title="Supprimer">
                          <Trash2 className="w-3.5 h-3.5" />
                        </button>
                      )}
                    </div>
                    {bad && <p className="text-[10px] text-red-300">Ceci est une clé API, pas un Voice ID. Collez-la dans « ElevenLabs API Key ».</p>}
                  </div>
                );
              })}
            </div>
          </div>
        ))}
        <button disabled={readOnly || busy === 'keys' || !keys?.storeEnabled} onClick={saveKeys} className="px-4 py-2 rounded-lg bg-amber-600 hover:bg-amber-500 disabled:opacity-40 text-white text-xs font-semibold">
          Enregistrer les clés
        </button>
      </section>

      <section className="bg-slate-900/60 border border-slate-800 rounded-xl p-5 space-y-3">
        <h3 className="text-sm font-bold text-white">Telegram</h3>
        <ol className="text-[11px] text-slate-400 list-decimal pl-4 space-y-1">
          <li>Collez le token du bot ci-dessus et enregistrez.</li>
          <li>Cliquez « Activer le webhook ».</li>
          <li>Cliquez « Code d’appairage », puis envoyez <code>/pair CODE</code> à votre bot : seul votre chat sera autorisé.</li>
        </ol>
        <div className="flex flex-wrap gap-2 items-center">
          <button disabled={busy === 'tg'} onClick={setupTelegram} className="px-3 py-1.5 rounded bg-cyan-700 text-white text-xs">Activer le webhook</button>
          <button onClick={getPairCode} className="px-3 py-1.5 rounded bg-slate-700 text-white text-xs">Code d’appairage</button>
          {pair && <code className="text-amber-300 text-sm">/pair {pair.code}</code>}
          <span className="text-[11px] text-slate-500">{tg?.configured ? 'token présent' : 'token absent'} · {tg?.paired || 0} chat(s) appairé(s)</span>
        </div>
      </section>

      {settings && (
        <section className="bg-slate-900/60 border border-slate-800 rounded-xl p-5 space-y-3">
          <h3 className="text-sm font-bold text-white">Réglages de production</h3>
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 text-[11px] text-slate-400">
            <label>Cerveau IA
              <select value={settings.llm_provider} onChange={(e) => setS('llm_provider', e.target.value)} className={inputCls}>
                <option value="auto">Auto (Claude si clé, sinon Gemini)</option><option value="claude">Claude</option><option value="gemini">Gemini</option>
              </select>
            </label>
            <label>Modèle Claude<input value={settings.claude_model} onChange={(e) => setS('claude_model', e.target.value)} className={inputCls} /></label>
            <label>Modèle Gemini<input value={settings.gemini_model} onChange={(e) => setS('gemini_model', e.target.value)} className={inputCls} /></label>
            <label>Voix
              <select value={settings.voice_mode} onChange={(e) => setS('voice_mode', e.target.value)} className={inputCls}>
                <option value="auto">L’agent choisit</option><option value="fixed">Voice ID fixe</option>
              </select>
            </label>
            <label>Mode vidéo par défaut
              <select value={settings.video_mode} onChange={(e) => setS('video_mode', e.target.value)} className={inputCls}>
                <option value="video">Vidéo IA</option><option value="kenburns">Images animées (éco)</option>
              </select>
            </label>
            <label>Modèle vidéo Higgsfield<input value={settings.video_model} onChange={(e) => setS('video_model', e.target.value)} className={inputCls} /></label>
            <label>Modèle image Higgsfield<input value={settings.image_model} onChange={(e) => setS('image_model', e.target.value)} className={inputCls} /></label>
            <label>Prix vidéo $/seconde (estimation)<input type="number" step="0.001" value={settings.price_per_second_usd} onChange={(e) => setS('price_per_second_usd', e.target.value)} className={inputCls} /></label>
            <label>Prix image $ (estimation)<input type="number" step="0.01" value={settings.price_per_image_usd} onChange={(e) => setS('price_per_image_usd', e.target.value)} className={inputCls} /></label>
            <label>Plafond mensuel $<input type="number" value={settings.monthly_cap_usd} onChange={(e) => setS('monthly_cap_usd', e.target.value)} className={inputCls} /></label>
            <label>Durée (s)<input type="number" value={settings.duration_seconds} onChange={(e) => setS('duration_seconds', e.target.value)} className={inputCls} /></label>
            <label>YouTube
              <select value={settings.yt_privacy} onChange={(e) => setS('yt_privacy', e.target.value)} className={inputCls}>
                <option value="private">private</option><option value="unlisted">unlisted</option><option value="public">public</option>
              </select>
            </label>
            <label className="flex items-center gap-2 mt-5">
              <input type="checkbox" checked={Boolean(settings.confirm_cost)} onChange={(e) => setS('confirm_cost', e.target.checked)} /> Demander confirmation du coût
            </label>
          </div>
          <p className="text-[10px] text-slate-500">Les prix sont des estimations à ajuster d’après votre console Higgsfield. TikTok reste en SELF_ONLY tant que l’app n’est pas auditée.</p>
          <button disabled={readOnly || busy === 'settings'} onClick={saveSettings} className="px-4 py-2 rounded-lg bg-cyan-600 text-white text-xs font-semibold disabled:opacity-40">Enregistrer les réglages</button>
        </section>
      )}
    </div>
  );
}

function MemoryAndRiskModule({ memories, setMemories, characters, createDoc, patchDoc, removeDoc, showToast }) {
  const [layer, setLayer] = useState('failure');
  const [title, setTitle] = useState('');
  const [content, setContent] = useState('');

  const [promptCheck, setPromptCheck] = useState(
    '35mm cinematic vertical 9:16 shot, realistic weathered sailor standing on a misty wooden deck at dawn, slow dolly-in, natural cold light, sharp eyes, authentic film grain.'
  );
  const [clipDuration, setClipDuration] = useState(5);
  const [hasFastHands, setHasFastHands] = useState(false);
  const [hasAigcPlan, setHasAigcPlan] = useState(true);
  const [preflightResult, setPreflightResult] = useState(null);

  const layers = [
    { id: 'failure', label: 'Failure & Correction' },
    { id: 'quality', label: 'Quality & AIGC' },
    { id: 'user', label: 'User Rules' },
    { id: 'cost', label: 'Cost' },
    { id: 'performance', label: 'Performance FR/Shorts' },
  ];

  const handleAddMemory = async (e) => {
    e.preventDefault();
    if (!title.trim() || !content.trim()) return;
    await createDoc(
      'memories',
      {
        layer,
        title: title.trim(),
        content: content.trim(),
        promotedRule: false,
        ruleVersion: 1,
        createdAt: new Date().toISOString(),
      },
      setMemories
    );
    setTitle('');
    setContent('');
    showToast('Mémoire enregistrée.', 'success');
  };

  const togglePromoteRule = async (mem) => {
    await patchDoc(
      'memories',
      mem.id,
      { promotedRule: !mem.promotedRule, ruleVersion: (mem.ruleVersion || 1) + (mem.promotedRule ? 0 : 1) },
      setMemories
    );
    showToast(mem.promotedRule ? 'Rollback effectué.' : 'Règle activée pour Story & Prompt Architect.', 'info');
  };

  const runPreflightAudit = () => {
    let risk = 10;
    const issues = [];
    if (promptCheck.trim().length < 40) {
      risk += 25;
      issues.push('Prompt trop court : ajouter lumière, focale 35mm/50mm et cadrage vertical 9:16.');
    }
    if (clipDuration > 8) {
      risk += 30;
      issues.push('Durée > 8s : risque élevé de morphing visage. Découper en 2 clips de 5s.');
    }
    if (hasFastHands) {
      risk += 28;
      issues.push('Interaction mains rapide détectée : forte probabilité d’anomalie anatomique (coût retry élevé).');
    }
    if (!hasAigcPlan) {
      risk += 18;
      issues.push('Label IA (AIGC) non prévu : risque de restriction de portée sur TikTok FR.');
    }
    if (characters.length === 0) {
      risk += 10;
      issues.push('Aucun personnage dans la Bible : utilisez un ancrage textuel strict sur chaque scène.');
    }
    risk = Math.min(98, risk);

    setPreflightResult({
      score: risk,
      verdict: risk < 35 ? 'PRÊT POUR GÉNÉRATION' : risk < 65 ? 'CORRECTION RECOMMANDÉE' : 'RISQUE ÉLEVÉ — BLOQUÉ',
      steps: [
        { name: '1. Précision Prompt', ok: promptCheck.trim().length >= 40 },
        { name: '2. Durée Clip (<=8s)', ok: clipDuration <= 8 },
        { name: '3. Stabilité Anatomie', ok: !hasFastHands },
        { name: '4. Continuité Bible', ok: characters.length > 0 },
        { name: '5. Label AIGC FR/Shorts', ok: hasAigcPlan },
        { name: '6. Risk Score < 50', ok: risk < 50 },
      ],
      issues,
      optimizedPrompt: `${promptCheck.trim()} vertical 9:16, photorealistic 35mm film, stable camera movement, consistent facial identity, natural lighting, no distorted hands, ${Math.min(
        clipDuration,
        6
      )}s clip`,
    });
  };

  const filteredMemories = memories.filter((m) => m.layer === layer);

  return (
    <div className="grid grid-cols-1 xl:grid-cols-12 gap-6 max-w-7xl mx-auto">
      <div className="xl:col-span-7 space-y-4">
        <div className="flex flex-wrap gap-2">
          {layers.map((l) => (
            <button
              key={l.id}
              onClick={() => setLayer(l.id)}
              className={`px-3 py-1.5 rounded-xl text-xs font-semibold transition ${
                layer === l.id
                  ? 'bg-indigo-600 text-white'
                  : 'bg-[#0F172A] border border-slate-800 text-slate-400 hover:text-white'
              }`}
            >
              {l.label} ({memories.filter((m) => m.layer === l.id).length})
            </button>
          ))}
        </div>

        <form onSubmit={handleAddMemory} className="bg-[#0F172A] border border-slate-800 rounded-2xl p-4 space-y-3">
          <h3 className="text-xs font-bold text-white uppercase tracking-wider">
            Ajouter une règle / leçon ({layers.find((l) => l.id === layer)?.label})
          </h3>
          <input
            value={title}
            onChange={(e) => setTitle(e.target.value)}
            placeholder="Ex: Éviter les contre-jours forts sur Kling 2.0"
            className="w-full bg-slate-950 border border-slate-700 rounded-xl px-3.5 py-2 text-xs text-white"
          />
          <textarea
            rows={2}
            value={content}
            onChange={(e) => setContent(e.target.value)}
            placeholder="Modèle, défaut observé, cause probable, correction validée..."
            className="w-full bg-slate-950 border border-slate-700 rounded-xl px-3.5 py-2 text-xs text-white"
          />
          <button type="submit" className="px-4 py-2 rounded-xl bg-indigo-600 text-white text-xs font-semibold">
            + Enregistrer
          </button>
        </form>

        <div className="space-y-3">
          {filteredMemories.map((m) => (
            <div key={m.id} className="p-4 rounded-2xl bg-[#0F172A] border border-slate-800 space-y-2">
              <div className="flex items-start justify-between gap-2">
                <div>
                  <div className="text-xs font-bold text-white flex flex-wrap items-center gap-2">
                    {m.title}
                    {m.promotedRule && (
                      <span className="px-2 py-0.5 rounded bg-emerald-500/15 border border-emerald-500/40 text-emerald-300 text-[10px] font-mono">
                        Injectée dans Story Architect v{m.ruleVersion || 1}
                      </span>
                    )}
                  </div>
                  <p className="text-xs text-slate-400 mt-1">{m.content}</p>
                </div>
                <div className="flex items-center gap-1.5 shrink-0">
                  <button
                    onClick={() => togglePromoteRule(m)}
                    className="px-2.5 py-1 rounded-lg bg-slate-800 hover:bg-slate-700 text-[10px] font-mono text-cyan-300 flex items-center gap-1"
                  >
                    <RotateCcw className="w-3 h-3" /> {m.promotedRule ? 'Rollback' : 'Activer Règle'}
                  </button>
                  <button
                    onClick={() => removeDoc('memories', m.id, setMemories)}
                    className="p-1.5 text-slate-500 hover:text-rose-400"
                  >
                    <Trash2 className="w-3.5 h-3.5" />
                  </button>
                </div>
              </div>
            </div>
          ))}
        </div>
      </div>

      {/* Preflight Risk Audit */}
      <div className="xl:col-span-5 bg-[#0F172A] border border-slate-800 rounded-2xl p-5 space-y-4 h-fit">
        <h3 className="text-sm font-bold text-white flex items-center gap-2">
          <ShieldCheck className="w-4 h-4 text-emerald-400" /> Preflight Risk & AIGC Audit
        </h3>
        <textarea
          rows={3}
          value={promptCheck}
          onChange={(e) => setPromptCheck(e.target.value)}
          className="w-full bg-slate-950 border border-slate-700 rounded-xl p-3 text-xs font-mono text-white"
        />
        <div className="space-y-2 text-xs">
          <div>
            <label className="text-[11px] text-slate-400 block mb-1">Durée clip (sec)</label>
            <input
              type="number"
              min={2}
              max={15}
              value={clipDuration}
              onChange={(e) => setClipDuration(Number(e.target.value))}
              className="w-full bg-slate-950 border border-slate-700 rounded-lg px-3 py-1.5 text-white font-mono"
            />
          </div>
          <label className="flex items-center gap-2 cursor-pointer text-slate-300">
            <input type="checkbox" checked={hasFastHands} onChange={(e) => setHasFastHands(e.target.checked)} />
            Actions rapides mains / doigts dans le plan
          </label>
          <label className="flex items-center gap-2 cursor-pointer text-slate-300">
            <input type="checkbox" checked={hasAigcPlan} onChange={(e) => setHasAigcPlan(e.target.checked)} />
            Label AIGC prévu (TikTok FR & YouTube Shorts)
          </label>
        </div>

        <button
          onClick={runPreflightAudit}
          className="w-full py-2.5 rounded-xl bg-gradient-to-r from-emerald-600 to-cyan-600 text-white text-xs font-bold"
        >
          Exécuter l’Audit Preflight
        </button>

        {preflightResult && (
          <div className="space-y-3 pt-2 border-t border-slate-800">
            <div className="flex items-center justify-between">
              <span className="text-xs text-slate-300">Risk Score :</span>
              <span
                className={`px-2.5 py-1 rounded-lg font-mono text-xs font-bold ${
                  preflightResult.score < 35
                    ? 'bg-emerald-500/15 text-emerald-400'
                    : preflightResult.score < 65
                    ? 'bg-amber-500/15 text-amber-300'
                    : 'bg-rose-500/15 text-rose-300'
                }`}
              >
                {preflightResult.score}/100 — {preflightResult.verdict}
              </span>
            </div>
            <div className="grid grid-cols-2 gap-1.5">
              {preflightResult.steps.map((st, idx) => (
                <div
                  key={idx}
                  className="px-2.5 py-1.5 rounded-lg bg-slate-950 border border-slate-800 text-[10px] flex items-center justify-between"
                >
                  <span className="text-slate-300 truncate">{st.name}</span>
                  {st.ok ? (
                    <Check className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
                  ) : (
                    <AlertTriangle className="w-3.5 h-3.5 text-amber-400 shrink-0" />
                  )}
                </div>
              ))}
            </div>
            {preflightResult.issues.length > 0 && (
              <div className="p-3 rounded-xl bg-amber-950/30 border border-amber-500/40 text-[11px] text-amber-200 space-y-1">
                {preflightResult.issues.map((iss, i) => (
                  <div key={i}>• {iss}</div>
                ))}
              </div>
            )}
            <div className="p-3 rounded-xl bg-slate-950 border border-slate-800 text-[11px] font-mono text-cyan-200">
              {preflightResult.optimizedPrompt}
            </div>
          </div>
        )}
      </div>
    </div>
  );
}

// ============================================================================
// MODULE 6: ACCOUNTS, 2FA PIN, AES-256-GCM VAULT & PRODUCTION BACKEND KIT
// ============================================================================
function VaultAndSecurityModule({
  sessionUser,
  authorizedAccounts,
  setAuthorizedAccounts,
  vaultSubTab,
  setVaultSubTab,
  budgetCap,
  setBudgetCap,
  timeoutMinutes,
  setTimeoutMinutes,
  vaultCipherRef,
  persistDoc,
  onExportAll,
  vaultDoc,
  setVaultDoc,
  vaultSecrets,
  setVaultSecrets,
  vaultUnlocked,
  setVaultUnlocked,
  auditLogs,
  patchDoc,
  removeDoc,
  logAudit,
  showToast,
}) {
  const [newEmail, setNewEmail] = useState('');
  const [newRole, setNewRole] = useState('Opérateur');
  const [deleteConfirmAccount, setDeleteConfirmAccount] = useState(null);

  const [showFields, setShowFields] = useState({});
  const [passphrase, setPassphrase] = useState('');
  const [unlockPass, setUnlockPass] = useState('');
  const [auditFilter, setAuditFilter] = useState('ALL');
  const [capInput, setCapInput] = useState(String(budgetCap));

  // Champs affichés en clair (ce ne sont pas des secrets)
  const isPlainField = (k) => /Url|Model|VoiceId/.test(k);

  const fields = [
    { key: 'geminiKey', label: 'Google Gemini API Key (mode direct — dev uniquement)', placeholder: 'AIza... (vide dans Canvas / si Backend Proxy)' },
    { key: 'geminiModel', label: 'Modèle Gemini', placeholder: DEFAULT_GEMINI_MODEL },
    { key: 'elevenLabsVoiceId', label: 'ElevenLabs Voice ID (la clé API reste côté serveur)', placeholder: 'ex: 21m00Tcm4TlvDq8ikWAM' },
    { key: 'backendBridgeUrl', label: 'Backend Proxy URL (FastAPI)', placeholder: 'https://api.mondomaine.com' },
  ];

  // Blueprint production : les clés API restent sur le serveur, le navigateur n'envoie qu'un jeton Firebase
  const fastApiBlueprint = `# main.py — ZeroTomatisation Backend (FastAPI) : IA, voix, vidéo, montage FFmpeg, Telegram, publication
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

APP_ID = os.environ.get("APP_ID", "${appId}")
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
    if name == "TELEGRAM_BOT_TOKEN" and not re.fullmatch(r"\\d{6,}:[A-Za-z0-9_-]{30,}", value):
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
    "gemini_model": os.environ.get("GEMINI_MODEL", "${DEFAULT_GEMINI_MODEL}"),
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
MODEL_ID_RE = re.compile(r"[A-Za-z0-9._\\-]+(/[A-Za-z0-9._\\-]+){1,5}")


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
        if k == "claude_model" and not re.fullmatch(r"[A-Za-z0-9._\\-]{3,60}", str(v)):
            raise HTTPException(status_code=400, detail="claude_model invalide")
        if k == "gemini_model" and not re.fullmatch(r"[A-Za-z0-9._\\-]{3,60}", str(v)):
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
    compact = "\\n".join(
        f"{v['voice_id']} | {v['name']} | {v.get('category')} | {', '.join(f'{k}:{x}' for k, x in (v.get('labels') or {}).items())} | {v.get('description', '')}"
        for v in voices[:80]
    )
    schema = {"type": "OBJECT", "properties": {"voice_id": {"type": "STRING"}, "reason": {"type": "STRING"}}, "required": ["voice_id", "reason"]}
    pick = None
    try:
        res = await llm_json(
            "Tu es directeur sonore. Choisis la voix de narration la plus adaptée (voix posée, crédible, capable de parler français "
            "avec le ton de l'histoire). Réponds uniquement avec un voice_id présent dans la liste.",
            f"Histoire : {story.get('title')} — {story.get('hook')}\\nStyle : récit réaliste, tension, narration française.\\n\\nVOIX DISPONIBLES :\\n{compact}",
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
    back = f'<p><a href="{FRONTEND_URL}">Retour à l\\'application</a></p>' if FRONTEND_URL else ""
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
    if not re.fullmatch(r"[A-Za-z0-9_\\-]{4,80}", project_id or ""):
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
    desc = description if "#shorts" in (title + description).lower() else f"{description}\\n\\n#Shorts".strip()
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
    t = re.sub(r"[^a-z0-9\\s]", " ", strip_accents((text or "").lower()))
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
    m = re.findall(r"(\\d{1,2}):(\\d{2})", tc or "")
    if not m:
        return None
    mm, ss = m[-1]
    return int(mm) * 60 + int(ss)


def clean_speech(text):
    t = re.sub(r"\\[\\s*SILENCE[^\\]]*\\]", " ", text or "", flags=re.I)
    t = re.sub(r"<break[^>]*>", " ", t, flags=re.I)
    t = re.sub(r"[«»\\"]", "", t)
    return re.sub(r"\\s+", " ", t).strip()


def build_voice_text(scenes):
    def conv(m):
        sec = float(m.group(1) or 1)
        return f' <break time="{min(3.0, max(0.2, sec)):g}s" /> '

    parts = [re.sub(r"\\[\\s*SILENCE\\s*([\\d.]*)\\s*s?\\s*\\]", conv, s.get("voiceoverFr", ""), flags=re.I) for s in scenes]
    return re.sub(r"[ \\t]+", " ", " ".join(parts)).strip()[:4900]


def plan_durations(scenes, total):
    """Répartit la durée totale entre les scènes au prorata du texte (mots + silences)."""
    weights = []
    for s in scenes:
        raw = s.get("voiceoverFr", "")
        silences = sum(float(x or 1) for x in re.findall(r"\\[\\s*SILENCE\\s*([\\d.]*)\\s*s?\\s*\\]", raw, flags=re.I))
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
    return "\\n".join(f"{i}\\n{fmt_srt(a)} --> {fmt_srt(b)}\\n{txt}\\n" for i, (a, b, txt) in enumerate(cues, 1))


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
        f.write("\\n".join(lines) + "\\n")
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
    "Bienvenue ! Envoyez-moi une idée de vidéo (ex : « un marin oublié sur une île pendant 29 ans »).\\n"
    "Je prépare l'histoire, vous montre le coût estimé, puis je génère voix + images/vidéo, je monte et je vous demande validation.\\n\\n"
    "/etat : derniers jobs\\n/annuler : arrêter le job en cours"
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
            await tg_send(chat_id, "\\n".join(f"{j['id']} — {j.get('title') or j['idea'][:30]} — {j['status']}" for j in rows) or "Aucun job.")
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
    return "\\n".join(lines)


async def generate_story(idea, duration, registry):
    lessons = memory_rules()
    forbidden = "\\n".join(f"{i + 1}. [{s.get('title')}] — {(s.get('subject') or '')[:110]}" for i, s in enumerate(registry[:150]))
    end_tc = f"{duration // 60:02d}:{duration % 60:02d}"
    system = f"""Tu es l'agent "Story & Prompt Architect" de ZeroTomatisation.
Écris une HISTOIRE RÉALISTE COMPLÈTE (fait réel vérifiable ou récit réaliste crédible, jamais cliché) et son découpage pour génération vidéo IA + voix-off française.
RÈGLES : 1) ANTI-RÉPÉTITION : n'utilise jamais un sujet de la LISTE INTERDITE. 2) Durée totale exactement {duration} secondes, 8 scènes de 6 à 9 secondes, timecodes MM:SS-MM:SS contigus, dernière scène finissant à {end_tc}.
3) Chaque scène : "videoPromptEn" en ANGLAIS précis (cadrage, lumière 35mm photoréaliste, mouvement de caméra lent, aucun geste complexe des doigts, vertical 9:16, même personnage et tenue décrits à l'identique via characterAnchorEn).
4) Narration FR captivante : hook choc dans les 2 premières secondes, au moins un silence [SILENCE 1.2s], fin qui boucle sur le début.
5) VÉRACITÉ : n'invente jamais date, nom, lieu ou chiffre ; liste dans "factsToVerify" chaque affirmation à vérifier par un humain ; si c'est une fiction, dis-le dans "realContextNote"."""
    if lessons:
        system += "\\n\\n=== MÉMOIRE DU PROJET (à respecter) ===\\n" + lessons
    base = f"Idée / direction de l'utilisateur : {idea}\\n\\n=== LISTE INTERDITE ===\\n{forbidden or 'Aucune'}\\n\\nRéponds uniquement en JSON conforme au schéma."
    best, feedback = None, ""
    for _ in range(3):
        parsed = await llm_json(system, base + feedback, STORY_SCHEMA)
        if not parsed or not isinstance(parsed.get("scenes"), list):
            feedback = "\\n\\nCORRECTION : JSON invalide, respecte exactement le schéma."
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
        feedback = f"\\n\\nCORRECTION (proposition rejetée) : {' ; '.join(problems)}. Propose une histoire DIFFÉRENTE."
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
        facts = "\\n".join(f"• {f}" for f in story["factsToVerify"][:8]) or "—"
        jlog(job, f"Histoire prête : {story['title']}")
        if s["confirm_cost"]:
            job["status"] = "awaiting_cost"
            _save_job(job)
            e = job["estimates"]
            await notify(job, f"📖 {story['title']}\\n\\n{story['hook']}\\n\\nÀ vérifier :\\n{facts}\\n\\n💰 Coût estimé (à vérifier sur votre console Higgsfield) :\\n"
                              f"🎬 Vidéo : ~\${e['video']}\\n🖼️ Images animées : ~\${e['kenburns']}\\nDépensé ce mois : \${e['spentThisMonth']} / \${e['cap']}",
                         [[{"text": f"🎬 Vidéo ~\${e['video']}", "callback_data": f"m:{job['id']}:video"},
                           {"text": f"🖼️ Images ~\${e['kenburns']}", "callback_data": f"m:{job['id']}:kenburns"}],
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
        job["error"] = f"Plafond mensuel \${s['monthly_cap_usd']} dépassé (dépensé {job['estimates'].get('spentThisMonth')} + estimé {cost})."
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
        facts = "\\n".join(f"• {f}" for f in story["factsToVerify"][:8]) or "—"
        for cid in ([job["chatId"]] if job.get("chatId") else paired_chats()):
            await tg_send_video(cid, final, f"{story['tiktokFr']['title']}\\n({job['results']['duration']}s)")
        await notify(job, f"✅ Vidéo prête.\\n\\nVérifiez ces faits avant de publier :\\n{facts}\\n\\nPublication : YouTube={s['yt_privacy']} • TikTok={s['tt_privacy']}\\n"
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
                                    f"{story['youtubeShorts']['description']}\\n\\n{story['tiktokFr']['hashtags']}", s["yt_privacy"], True)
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
                cap = f"{story['tiktokFr']['title']}\\n{story['tiktokFr']['caption']} {story['tiktokFr']['hashtags']}"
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
        await notify(job, "🚀 Résultat :\\n" + "\\n".join(lines) + ("\\n\\nℹ️ Envoyée en privé : passez-la en public depuis l'app YouTube/TikTok (tant que l'audit n'est pas passé)." if priv else ""))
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
    return FileResponse(path, media_type="video/mp4", filename=f"{job_id}.mp4")`;

  const firestoreRulesBlueprint = `// firestore.rules — à déployer dans la Console Firebase (Firestore > Règles)
// Seuls le propriétaire et les comptes autorisés ACTIFS (document authorized_accounts/{email}) accèdent aux données.
rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {
    match /artifacts/{appId}/public/data {

      function signedIn() {
        return request.auth != null && request.auth.token.email_verified == true;
      }
      function userEmail() {
        return request.auth.token.email.lower();
      }
      function isOwner() {
        return signedIn() && userEmail() == "${OWNER_EMAIL}";
      }
      function memberDoc(email) {
        return /databases/$(database)/documents/artifacts/$(appId)/public/data/authorized_accounts/$(email);
      }
      function isMember() {
        return isOwner() || (signedIn() && exists(memberDoc(userEmail()))
          && get(memberDoc(userEmail())).data.status == 'active');
      }

      function isEditor() {
        return isOwner() || (isMember() && get(memberDoc(userEmail())).data.role != 'Lecteur');
      }

      match /authorized_accounts/{accountEmail} {
        allow get: if signedIn() && userEmail() == accountEmail;
        allow list, create, delete: if isOwner();
        allow update: if isOwner() || (signedIn() && userEmail() == accountEmail
          && request.resource.data.diff(resource.data).affectedKeys().hasOnly(['lastLogin']));
      }
      match /vault_secrets/{docId} {
        allow read, write: if isOwner();
      }
      match /system_security/{docId} {
        allow read: if isMember();
        allow write: if isOwner();
      }
      match /audit_logs/{docId} {
        allow create: if isMember();
        allow read: if isOwner();
      }
      match /{col}/{docId} {
        allow read: if col in ['story_registry', 'memories', 'video_projects', 'characters', 'cost_entries']
          && isMember();
        allow write: if col in ['story_registry', 'memories', 'video_projects', 'characters', 'cost_entries']
          && isEditor();
      }
    }
  }
}`;

  const copySnippet = (txt, label) => {
    navigator.clipboard?.writeText(txt)?.then(() => showToast(`${label} copié !`, 'success'));
  };

  const handleAddAccount = async (e) => {
    e.preventDefault();
    const email = newEmail.trim().toLowerCase();
    if (!/^[^\s@/]+@[^\s@/]+\.[^\s@/]+$/.test(email)) {
      showToast('Veuillez saisir une adresse e-mail Google valide.', 'error');
      return;
    }
    if (authorizedAccounts.some((a) => (a.email || '').toLowerCase() === email)) {
      showToast('Cette adresse est déjà enregistrée.', 'error');
      return;
    }
    // ID du document = e-mail : c'est ce que lisent les Firestore Rules pour vérifier la liste blanche
    await persistDoc(
      'authorized_accounts',
      email,
      {
        email,
        role: newRole,
        status: 'active',
        protected: false,
        addedBy: sessionUser.email,
        createdAt: new Date().toISOString(),
        lastLogin: null,
      },
      setAuthorizedAccounts
    );
    await logAudit('ACCOUNT_ADDED', 'Compte Google autorisé', `${email} (${newRole})`);
    setNewEmail('');
    showToast(`Compte ${email} autorisé !`, 'success');
  };

  const legacyAccounts = authorizedAccounts.filter((a) => a.email && a.id !== String(a.email).toLowerCase());

  const handleMigrateLegacy = async () => {
    for (const acc of legacyAccounts) {
      const email = String(acc.email).toLowerCase();
      const { id, salt, passwordHash, ...rest } = acc; // les anciens hash de mots de passe sont abandonnés
      if (!authorizedAccounts.some((a) => a.id === email)) {
        await persistDoc('authorized_accounts', email, { ...rest, email }, setAuthorizedAccounts);
      }
      await removeDoc('authorized_accounts', id, setAuthorizedAccounts);
    }
    await logAudit('ACCOUNT_ADDED', 'Migration des anciens comptes', `${legacyAccounts.length} compte(s)`);
    showToast('Anciens comptes migrés (ID = e-mail, mots de passe supprimés).', 'success');
  };

  const handleToggleSuspend = async (acc) => {
    if (acc.protected) return;
    const nextStatus = acc.status === 'suspended' ? 'active' : 'suspended';
    await patchDoc('authorized_accounts', acc.id, { status: nextStatus }, setAuthorizedAccounts);
    await logAudit('ACCOUNT_REVOKED', nextStatus === 'suspended' ? 'Compte suspendu' : 'Compte réactivé', acc.email);
    showToast(`Compte ${acc.email} ${nextStatus === 'suspended' ? 'suspendu' : 'réactivé'}.`, 'info');
  };

  const handleDeleteAccount = async () => {
    if (!deleteConfirmAccount || deleteConfirmAccount.protected) return;
    await removeDoc('authorized_accounts', deleteConfirmAccount.id, setAuthorizedAccounts);
    await logAudit('ACCOUNT_DELETED', 'Compte supprimé', deleteConfirmAccount.email);
    showToast(`Compte ${deleteConfirmAccount.email} supprimé.`, 'info');
    setDeleteConfirmAccount(null);
  };

  const handleSaveVault = async () => {
    try {
      if (passphrase.length < 8) {
        showToast('La Master Passphrase AES-GCM doit contenir au moins 8 caractères.', 'error');
        return;
      }
      const payload = await encryptVaultData(pickVaultFields(vaultSecrets), passphrase);
      // Marque ce chiffré comme "le nôtre" AVANT l'écriture : le snapshot Firestore ne reverrouille pas le coffre
      vaultCipherRef.current = payload.ciphertext;
      if (firebaseEnabled && auth?.currentUser) {
        await setDoc(pubDoc('vault_secrets', 'primary'), payload);
      }
      setPassphrase('');
      setVaultDoc(payload);
      logAudit('VAULT', 'Clés API chiffrées (AES-256-GCM)', 'Ciphertext enregistré dans Firestore');
      showToast('Clés chiffrées en AES-256-GCM et sauvegardées !', 'success');
    } catch (err) {
      vaultCipherRef.current = vaultDoc?.ciphertext ?? null;
      showToast(`Erreur Vault: ${err.message}`, 'error');
    }
  };

  const handleUnlockVault = async (e) => {
    e.preventDefault();
    try {
      const decrypted = await decryptVaultData(vaultDoc, unlockPass);
      vaultCipherRef.current = vaultDoc.ciphertext;
      setVaultSecrets(pickVaultFields(decrypted));
      setVaultUnlocked(true);
      setUnlockPass('');
      showToast('Coffre-fort déverrouillé en mémoire vive.', 'success');
    } catch {
      showToast('Phrase secrète incorrecte.', 'error');
    }
  };

  const handleUpdateBudgetCap = async () => {
    const val = Math.max(1, Number(capInput) || 120);
    setBudgetCap(val);
    if (firebaseEnabled && auth?.currentUser) {
      await setDoc(pubDoc('system_security', 'platform_config'), { budgetCap: val }, { merge: true }).catch(() => {});
    }
    logAudit('VAULT', 'Plafond Budget mis à jour', `$${val}/mois`);
    showToast(`Budget Circuit Breaker fixé à $${val}`, 'success');
  };

  const filteredLogs = auditLogs.filter(
    (l) =>
      auditFilter === 'ALL' ||
      l.eventType === auditFilter ||
      (auditFilter === 'ACCOUNT' && (l.eventType || '').startsWith('ACCOUNT'))
  );

  return (
    <div className="space-y-6 max-w-7xl mx-auto">
      <div className="flex flex-wrap gap-2">
        {[
          { id: 'accounts', label: `Comptes Gmail (${authorizedAccounts.length})`, icon: Users },
          { id: 'keys', label: 'Coffre-Fort Clés API (AES-256)', icon: KeyRound },
          { id: 'security', label: 'Quotas, Auto-Lock & Audit', icon: Shield },
          { id: 'blueprint', label: 'Kit Backend Production (FastAPI + Rules)', icon: FileCode },
        ].map((t) => {
          const Icon = t.icon;
          return (
            <button
              key={t.id}
              onClick={() => setVaultSubTab(t.id)}
              className={`px-4 py-2 rounded-xl text-xs font-semibold flex items-center gap-2 transition ${
                vaultSubTab === t.id
                  ? 'bg-indigo-600 text-white'
                  : 'bg-[#0F172A] border border-slate-800 text-slate-400 hover:text-white'
              }`}
            >
              <Icon className="w-4 h-4" /> {t.label}
            </button>
          );
        })}
      </div>

      {/* SUB-TAB 1: COMPTES GOOGLE AUTORISÉS (liste blanche) */}
      {vaultSubTab === 'accounts' && (
        <div className="grid grid-cols-1 xl:grid-cols-12 gap-6">
          <form
            onSubmit={handleAddAccount}
            className="xl:col-span-5 bg-[#0F172A] border border-slate-800 rounded-2xl p-5 space-y-4"
          >
            <h3 className="text-sm font-bold text-white flex items-center gap-2">
              <UserPlus className="w-4 h-4 text-emerald-400" /> Autoriser un Compte Google
            </h3>
            <p className="text-xs text-slate-400 leading-relaxed">
              La personne se connecte avec « Se connecter avec Google » (e-mail vérifié). Aucun mot de passe n’est
              stocké ici : Google gère le mot de passe, la 2FA et l’anti-brute-force. Les comptes et le Coffre-Fort
              restent réservés au Super Admin.
            </p>
            <input
              type="email"
              required
              value={newEmail}
              onChange={(e) => setNewEmail(e.target.value)}
              placeholder="nouveau-compte@gmail.com"
              className="w-full bg-slate-950 border border-slate-700 rounded-xl px-3.5 py-2.5 text-xs text-white"
            />
            <select
              value={newRole}
              onChange={(e) => setNewRole(e.target.value)}
              className="w-full bg-slate-950 border border-slate-700 rounded-xl px-3.5 py-2.5 text-xs text-white"
            >
              <option value="Opérateur">Opérateur (Création, Studio & Pipeline)</option>
              <option value="Admin">Admin (même accès aux données)</option>
              <option value="Lecteur">Lecteur (lecture seule, aucune action payante)</option>
            </select>
            <button
              type="submit"
              className="w-full py-3 rounded-xl bg-gradient-to-r from-emerald-600 to-cyan-600 text-white text-xs font-bold flex items-center justify-center gap-2"
            >
              <UserPlus className="w-4 h-4" /> Autoriser ce compte
            </button>
          </form>

          <div className="xl:col-span-7 bg-[#0F172A] border border-slate-800 rounded-2xl p-5 space-y-3">
            <h3 className="text-sm font-bold text-white">Comptes Autorisés</h3>
            {legacyAccounts.length > 0 && (
              <div className="p-3 rounded-xl bg-amber-950/40 border border-amber-500/40 text-xs text-amber-200 space-y-2">
                <div>
                  {legacyAccounts.length} ancien(s) compte(s) à migrer : ils ne fonctionnent plus tant que leur ID
                  n’est pas l’e-mail. La migration supprime aussi les anciens hash de mots de passe.
                </div>
                <button
                  onClick={handleMigrateLegacy}
                  className="px-3 py-1.5 rounded-lg bg-amber-600 hover:bg-amber-500 text-white font-semibold"
                >
                  Migrer maintenant
                </button>
              </div>
            )}
            {authorizedAccounts.map((acc) => (
              <div
                key={acc.id || acc.email}
                className="p-4 rounded-xl bg-slate-950 border border-slate-800 flex flex-wrap items-center justify-between gap-3"
              >
                <div>
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="text-sm font-mono font-semibold text-white">{acc.email}</span>
                    <span className="px-2 py-0.5 rounded bg-emerald-500/15 text-emerald-300 text-[10px] font-mono">
                      {acc.protected ? 'Super Admin • Protégé' : acc.role}
                    </span>
                    {acc.status === 'suspended' && (
                      <span className="px-2 py-0.5 rounded bg-rose-500/15 text-rose-300 text-[10px] font-mono">
                        Suspendu
                      </span>
                    )}
                  </div>
                  <div className="text-[11px] text-slate-500 font-mono mt-1">
                    Dernière connexion : {acc.lastLogin ? new Date(acc.lastLogin).toLocaleString() : 'Jamais'}
                  </div>
                </div>
                {!acc.protected && (
                  <div className="flex items-center gap-2">
                    <button
                      onClick={() => handleToggleSuspend(acc)}
                      className="px-2.5 py-1.5 rounded-lg bg-slate-800 text-amber-300 text-xs"
                    >
                      {acc.status === 'suspended' ? 'Réactiver' : 'Suspendre'}
                    </button>
                    <button
                      onClick={() => setDeleteConfirmAccount(acc)}
                      className="p-1.5 rounded-lg bg-rose-950/60 border border-rose-500/30 text-rose-300"
                    >
                      <Trash2 className="w-3.5 h-3.5" />
                    </button>
                  </div>
                )}
              </div>
            ))}
          </div>
        </div>
      )}

      {/* SUB-TAB 2: API KEYS VAULT */}
      {vaultSubTab === 'keys' && (
        <div className="bg-[#0F172A] border border-slate-800 rounded-2xl p-5 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h3 className="text-sm font-bold text-white flex items-center gap-2">
              <KeyRound className="w-4 h-4 text-cyan-400" /> Coffre-Fort Clés API (AES-256-GCM • Zéro LocalStorage)
            </h3>
            {vaultDoc?.encrypted && vaultUnlocked && (
              <button
                onClick={() => {
                  setVaultSecrets(EMPTY_VAULT);
                  setVaultUnlocked(false);
                }}
                className="px-3 py-1 rounded-lg bg-slate-800 text-slate-300 text-xs flex items-center gap-1"
              >
                <Lock className="w-3.5 h-3.5" /> Verrouiller Vault
              </button>
            )}
          </div>

          <div className="p-3 rounded-xl bg-amber-950/30 border border-amber-500/30 text-[11px] text-amber-200 leading-relaxed">
            Une fois déverrouillées, les clés vivent dans la mémoire du navigateur (visibles via F12 / onglet Réseau).
            En production, renseignez le <strong>Backend Proxy URL</strong> et gardez les clés uniquement sur le serveur.
          </div>
          {!vaultUnlocked ? (
            <form onSubmit={handleUnlockVault} className="p-6 rounded-xl bg-slate-950 border border-slate-800 text-center space-y-3">
              <Lock className="w-8 h-8 text-indigo-400 mx-auto" />
              <div className="text-sm font-semibold text-white">Coffre-fort chiffré AES-256-GCM</div>
              <input
                type="password"
                value={unlockPass}
                onChange={(e) => setUnlockPass(e.target.value)}
                placeholder="Master Passphrase"
                className="w-full max-w-xs mx-auto block bg-[#0F172A] border border-slate-700 rounded-xl px-3.5 py-2 text-xs text-white text-center"
              />
              <button
                type="submit"
                className="px-5 py-2 rounded-xl bg-indigo-600 text-white text-xs font-semibold inline-flex items-center gap-1.5"
              >
                <Unlock className="w-3.5 h-3.5" /> Déverrouiller
              </button>
            </form>
          ) : (
            <>
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                {fields.map((f) => (
                  <div key={f.key} className="space-y-1">
                    <label className="text-[11px] text-slate-400 block">{f.label}</label>
                    <div className="relative">
                      <input
                        type={showFields[f.key] || isPlainField(f.key) ? 'text' : 'password'}
                        value={vaultSecrets[f.key] || ''}
                        onChange={(e) => setVaultSecrets({ ...vaultSecrets, [f.key]: f.key === 'elevenLabsVoiceId' && /^sk_/.test(e.target.value.trim()) ? '' : e.target.value })}
                        placeholder={f.placeholder}
                        className="w-full bg-slate-950 border border-slate-700 rounded-lg pl-3 pr-9 py-2 text-xs font-mono text-white"
                      />
                      {!isPlainField(f.key) && (
                        <button
                          type="button"
                          onClick={() => setShowFields((s) => ({ ...s, [f.key]: !s[f.key] }))}
                          className="absolute right-2.5 top-2 text-slate-500 hover:text-slate-300"
                        >
                          {showFields[f.key] ? <EyeOff className="w-3.5 h-3.5" /> : <Eye className="w-3.5 h-3.5" />}
                        </button>
                      )}
                    </div>
                  </div>
                ))}
              </div>

              <div className="pt-3 border-t border-slate-800 flex flex-col sm:flex-row gap-3">
                <input
                  type="password"
                  value={passphrase}
                  onChange={(e) => setPassphrase(e.target.value)}
                  placeholder="Master Passphrase (min 8 car.) pour chiffrer vos clés en AES-256-GCM"
                  className="flex-1 bg-slate-950 border border-slate-700 rounded-xl px-3.5 py-2 text-xs text-white"
                />
                <button
                  onClick={handleSaveVault}
                  className="px-4 py-2 rounded-xl bg-emerald-600 hover:bg-emerald-500 text-white text-xs font-semibold flex items-center justify-center gap-1.5"
                >
                  <Lock className="w-3.5 h-3.5" /> Chiffrer & Sauvegarder
                </button>
              </div>
            </>
          )}
        </div>
      )}

      {/* SUB-TAB 3: QUOTAS, AUTO-LOCK & AUDIT LOG */}
      {vaultSubTab === 'security' && (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
          <div className="lg:col-span-5 space-y-5">
            <div className="bg-[#0F172A] border border-slate-800 rounded-2xl p-5 space-y-2">
              <h3 className="text-sm font-bold text-white flex items-center gap-2">
                <ShieldCheck className="w-4 h-4 text-cyan-400" /> Authentification Google
              </h3>
              <p className="text-xs text-slate-400 leading-relaxed">
                La connexion est gérée par Google (Firebase Auth) : 2FA, anti-brute-force et récupération de compte
                sont ceux de votre compte Google. L’accès aux données est verrouillé par les Firestore Rules (onglet
                Kit Backend).
              </p>
            </div>

            <div className="bg-[#0F172A] border border-slate-800 rounded-2xl p-5 space-y-2">
              <h3 className="text-sm font-bold text-white">Sauvegarde</h3>
              <p className="text-xs text-slate-400 leading-relaxed">
                Exporte histoires, projets, mémoires, personnages et dépenses en JSON (jamais les clés ni les comptes).
              </p>
              <button
                onClick={onExportAll}
                className="px-4 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 text-cyan-300 text-xs font-semibold flex items-center gap-1.5"
              >
                <Download className="w-3.5 h-3.5" /> Exporter les données
              </button>
            </div>

            <div className="bg-[#0F172A] border border-slate-800 rounded-2xl p-5 space-y-4">
              <h3 className="text-sm font-bold text-white">Quotas & Auto-Lock</h3>
              <div className="flex items-end gap-2">
                <div className="flex-1">
                  <label className="text-[11px] text-slate-400 block mb-1">Hard Budget Cap (USD / mois)</label>
                  <input
                    type="number"
                    value={capInput}
                    onChange={(e) => setCapInput(e.target.value)}
                    className="w-full bg-slate-950 border border-slate-700 rounded-lg px-3 py-2 text-xs font-mono text-white"
                  />
                </div>
                <button
                  onClick={handleUpdateBudgetCap}
                  className="px-4 py-2 rounded-lg bg-indigo-600 text-white text-xs font-semibold"
                >
                  Appliquer
                </button>
              </div>
              <div>
                <label className="text-[11px] text-slate-400 block mb-1">Délai d’inactivité Auto-Lock</label>
                <select
                  value={timeoutMinutes}
                  onChange={(e) => setTimeoutMinutes(Number(e.target.value))}
                  className="w-full bg-slate-950 border border-slate-700 rounded-lg px-3 py-2 text-xs text-white"
                >
                  <option value={5}>5 minutes</option>
                  <option value={15}>15 minutes</option>
                  <option value={30}>30 minutes</option>
                  <option value={60}>60 minutes</option>
                </select>
              </div>
            </div>
          </div>

          <div className="lg:col-span-7 bg-[#0F172A] border border-slate-800 rounded-2xl p-5 space-y-3">
            <div className="flex items-center justify-between">
              <h3 className="text-sm font-bold text-white">Journal d’Audit Sécurité</h3>
              <select
                value={auditFilter}
                onChange={(e) => setAuditFilter(e.target.value)}
                className="bg-slate-950 border border-slate-700 rounded-lg px-2 py-1 text-[11px] text-slate-300"
              >
                <option value="ALL">Tous</option>
                <option value="LOGIN_SUCCESS">Connexions</option>
                <option value="LOGOUT">Déconnexions</option>
                <option value="ACCOUNT">Comptes</option>
                <option value="VAULT">Vault</option>
                <option value="APPROVAL">Approbations</option>
              </select>
            </div>
            <div className="space-y-2 max-h-96 overflow-y-auto font-mono text-[11px]">
              {filteredLogs.length === 0 ? (
                <p className="text-slate-500 text-center py-6">Aucun événement enregistré.</p>
              ) : (
                filteredLogs.map((log) => (
                  <div key={log.id} className="p-2.5 rounded-lg border bg-slate-950 border-slate-800">
                    <div className="flex justify-between text-[10px] text-slate-500">
                      <span className="text-cyan-400">[{log.eventType}]</span>
                      <span>{new Date(log.timestamp).toLocaleString()}</span>
                    </div>
                    <div className="text-slate-200 mt-0.5">{log.action}</div>
                    {log.details && <div className="text-slate-400 text-[10px]">{log.details}</div>}
                  </div>
                ))
              )}
            </div>
          </div>
        </div>
      )}

      {/* SUB-TAB 4: PRODUCTION BACKEND SECURITY KIT (CLOSES FRONTEND-ONLY GAPS) */}
      {vaultSubTab === 'blueprint' && (
        <div className="space-y-5">
          <div className="p-4 rounded-2xl bg-emerald-950/30 border border-emerald-500/40 text-xs text-emerald-200 leading-relaxed space-y-1.5">
            <div>
              <strong>Pourquoi ce Kit est indispensable :</strong> tout code exécuté dans le navigateur est lisible via{' '}
              <span className="font-mono">F12</span>. La vraie protection se fait côté serveur :
            </div>
            <ol className="list-decimal pl-5 space-y-0.5">
              <li>
                <span className="font-mono">firestore.rules</span> : seuls votre compte Google et les comptes
                autorisés actifs lisent/écrivent la base. À déployer dans la Console Firebase (Firestore → Règles).
              </li>
              <li>
                Firebase Auth : activez le fournisseur <em>Google</em> et ajoutez votre domaine dans « Domaines
                autorisés ».
              </li>
              <li>
                <span className="font-mono">main.py</span> : proxy qui garde les clés API côté serveur. Collez son URL
                dans <em>Coffre-Fort Clés API → Backend Proxy URL</em> : l’app l’utilisera automatiquement (jeton
                Firebase vérifié). Sans proxy, la clé Gemini reste en mémoire du navigateur (dev uniquement).
              </li>
            </ol>
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
            <div className="bg-[#0F172A] border border-slate-800 rounded-2xl p-4 space-y-2.5">
              <div className="flex items-center justify-between">
                <span className="text-xs font-bold text-white font-mono">1. main.py (FastAPI : Gemini + Voix-off + Publication YouTube/TikTok)</span>
                <button
                  onClick={() => copySnippet(fastApiBlueprint, 'main.py')}
                  className="px-2.5 py-1 rounded-lg bg-indigo-600 text-white text-[11px] flex items-center gap-1"
                >
                  <Copy className="w-3 h-3" /> Copier
                </button>
              </div>
              <pre className="p-3 rounded-xl bg-slate-950 border border-slate-800 text-[10px] font-mono text-cyan-200 overflow-x-auto max-h-72">
                {fastApiBlueprint}
              </pre>
            </div>

            <div className="bg-[#0F172A] border border-slate-800 rounded-2xl p-4 space-y-2.5">
              <div className="flex items-center justify-between">
                <span className="text-xs font-bold text-white font-mono">2. firestore.rules (Verrouillage Serveur)</span>
                <button
                  onClick={() => copySnippet(firestoreRulesBlueprint, 'firestore.rules')}
                  className="px-2.5 py-1 rounded-lg bg-emerald-600 text-white text-[11px] flex items-center gap-1"
                >
                  <Copy className="w-3 h-3" /> Copier
                </button>
              </div>
              <pre className="p-3 rounded-xl bg-slate-950 border border-slate-800 text-[10px] font-mono text-emerald-200 overflow-x-auto max-h-72">
                {firestoreRulesBlueprint}
              </pre>
            </div>
          </div>
        </div>
      )}

      {/* Modals */}
      {deleteConfirmAccount && (
        <div className="fixed inset-0 z-50 bg-black/70 flex items-center justify-center p-4">
          <div className="bg-[#0F172A] border border-rose-500/40 rounded-2xl max-w-md w-full p-5 space-y-4">
            <h4 className="text-sm font-bold text-white">Supprimer ce compte ?</h4>
            <p className="text-xs text-slate-300">
              <span className="font-mono text-rose-300">{deleteConfirmAccount.email}</span> n’aura plus accès.
            </p>
            <div className="flex justify-end gap-2">
              <button onClick={() => setDeleteConfirmAccount(null)} className="px-4 py-2 rounded-xl bg-slate-800 text-xs">
                Annuler
              </button>
              <button onClick={handleDeleteAccount} className="px-4 py-2 rounded-xl bg-rose-600 text-white text-xs font-semibold">
                Supprimer
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}