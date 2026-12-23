# ZeroTomatisation v5 — Mise en route (Telegram → Claude → Higgsfield/ElevenLabs → FFmpeg → TikTok/Shorts)

## Accès : qui peut entrer ?
- L'app est publique (n'importe qui peut ouvrir l'URL) mais **seul le Gmail autorisé entre** : `islampro169@gmail.com` (OWNER_EMAIL).
- La connexion se fait avec **« Se connecter avec Google »** : Google demande lui-même le mot de passe, la double authentification et la vérification anti-robot. L'app ne demande JAMAIS votre mot de passe Gmail (ce serait dangereux : phishing, stockage de mot de passe).
- Tout autre compte Google est refusé (liste `authorized_accounts` + règles Firestore). Pour inviter quelqu'un : onglet Sécurité > Comptes.
- Option anti-robot supplémentaire : Firebase > App Check (reCAPTCHA Enterprise).

## 1. Firebase
Authentication > Google activé + domaine de l'app autorisé. Firestore créé + règles (`firestore.rules` dans app > Sécurité > Kit Backend).

## 2. Backend (dossier backend/)
Hébergement toujours allumé avec disque persistant : Render, Railway, Fly.io, Cloud Run (+ volume) ou VPS. **Pas Vercel/Netlify.**
Déploiement Docker : `docker build -t zt . && docker run -p 8080:8080 -v zt-data:/data --env-file .env zt`

| Variable | Valeur |
|---|---|
| OWNER_EMAIL | islampro169@gmail.com |
| SECRETS_MASTER | longue phrase aléatoire (chiffre les clés enregistrées dans l'app ; ne la perdez pas) |
| OAUTH_STATE_SECRET | autre longue chaîne aléatoire |
| ALLOWED_ORIGINS | URL exacte de l'app |
| PUBLIC_BASE_URL | URL publique du backend (sans /) |
| FRONTEND_URL | URL de l'app |
| GOOGLE_APPLICATION_CREDENTIALS | compte de service Firebase (ou identifiants par défaut Cloud Run) |
| DATA_DIR | /data (disque persistant) |

Les clés API (Claude, Gemini, ElevenLabs, Higgsfield, Telegram, YouTube, TikTok) se collent ensuite dans l'app : **onglet « Automatisation vidéo auto »**. Elles sont chiffrées côté serveur et ne reviennent jamais au navigateur.
Puis : Sécurité > Coffre-Fort > « Backend Proxy URL » = URL du backend.

## 3. Obtenir les clés
- **Claude** : console.anthropic.com > API keys (sk-ant-…) + crédit dans Billing.
- **Gemini** : aistudio.google.com. Si erreur « free tier not available » : activer la facturation du projet.
- **ElevenLabs** : Profile > API keys. Le Voice ID est facultatif : l'agent choisit parmi les voix de votre compte. (Le plan gratuit bloque certaines voix de la bibliothèque via l'API ; l'agent essaie alors les suivantes.)
- **Higgsfield** : console API (Key ID + Key Secret). L'API demande un **solde prépayé séparé** de l'abonnement du site, sans offre gratuite. Kling ≈ 0,11 $/s ⇒ ~7 $ par vidéo de 63 s ; le mode « images animées » coûte bien moins.
- **Telegram** : @BotFather > /newbot > token. Dans l'app : Activer le webhook, puis Code d'appairage, puis envoyer `/pair CODE` au bot.
- **YouTube** : Google Cloud > APIs > activer *YouTube Data API v3* > Identifiants > ID client OAuth « Application Web » ; URI de redirection : `PUBLIC_BASE_URL/oauth/youtube/callback`. Écran de consentement en **« En production »** (sinon le jeton expire après 7 jours). Puis dans l'app (Studio) : Connecter.
- **TikTok** : developers.tiktok.com > app > produit *Content Posting API* (Direct Post) ; URI de redirection : `PUBLIC_BASE_URL/oauth/tiktok/callback`. Puis Connecter dans le Studio.
- Tant que l'audit de vos apps YouTube/TikTok n'est pas passé, les vidéos publiées restent **privées** (règle des plateformes, pas un bug).
- **FFmpeg** : inclus dans le Dockerfile, aucune clé.

## 4. Sécurité du flux
Aucune vidéo n'est publiée sans votre clic « Publier » pour cette vidéo précise (Telegram ou app). Plafond mensuel et confirmation de coût configurables. Les faits à vérifier sont listés avant approbation.
