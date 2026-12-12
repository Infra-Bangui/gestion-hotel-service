# SIGCH — Contrôle National Hôtelier (RCA)

**Version 2.0** — Registre national des entrées/sorties hôtelières (Police Nationale / RCA), servi par Next.js avec base centrale partagée.

## Démarrage local

```bash
npm install
cp .env.example .env.local
npm run dev
```

Ouvrir [http://localhost:3000](http://localhost:3000).

### Comptes (base déjà en production — mots de passe v4)

| Rôle  | Identifiant | Mot de passe |
|-------|-------------|--------------|
| Admin | `admin`     | `admin123`   |
| Police| `police`    | `police123`  |
| Hôtel | `ledger`    | `hotel123`   |
| Hôtel | `oubangui`  | `hotel123`   |
| Fiscal| `fiscal`    | `fiscal123`  |

### Comptes seed SIGCH 2.0 (base neuve / démo locale)

| Rôle        | Identifiant | Mot de passe |
|-------------|-------------|--------------|
| Admin       | `admin`     | `admin`      |
| Police      | `police`    | `police`     |
| Hôtel       | `ledger`    | `hotel`      |
| Réception   | `recep`     | `recep`      |
| Fiscal      | `fiscal`    | `fiscal`     |

Un mot de passe fort peut être exigé à la première connexion. En production, le panneau démo est masqué.

## Nouveautés SIGCH 2.0

- Identité **Registre National** (bleu ciel · porcelaine · or, Space Grotesk + Inter, navigation latérale, bandeau guilloché)
- Rôles **RECEPTION** et **AUDIT** (lecture seule) en plus de POLICE / HÔTEL / ADMIN / FISCAL
- **Chambres & tarifs** par établissement ; tarif figé à l’enregistrement du séjour
- **Régie fiscale** : recettes, TVA, taxe de séjour, impôt, exports CSV/PDF
- Classement des établissements, carte par préfecture, réservations, connecteurs PMS
- **PWA** installable + mode hors ligne (`sw.js`, moteur OCR embarqué)
- Lecteur **SecureScan X50** (WebSocket local) et OCR photo (Tesseract)
- Base centrale partagée via `GET`/`PUT /api/db` (volume Docker) + cache navigateur

## Pont SecureScan X50 (poste réception Windows)

```bash
cd deploy/securescan
npm install
node pont-securescan-x50.js
```

## Sécurité

- En-têtes HTTP : CSP, HSTS, `X-Frame-Options: DENY`, `nosniff`, Referrer-Policy, Permissions-Policy
- Mots de passe hachés (PBKDF2) ; verrouillage après échecs de login
- Expiration de session après inactivité
- Comptes démo masqués en production

## Déploiement

Push sur `master` → workflow **Build & Deploy** (image GHCR + serveur Bangui).

Déploiement manuel Vercel (aperçu) :

```bash
npx vercel --prod
```

Voir aussi [`deploy/README.md`](deploy/README.md).
