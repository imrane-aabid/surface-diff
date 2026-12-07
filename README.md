# SurfaceDiff — OSINT passif différentiel

Outil léger en Python (bibliothèque standard uniquement, zéro dépendance externe) pour détecter les **changements** sur la surface d'exposition publique d'un domaine autorisé : nouveaux sous-domaines dans *Certificate Transparency* (`crt.sh`) et modifications DNS (`A`, `MX`, `TXT`, `DMARC`, `CAA` via DNS-over-HTTPS).

## Pourquoi cet outil ?

Les outils OSINT classiques affichent des centaines de lignes brutes. En défense, l'important est de savoir **ce qui a changé depuis hier** (ex. un sous-domaine de test oublié ou un enregistrement DMARC affaibli).

## Démonstration immédiate (hors-ligne, données fictives)

```powershell
python surface_diff.py --demo
```

Exemple de sortie générée :

```markdown
# Rapport SurfaceDiff — `exemple-lab.fr`

- **Référence** : `2026-12-01T09:00:00+00:00`
- **Contrôle** : `2026-12-07T09:00:00+00:00`

## 1. Sous-domaines (Certificate Transparency)
- `[+]` Nouveau sous-domaine : `staging-test.exemple-lab.fr`

## 2. Enregistrements DNS (A, MX, TXT, DMARC, CAA)
- `[+]` **DMARC** ajouté : `"v=DMARC1; p=none; rua=mailto:sec@exemple-lab.fr"`
- `[-]` **DMARC** supprimé : `"v=DMARC1; p=reject; rua=mailto:sec@exemple-lab.fr"`
```

## Utilisation sur un domaine autorisé

1. Capturer la référence :
```powershell
python surface_diff.py --domain exemple.fr --baseline snapshots/ref.json
```

2. Comparer plus tard et générer un rapport :
```powershell
python surface_diff.py --domain exemple.fr --compare snapshots/ref.json --out diff.md
```

## Cadre éthique et limites

- **100 % passif** : interroge uniquement `crt.sh` et `dns.google/resolve` (aucun scan de ports, aucune intrusion).
- N'utiliser que sur des domaines dont vous êtes propriétaire ou autorisé à auditer.
