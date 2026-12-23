# defender-edr-lab

Laboratoire personnel Microsoft Defender for Endpoint (Plan 2) — triage d'alertes,
chasse avancée en KQL, ingénierie de détection et comparaison EDR / SIEM.

Ce dépôt documente la mise en œuvre et l'exploitation d'un EDR d'entreprise dans un
laboratoire personnel, avec la démarche d'un analyste SOC : investigation méthodique,
verdict motivé, réduction du bruit et détection documentée.

> Ce lab complète le lab SIEM [`soc-home-lab`](https://github.com/Waheed-Nasiri/soc-home-lab)
> (Splunk + Sysmon + SOAR), construit sur la même infrastructure. Les deux permettent de
> comparer, sur une même attaque, ce que voit un SIEM et ce que voit un EDR.

---

## Environnement

| Composant | Détail |
|---|---|
| Hyperviseur | VirtualBox — réseau interne cloisonné + sortie NAT dédiée |
| Domaine | `esdown.local` — contrôleur de domaine Windows Server |
| Poste supervisé | `W10-1` — Windows 10, joint au domaine |
| EDR | Microsoft Defender for Endpoint Plan 2 (intégration par script local) |
| Chasse | Advanced Hunting (KQL) dans le portail Microsoft Defender |
| SIEM existant | Splunk + Sysmon (cf. dépôt `soc-home-lab`) |
| Émulation d'adversaire | Atomic Red Team |

L'intérêt de ce laboratoire est de disposer de **deux piles de détection sur la même
machine** : Sysmon + Splunk d'un côté, Defender for Endpoint de l'autre. Chaque scénario
est donc analysable sous les deux angles.

---

## Contenu

```
defender-edr-lab/
├── README.md
├── labs/
│   ├── LAB-001-triage-macro-launch.md
│   └── LAB-002-lsass-baseline-detection.md
├── screenshots/
│   ├── lab001-01-inventaire-appareil.png
│   ├── lab001-02-vue-ensemble-w10.png
│   ├── lab002-01-cartographie-actiontype.png
│   └── lab002-02-acces-lsass-desiredaccess.png
├── queries/
│   └── (recueil de requêtes KQL commentées)
└── detections/
    └── (règles de détection personnalisées, export JSON)
```

---

## Travaux réalisés

| Référence | Tactique MITRE | Sujet | Verdict |
|---|---|---|---|
| [LAB-001](labs/LAB-001-triage-macro-launch.md) | Execution (T1059.001) | Triage de l'alerte *Attempted macro launch using a scripting interpreter* | Activité bénigne — cause racine identifiée et corrigée |
| [LAB-002](labs/LAB-002-lsass-baseline-detection.md) | Credential Access (T1003.001) | Ligne de base et détection des accès à LSASS | Aucun accès malveillant — règle de détection dérivée |

---

## Démarche

Chaque lab suit la même structure :

1. **Contexte** — ce qui est supervisé, depuis quand
2. **Alerte / objectif** — ce que l'outil a remonté, ou la question posée
3. **Investigation** — les requêtes exécutées et ce qu'elles ont écarté
4. **Chronologie** — les faits établis, horodatés
5. **Verdict** — classification et justification
6. **Cause racine et remédiation**
7. **Enseignements** — ce qui est transposable à un environnement de production

---

## Avertissement

Toutes les manipulations offensives sont réalisées sur des machines virtuelles
personnelles, en réseau cloisonné, à des fins de formation. Les adresses et noms
d'hôtes sont ceux du laboratoire.
