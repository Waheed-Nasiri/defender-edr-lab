# LAB-002 — Accès à LSASS : ligne de base et détection (T1003.001)

**Machine** : `W10-1` (Windows 10, jointe au domaine `esdown.local`)
**Outil** : Microsoft Defender for Endpoint Plan 2
**Tactique MITRE** : Credential Access — **T1003.001** (LSASS Memory)
**Analyste** : Waheed Nasiri

| | |
|---|---|
| **Objectif** | Établir la ligne de base des accès légitimes à LSASS et en dériver une règle de détection |
| **Méthode** | Analyse de la télémétrie EDR native, sans génération d'attaque |
| **Référence croisée** | Règle Sigma `T1003.001_lsass_memory_read.yml` (lab Splunk + Sysmon, nov. 2026) |

---

## 1. Objectif du lab

Le vol d'identifiants par lecture de la mémoire de `lsass.exe` est l'une des techniques
les plus courantes en post-exploitation (Mimikatz, comsvcs.dll MiniDump, ProcDump,
NetExec/lsassy).

Ce lab ne vise pas à exécuter l'attaque, mais à répondre à la question de l'analyste :
**comment distinguer un accès légitime à LSASS d'un accès malveillant ?**

La démarche :
1. capturer tous les accès réels à LSASS sur la période supervisée ;
2. les qualifier (ligne de base) ;
3. identifier le discriminant comportemental ;
4. écrire la règle de détection correspondante ;
5. comparer avec la détection obtenue côté SIEM (Splunk + Sysmon) en novembre.

---

## 2. Visibilité de l'EDR

Cartographie préalable des types d'événements disponibles sur la machine :

```kql
DeviceEvents
| where Timestamp > ago(7d)
| summarize Evenements = count() by ActionType
| order by Evenements desc
```

![Cartographie des ActionType disponibles sur W10-1](/screenshots/lab002-01-cartographie-actiontype.png)

*Les types d'événements remontés par l'EDR sur la machine — la visibilité réellement
disponible pour la chasse.*

Types d'action pertinents pour Credential Access, tous présents :

| ActionType | Volume (7 j) | Intérêt |
|---|---|---|
| `ReadProcessMemoryApiCall` | 154 | Lecture de mémoire d'un processus |
| `NtAllocateVirtualMemoryApiCall` | 113 | Allocation mémoire (préalable fréquent d'injection) |
| `CreateRemoteThreadApiCall` | 33 | Injection de code |
| `OpenProcessApiCall` | 6 | **Ouverture d'un handle sur un processus** |
| `ProcessPrimaryTokenModified` | 10 | Manipulation de jeton |

> **Avantage sur Sysmon** : Defender distingue `OpenProcessApiCall` (ouverture du handle)
> et `ReadProcessMemoryApiCall` (lecture effective). Sysmon ne fournissait que l'ouverture
> de handle (Event 10). La chaîne d'un dump — ouvrir puis lire — est donc plus finement
> tracée côté EDR.

---

## 3. Capture des accès à LSASS

```kql
DeviceEvents
| where Timestamp > ago(7d)
| where ActionType == "OpenProcessApiCall"
| where FileName =~ "lsass.exe"
| extend DesiredAccess = toint(parse_json(AdditionalFields).DesiredAccess)
| project Timestamp, DesiredAccess, InitiatingProcessFileName, InitiatingProcessAccountName
| order by Timestamp desc
```

![Accès à lsass.exe avec le champ DesiredAccess](/screenshots/lab002-02-acces-lsass-desiredaccess.png)

*Les 6 accès à `lsass.exe` sur la période, avec le `DesiredAccess` extrait d'`AdditionalFields`
et le processus source.*

**Résultat : 6 accès sur 7 jours, deux sources seulement.**

| Processus source | DesiredAccess | Hex | Compte |
|---|---|---|---|
| `MsMpEng.exe` | 4112 | `0x1010` | système |
| `WmiPrvSE.exe` | 5136 | `0x1410` | service réseau |

---

## 4. Ligne de base — qualification

Les deux sources sont légitimes et attendues :

- **`MsMpEng.exe`** est le moteur de Microsoft Defender Antivirus. Il inspecte la mémoire
  des processus, LSASS compris, dans le cadre de l'analyse en temps réel.
- **`WmiPrvSE.exe`** est l'hôte des fournisseurs WMI. Il interroge les processus système
  pour répondre aux requêtes de supervision.

Décodage des droits demandés :

| Valeur | Droits |
|---|---|
| `0x1010` | `PROCESS_QUERY_LIMITED_INFORMATION` + `PROCESS_VM_READ` |
| `0x1410` | les précédents + `PROCESS_QUERY_INFORMATION` |

**Constat central** : les deux accès légitimes contiennent déjà le bit
`PROCESS_VM_READ` (`0x10`).

C'est précisément le bit identifié comme discriminant dans le lab Splunk de novembre. La
conclusion est la même sur les deux plateformes : **le droit de lecture mémoire, à lui
seul, ne suffit pas à qualifier un accès de malveillant** — des processus parfaitement
normaux le demandent.

---

## 5. Le discriminant

Le vrai discriminant n'est pas le droit demandé isolément, mais **le droit combiné au
processus source**.

| | Accès légitime | Accès suspect |
|---|---|---|
| Processus source | `MsMpEng.exe`, `WmiPrvSE.exe`, autres processus système | `rundll32`, `powershell`, `procdump`, binaire inconnu |
| DesiredAccess | `0x1010`, `0x1410` | `0x1410`, `0x1438`, `0x1FFFFF` (tous droits) |

Un dump réel se reconnaît à un processus **inattendu** demandant un accès en lecture, ou à
une demande de **tous les droits** (`0x1FFFFF` / `PROCESS_ALL_ACCESS`).

---

## 6. Règle de détection (KQL)

```kql
DeviceEvents
| where ActionType == "OpenProcessApiCall"
| where FileName =~ "lsass.exe"
| extend DesiredAccess = toint(parse_json(AdditionalFields).DesiredAccess)
// exclusion de la ligne de base légitime
| where InitiatingProcessFileName !in~ ("MsMpEng.exe","WmiPrvSE.exe","svchost.exe","wininit.exe","csrss.exe")
// accès avec lecture mémoire, ou tous droits demandés
| where binary_and(DesiredAccess, 0x10) != 0 or DesiredAccess == 0x1FFFFF
| project Timestamp, FileName, DesiredAccess, InitiatingProcessFileName,
          InitiatingProcessFolderPath, InitiatingProcessAccountName
```

**Comportement attendu** : silencieuse tant que seuls des processus système accèdent à
LSASS ; déclenchée dès qu'un processus hors ligne de base demande un accès en lecture.

### Limite connue et durcissement

L'exclusion ci-dessus se fait **par nom de processus**, donc contournable : un attaquant
qui renomme son binaire `MsMpEng.exe` passerait au travers. Le durcissement — déjà appliqué
à la règle Sigma de novembre — consiste à exclure par **chemin complet** :

```kql
| where InitiatingProcessFolderPath !startswith @"C:\ProgramData\Microsoft\Windows Defender"
| where InitiatingProcessFolderPath !startswith @"C:\Windows\System32"
```

---

## 7. Comparaison EDR / SIEM sur la même technique

| Critère | Splunk + Sysmon (nov. 2026) | Defender for Endpoint (déc. 2026) |
|---|---|---|
| Événement source | Event 10 — ProcessAccess | `OpenProcessApiCall` + `ReadProcessMemoryApiCall` |
| Champ clé | `GrantedAccess` | `DesiredAccess` (dans `AdditionalFields`) |
| Granularité | ouverture de handle seule | ouverture **et** lecture mémoire distinguées |
| Logique de détection | règle Sigma écrite et durcie à la main | détection native + règle personnalisée KQL |
| Posture | observation a posteriori | détection, et blocage possible en temps réel |
| Discriminant retenu | bit `PROCESS_VM_READ` + processus source | identique |

**Enseignement** : les deux plateformes aboutissent au même raisonnement de détection,
mais l'EDR l'applique nativement et offre une granularité supérieure (séparation
ouverture / lecture). Le SIEM exige davantage d'ingénierie de détection pour un résultat
équivalent.

---

## 8. Enseignements

### 8.1 Connaître le normal avant de chercher l'anormal

Impossible de détecter un accès malveillant à LSASS sans connaître d'abord les accès
légitimes. La ligne de base (`MsMpEng`, `WmiPrvSE`) est le préalable de toute règle : c'est
ce qu'on exclut pour faire ressortir le reste.

### 8.2 Un droit d'accès ne se lit pas seul

`PROCESS_VM_READ` est présent dans des accès parfaitement légitimes. Un signal n'a de
valeur qu'en contexte : ici, le droit **croisé au processus source**.

### 8.3 Une règle de détection est silencieuse par nature

Une bonne règle ne produit rien tant que l'environnement est sain. Un résultat vide n'est
pas un échec : c'est l'état nominal. Elle ne parle que lorsqu'un comportement sort de la
ligne de base.

### 8.4 Exclure par chemin, jamais par nom

Toute exclusion par nom de fichier est contournable par simple renommage. L'exclusion par
chemin complet résiste à cette évasion triviale.

---

## Annexe — Requêtes

### Capture des accès LSASS (brut)

```kql
DeviceEvents
| where Timestamp > ago(7d)
| where ActionType == "OpenProcessApiCall"
| where FileName =~ "lsass.exe"
| extend DesiredAccess = toint(parse_json(AdditionalFields).DesiredAccess)
| project Timestamp, DesiredAccess, InitiatingProcessFileName, InitiatingProcessAccountName
| order by Timestamp desc
```

### Règle de détection durcie

```kql
DeviceEvents
| where ActionType == "OpenProcessApiCall"
| where FileName =~ "lsass.exe"
| extend DesiredAccess = toint(parse_json(AdditionalFields).DesiredAccess)
| where InitiatingProcessFolderPath !startswith @"C:\ProgramData\Microsoft\Windows Defender"
| where InitiatingProcessFolderPath !startswith @"C:\Windows\System32"
| where binary_and(DesiredAccess, 0x10) != 0 or DesiredAccess == 0x1FFFFF
| project Timestamp, FileName, DesiredAccess, InitiatingProcessFileName,
          InitiatingProcessFolderPath, InitiatingProcessAccountName
```
