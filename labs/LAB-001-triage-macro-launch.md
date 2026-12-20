# LAB-001 — Triage de l'alerte « Attempted macro launch using a scripting interpreter »

**Date de l'alerte** : 16 décembre 2026, 02:23:28 (heure locale)
**Machine** : `W10-1` (Windows 10, jointe au domaine `esdown.local`)
**Outil** : Microsoft Defender for Endpoint Plan 2
**Analyste** : Waheed Nasiri

| | |
|---|---|
| **Gravité** | Moyenne |
| **Catégorie** | Execution |
| **État initial** | Nouveau / Détecté |
| **Verdict final** | **Activité bénigne** — faux positif d'origine identifiée |
| **Durée de l'investigation** | ~45 minutes |

---

## 1. Contexte

Le poste `W10-1` a été intégré à Defender for Endpoint le 16 décembre 2026 vers 00:03,
par script local en connectivité standard. L'alerte est survenue **2 h 20 après
l'intégration**, soit lors des toutes premières heures de supervision.

Ce détail compte : l'EDR ne dispose d'aucun historique antérieur à son déploiement, ce
qui limite d'emblée le périmètre de toute conclusion.

![Inventaire des appareils — W10-1 intégré, niveau de risque Moyen](/screenshots/lab001-01-inventaire-appareil.png)

*Inventaire Defender : la machine `w10-1` supervisée, classée au niveau de risque Moyen.*

![Vue d'ensemble de W10-1 — comptes soc-test01 et administrateur](/screenshots/lab001-02-vue-ensemble-w10.png)

*Vue d'ensemble de la machine : deux comptes actifs, `soc-test01` et `administrateur` —
ce dernier intervient dans l'analyse de l'élévation UAC (§7).*

---

## 2. L'alerte

> **Attempted macro launch using a scripting interpreter**
> Gravité moyenne — catégorie *Execution*

Lue sans contexte, cette alerte décrit le vecteur d'intrusion numéro un en entreprise :
un document Office piégé qui, à l'ouverture des macros, lance un interpréteur de script
pour exécuter une charge. C'est le schéma classique du maldoc
(MITRE **T1566** Phishing → **T1059.001** PowerShell).

Première hypothèse de travail, volontairement pessimiste : **compromission par maldoc**.

---

## 3. Investigation

### 3.1 Piège méthodologique rencontré : le fuseau horaire

La chasse avancée stocke les horodatages en **UTC**, alors que le portail les affiche en
heure locale. L'événement lu à 02:23 à l'écran se trouve à **01:23 UTC** dans les données.

Une première requête bornée sur l'heure affichée n'a donc renvoyé aucun résultat, ce qui
pouvait faire conclure à tort à un trou de télémétrie.

**Correction retenue** : basculer le portail en UTC et privilégier les fenêtres relatives
(`ago(7d)`) plutôt que les littéraux `datetime()`.

### 3.2 Recherche de l'origine : mauvaise table

Première tentative, dans la table des créations de processus :

```kql
DeviceProcessEvents
| where Timestamp > ago(7d)
| where ProcessCommandLine has_any ("Invoke-AtomicTest","AtomicRedTeam","Invoke-MalDoc")
```

**Résultat : vide.**

`DeviceProcessEvents` ne contient que des **créations de processus**. Or une commande
tapée dans une session PowerShell déjà ouverte ne crée aucun processus. L'information
existe, mais dans la table des événements comportementaux.

```kql
DeviceEvents
| where Timestamp > ago(7d)
| where ActionType == "PowerShellCommand"
| extend Commande = tostring(parse_json(AdditionalFields).Command)
| project Timestamp, DeviceName, Commande,
          InitiatingProcessFileName, InitiatingProcessCommandLine
| order by Timestamp asc
```

**Résultat : 2 393 événements sur 7 jours, pour une seule machine.**

### 3.3 Recherche du dépôt des scripts

```kql
DeviceFileEvents
| where Timestamp > ago(7d)
| where FileName endswith ".ps1"
| where FileName !startswith "__PSScriptPolicyTest"
| where FolderPath !startswith @"C:\ProgramData\Microsoft\Windows Defender Advanced Threat Protection"
| where FolderPath !contains @"\Temp\SDIAG_"
```

**Résultat : vide.**

Aucun script PowerShell n'a été déposé sur la machine depuis l'intégration. Les fichiers
du module Atomic Red Team existaient **avant** le déploiement de l'EDR : aucun événement
`FileCreated` n'a donc pu être généré.

Un résultat vide est un résultat : il établit l'absence de dépôt de charge sur la période
supervisée.

---

## 4. Chronologie reconstituée

Faits établis à partir de la télémétrie, nuit du 16 décembre :

```
02:19:44   Defender déclenche une investigation automatisée
           (dépôt des scripts de collecte dans ProgramData)

02:19:55   Collecte en cours, sous le compte SYSTEM :
  → 02:23:20   Get-NetAdapter, Get-NetRoute, Get-NetNeighbor,
               Get-NetFirewallRule, Get-Service, Get-Process…

02:23:26   Ouverture d'une session PowerShell interactive

02:23:27   Exécution de Microsoft.PowerShell_profile.ps1

02:23:28   Chargement COMPLET du module Invoke-AtomicRedTeam :
           Invoke-AtomicTest.ps1      Invoke-MalDoc.ps1
           Start-AtomicGUI.ps1        New-Atomic.ps1
           Get-AtomicTechnique.ps1    AtomicClassSchema.ps1
           Get-PrereqExecutor.ps1     Invoke-CheckPrereqs.ps1
           Invoke-KillProcessTree.ps1 Invoke-WebRequestVerifyHash.ps1
           Show-Details.ps1           Write-ExecutionLog.ps1
           … soit une vingtaine de fichiers en une seconde

02:23:28   PSConsoleHostReadLine + prompt → retour à l'invite

02:23:28   ⚠ ALERTE « Attempted macro launch using a scripting interpreter »

02:23:47   Get-Module | Format-Table → vérification manuelle par l'utilisateur
```

---

## 5. Verdict

**Activité bénigne. Aucune exécution de maldoc, aucune compromission.**

Trois éléments établissent la conclusion :

1. **La densité temporelle.** Une vingtaine de fichiers du même module chargés en une
   seconde est la signature d'un **import de module**, jamais celle d'une exécution
   ciblée. Une attaque réelle appelle un ou deux fichiers, espacés, avec des arguments.

2. **La composition de la liste.** `Start-AtomicGUI.ps1` (interface graphique) et
   `New-Atomic.ps1` (créateur de tests) sont chargés au même instant que
   `Invoke-MalDoc.ps1`. Aucun attaquant ne lance l'interface graphique d'un framework
   d'émulation au milieu d'une intrusion.

3. **La suite immédiate.** `PSConsoleHostReadLine` puis `prompt` : la session rend la
   main à l'invite. Aucune charge n'est exécutée derrière.

**Classification retenue** : activité attendue — test de sécurité.

### Récurrence

La même empreinte se répète **quatre fois** le 16 décembre : 02:23:28, 12:20:24,
14:50:01 et 15:28:35. L'occurrence de 14:50:01 a pour parent la commande du test de
détection officiel de Defender — confirmant que **chaque ouverture de session PowerShell
rejoue le même chargement**.

---

## 6. Cause racine

Vérification sur la machine :

```powershell
PS C:\> Get-Content $PROFILE
Import-Module C:\atomicredteam\invoke-atomicredteam\Invoke-AtomicRedTeam.psd1
```

Le profil PowerShell de l'utilisateur importe automatiquement le module Atomic Red Team
à chaque ouverture de session. Le module contient un fichier nommé `Invoke-MalDoc.ps1`.
Defender observe un interpréteur de script qui source un fichier portant ce nom et lève
l'alerte.

**La détection est techniquement correcte. C'est le contexte qui la rend non pertinente.**

### Remédiation

```powershell
Clear-Content $PROFILE
```

Le module est désormais chargé à la demande. L'alerte ne se reproduit plus lors des
ouvertures de session, et les futurs tests d'émulation produiront des résultats non
ambigus.

---

## 7. Anomalie secondaire élucidée : l'arbre de processus rompu

Les sessions PowerShell de 12:20 et 15:28 apparaissaient avec un parent inattendu :

```
svchost.exe -k netsvcs -p   →   powershell.exe   (compte : administrateur)
```

Un interpréteur lancé par un hôte de services système sous un compte à privilèges mérite
une vérification. Hypothèse initiale : tâche planifiée.

Vérification :

```powershell
PS C:\> Get-ScheduledTask | Where-Object { $_.Actions.Execute -match "powershell" }

TaskName                TaskPath                State
--------                --------                -----
UninstallSMB1ClientTask \Microsoft\Windows\SMB\ Ready
UninstallSMB1ServerTask \Microsoft\Windows\SMB\ Ready
```

Deux tâches Microsoft natives, exécutées avec `-NoProfile` — elles n'auraient pas chargé
le module. **Hypothèse écartée.**

Explication retenue : **l'élévation UAC**. Un processus lancé via « Exécuter en tant
qu'administrateur » est créé par le service *Application Information* (AppInfo), hébergé
dans `svchost.exe -k netsvcs`. Le processus élevé perd donc son parent réel.

---

## 8. Enseignements

### 8.1 Un nom de fichier n'est pas une exécution

Voir `Invoke-MalDoc.ps1` dans la télémétrie ne signifie pas qu'un maldoc a été exécuté.
Un analyste pressé aurait ouvert un incident, isolé la machine et escaladé. L'écart entre
« un fichier au nom évocateur a été chargé » et « une charge malveillante a été exécutée »
est exactement ce que le métier consiste à mesurer.

### 8.2 L'élévation UAC casse la filiation des processus

Après une élévation, le parent affiché est le service AppInfo, pas le processus réel.
Un attaquant ayant obtenu une élévation présente la même apparence. **La filiation ne
prouve rien après une élévation** : il faut corréler par l'utilisateur, l'horodatage et
la session.

### 8.3 Un EDR ne voit que depuis son déploiement

Tout artefact antérieur à l'intégration est invisible. C'est la raison pour laquelle une
réponse à incident sérieuse complète l'EDR par une **collecte forensique disque** : l'EDR
donne le comportement en direct, le forensic donne l'antériorité.

### 8.4 Le choix de la table conditionne le résultat

`DeviceProcessEvents` ne contient que des créations de processus. Les commandes exécutées
dans une session ouverte vivent dans `DeviceEvents` (`ActionType == "PowerShellCommand"`).
Chercher dans la bonne base avec la mauvaise table produit un faux négatif silencieux.

### 8.5 Ordre de grandeur du bruit

**2 393 événements PowerShell en sept jours pour une seule machine**, dont environ 95 %
générés par l'investigation automatisée de Defender elle-même. Sur un parc de mille
postes, aucun tri manuel poste par poste n'est envisageable : la chasse doit se faire par
requête sur l'ensemble de la flotte, et la réduction du bruit est un travail permanent,
pas une finition.

---

## 9. Détails techniques relevés

| Observation | Portée |
|---|---|
| `AccountName` est vide pour les événements `PowerShellCommand` | Utiliser `InitiatingProcessAccountName` |
| `AdditionalFields` est un JSON de structure variable | Ouvrir avec `parse_json()` |
| Les littéraux `datetime()` en KQL sont en UTC | Préférer les fenêtres relatives `ago()` |
| `__PSScriptPolicyTest_*.ps1` représente ~85 % des créations de `.ps1` | Fichier témoin écrit par PowerShell — bruit systématique à exclure |

---

## Annexe — Requêtes utilisées

### Cartographie de la visibilité de l'EDR

```kql
DeviceEvents
| where Timestamp > ago(7d)
| summarize Evenements = count() by ActionType
| order by Evenements desc
```

### Commandes PowerShell exécutées

```kql
DeviceEvents
| where Timestamp > ago(7d)
| where ActionType == "PowerShellCommand"
| extend Commande = tostring(parse_json(AdditionalFields).Command)
| project Timestamp, DeviceName, Commande,
          InitiatingProcessFileName, InitiatingProcessCommandLine,
          InitiatingProcessAccountName
| order by Timestamp asc
```

### Dépôt de scripts, hors bruit connu

```kql
DeviceFileEvents
| where Timestamp > ago(7d)
| where FileName endswith ".ps1"
| where FileName !startswith "__PSScriptPolicyTest"
| where FolderPath !startswith @"C:\ProgramData\Microsoft\Windows Defender Advanced Threat Protection"
| where FolderPath !contains @"\Temp\SDIAG_"
| project Timestamp, ActionType, FileName, FolderPath,
          InitiatingProcessFileName, InitiatingProcessAccountName
| order by Timestamp desc
```

### Mesure du bruit avant exclusion

```kql
DeviceProcessEvents
| where Timestamp > ago(7d)
| where FileName =~ "powershell.exe"
| summarize Evenements = count() by InitiatingProcessFileName, InitiatingProcessFolderPath
| order by Evenements desc
```

> **Principe appliqué** : on exclut par **chemin complet**, jamais par nom de fichier.
> Un binaire malveillant renommé `mssense.exe` passerait au travers d'un filtre par nom.

### Interpréteurs de script avec arguments suspects

```kql
DeviceProcessEvents
| where Timestamp > ago(7d)
| where FileName in~ ("powershell.exe","cmd.exe","wscript.exe","cscript.exe",
                      "mshta.exe","rundll32.exe","regsvr32.exe")
| where InitiatingProcessFolderPath !startswith @"C:\Program Files\Windows Defender Advanced Threat Protection"
| where not(InitiatingProcessFileName =~ "compattelrunner.exe"
            and InitiatingProcessCommandLine has "appraiser.dll")
| where ProcessCommandLine has_any ("-enc","EncodedCommand","Bypass","Hidden",
                                    "DownloadString","DownloadFile","FromBase64String",
                                    "Invoke-Expression","IEX")
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine,
          InitiatingProcessFileName
| order by Timestamp desc
```
