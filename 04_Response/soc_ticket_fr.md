# Ticket SOC - Escalade N1 vers N2/Incident Response

**Case ID :** SOC-LAB-PHISH-001  
**Type d'incident :** Phishing / compromission endpoint suspectee  
**Severite :** High  
**Statut :** Contained - escalated to N2/Incident Response

## Resume
Un utilisateur a recu un e-mail de phishing usurpant Microsoft 365 et a ouvert la piece jointe `Microsoft365_Update.html`. L'ouverture du fichier a ete suivie de l'execution de `mshta.exe`, puis de `powershell.exe` avec une commande encodee et une fenetre masquee.

## Elements techniques observes
PowerShell a etabli une connexion sortante vers `45.148.10[.]25:443`. Le script `C:\Users\Public\update.ps1` a ensuite ete cree et execute avec `ExecutionPolicy Bypass`. Une valeur a ete ajoutee a `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` afin de relancer le script a l'ouverture de session, ce qui constitue un mecanisme probable de persistance.

## Perimetre
A ce stade, un utilisateur et un endpoint sont confirmes comme concernes. Aucun mouvement lateral ni autre poste compromis n'est confirme par les preuves disponibles.

## Actions immediates recommandees
1. Isoler le poste concerne du reseau tout en preservant les preuves necessaires.
2. Bloquer les IOC connus dans les controles appropries.
3. Verifier l'exposition des identifiants et les reinitialiser si une compromission est suspectee ou confirmee.
4. Rechercher les memes IOC et comportements sur les autres endpoints.

## Motif d'escalade
L'incident depasse un simple phishing : il comprend une execution PowerShell, une communication sortante, la creation d'un script et un mecanisme de persistance. Une investigation N2/IR est requise pour determiner l'etendue, analyser le script, rechercher d'autres artefacts et valider l'eradication.
