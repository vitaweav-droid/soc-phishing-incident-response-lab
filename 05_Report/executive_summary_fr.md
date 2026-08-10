# Resume executif

Un e-mail de phishing imitant Microsoft 365 a conduit un utilisateur a ouvrir une piece jointe HTML. La telemetrie du poste montre ensuite une chaine d'execution `mshta.exe -> powershell.exe`, une commande PowerShell cachee/encodee, une connexion sortante, la creation et l'execution d'un script, puis l'ajout d'une cle Registry Run compatible avec un mecanisme de persistance.

L'incident est classe **High** dans ce scenario de laboratoire. Un utilisateur et un poste sont confirmes dans le perimetre fourni. Les preuves ne permettent pas de confirmer un mouvement lateral, une exfiltration, un ransomware, une compromission de comptes privilegies ou un impact sur un service critique.

Le poste doit rester confine jusqu'a preservation des preuves, analyse du script, recherche d'autres artefacts, eradication validee et controles de recovery.
