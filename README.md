


## Appcontainer Testrunner

### Profil erstellen, SID anzeigen
python .\appcontainer_test_runner.py create

### Alle Profile auflisten (nutzt enumerate_appcontainer_profiles)
python .\appcontainer_test_runner.py list

### Schritt 3: cmd.exe OHNE Capabilities (interaktives Fenster)
python .\appcontainer_test_runner.py launch

### Schritt 4: cmd.exe MIT internetClient (interaktives Fenster)
python .\appcontainer_test_runner.py launch-net

### Schritt 7: ACL setzen
python .\appcontainer_test_runner.py grant C:\AppContainerTest --rights M

### Prüfen, ob die ACL noch da ist (nutzt deine check_still_active-Methode)
python .\appcontainer_test_runner.py check C:\AppContainerTest

### Wieder entfernen
python .\appcontainer_test_runner.py remove C:\AppContainerTest

### Loopback-Test (jetzt mit den korrigierten -p=SID Aufrufen)
python .\appcontainer_test_runner.py loopback-add
python .\appcontainer_test_runner.py loopback-check
python .\appcontainer_test_runner.py loopback-remove

### Schritt 6: Aufräumen
python .\appcontainer_test_runner.py delete

### Praktischer Schnelldurchlauf, falls du nicht jeden Schritt einzeln tippen willst:
python .\appcontainer_test_runner.py demo