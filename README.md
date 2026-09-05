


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

### Recht Wieder entfernen
python .\appcontainer_test_runner.py remove C:\AppContainerTest

### Loopback-Test (jetzt mit den korrigierten -p=SID Aufrufen)
python .\appcontainer_test_runner.py loopback-add
python .\appcontainer_test_runner.py loopback-check
python .\appcontainer_test_runner.py loopback-remove

### Schritt 6: Aufräumen
python .\appcontainer_test_runner.py delete

### Praktischer Schnelldurchlauf, falls du nicht jeden Schritt einzeln tippen willst:
python .\appcontainer_test_runner.py demo

## Rights scanner
python .\sid_rights_scanner.py S-1-15-2-453366538-4276795938-2455597752-1293278617-4087531278-963919393-2475950040 C:\
python .\registry_rights_scanner.py S-1-15-2-453366538-4276795938-2455597752-1293278617-4087531278-963919393-2475950040 HKCU "Software" --max-depth 4
python .\registry_rights_scanner.py S-1-15-2-453366538-4276795938-2455597752-1293278617-4087531278-963919393-2475950040 HKCU "Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppContainer\Storage" --max-depth 4