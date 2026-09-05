r"""
AppContainer Test Runner
========================================================================

Wiederholt die Schritte unserer Lernübung, aber über die konsolidierte
AppContainer-Klasse (appcontainer.py) statt über die Einzelskripte.

Voraussetzung: appcontainer.py muss im selben Ordner liegen.

Verwendung:
  python appcontainer_test_runner.py <befehl> [optionen]

Befehle (entsprechen den Schritten aus der Übungsreihe):
  create                     Schritt 2: Profil erstellen, SID anzeigen
  list                       Alle lokalen AppContainer-Profile auflisten
  launch                     Schritt 3: cmd.exe OHNE Capabilities starten
  launch-net                 Schritt 4: cmd.exe MIT internetClient starten
  grant   <pfad> [--rights]  Schritt 7: ACL für Profil-SID auf Pfad setzen
  check   <pfad>             Prüft, ob die ACL noch aktiv ist
  remove  <pfad>             ACL wieder entfernen
  loopback-add               Loopback-Ausnahme setzen
  loopback-remove            Loopback-Ausnahme entfernen
  loopback-check             Prüft, ob Loopback-Ausnahme aktiv ist
  delete                     Profil löschen (Aufräumen)
  demo                       Nicht-interaktive Kurzfassung: create + grant + check

Beispiele:
  python appcontainer_test_runner.py create
  python appcontainer_test_runner.py launch
  python appcontainer_test_runner.py grant C:\AppContainerTest --rights M
  python appcontainer_test_runner.py check C:\AppContainerTest
  python appcontainer_test_runner.py delete
"""

import argparse
import os
import sys

from appcontainer import AppContainer

PROFILE_NAME = "MeinLernContainer"
DISPLAY_NAME = "AppContainer Lernuebung"
DESCRIPTION = "Testprofil zum Erlernen von AppContainer-Isolation"

CAPABILITY_INTERNET_CLIENT = "S-1-15-3-1"

DEFAULT_TEST_DIR = r"C:\AppContainerTest"


def cmd_create(args):
    sid = AppContainer.create_or_get_profile(PROFILE_NAME, DISPLAY_NAME, DESCRIPTION)
    print(f"Profil:  {PROFILE_NAME}")
    print(f"SID:     {sid}")


def cmd_list(args):
    profiles = AppContainer.enumerate_appcontainer_profiles()
    if not profiles:
        print("Keine lokalen AppContainer-Profile gefunden.")
        return
    print(f"{'Name':<30} SID")
    print("-" * 90)
    for name, sid in profiles:
        print(f"{name:<30} {sid}")


def cmd_launch(args):
    print(f"Starte cmd.exe im AppContainer '{PROFILE_NAME}' OHNE Capabilities...")
    print("Probier darin z.B.:")
    print("  whoami /groups")
    print(fr"  echo test > {DEFAULT_TEST_DIR}\shared.txt")
    print("  curl https://example.com   (sollte scheitern)\n")

    pid = AppContainer.launch_in_appcontainer(
        PROFILE_NAME, r"C:\Windows\System32\cmd.exe /k title AppContainer-Test-OhneCaps"
    )
    print(f"[+] Gestartet, PID: {pid}")


def cmd_launch_net(args):
    print(f"Starte cmd.exe im AppContainer '{PROFILE_NAME}' MIT internetClient...")
    print("Probier darin z.B.:")
    print("  curl https://example.com   (sollte jetzt klappen)")
    print(fr"  echo test > C:\Users\%USERNAME%\Documents\test.txt   (sollte weiter scheitern)\n")

    pid = AppContainer.launch_in_appcontainer_with_capability(
        PROFILE_NAME,
        r"C:\Windows\System32\cmd.exe /k title AppContainer-Test-MitNetzwerk",
        [CAPABILITY_INTERNET_CLIENT],
    )
    print(f"[+] Gestartet, PID: {pid}")


def cmd_grant(args):
    os.makedirs(args.path, exist_ok=True)
    sid = AppContainer._resolve_profile_sid(PROFILE_NAME)

    AppContainer.add_acl(args.path, sid, args.rights)
    print(f"[+] Rechte '{args.rights}' für '{PROFILE_NAME}' ({sid}) auf '{args.path}' erteilt.")


def cmd_check(args):
    sid = AppContainer._resolve_profile_sid(PROFILE_NAME)
    active = AppContainer.check_still_active(args.path, sid)
    status = "AKTIV" if active else "NICHT vorhanden"
    print(f"ACL für '{PROFILE_NAME}' auf '{args.path}': {status}")


def cmd_remove(args):
    sid = AppContainer._resolve_profile_sid(PROFILE_NAME)
    AppContainer.remove_acl(args.path, sid)
    print(f"[+] ACL für '{PROFILE_NAME}' auf '{args.path}' entfernt.")


def cmd_loopback_add(args):
    AppContainer.add_loopback_exempt(PROFILE_NAME)
    print(f"[+] Loopback-Ausnahme für '{PROFILE_NAME}' gesetzt.")


def cmd_loopback_remove(args):
    AppContainer.remove_loopback_exempt(PROFILE_NAME)
    print(f"[+] Loopback-Ausnahme für '{PROFILE_NAME}' entfernt.")


def cmd_loopback_check(args):
    exempt = AppContainer.check_loopback_exempt(PROFILE_NAME)
    status = "AKTIV" if exempt else "NICHT gesetzt"
    print(f"Loopback-Ausnahme für '{PROFILE_NAME}': {status}")


def cmd_delete(args):
    AppContainer.delete_profile(PROFILE_NAME)
    print(f"[+] Profil '{PROFILE_NAME}' gelöscht.")


def cmd_demo(args):
    """Nicht-interaktive Kurzfassung: alles, was ohne geöffnetes Konsolenfenster
    automatisch durchlaufen kann. 'launch'/'launch-net' bleiben separate Befehle,
    weil sie ein interaktives Fenster öffnen."""
    print("=== 1. Profil erstellen ===")
    sid = AppContainer.create_or_get_profile(PROFILE_NAME, DISPLAY_NAME, DESCRIPTION)
    print(f"SID: {sid}\n")

    print("=== 2. Testordner anlegen + ACL erteilen ===")
    os.makedirs(DEFAULT_TEST_DIR, exist_ok=True)
    AppContainer.add_acl(DEFAULT_TEST_DIR, sid, "M")
    print(f"Rechte 'M' auf {DEFAULT_TEST_DIR} erteilt.\n")

    print("=== 3. Prüfen, ob ACL aktiv ist ===")
    active = AppContainer.check_still_active(DEFAULT_TEST_DIR, sid)
    print(f"Status: {'AKTIV' if active else 'NICHT vorhanden'}\n")

    print("=== 4. Kontrolltest: Ordner OHNE Freigabe ===")
    control_dir = os.path.join(os.environ.get("USERPROFILE", r"C:\Users\Public"), "Documents")
    active_control = AppContainer.check_still_active(control_dir, sid)
    print(f"Status für '{control_dir}': {'AKTIV (unerwartet!)' if active_control else 'NICHT vorhanden (erwartet)'}\n")

    print("=== Fertig. Für die interaktiven Tests (cmd.exe im Container): ===")
    print("  python appcontainer_test_runner.py launch")
    print("  python appcontainer_test_runner.py launch-net")


def main():
    parser = argparse.ArgumentParser(description="Wiederholt die AppContainer-Übungsschritte über appcontainer.py")
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("create", help="Schritt 2: Profil erstellen")
    sub.add_parser("list", help="Alle Profile auflisten")
    sub.add_parser("launch", help="Schritt 3: cmd.exe ohne Capabilities")
    sub.add_parser("launch-net", help="Schritt 4: cmd.exe mit internetClient")

    p_grant = sub.add_parser("grant", help="Schritt 7: ACL setzen")
    p_grant.add_argument("path")
    p_grant.add_argument("--rights", default="M", choices=["R", "M", "F"])

    p_check = sub.add_parser("check", help="Prüfen, ob ACL noch aktiv ist")
    p_check.add_argument("path")

    p_remove = sub.add_parser("remove", help="ACL entfernen")
    p_remove.add_argument("path")

    sub.add_parser("loopback-add", help="Loopback-Ausnahme setzen")
    sub.add_parser("loopback-remove", help="Loopback-Ausnahme entfernen")
    sub.add_parser("loopback-check", help="Loopback-Ausnahme prüfen")

    sub.add_parser("delete", help="Profil löschen")
    sub.add_parser("demo", help="Nicht-interaktive Kurzfassung mehrerer Schritte")

    args = parser.parse_args()

    dispatch = {
        "create": cmd_create,
        "list": cmd_list,
        "launch": cmd_launch,
        "launch-net": cmd_launch_net,
        "grant": cmd_grant,
        "check": cmd_check,
        "remove": cmd_remove,
        "loopback-add": cmd_loopback_add,
        "loopback-remove": cmd_loopback_remove,
        "loopback-check": cmd_loopback_check,
        "delete": cmd_delete,
        "demo": cmd_demo,
    }

    try:
        dispatch[args.command](args)
    except Exception as e:
        print(f"[!] Fehler: {e}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
