r"""
SID-Rechte-Scanner
========================================================================

Durchsucht einen Verzeichnisbaum und zeigt für JEDE gefundene Datei/jeden
Ordner an, ob eine bestimmte SID dort einen ACL-Eintrag hat - und wenn ja,
mit welchen Rechten. Praktisch ein Mini-'accesschk -s -w <SID> <Pfad>' in
reinem Python, falls Sysinternals nicht verfügbar ist.

Benötigt: pip install pywin32

Verwendung:
  python sid_rights_scanner.py <SID> <Startpfad> [--max-depth N] [--only-access]

Beispiel (unsere AppContainer-SID aus Schritt 2/7):
  python sid_rights_scanner.py S-1-15-2-453366538-4276795938-2455597752-1293278617-4087531278-963919393-2475950040 C:\AppContainerTest
"""

import argparse
import os
import sys

import win32security
import ntsecuritycon as con


# Bekannte Zugriffsrechte-Bits, die wir lesbar machen wollen.
# (Nicht vollständig - deckt aber die gängigsten Fälle ab.)
RIGHT_LABELS = [
    (con.FILE_ALL_ACCESS,           "Full Control"),
    (con.FILE_GENERIC_READ,         "Read"),
    (con.FILE_GENERIC_WRITE,        "Write"),
    (con.FILE_GENERIC_EXECUTE,      "Execute"),
    (con.DELETE,                    "Delete"),
    (con.FILE_READ_DATA,            "ReadData"),
    (con.FILE_WRITE_DATA,           "WriteData"),
    (con.FILE_APPEND_DATA,          "AppendData"),
]


def describe_mask(mask: int) -> str:
    """Wandelt eine numerische Zugriffsmaske in eine lesbare Liste von Rechten um."""
    if mask & con.FILE_ALL_ACCESS == con.FILE_ALL_ACCESS:
        return "Full Control"

    found = []
    for bit, label in RIGHT_LABELS:
        if bit == con.FILE_ALL_ACCESS:
            continue
        if mask & bit == bit:
            found.append(label)

    if not found:
        return f"(unbekannte Maske: 0x{mask:08X})"
    return ", ".join(found)


def get_sid_display_name(sid) -> str:
    """Versucht, die SID in Domäne\\Name aufzulösen. Klappt nicht für generierte
    AppContainer-Profil-SIDs, dann geben wir einfach die SID-Zeichenkette zurück."""
    try:
        name, domain, _ = win32security.LookupAccountSid(None, sid)
        return f"{domain}\\{name}"
    except Exception:
        return win32security.ConvertSidToStringSid(sid)


def check_path(path: str, target_sid) -> list[str]:
    """Prüft die DACL eines einzelnen Pfads auf Einträge für target_sid.
    Gibt eine Liste lesbarer Beschreibungen zurück (leer, wenn kein Treffer)."""
    results = []
    try:
        sd = win32security.GetFileSecurity(
            path, win32security.DACL_SECURITY_INFORMATION
        )
        dacl = sd.GetSecurityDescriptorDacl()
        if dacl is None:
            return results

        for i in range(dacl.GetAceCount()):
            ace = dacl.GetAce(i)
            # ace = ((ace_type, ace_flags), mask, sid)
            (ace_type, ace_flags), mask, sid = ace

            if sid != target_sid:
                continue

            ace_type_label = "ERLAUBT" if ace_type == win32security.ACCESS_ALLOWED_ACE_TYPE else \
                              "VERWEIGERT" if ace_type == win32security.ACCESS_DENIED_ACE_TYPE else \
                              f"Typ {ace_type}"

            results.append(f"{ace_type_label}: {describe_mask(mask)}")

    except Exception:
        # Zugriff auf Security-Infos selbst verweigert, o.ä. -> einfach überspringen
        pass

    return results


def scan(root: str, sid_string: str, max_depth: int | None, only_hits: bool):
    target_sid = win32security.ConvertStringSidToSid(sid_string)
    display_name = get_sid_display_name(target_sid)

    print(f"Suche Rechte für SID: {sid_string}")
    print(f"Aufgelöster Name:      {display_name}")
    print(f"Startpfad:             {root}\n")

    root_depth = root.rstrip("\\/").count(os.sep)
    hit_count = 0
    scanned_count = 0

    for current_root, dirs, files in os.walk(root, onerror=lambda e: None):
        depth = current_root.count(os.sep) - root_depth
        if max_depth is not None and depth > max_depth:
            dirs[:] = []  # nicht tiefer absteigen
            continue

        # Ordner selbst prüfen
        entries = [current_root] + [os.path.join(current_root, f) for f in files]

        for entry in entries:
            scanned_count += 1
            hits = check_path(entry, target_sid)
            if hits:
                hit_count += 1
                print(f"[TREFFER] {entry}")
                for h in hits:
                    print(f"    -> {h}")
            elif not only_hits:
                pass  # bei Bedarf hier print("kein Eintrag") aktivieren

    print(f"\nFertig. {scanned_count} Objekte geprüft, {hit_count} mit Eintrag für diese SID.")


def main():
    parser = argparse.ArgumentParser(description="Zeigt an, wo eine SID welche Rechte hat.")
    parser.add_argument("sid", help="SID im S-1-... Format")
    parser.add_argument("path", help="Startordner für die rekursive Suche")
    parser.add_argument("--max-depth", type=int, default=None, help="Maximale Rekursionstiefe")
    parser.add_argument("--only-hits", action="store_true", default=True,
                         help="Nur Treffer anzeigen (Standard, da sonst sehr viel Output)")

    args = parser.parse_args()

    if not os.path.isdir(args.path):
        print(f"Fehler: '{args.path}' ist kein gültiger Ordner.", file=sys.stderr)
        sys.exit(1)

    scan(args.path, args.sid, args.max_depth, args.only_hits)


if __name__ == "__main__":
    main()
