r"""
Registry-Rechte-Scanner
========================================================================

Durchsucht einen Registry-Zweig rekursiv und zeigt an, wo eine bestimmte
SID einen ACL-Eintrag hat. Registry-ACLs laufen über andere Win32-APIs
als Datei-ACLs (RegOpenKeyEx + GetSecurityInfo statt GetFileSecurity),
deshalb ein eigenes Skript statt einer Erweiterung von sid_rights_scanner.py.

Benötigt: pip install pywin32

Verwendung:
  python registry_rights_scanner.py <SID> <HIVE> <SubKeyPfad> [--max-depth N]

  HIVE ist einer von: HKCU, HKLM, HKCR, HKU

Beispiele:
  # Unsere AppContainer-SID im eigenen Storage-Zweig (sollte Full Control zeigen)
  python registry_rights_scanner.py S-1-15-2-453366538-... HKCU "Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppContainer\Storage"

  # Well-known Capability-SID irgendwo in HKLM\Software suchen
  python registry_rights_scanner.py S-1-15-3-1 HKLM "Software"
"""

import argparse
import sys

import win32api
import win32con
import win32security


HIVE_MAP = {
    "HKCU": win32con.HKEY_CURRENT_USER,
    "HKLM": win32con.HKEY_LOCAL_MACHINE,
    "HKCR": win32con.HKEY_CLASSES_ROOT,
    "HKU":  win32con.HKEY_USERS,
}

RIGHT_LABELS = [
    (win32con.KEY_ALL_ACCESS,  "Full Control"),
    (win32con.KEY_READ,        "Read"),
    (win32con.KEY_WRITE,       "Write"),
    (win32con.KEY_EXECUTE,     "Execute"),
]


def describe_mask(mask: int) -> str:
    if mask & win32con.KEY_ALL_ACCESS == win32con.KEY_ALL_ACCESS:
        return "Full Control"
    found = []
    for bit, label in RIGHT_LABELS:
        if bit == win32con.KEY_ALL_ACCESS:
            continue
        if mask & bit == bit:
            found.append(label)
    if not found:
        return f"(Maske: 0x{mask:08X})"
    return ", ".join(found)


def get_sid_display_name(sid) -> str:
    try:
        name, domain, _ = win32security.LookupAccountSid(None, sid)
        return f"{domain}\\{name}"
    except Exception:
        return win32security.ConvertSidToStringSid(sid)


def check_key_acl(hive, subkey_path: str, target_sid) -> list[str]:
    """Öffnet einen Registry-Schlüssel und prüft dessen DACL auf target_sid."""
    results = []
    handle = None
    try:
        handle = win32api.RegOpenKeyEx(
            hive, subkey_path, 0, win32con.KEY_READ | win32con.READ_CONTROL
        )
        sd = win32security.GetSecurityInfo(
            handle, win32security.SE_REGISTRY_KEY,
            win32security.DACL_SECURITY_INFORMATION,
        )
        dacl = sd.GetSecurityDescriptorDacl()
        if dacl is None:
            return results

        for i in range(dacl.GetAceCount()):
            ace = dacl.GetAce(i)
            (ace_type, _flags), mask, sid = ace
            if sid != target_sid:
                continue
            ace_type_label = (
                "ERLAUBT" if ace_type == win32security.ACCESS_ALLOWED_ACE_TYPE
                else "VERWEIGERT" if ace_type == win32security.ACCESS_DENIED_ACE_TYPE
                else f"Typ {ace_type}"
            )
            results.append(f"{ace_type_label}: {describe_mask(mask)}")

    except Exception:
        pass  # kein Zugriff auf Security-Infos, Schlüssel existiert nicht, o.ä.
    finally:
        if handle is not None:
            try:
                win32api.RegCloseKey(handle)
            except Exception:
                pass

    return results


def walk_registry(hive, root_path: str, target_sid, max_depth, hive_label: str,
                   scanned_counter: list, hit_counter: list, depth: int = 0):
    if max_depth is not None and depth > max_depth:
        return

    full_display_path = f"{hive_label}\\{root_path}" if root_path else hive_label
    scanned_counter[0] += 1

    hits = check_key_acl(hive, root_path, target_sid)
    if hits:
        hit_counter[0] += 1
        print(f"[TREFFER] {full_display_path}")
        for h in hits:
            print(f"    -> {h}")

    # Unterschlüssel enumerieren, um weiter abzusteigen
    try:
        handle = win32api.RegOpenKeyEx(hive, root_path, 0, win32con.KEY_READ)
    except Exception:
        return  # kein Lesezugriff -> können nicht tiefer absteigen

    try:
        index = 0
        subkeys = []
        while True:
            try:
                name = win32api.RegEnumKey(handle, index)
            except Exception:
                break
            subkeys.append(name)
            index += 1
    finally:
        win32api.RegCloseKey(handle)

    for name in subkeys:
        child_path = f"{root_path}\\{name}" if root_path else name
        walk_registry(hive, child_path, target_sid, max_depth, hive_label,
                      scanned_counter, hit_counter, depth + 1)


def main():
    parser = argparse.ArgumentParser(description="Zeigt an, wo eine SID welche Registry-Rechte hat.")
    parser.add_argument("sid", help="SID im S-1-... Format")
    parser.add_argument("hive", choices=list(HIVE_MAP.keys()), help="Registry-Hive")
    parser.add_argument("subkey", help=r'Unterschlüssel-Pfad, z.B. "Software\Microsoft"')
    parser.add_argument("--max-depth", type=int, default=6,
                         help="Maximale Rekursionstiefe (Standard: 6, um Endlos-Scans zu vermeiden)")

    args = parser.parse_args()

    hive = HIVE_MAP[args.hive]
    target_sid = win32security.ConvertStringSidToSid(args.sid)
    display_name = get_sid_display_name(target_sid)

    print(f"Suche Rechte für SID: {args.sid}")
    print(f"Aufgelöster Name:      {display_name}")
    print(f"Startpfad:             {args.hive}\\{args.subkey}")
    print(f"Max. Tiefe:            {args.max_depth}\n")

    scanned = [0]
    hits = [0]

    walk_registry(hive, args.subkey, target_sid, args.max_depth, args.hive, scanned, hits)

    print(f"\nFertig. {scanned[0]} Schlüssel geprüft, {hits[0]} mit Eintrag für diese SID.")


if __name__ == "__main__":
    main()
