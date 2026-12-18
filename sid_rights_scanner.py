"""
SID-Rechte-Scanner – prüft DACLs eines Verzeichnisbaums auf eine SID.

Reusable functions (:func:`describe_mask`, :func:`get_sid_display_name`,
:func:`check_path`, :func:`scan`) are importable. Run as ``__main__`` for
the CLI wrapper.

Requires: ``pip install pywin32``
"""

import argparse
import os
import sys

import win32security
import ntsecuritycon as con

RIGHT_LABELS = [
    (con.FILE_ALL_ACCESS,      "Full Control"),
    (con.FILE_GENERIC_READ,    "Read"),
    (con.FILE_GENERIC_WRITE,   "Write"),
    (con.FILE_GENERIC_EXECUTE, "Execute"),
    (con.DELETE,               "Delete"),
    (con.FILE_READ_DATA,       "ReadData"),
    (con.FILE_WRITE_DATA,      "WriteData"),
    (con.FILE_APPEND_DATA,     "AppendData"),
]


def describe_mask(mask: int) -> str:
    """Convert a numeric access mask to a human-readable rights string.

    Parameters
    ----------
    mask : int
        File access mask (e.g. from an ACE).

    Returns
    -------
    str
        ``"Full Control"``, a comma-separated list of rights, or a hex fallback.
    """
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
    """Resolve a SID object to ``DOMAIN\\Name`` or fall back to the SID string.

    Parameters
    ----------
    sid : PySID
        A pywin32 SID object.

    Returns
    -------
    str
        Display name (e.g. ``BUILTIN\\Administrators``) or the SID string.
    """
    try:
        name, domain, _ = win32security.LookupAccountSid(None, sid)
        return f"{domain}\\{name}"
    except Exception:
        return win32security.ConvertSidToStringSid(sid)


def check_path_detailed(path: str, target_sid) -> list[tuple[str, bool, int]]:
    """Like :func:`check_path`, but also reports each ACE's inheritance state.

    An ACE carries the ``INHERITED_ACE`` flag when it was not set on this
    object itself but propagated down from a parent. That distinction is what
    makes a scan readable: one grant on a folder makes *every* file and
    subfolder below it carry an inherited copy of the same ACE, so listing all
    of them buries the single place where the right was actually granted.

    The raw ACE flags are returned too, because "explicit" alone is not
    enough: a right that was once set recursively on every folder is explicit
    everywhere, yet adds nothing over the parent that already passes it down.
    Telling those apart needs the OBJECT_INHERIT / CONTAINER_INHERIT /
    NO_PROPAGATE_INHERIT bits.

    Returns
    -------
    list[tuple[str, bool, int]]
        ``(description, inherited, ace_flags)`` per matching ACE; ``inherited``
        is ``False`` for an explicit entry set on *path* itself.
    """
    return inspect_path(path, target_sid)[0]


# SECURITY_DESCRIPTOR_CONTROL bit: the DACL does NOT inherit from its parent.
SE_DACL_PROTECTED = 0x1000


def inspect_path(path: str, target_sid) -> tuple[list[tuple[str, bool, int]], bool]:
    """Read *path*'s DACL once; return ``(hits, protected)``.

    *hits* is what :func:`check_path_detailed` returns. *protected* is True
    when the object blocks inheritance from its parent - then an explicit
    entry on it is the only source of that right for its whole subtree, and
    must never be mistaken for a redundant copy of something above it.
    """
    results = []
    protected = False
    try:
        sd = win32security.GetFileSecurity(
            path, win32security.DACL_SECURITY_INFORMATION
        )
        protected = bool(sd.GetSecurityDescriptorControl()[0] & SE_DACL_PROTECTED)
        dacl = sd.GetSecurityDescriptorDacl()
        if dacl is None:
            return results, protected

        for i in range(dacl.GetAceCount()):
            ace = dacl.GetAce(i)
            (ace_type, ace_flags), mask, sid = ace
            if sid != target_sid:
                continue

            ace_type_label = (
                "ERLAUBT" if ace_type == win32security.ACCESS_ALLOWED_ACE_TYPE
                else "VERWEIGERT" if ace_type == win32security.ACCESS_DENIED_ACE_TYPE
                else f"Typ {ace_type}"
            )
            inherited = bool(ace_flags & win32security.INHERITED_ACE)
            results.append((f"{ace_type_label}: {describe_mask(mask)}", inherited, ace_flags))
    except Exception:
        pass
    return results, protected


def check_path(path: str, target_sid) -> list[str]:
    """Check a single file/directory DACL for entries matching *target_sid*.

    Parameters
    ----------
    path : str
        File or directory path.
    target_sid : PySID
        The SID to look for.

    Returns
    -------
    list[str]
        Human-readable ACE descriptions (empty if no match), explicit and
        inherited alike - see :func:`check_path_detailed` to tell them apart.
        Each entry looks like ``"ERLAUBT: Read, Write"``.
    """
    return [text for text, _inherited, _flags in check_path_detailed(path, target_sid)]


def scan(root: str, sid_string: str, max_depth: int | None = None, only_hits: bool = True):
    """Recursively walk *root* and report DACL entries for *sid_string*.

    Parameters
    ----------
    root : str
        Starting directory.
    sid_string : str
        SID in ``S-1-...`` form.
    max_depth : int | None
        Maximum subdirectory depth (``None`` = unlimited).
    only_hits : bool
        If ``True`` (default), only paths that have a matching ACE are printed.
    """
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
            dirs[:] = []
            continue

        entries = [current_root] + [os.path.join(current_root, f) for f in files]

        for entry in entries:
            scanned_count += 1
            hits = check_path(entry, target_sid)
            if hits:
                hit_count += 1
                print(f"[TREFFER] {entry}")
                for h in hits:
                    print(f"    -> {h}")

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