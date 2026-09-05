"""Static utility class for AppContainer profile, process launch, and ACL management."""

import ctypes
import subprocess
import winreg
from ctypes import wintypes, byref, POINTER, c_void_p, c_wchar_p, HRESULT, Structure, cast
from typing import List, Tuple


# ---------------------------------------------------------------------------
# Win32 structures
# ---------------------------------------------------------------------------

class ACL(Structure):
    _fields_ = [
        ("AclRevision", ctypes.c_ubyte),
        ("Sbz1", ctypes.c_ubyte),
        ("AclSize", ctypes.c_ushort),
        ("AceCount", ctypes.c_ushort),
        ("Sbz2", ctypes.c_ushort),
    ]


class ACE_HEADER(Structure):
    _fields_ = [
        ("AceType", ctypes.c_ubyte),
        ("AceFlags", ctypes.c_ubyte),
        ("AceSize", ctypes.c_ushort),
    ]


class ACCESS_ALLOWED_ACE(Structure):
    _fields_ = [
        ("Header", ACE_HEADER),
        ("Mask", wintypes.DWORD),
        ("SidStart", wintypes.DWORD),
    ]


class SID_AND_ATTRIBUTES(Structure):
    _fields_ = [("Sid", c_void_p), ("Attributes", wintypes.DWORD)]


class SECURITY_CAPABILITIES(Structure):
    _fields_ = [
        ("AppContainerSid", c_void_p),
        ("Capabilities", POINTER(SID_AND_ATTRIBUTES)),
        ("CapabilityCount", wintypes.DWORD),
        ("Reserved", wintypes.DWORD),
    ]


class STARTUPINFOW(Structure):
    _fields_ = [
        ("cb", wintypes.DWORD),
        ("lpReserved", c_wchar_p),
        ("lpDesktop", c_wchar_p),
        ("lpTitle", c_wchar_p),
        ("dwX", wintypes.DWORD),
        ("dwY", wintypes.DWORD),
        ("dwXSize", wintypes.DWORD),
        ("dwYSize", wintypes.DWORD),
        ("dwXCountChars", wintypes.DWORD),
        ("dwYCountChars", wintypes.DWORD),
        ("dwFillAttribute", wintypes.DWORD),
        ("dwFlags", wintypes.DWORD),
        ("wShowWindow", wintypes.WORD),
        ("cbReserved2", wintypes.WORD),
        ("lpReserved2", POINTER(ctypes.c_byte)),
        ("hStdInput", wintypes.HANDLE),
        ("hStdOutput", wintypes.HANDLE),
        ("hStdError", wintypes.HANDLE),
    ]


class STARTUPINFOEXW(Structure):
    _fields_ = [
        ("StartupInfo", STARTUPINFOW),
        ("lpAttributeList", c_void_p),
    ]


class PROCESS_INFORMATION(Structure):
    _fields_ = [
        ("hProcess", wintypes.HANDLE),
        ("hThread", wintypes.HANDLE),
        ("dwProcessId", wintypes.DWORD),
        ("dwThreadId", wintypes.DWORD),
    ]


# ---------------------------------------------------------------------------
# Win32 DLL bindings
# ---------------------------------------------------------------------------

userenv = ctypes.WinDLL("userenv", use_last_error=True)
advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

userenv.CreateAppContainerProfile.restype = HRESULT
userenv.CreateAppContainerProfile.argtypes = [
    c_wchar_p, c_wchar_p, c_wchar_p,
    c_void_p, wintypes.DWORD, POINTER(c_void_p),
]

userenv.DeriveAppContainerSidFromAppContainerName.restype = HRESULT
userenv.DeriveAppContainerSidFromAppContainerName.argtypes = [
    c_wchar_p, POINTER(c_void_p),
]

userenv.DeleteAppContainerProfile.restype = HRESULT
userenv.DeleteAppContainerProfile.argtypes = [c_wchar_p]

advapi32.ConvertSidToStringSidW.restype = wintypes.BOOL
advapi32.ConvertSidToStringSidW.argtypes = [c_void_p, POINTER(c_wchar_p)]

advapi32.ConvertStringSidToSidW.restype = wintypes.BOOL
advapi32.ConvertStringSidToSidW.argtypes = [c_wchar_p, POINTER(c_void_p)]

advapi32.FreeSid.restype = c_void_p
advapi32.FreeSid.argtypes = [c_void_p]

advapi32.GetNamedSecurityInfoW.restype = wintypes.DWORD
advapi32.GetNamedSecurityInfoW.argtypes = [
    c_wchar_p, wintypes.DWORD, wintypes.DWORD,
    POINTER(c_void_p), POINTER(c_void_p),
    POINTER(c_void_p), POINTER(c_void_p),
    POINTER(c_void_p),
]

advapi32.GetAce.restype = wintypes.BOOL
advapi32.GetAce.argtypes = [c_void_p, wintypes.DWORD, POINTER(c_void_p)]

advapi32.EqualSid.restype = wintypes.BOOL
advapi32.EqualSid.argtypes = [c_void_p, c_void_p]

kernel32.LocalFree.argtypes = [c_void_p]

kernel32.InitializeProcThreadAttributeList.argtypes = [
    c_void_p, wintypes.DWORD, wintypes.DWORD, POINTER(ctypes.c_size_t),
]

kernel32.UpdateProcThreadAttribute.argtypes = [
    c_void_p, wintypes.DWORD, ctypes.c_size_t, c_void_p,
    ctypes.c_size_t, c_void_p, POINTER(ctypes.c_size_t),
]

kernel32.CreateProcessW.argtypes = [
    c_wchar_p, c_wchar_p, c_void_p, c_void_p, wintypes.BOOL,
    wintypes.DWORD, c_void_p, c_wchar_p,
    POINTER(STARTUPINFOW), POINTER(PROCESS_INFORMATION),
]
kernel32.CreateProcessW.restype = wintypes.BOOL

kernel32.DeleteProcThreadAttributeList.argtypes = [c_void_p]

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

SE_FILE_OBJECT = 1
DACL_SECURITY_INFORMATION = 0x00000004
ACCESS_ALLOWED_ACE_TYPE = 0
ACCESS_DENIED_ACE_TYPE = 1

PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES = 0x00020009
EXTENDED_STARTUPINFO_PRESENT = 0x00080000
CREATE_NEW_CONSOLE = 0x00000010
SE_GROUP_ENABLED = 0x00000004

HRESULT_ALREADY_EXISTS = -2147024713

_MAPPINGS_KEY = (
    r"Software\Classes\Local Settings\Software\Microsoft"
    r"\Windows\CurrentVersion\AppContainer\Mappings"
)


class AppContainer:
    """Static facade for AppContainer operations on Windows 8+.

    All methods are stateless — no instance required.

    Typical usage::

        sid = AppContainer.create_or_get_profile("MyApp", "My App", "desc")
        pid = AppContainer.launch_in_appcontainer("MyApp", "notepad.exe")
        AppContainer.add_acl(r"C:\\shared", sid, "M")
    """

    # -- Raw SID helpers ------------------------------------------------

    @staticmethod
    def sid_to_string(sid_ptr: c_void_p) -> str:
        """Convert a raw PSID pointer to the S-1-15-... string form.

        Parameters
        ----------
        sid_ptr : c_void_p
            Pointer to a binary SID structure as returned by
            ``CreateAppContainerProfile`` or ``DeriveAppContainerSidFromAppContainerName``.

        Returns
        -------
        str
            The SID in human-readable form (e.g. ``S-1-15-2-360798454-2369002353-3679813679-2473599296``).
        """
        str_sid = c_wchar_p()
        if not advapi32.ConvertSidToStringSidW(sid_ptr, byref(str_sid)):
            raise ctypes.WinError(ctypes.get_last_error())
        result = str_sid.value
        kernel32.LocalFree(str_sid)
        return result

    @staticmethod
    def _resolve_psid(sid_string: str) -> c_void_p:
        """Convert a SID string to a PSID pointer (caller must FreeSid)."""
        sid_ptr = c_void_p()
        if not advapi32.ConvertStringSidToSidW(sid_string, byref(sid_ptr)):
            raise ctypes.WinError()
        return sid_ptr

    # -- Profile management ---------------------------------------------

    @staticmethod
    def create_or_get_profile(profile_name: str, display_name: str, description: str) -> str:
        """Create a new profile or retrieve the SID string of an existing one.

        Parameters
        ----------
        profile_name : str
            Unique internal name (e.g. ``"MeinLernContainer"``).
            Used as the primary key — if a profile with this name already exists
            its SID is returned instead of creating a duplicate.
        display_name : str
            Friendly name shown in Windows UI (e.g. ``"AppContainer Lernuebung"``).
        description : str
            Optional free-text description (e.g. ``"Testprofil zum Erlernen von AppContainer-Isolation"``).

        Returns
        -------
        str
            The SID of the profile in ``S-1-15-...`` form.
        """
        sid_ptr = c_void_p()
        try:
            userenv.CreateAppContainerProfile(
                profile_name, display_name, description, None, 0, byref(sid_ptr),
            )
        except OSError as e:
            if e.winerror != HRESULT_ALREADY_EXISTS:
                raise
            userenv.DeriveAppContainerSidFromAppContainerName(profile_name, byref(sid_ptr))

        sid_string = AppContainer.sid_to_string(sid_ptr)
        advapi32.FreeSid(sid_ptr)
        return sid_string

    @staticmethod
    def delete_profile(profile_name: str) -> None:
        """Delete an AppContainer profile and its associated private storage.

        Parameters
        ----------
        profile_name : str
            Name of the profile to delete.

        Raises
        ------
        RuntimeError
            If the profile does not exist or deletion otherwise fails.
        """
        try:
            userenv.DeleteAppContainerProfile(profile_name)
        except OSError as e:
            raise RuntimeError(f"Failed to delete profile '{profile_name}': {e}") from e

    @staticmethod
    def enumerate_appcontainer_profiles() -> List[Tuple[str, str]]:
        """Enumerate registered profiles from the registry.

        Reads ``HKCU\\...\\AppContainer\\Mappings`` to find all locally
        registered AppContainer profiles.

        Returns
        -------
        List[Tuple[str, str]]
            A list of ``(display_name, sid_string)`` tuples.
            *display_name* is the human-readable moniker (falls back to the SID itself).
            Returns an empty list if no profiles are found or the registry key
            does not exist.
        """
        profiles = []
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, _MAPPINGS_KEY) as key:
                i = 0
                while True:
                    try:
                        sid_str = winreg.EnumKey(key, i)
                    except OSError:
                        break
                    i += 1
                    display_name = sid_str
                    try:
                        with winreg.OpenKey(key, sid_str) as subkey:
                            try:
                                moniker, _ = winreg.QueryValueEx(subkey, "Moniker")
                                display_name = moniker
                            except FileNotFoundError:
                                pass
                    except OSError:
                        pass
                    profiles.append((display_name, sid_str))
        except OSError:
            pass
        return profiles

    # -- Process launch ------------------------------------------------

    @staticmethod
    def _build_attribute_list(sec_cap: SECURITY_CAPABILITIES) -> c_void_p:
        """Allocate and populate a PROC_THREAD_ATTRIBUTE_LIST."""
        size = ctypes.c_size_t(0)
        kernel32.InitializeProcThreadAttributeList(None, 1, 0, byref(size))
        buf = ctypes.create_string_buffer(size.value)
        attr_list = ctypes.cast(buf, c_void_p)
        if not kernel32.InitializeProcThreadAttributeList(attr_list, 1, 0, byref(size)):
            raise ctypes.WinError(ctypes.get_last_error())
        if not kernel32.UpdateProcThreadAttribute(
            attr_list, 0,
            PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES,
            byref(sec_cap), ctypes.sizeof(sec_cap),
            None, None,
        ):
            raise ctypes.WinError(ctypes.get_last_error())
        return attr_list

    @staticmethod
    def _start_process(command_line: str, working_dir: str, attr_list: c_void_p) -> int:
        """Create a process with the given attribute list.  Returns PID."""
        startup_info = STARTUPINFOEXW()
        startup_info.StartupInfo.cb = ctypes.sizeof(STARTUPINFOEXW)
        startup_info.lpAttributeList = attr_list

        process_info = PROCESS_INFORMATION()
        cmdline_buf = ctypes.create_unicode_buffer(command_line)
        base = ctypes.cast(byref(startup_info), POINTER(STARTUPINFOW))

        if not kernel32.CreateProcessW(
            None, cmdline_buf, None, None, False,
            EXTENDED_STARTUPINFO_PRESENT | CREATE_NEW_CONSOLE,
            None, working_dir,
            base, byref(process_info),
        ):
            raise ctypes.WinError(ctypes.get_last_error())

        pid = process_info.dwProcessId
        kernel32.CloseHandle(process_info.hProcess)
        kernel32.CloseHandle(process_info.hThread)
        kernel32.DeleteProcThreadAttributeList(attr_list)
        return pid

    @staticmethod
    def launch_in_appcontainer(profile_name: str, command_line: str, working_dir: str = r"C:\Windows\System32") -> int:
        """Launch a process inside the AppContainer *without* capabilities.

        The child process runs with maximum isolation — no network, no
        access to most of the file system except its own private storage.

        Parameters
        ----------
        profile_name : str
            Name of the profile to run under (must already exist).
        command_line : str
            Full command line to execute (e.g. ``\"C:\\Windows\\System32\\cmd.exe\"``).
        working_dir : str
            Working directory for the new process.
            Defaults to ``C:\\Windows\\System32``.

        Returns
        -------
        int
            PID of the created process.
        """
        sid_ptr = c_void_p()
        userenv.DeriveAppContainerSidFromAppContainerName(profile_name, byref(sid_ptr))

        sec_cap = SECURITY_CAPABILITIES()
        sec_cap.AppContainerSid = sid_ptr
        sec_cap.Capabilities = None
        sec_cap.CapabilityCount = 0
        sec_cap.Reserved = 0

        attr_list = AppContainer._build_attribute_list(sec_cap)
        pid = AppContainer._start_process(command_line, working_dir, attr_list)

        advapi32.FreeSid(sid_ptr)
        return pid

    @staticmethod
    def launch_in_appcontainer_with_capability(
        profile_name: str,
        command_line: str,
        capability_sids: List[str],
        working_dir: str = r"C:\Windows\System32",
    ) -> int:
        """Launch a process inside the AppContainer with well-known capability SIDs.

        Capabilities selectively grant resources such as network access.
        Common well-known capability SIDs::

            internetClient              S-1-15-3-1
            internetClientServer        S-1-15-3-2
            privateNetworkClientServer  S-1-15-3-3
            picturesLibrary             S-1-15-3-4
            videosLibrary               S-1-15-3-5
            musicLibrary                S-1-15-3-6
            documentsLibrary            S-1-15-3-7

        Parameters
        ----------
        profile_name : str
            Name of the profile to run under (must already exist).
        command_line : str
            Full command line to execute.
        capability_sids : List[str]
            One or more SID strings (e.g. ``[\"S-1-15-3-1\"]`` for ``internetClient``).
        working_dir : str
            Working directory for the new process.
            Defaults to ``C:\\Windows\\System32``.

        Returns
        -------
        int
            PID of the created process.
        """
        container_sid = c_void_p()
        userenv.DeriveAppContainerSidFromAppContainerName(profile_name, byref(container_sid))

        cap_array = (SID_AND_ATTRIBUTES * len(capability_sids))()
        cap_sid_ptrs = []
        for i, sid_str in enumerate(capability_sids):
            ptr = AppContainer._resolve_psid(sid_str)
            cap_sid_ptrs.append(ptr)
            cap_array[i].Sid = ptr
            cap_array[i].Attributes = SE_GROUP_ENABLED

        sec_cap = SECURITY_CAPABILITIES()
        sec_cap.AppContainerSid = container_sid
        sec_cap.Capabilities = cap_array
        sec_cap.CapabilityCount = len(capability_sids)
        sec_cap.Reserved = 0

        attr_list = AppContainer._build_attribute_list(sec_cap)
        pid = AppContainer._start_process(command_line, working_dir, attr_list)

        advapi32.FreeSid(container_sid)
        for p in cap_sid_ptrs:
            advapi32.FreeSid(p)
        return pid

    # -- ACL helpers (icacls) ------------------------------------------

    @staticmethod
    def grant_via_icacls(path: str, sid_string: str, rights: str = "M") -> Tuple[bool, str]:
        """Run icacls to grant *sid_string* access to *path*.

        Low-level wrapper that returns a success flag instead of raising.
        See :meth:`add_acl` for the raising variant.

        Parameters
        ----------
        path : str
            File or directory path.
        sid_string : str
            SID in ``S-1-15-...`` form (prefixed with ``*`` automatically).
        rights : str
            Icacls rights code — ``"R"`` (read), ``"M"`` (modify), ``"F"`` (full control), etc.
            Defaults to ``"M"``.  The flags ``(OI)(CI)`` (object/container inheritance)
            are always added.

        Returns
        -------
        Tuple[bool, str]
            ``(ok, output)`` where *ok* is ``True`` on success and *output* is
            ``stdout`` on success or ``stderr`` on failure.
        """
        cmd = ["icacls", path, "/grant", f"*{sid_string}:(OI)(CI){rights}"]
        result = subprocess.run(cmd, capture_output=True, text=True)
        ok = result.returncode == 0
        output = result.stdout if ok else (result.stderr or result.stdout)
        return ok, output

    @staticmethod
    def add_acl(path: str, sid_string: str, rights: str = "M") -> None:
        """Grant *sid_string* access to *path* via icacls.  Raises on failure.

        See :meth:`grant_via_icacls` for a non-raising variant.

        Parameters
        ----------
        path : str
            File or directory path.
        sid_string : str
            SID in ``S-1-15-...`` form.
        rights : str
            Icacls rights code — ``"R"`` (read), ``"M"`` (modify), ``"F"`` (full control), etc.
            Defaults to ``"M"``.

        Raises
        ------
        RuntimeError
            If the icacls command fails.
        """
        ok, output = AppContainer.grant_via_icacls(path, sid_string, rights)
        if not ok:
            raise RuntimeError(f"icacls grant failed: {output}")

    @staticmethod
    def remove_acl(path: str, sid_string: str) -> None:
        """Remove all ACE entries for *sid_string* from *path* via icacls.

        Parameters
        ----------
        path : str
            File or directory path.
        sid_string : str
            SID in ``S-1-15-...`` form.

        Raises
        ------
        RuntimeError
            If the icacls command fails.
        """
        result = subprocess.run(
            ["icacls", path, "/remove:g", f"*{sid_string}"],
            capture_output=True, text=True,
        )
        if result.returncode != 0:
            raise RuntimeError(f"icacls remove failed: {result.stderr or result.stdout}")

    @staticmethod
    def check_still_active(path: str, sid_string: str) -> bool:
        """Check whether *sid_string* still has a DACL entry on *path*.

        Inspects the raw Windows ACL via ``GetNamedSecurityInfoW`` /
        ``GetAce`` — no pywin32 dependency.  Only considers
        ``ACCESS_ALLOWED`` entries.

        Parameters
        ----------
        path : str
            File or directory path.
        sid_string : str
            SID in ``S-1-15-...`` form.

        Returns
        -------
        bool
            ``True`` if at least one access-allowed ACE for the SID exists on *path*.
        """
        target_sid = AppContainer._resolve_psid(sid_string)
        owner = c_void_p()
        group = c_void_p()
        dacl_ptr = c_void_p()
        sacl_ptr = c_void_p()
        sec_desc = c_void_p()

        rc = advapi32.GetNamedSecurityInfoW(
            path, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION,
            byref(owner), byref(group),
            byref(dacl_ptr), byref(sacl_ptr),
            byref(sec_desc),
        )
        if rc != 0:
            advapi32.FreeSid(target_sid)
            return False

        found = False
        try:
            if not dacl_ptr.value:
                return found

            acl = cast(dacl_ptr.value, POINTER(ACL))[0]
            for i in range(acl.AceCount):
                ace_ptr = c_void_p()
                if not advapi32.GetAce(dacl_ptr.value, i, byref(ace_ptr)):
                    continue
                header = cast(ace_ptr.value, POINTER(ACE_HEADER))[0]
                if header.AceType != ACCESS_ALLOWED_ACE_TYPE:
                    continue
                # SidStart ist nur ein Platzhalter fuer den Beginn der SID-Bytes,
                # die direkt im Speicher hinter dem Feld folgen (Win32-ACE-Layout-Trick).
                # WICHTIG: ace_body.SidStart als DWORD gelesen ist ein reiner Python-int,
                # kein ctypes-Objekt - byref() darauf schlaegt fehl ("not an int").
                # Stattdessen die Adresse ueber den bekannten Feld-Offset berechnen.
                sid_offset = ACCESS_ALLOWED_ACE.SidStart.offset
                ace_sid = c_void_p(ace_ptr.value + sid_offset)
                if advapi32.EqualSid(ace_sid, target_sid):
                    found = True
                    break
        finally:
            kernel32.LocalFree(sec_desc.value)
            advapi32.FreeSid(target_sid)
        return found

    # -- Network / loopback management ----------------------------------

    @staticmethod
    def _resolve_profile_sid(profile_name: str) -> str:
        """Resolve a profile name to its SID string using the Win32 API.

        Raises
        ------
        RuntimeError
            If the profile does not exist. Note: since
            ``DeriveAppContainerSidFromAppContainerName`` has ``restype=HRESULT``,
            ctypes raises ``OSError`` automatically on failure *before* any
            Python-level return-value check could run - so we must catch
            that exception rather than compare a return value.
        """
        sid_ptr = c_void_p()
        try:
            userenv.DeriveAppContainerSidFromAppContainerName(profile_name, byref(sid_ptr))
        except OSError as e:
            raise RuntimeError(
                f"Profile '{profile_name}' not found ({e}). "
                "Create it first with create_or_get_profile()."
            ) from e
        sid_string = AppContainer.sid_to_string(sid_ptr)
        advapi32.FreeSid(sid_ptr)
        return sid_string

    @staticmethod
    def add_loopback_exempt(profile_name: str) -> None:
        """Add the AppContainer profile to the loopback exemption list.

        Allows the container to access ``localhost`` (127.0.0.1, ``::1``)
        even when running with network capabilities.

        Parameters
        ----------
        profile_name : str
            Name of an existing AppContainer profile.

        Raises
        ------
        RuntimeError
            If ``CheckNetIsolation.exe`` returns a non-zero exit code.
        """
        sid = AppContainer._resolve_profile_sid(profile_name)
        result = subprocess.run(
            ["CheckNetIsolation.exe", "LoopbackExempt", "-a", f"-p={sid}"],
            capture_output=True, text=True,
        )
        if result.returncode != 0:
            raise RuntimeError(f"add loopback exempt failed: {result.stderr or result.stdout}")

    @staticmethod
    def remove_loopback_exempt(profile_name: str) -> None:
        """Remove the AppContainer profile from the loopback exemption list.

        Parameters
        ----------
        profile_name : str
            Name of an existing AppContainer profile.

        Raises
        ------
        RuntimeError
            If ``CheckNetIsolation.exe`` returns a non-zero exit code.
        """
        sid = AppContainer._resolve_profile_sid(profile_name)
        result = subprocess.run(
            ["CheckNetIsolation.exe", "LoopbackExempt", "-d", f"-p={sid}"],
            capture_output=True, text=True,
        )
        if result.returncode != 0:
            raise RuntimeError(f"remove loopback exempt failed: {result.stderr or result.stdout}")

    @staticmethod
    def check_loopback_exempt(profile_name: str) -> bool:
        """Check whether the AppContainer profile is loopback-exempt.

        Parses the output of ``CheckNetIsolation.exe LoopbackExempt -s``
        and looks for the profile's SID.

        Parameters
        ----------
        profile_name : str
            Name of an existing AppContainer profile.

        Returns
        -------
        bool
            ``True`` if the profile is currently in the loopback exemption list.
        """
        sid = AppContainer._resolve_profile_sid(profile_name)
        result = subprocess.run(
            ["CheckNetIsolation.exe", "LoopbackExempt", "-s"],
            capture_output=True, text=True,
        )
        return sid in result.stdout