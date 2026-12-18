"""Static utility class for AppContainer profile, process launch, ACL,
and network-isolation management on Windows 8+.

General-purpose module intended to be reused across different projects -
covers profile lifecycle, process launch (with/without capabilities and
optional output capturing), file-system ACL management, and loopback
network-isolation exemptions. No pywin32 dependency - pure ctypes.
"""

import ctypes
import os
import subprocess
import time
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


class SECURITY_ATTRIBUTES(Structure):
    _fields_ = [
        ("nLength", wintypes.DWORD),
        ("lpSecurityDescriptor", c_void_p),
        ("bInheritHandle", wintypes.BOOL),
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

kernel32.CreatePipe.argtypes = [
    POINTER(wintypes.HANDLE), POINTER(wintypes.HANDLE),
    POINTER(SECURITY_ATTRIBUTES), wintypes.DWORD,
]
kernel32.CreatePipe.restype = wintypes.BOOL

kernel32.SetHandleInformation.argtypes = [wintypes.HANDLE, wintypes.DWORD, wintypes.DWORD]
kernel32.SetHandleInformation.restype = wintypes.BOOL

kernel32.ReadFile.argtypes = [wintypes.HANDLE, c_void_p, wintypes.DWORD, POINTER(wintypes.DWORD), c_void_p]
kernel32.ReadFile.restype = wintypes.BOOL

kernel32.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
kernel32.WaitForSingleObject.restype = wintypes.DWORD

kernel32.GetExitCodeProcess.argtypes = [wintypes.HANDLE, POINTER(wintypes.DWORD)]
kernel32.GetExitCodeProcess.restype = wintypes.BOOL

kernel32.PeekNamedPipe.argtypes = [
    wintypes.HANDLE, c_void_p, wintypes.DWORD,
    POINTER(wintypes.DWORD), POINTER(wintypes.DWORD), POINTER(wintypes.DWORD),
]
kernel32.PeekNamedPipe.restype = wintypes.BOOL

kernel32.TerminateProcess.argtypes = [wintypes.HANDLE, wintypes.UINT]
kernel32.TerminateProcess.restype = wintypes.BOOL

kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
kernel32.CloseHandle.restype = wintypes.BOOL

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
CREATE_UNICODE_ENVIRONMENT = 0x00000400
SE_GROUP_ENABLED = 0x00000004

HRESULT_ALREADY_EXISTS = -2147024713

STARTF_USESTDHANDLES = 0x00000100
HANDLE_FLAG_INHERIT = 0x00000001
INFINITE = 0xFFFFFFFF
WAIT_OBJECT_0 = 0x00000000
WAIT_TIMEOUT = 0x00000102

_MAPPINGS_KEY = (
    r"Software\Classes\Local Settings\Software\Microsoft"
    r"\Windows\CurrentVersion\AppContainer\Mappings"
)

# Well-known capability SIDs, for convenience
CAPABILITY_INTERNET_CLIENT = "S-1-15-3-1"
CAPABILITY_INTERNET_CLIENT_SERVER = "S-1-15-3-2"
CAPABILITY_PRIVATE_NETWORK_CLIENT_SERVER = "S-1-15-3-3"
CAPABILITY_PICTURES_LIBRARY = "S-1-15-3-4"
CAPABILITY_VIDEOS_LIBRARY = "S-1-15-3-5"
CAPABILITY_MUSIC_LIBRARY = "S-1-15-3-6"
CAPABILITY_DOCUMENTS_LIBRARY = "S-1-15-3-7"


class AppContainerTimeout(TimeoutError):
    """Raised when a launched process exceeds ``timeout_ms`` and is terminated.

    ``output`` holds whatever was captured before termination (an empty
    string when the process was launched without ``capture_output=True``).
    """

    def __init__(self, timeout_ms: int, output: str = "") -> None:
        super().__init__(f"process exceeded timeout of {timeout_ms} ms")
        self.timeout_ms = timeout_ms
        self.output = output


class AppContainer:
    """Static facade for AppContainer operations on Windows 8+.

    All methods are stateless — no instance required. Designed to be
    imported and reused as-is across different projects.

    Typical usage::

        sid = AppContainer.create_or_get_profile("MyApp", "My App", "desc")
        AppContainer.add_acl(r"C:\\shared", sid, "M")
        pid = AppContainer.launch_in_appcontainer("MyApp", "notepad.exe")

        # With network access and captured output:
        pid, exit_code, output = AppContainer.launch_in_appcontainer_with_capability(
            "MyApp", command_line, [AppContainer_module.CAPABILITY_INTERNET_CLIENT],
            capture_output=True,
        )
    """

    # -- Raw SID helpers ------------------------------------------------

    @staticmethod
    def sid_to_string(sid_ptr: c_void_p) -> str:
        """Convert a raw PSID pointer to the S-1-15-... string form."""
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
            raise ctypes.WinError(ctypes.get_last_error())
        return sid_ptr

    @staticmethod
    def _resolve_profile_sid(profile_name: str) -> str:
        """Resolve a profile name to its SID string using the Win32 API.

        Raises
        ------
        RuntimeError
            If the profile does not exist.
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

    # -- Profile management ---------------------------------------------

    @staticmethod
    def create_or_get_profile(profile_name: str, display_name: str, description: str) -> str:
        """Create a new profile or retrieve the SID string of an existing one.

        Parameters
        ----------
        profile_name : str
            Unique internal name. Used as the primary key — if a profile
            with this name already exists its SID is returned instead of
            creating a duplicate.
        display_name : str
            Friendly name shown in Windows UI.
        description : str
            Optional free-text description.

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
            A list of ``(display_name, sid_string)`` tuples. *display_name*
            is the human-readable moniker (falls back to the SID itself).
            Returns an empty list if no profiles are found.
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

    # -- Process launch ---------------------------------------------------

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
    def _drain_pipe(read_handle, buf) -> bytes:
        """Read every byte currently buffered in the pipe without blocking."""
        out = b""
        n_avail = wintypes.DWORD(0)
        n_read = wintypes.DWORD(0)
        while (kernel32.PeekNamedPipe(read_handle, None, 0, None, byref(n_avail), None)
               and n_avail.value):
            to_read = min(n_avail.value, ctypes.sizeof(buf))
            if not (kernel32.ReadFile(read_handle, buf, to_read, byref(n_read), None)
                    and n_read.value):
                break
            out += buf.raw[:n_read.value]
        return out

    @staticmethod
    def _pump_output(read_handle, process_handle, timeout_ms):
        """Drain *read_handle* until *process_handle* exits or the timeout
        elapses. On timeout the process is terminated.

        A plain blocking ``ReadFile`` loop cannot honour a timeout: a hung
        child that keeps its stdout handle open never lets the read see EOF.
        So we poll ``PeekNamedPipe`` + a zero-wait on the process instead.

        Returns
        -------
        Tuple[bytes, bool]
            ``(captured_bytes, timed_out)``.
        """
        deadline = None if timeout_ms is None else time.monotonic() + timeout_ms / 1000.0
        buf = ctypes.create_string_buffer(65536)
        out = b""

        while True:
            chunk = AppContainer._drain_pipe(read_handle, buf)
            out += chunk

            if kernel32.WaitForSingleObject(process_handle, 0) == WAIT_OBJECT_0:
                out += AppContainer._drain_pipe(read_handle, buf)
                return out, False

            if deadline is not None and time.monotonic() >= deadline:
                kernel32.TerminateProcess(process_handle, 1)
                kernel32.WaitForSingleObject(process_handle, INFINITE)
                out += AppContainer._drain_pipe(read_handle, buf)
                return out, True

            if not chunk:
                time.sleep(0.01)

    @staticmethod
    def _start_process(
        command_line: str, working_dir: str, attr_list: c_void_p,
        capture_output: bool = False, timeout_ms: int = None,
        extra_env: dict = None,
    ):
        """Create a process with the given attribute list.

        Parameters
        ----------
        timeout_ms : int, optional
            Wall-clock limit. When exceeded the child is terminated and
            :class:`AppContainerTimeout` is raised. Honoured both with and
            without ``capture_output``. ``None`` waits indefinitely.
        extra_env : dict, optional
            Environment variables to add/override on top of the current
            process environment for the child. ``None`` inherits the parent
            environment unchanged.

        Returns
        -------
        int
            PID, if capture_output=False.
        Tuple[int, int, str]
            (pid, exit_code, output), if capture_output=True.

        Raises
        ------
        AppContainerTimeout
            If the process exceeds ``timeout_ms``.
        """
        startup_info = STARTUPINFOEXW()
        startup_info.StartupInfo.cb = ctypes.sizeof(STARTUPINFOEXW)
        startup_info.lpAttributeList = attr_list

        read_handle = wintypes.HANDLE()
        write_handle = wintypes.HANDLE()
        creation_flags = EXTENDED_STARTUPINFO_PRESENT

        if capture_output:
            sa = SECURITY_ATTRIBUTES()
            sa.nLength = ctypes.sizeof(SECURITY_ATTRIBUTES)
            sa.bInheritHandle = True
            sa.lpSecurityDescriptor = None

            if not kernel32.CreatePipe(byref(read_handle), byref(write_handle), byref(sa), 0):
                raise ctypes.WinError(ctypes.get_last_error())

            # Read end must NOT be inherited, or ReadFile never sees EOF because
            # an extra open handle to the write end would still exist.
            kernel32.SetHandleInformation(read_handle, HANDLE_FLAG_INHERIT, 0)

            startup_info.StartupInfo.dwFlags |= STARTF_USESTDHANDLES
            startup_info.StartupInfo.hStdOutput = write_handle
            startup_info.StartupInfo.hStdError = write_handle
        else:
            creation_flags |= CREATE_NEW_CONSOLE

        env_ptr = None
        env_buf = None  # keep the buffer alive until after CreateProcessW
        if extra_env:
            merged = {**os.environ, **extra_env}
            block = "".join(f"{k}={v}\0" for k, v in merged.items()) + "\0"
            env_buf = ctypes.create_unicode_buffer(block)
            env_ptr = ctypes.cast(env_buf, c_void_p)
            creation_flags |= CREATE_UNICODE_ENVIRONMENT

        process_info = PROCESS_INFORMATION()
        cmdline_buf = ctypes.create_unicode_buffer(command_line)
        base = ctypes.cast(byref(startup_info), POINTER(STARTUPINFOW))

        success = kernel32.CreateProcessW(
            None, cmdline_buf, None, None,
            capture_output,  # bInheritHandles: needed so the pipe is inherited
            creation_flags,
            env_ptr, working_dir,
            base, byref(process_info),
        )

        if capture_output:
            # Close our own copy of the write end, or ReadFile never sees EOF.
            kernel32.CloseHandle(write_handle)

        if not success:
            if capture_output:
                kernel32.CloseHandle(read_handle)
            kernel32.DeleteProcThreadAttributeList(attr_list)
            raise ctypes.WinError(ctypes.get_last_error())

        output_bytes = b""
        timed_out = False

        if capture_output:
            output_bytes, timed_out = AppContainer._pump_output(
                read_handle, process_info.hProcess, timeout_ms
            )
            kernel32.CloseHandle(read_handle)
        else:
            wait_ms = INFINITE if timeout_ms is None else timeout_ms
            if kernel32.WaitForSingleObject(process_info.hProcess, wait_ms) == WAIT_TIMEOUT:
                kernel32.TerminateProcess(process_info.hProcess, 1)
                kernel32.WaitForSingleObject(process_info.hProcess, INFINITE)
                timed_out = True

        exit_code = wintypes.DWORD(0)
        kernel32.GetExitCodeProcess(process_info.hProcess, byref(exit_code))

        pid = process_info.dwProcessId
        kernel32.CloseHandle(process_info.hProcess)
        kernel32.CloseHandle(process_info.hThread)
        kernel32.DeleteProcThreadAttributeList(attr_list)

        if timed_out:
            raise AppContainerTimeout(
                timeout_ms,
                output_bytes.decode("utf-8", errors="replace") if capture_output else "",
            )

        if capture_output:
            return pid, exit_code.value, output_bytes.decode("utf-8", errors="replace")
        return pid

    @staticmethod
    def launch_in_appcontainer(
        profile_name: str, command_line: str,
        working_dir: str = r"C:\Windows\System32",
        capture_output: bool = False,
        timeout_ms: int = None,
        extra_env: dict = None,
    ):
        """Launch a process inside the AppContainer *without* capabilities.

        The child process runs with maximum isolation — no network, no
        access to most of the file system except its own private storage
        and whatever has been granted via :meth:`add_acl`.

        Parameters
        ----------
        profile_name : str
            Name of the profile to run under (must already exist).
        command_line : str
            Full command line to execute.
        working_dir : str
            Working directory for the new process.
        capture_output : bool
            If True, no visible console window is opened; instead stdout/stderr
            are captured via an anonymous pipe and this call blocks until the
            process exits.
        timeout_ms : int, optional
            Wall-clock limit; on expiry the child is terminated and
            :class:`AppContainerTimeout` is raised. None means wait
            indefinitely.
        extra_env : dict, optional
            Environment variables to add/override for the child on top of the
            current process environment.

        Returns
        -------
        int
            PID of the created process, if capture_output=False.
        Tuple[int, int, str]
            ``(pid, exit_code, output)``, if capture_output=True.

        Raises
        ------
        AppContainerTimeout
            If the process exceeds ``timeout_ms``.
        """
        sid_ptr = c_void_p()
        userenv.DeriveAppContainerSidFromAppContainerName(profile_name, byref(sid_ptr))

        sec_cap = SECURITY_CAPABILITIES()
        sec_cap.AppContainerSid = sid_ptr
        sec_cap.Capabilities = None
        sec_cap.CapabilityCount = 0
        sec_cap.Reserved = 0

        attr_list = AppContainer._build_attribute_list(sec_cap)
        result = AppContainer._start_process(
            command_line, working_dir, attr_list, capture_output, timeout_ms, extra_env
        )

        advapi32.FreeSid(sid_ptr)
        return result

    @staticmethod
    def launch_in_appcontainer_with_capability(
        profile_name: str,
        command_line: str,
        capability_sids: List[str],
        working_dir: str = r"C:\Windows\System32",
        capture_output: bool = False,
        timeout_ms: int = None,
        extra_env: dict = None,
    ):
        """Launch a process inside the AppContainer with well-known capability SIDs.

        Capabilities selectively grant resources such as network access.
        See module-level ``CAPABILITY_*`` constants for common well-known SIDs.

        Parameters
        ----------
        profile_name : str
            Name of the profile to run under (must already exist).
        command_line : str
            Full command line to execute.
        capability_sids : List[str]
            One or more SID strings (e.g. ``[CAPABILITY_INTERNET_CLIENT]``).
        working_dir : str
            Working directory for the new process.
        capture_output : bool
            If True, no visible console window is opened; instead stdout/stderr
            are captured via an anonymous pipe and this call blocks until the
            process exits.
        timeout_ms : int, optional
            Only used when capture_output=True. None means wait indefinitely.

        Returns
        -------
        int
            PID of the created process, if capture_output=False.
        Tuple[int, int, str]
            ``(pid, exit_code, output)``, if capture_output=True.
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
        result = AppContainer._start_process(
            command_line, working_dir, attr_list, capture_output, timeout_ms, extra_env
        )

        advapi32.FreeSid(container_sid)
        for p in cap_sid_ptrs:
            advapi32.FreeSid(p)
        return result

    # -- ACL helpers (icacls) ------------------------------------------

    @staticmethod
    def grant_via_icacls(path: str, sid_string: str, rights: str = "M") -> Tuple[bool, str]:
        """Run icacls to grant *sid_string* access to *path*.

        Low-level wrapper that returns a success flag instead of raising.
        See :meth:`add_acl` for the raising variant.
        """
        cmd = ["icacls", path, "/grant", f"*{sid_string}:(OI)(CI){rights}"]
        result = subprocess.run(cmd, capture_output=True, text=True)
        ok = result.returncode == 0
        output = result.stdout if ok else (result.stderr or result.stdout)
        return ok, output

    @staticmethod
    def add_acl(path: str, sid_string: str, rights: str = "M") -> None:
        """Grant *sid_string* access to *path* via icacls. Raises on failure."""
        ok, output = AppContainer.grant_via_icacls(path, sid_string, rights)
        if not ok:
            raise RuntimeError(f"icacls grant failed: {output}")

    @staticmethod
    def replace_acl(path: str, sid_string: str, rights: str = "M",
                    inherit: str = "(OI)(CI)") -> None:
        """Replace *sid_string*'s explicit granted entries on *path* by *rights*.

        Unlike :meth:`add_acl` (``/grant``, which adds next to whatever is
        already there), this uses ``/grant:r``: the old explicit grant is
        swapped for the new one. Changing Modify to Read therefore really
        lowers the access instead of leaving both entries in place, where the
        higher one would keep winning.

        Inherited entries and deny entries are not touched.

        Parameters
        ----------
        rights : str
            icacls simple right: ``R`` read, ``M`` modify, ``F`` full control.
        inherit : str
            icacls inheritance spec such as ``"(OI)(CI)"``, or ``""`` for an
            entry that applies to the object itself only. Pass the existing
            entry's own spec to change *what* is allowed without changing
            *where* it applies.

        Raises
        ------
        RuntimeError
            If icacls fails.
        """
        result = subprocess.run(
            ["icacls", path, "/grant:r", f"*{sid_string}:{inherit}{rights}"],
            capture_output=True, text=True, timeout=60,
        )
        if result.returncode != 0:
            raise RuntimeError(f"icacls replace failed: {result.stderr or result.stdout}")

    @staticmethod
    def remove_acl(path: str, sid_string: str) -> None:
        """Remove all ACE entries for *sid_string* from *path* via icacls."""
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
        ``GetAce`` — no pywin32 dependency. Only considers
        ``ACCESS_ALLOWED`` entries.

        Returns
        -------
        bool
            True if at least one access-allowed ACE for the SID exists on *path*.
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
                # WICHTIG: als DWORD gelesen ist SidStart ein reiner Python-int,
                # kein ctypes-Objekt - byref() darauf wuerde fehlschlagen.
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
    def add_loopback_exempt(profile_name: str) -> None:
        """Add the AppContainer profile to the loopback exemption list.

        Allows the container to access localhost (127.0.0.1, ::1) even
        when running with network capabilities.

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
        """Remove the AppContainer profile from the loopback exemption list."""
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
        """
        sid = AppContainer._resolve_profile_sid(profile_name)
        result = subprocess.run(
            ["CheckNetIsolation.exe", "LoopbackExempt", "-s"],
            capture_output=True, text=True,
        )
        return sid in result.stdout
