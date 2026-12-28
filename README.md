# AppContainer Rights Manager

[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](pyproject.toml)
[![Platform: Windows](https://img.shields.io/badge/platform-Windows-lightgrey.svg)](#requirements)

Create Windows AppContainer profiles, run processes inside them, and inspect
where a profile has been granted file-system or registry permissions.

An AppContainer is the sandbox Windows uses for UWP apps: a process running in
one has its own SID, no network access unless you hand it a capability, and no
file-system access beyond its private storage and whatever you explicitly
grant. These tools make that visible and editable.

![AppContainer Rights Manager](docs/screenshot.png)

## What's in here

| File | What it does |
| --- | --- |
| `appcontainer.py` | Core library. Profile lifecycle, process launch, ACLs, loopback exemptions. Pure `ctypes`, no pywin32. |
| `appcontainer_properties.py` | PyQt5 GUI: a "Properties" dialog for a profile, with a file-system permission scanner and editor. |
| `appcontainer_test_runner.py` | CLI that walks through the AppContainer basics step by step. |
| `sid_rights_scanner.py` | Finds ACEs for a SID in a directory tree. Importable and runnable. |
| `registry_rights_scanner.py` | Same, for registry keys. |

`appcontainer.py` is deliberately standalone and dependency-free, so it can be
copied into other projects as-is. The rest builds on it.

## Requirements

- Windows 10 or 11 (the AppContainer API exists since Windows 8)
- For the source install: Python 3.10+ and
  [uv](https://docs.astral.sh/uv/) - or plain `pip install pyqt5 pywin32`

## Install

### Option 1: download the exe

Grab `AppContainerProperties.exe` from the
[latest release](https://github.com/ElRedef/appcontainer_rightsmanager/releases/latest)
and run it. No Python installation needed.

The exe is unsigned, so Windows SmartScreen will warn on first launch: choose
"More information" then "Run anyway".

### Option 2: from source

```powershell
git clone https://github.com/ElRedef/appcontainer_rightsmanager.git
cd appcontainer_rightsmanager
uv sync
```

## Build a standalone exe

The GUI can be packaged into a single `AppContainerProperties.exe` that runs
without Python installed:

```powershell
uv sync
uv run pyinstaller AppContainerProperties.spec
```

The result lands in `dist\AppContainerProperties.exe` (about 35 MB). The
`.spec` file is checked in, so the build is reproducible; `build\` and `dist\`
are ignored by git.

## Usage

### GUI

```powershell
uv run python appcontainer_properties.py                       # pick a profile from a list
uv run python appcontainer_properties.py MeinLernContainer     # by profile name
uv run python appcontainer_properties.py S-1-15-2-1234-...     # by SID
```

Two tabs:

- **General** - name, SID, loopback exemption status, storage path, and buttons
  to open the storage folder or delete the profile.
- **File System** - scans a drive for every place the profile has permissions,
  and lets you change or remove them.

### CLI walkthrough

`appcontainer_test_runner.py` runs the whole exercise against a profile called
`MeinLernContainer`:

```powershell
uv run python appcontainer_test_runner.py create        # create the profile, print its SID
uv run python appcontainer_test_runner.py list          # list all local profiles
uv run python appcontainer_test_runner.py launch        # cmd.exe inside, no capabilities
uv run python appcontainer_test_runner.py launch-net    # cmd.exe inside, with internetClient
uv run python appcontainer_test_runner.py grant C:\AppContainerTest --rights M
uv run python appcontainer_test_runner.py check C:\AppContainerTest
uv run python appcontainer_test_runner.py remove C:\AppContainerTest
uv run python appcontainer_test_runner.py loopback-add
uv run python appcontainer_test_runner.py loopback-check
uv run python appcontainer_test_runner.py loopback-remove
uv run python appcontainer_test_runner.py delete        # clean up
```

`demo` runs the non-interactive parts in one go.

### Scanners

```powershell
uv run python sid_rights_scanner.py <SID> C:\ --max-depth 3
uv run python registry_rights_scanner.py <SID> HKCU "Software" --max-depth 4
```

Both print every object that carries an ACE for the given SID, with the rights
in readable form (`ERLAUBT: Read, Write`).

## How the GUI decides what to show

One grant on a folder propagates to everything beneath it, so a naive listing
buries the single place where access was actually granted under thousands of
inherited copies. The File System tab therefore classifies each row:

- **uncovered** - the access really starts here
- **inherited** - only received from a parent folder
- **duplicate of parent** - set explicitly, but identical to what the parent
  already passes down

Only uncovered rows are shown by default; *Show covered entries* reveals the
rest. A folder whose DACL blocks inheritance is never treated as covered, since
its explicit entry is the only source of that right for its subtree.

## Notes

- ACL changes shell out to `icacls`, loopback exemptions to
  `CheckNetIsolation.exe`. Both ship with Windows.
- Changing permissions on system locations needs an elevated shell.
- There is no automated test suite yet. `appcontainer_test_runner.py` is a demo
  CLI, not a test runner, despite the name.

## License

MIT - see [LICENSE](LICENSE).