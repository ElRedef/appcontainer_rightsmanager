# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[semantic versioning](https://semver.org/).

## [0.1.0] - 2026-12-28

First public release.

### Added

- `appcontainer.py` - standalone `ctypes` wrapper for AppContainer profile
  lifecycle, process launch (with and without capabilities, optional output
  capture), file-system ACLs and loopback exemptions.
- `appcontainer_properties.py` - PyQt5 GUI showing a profile's properties and
  scanning a drive for the places it has permissions, with the ability to
  change or remove them.
- `sid_rights_scanner.py` and `registry_rights_scanner.py` - find ACEs for a
  SID in a directory tree or registry subtree.
- `appcontainer_test_runner.py` - CLI walkthrough of the AppContainer basics.
- Prebuilt `AppContainerProperties.exe` attached to the release.
- MIT license.

[0.1.0]: https://github.com/ElRedef/appcontainer_rightsmanager/releases/tag/v0.1.0
