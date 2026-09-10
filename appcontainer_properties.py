import os
import re
import sys
import string

from PyQt5.QtWidgets import (
    QApplication, QDialog, QVBoxLayout, QHBoxLayout, QFormLayout,
    QTabWidget, QWidget, QListWidget, QListWidgetItem,
    QPushButton, QFileDialog, QLabel, QProgressBar,
    QStyle, QStyleFactory, QMessageBox, QAbstractItemView,
    QComboBox, QTableWidget, QTableWidgetItem, QHeaderView,
)
from PyQt5.QtCore import Qt, QThread, pyqtSignal

from appcontainer import AppContainer
from sid_rights_scanner import check_path
import win32security


_SID_RE = re.compile(r"^S-\d+-\d+-\d+")


class ScanWorker(QThread):
    found = pyqtSignal(str, str)
    finished = pyqtSignal(int, int)

    def __init__(self, root, target_pysid, parent=None):
        super().__init__(parent)
        self._root = root
        self._target_pysid = target_pysid

    def run(self):
        scanned = 0
        hit_count = 0
        for current_root, dirs, files in os.walk(self._root, onerror=lambda e: None):
            if self.isInterruptionRequested():
                break
            entries = [current_root] + [os.path.join(current_root, f) for f in files]
            for entry in entries:
                if self.isInterruptionRequested():
                    break
                scanned += 1
                hits = check_path(entry, self._target_pysid)
                if hits:
                    hit_count += 1
                    rights = "; ".join(h.replace("ERLAUBT: ", "").replace("VERWEIGERT", "Deny") for h in hits)
                    self.found.emit(entry, rights)
        self.finished.emit(scanned, hit_count)


class ProfileSelectionDialog(QDialog):
    def __init__(self, profiles, parent=None):
        super().__init__(parent)
        self.setWindowTitle("Select AppContainer Profile")
        self.setWindowIcon(
            self.style().standardIcon(QStyle.SP_ComputerIcon)
        )
        self.resize(520, 350)

        self.selected_sid = None
        self.selected_name = None

        layout = QVBoxLayout(self)
        layout.setSpacing(8)

        hint = QLabel("Choose an AppContainer profile to inspect:")
        layout.addWidget(hint)

        self.list_widget = QListWidget()
        self.list_widget.setAlternatingRowColors(True)
        for name, sid in profiles:
            item = QListWidgetItem(f"{name}")
            item.setToolTip(sid)
            item.setData(Qt.UserRole, (sid, name))
            self.list_widget.addItem(item)
        if profiles:
            self.list_widget.setCurrentRow(0)
        layout.addWidget(self.list_widget, stretch=1)

        btn_layout = QHBoxLayout()
        btn_ok = QPushButton("OK")
        btn_ok.setEnabled(bool(profiles))
        btn_cancel = QPushButton("Cancel")

        btn_ok.clicked.connect(self._on_accept)
        btn_cancel.clicked.connect(self.reject)
        self.list_widget.itemDoubleClicked.connect(self._on_accept)

        btn_layout.addStretch()
        btn_layout.addWidget(btn_ok)
        btn_layout.addWidget(btn_cancel)
        layout.addLayout(btn_layout)

    def _on_accept(self):
        item = self.list_widget.currentItem()
        if item is None:
            return
        self.selected_sid, self.selected_name = item.data(Qt.UserRole)
        self.accept()


class AppContainerPropertiesDialog(QDialog):
    def __init__(self, sid_string, profile_name):
        super().__init__()
        self._sid = sid_string
        self._profile_name = profile_name
        self._target_pysid = win32security.ConvertStringSidToSid(sid_string)

        self._scan_cache = {}
        self._fs_tab_initialized = False
        self._worker = None

        self.setWindowTitle(f"Properties of {profile_name}")
        self.setWindowIcon(
            self.style().standardIcon(QStyle.SP_FileDialogDetailedView)
        )
        self.resize(700, 540)
        self.setMinimumSize(520, 420)

        if "windowsvista" in QStyleFactory.keys():
            self.setStyle(QStyleFactory.create("windowsvista"))

        self._setup_ui()

    # ------------------------------------------------------------------
    # UI construction
    # ------------------------------------------------------------------

    def _setup_ui(self):
        main_layout = QVBoxLayout(self)
        main_layout.setContentsMargins(10, 10, 10, 10)
        main_layout.setSpacing(8)

        self.tabs = QTabWidget(self)
        self._build_general_tab()
        self._build_file_system_tab()
        main_layout.addWidget(self.tabs)

        self.tabs.currentChanged.connect(self._on_tab_changed)

    def _build_general_tab(self):
        tab = QWidget()
        layout = QVBoxLayout(tab)
        layout.setContentsMargins(12, 12, 12, 12)
        layout.setSpacing(8)

        form = QFormLayout()
        form.setSpacing(6)

        form.addRow("Profile name:", QLabel(f"<b>{self._profile_name}</b>"))
        form.addRow("SID:", QLabel(f"<b>{self._sid}</b>"))

        try:
            loopback = AppContainer.check_loopback_exempt(self._profile_name)
            form.addRow("Loopback exempt:", QLabel("Yes" if loopback else "No"))
        except Exception:
            form.addRow("Loopback exempt:", QLabel("(error)"))

        try:
            profiles = AppContainer.enumerate_appcontainer_profiles()
            matched = [p for p in profiles if p[1] == self._sid]
            raw_name = matched[0][0] if matched else self._profile_name
            form.addRow("Registry moniker:", QLabel(raw_name))
        except Exception:
            pass

        form.addRow("SID syntax:", QLabel("S-1-15-* (AppContainer)"))

        storage_path = (
            f"{os.environ.get('LOCALAPPDATA', '%LOCALAPPDATA%')}"
            f"\\Packages\\{self._profile_name}"
        )
        form.addRow("Storage path:", QLabel(storage_path))

        layout.addLayout(form)
        layout.addStretch()

        self.tabs.addTab(tab, "General")

    def _build_file_system_tab(self):
        self._fs_tab = QWidget()
        layout = QVBoxLayout(self._fs_tab)
        layout.setContentsMargins(10, 10, 10, 10)
        layout.setSpacing(6)

        scan_header = QLabel(
            f"<b>Scan Results</b> — where <code>{self._profile_name}</code> "
            "has file-system permissions"
        )
        layout.addWidget(scan_header)

        self._result_table = QTableWidget(0, 2)
        self._result_table.setHorizontalHeaderLabels(["Path", "Rights"])
        self._result_table.horizontalHeader().setSectionResizeMode(0, QHeaderView.Stretch)
        self._result_table.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeToContents)
        self._result_table.setAlternatingRowColors(True)
        self._result_table.setSelectionBehavior(QAbstractItemView.SelectRows)
        self._result_table.verticalHeader().setVisible(False)
        self._result_table.setEditTriggers(QAbstractItemView.NoEditTriggers)
        layout.addWidget(self._result_table, stretch=1)

        self._scan_status = QLabel("")
        layout.addWidget(self._scan_status)

        bottom_row = QHBoxLayout()
        bottom_row.setSpacing(6)

        remove_btn = QPushButton("Remove")
        remove_btn.clicked.connect(self._on_remove_rows)
        remove_btn.setIcon(self.style().standardIcon(QStyle.SP_TrashIcon))
        bottom_row.addWidget(remove_btn)

        add_file_btn = QPushButton("Add File\u2026")
        add_file_btn.clicked.connect(self._on_add_files)
        add_file_btn.setIcon(self.style().standardIcon(QStyle.SP_FileIcon))
        bottom_row.addWidget(add_file_btn)

        add_folder_btn = QPushButton("Add Folder\u2026")
        add_folder_btn.clicked.connect(self._on_add_folder)
        add_folder_btn.setIcon(self.style().standardIcon(QStyle.SP_DirIcon))
        bottom_row.addWidget(add_folder_btn)

        bottom_row.addStretch()

        bottom_row.addWidget(QLabel("Drive:"))
        self._drive_combo = QComboBox()
        for letter in string.ascii_uppercase:
            drive = f"{letter}:\\"
            if os.path.exists(drive):
                self._drive_combo.addItem(drive, drive)
        bottom_row.addWidget(self._drive_combo)

        self._scan_btn = QPushButton("Scan")
        self._scan_btn.clicked.connect(self._start_scan)
        self._scan_btn.setFixedWidth(70)
        bottom_row.addWidget(self._scan_btn)

        self._scan_progress = QProgressBar()
        self._scan_progress.setRange(0, 0)
        self._scan_progress.setFixedWidth(100)
        self._scan_progress.setTextVisible(False)
        self._scan_progress.hide()
        bottom_row.addWidget(self._scan_progress)

        layout.addLayout(bottom_row)

        self.tabs.addTab(self._fs_tab, "File System")

    # ------------------------------------------------------------------
    # Tab switching
    # ------------------------------------------------------------------

    def _on_tab_changed(self, index):
        if index == 1 and not self._fs_tab_initialized:
            self._fs_tab_initialized = True
            self._start_scan()

    # ------------------------------------------------------------------
    # Scan logic (non-blocking via ScanWorker)
    # ------------------------------------------------------------------

    def _start_scan(self):
        drive = self._drive_combo.currentData()
        if not drive or not os.path.exists(drive):
            QMessageBox.warning(self, "Scan", f"Drive {drive} is not available.")
            return

        if self._worker and self._worker.isRunning():
            self._worker.requestInterruption()
            self._worker.wait()

        self._scan_cache.pop(drive, None)

        self._scan_btn.setEnabled(False)
        self._scan_btn.setText("Scanning\u2026")
        self._scan_progress.show()
        self._scan_status.setText("Scanned 0 items, 0 hits")
        self._result_table.setRowCount(0)

        self._worker = ScanWorker(drive, self._target_pysid, self)
        self._worker.found.connect(self._on_found)
        self._worker.finished.connect(self._on_scan_done)
        self._worker.start()

    def _on_found(self, path, rights):
        row = self._result_table.rowCount()
        self._result_table.insertRow(row)

        icon = (self.style().standardIcon(QStyle.SP_DirIcon)
                if os.path.isdir(path)
                else self.style().standardIcon(QStyle.SP_FileIcon))

        path_item = QTableWidgetItem(path)
        path_item.setIcon(icon)
        self._result_table.setItem(row, 0, path_item)
        self._result_table.setItem(row, 1, QTableWidgetItem(rights))

    def _on_scan_done(self, scanned, hits):
        self._scan_btn.setEnabled(True)
        self._scan_btn.setText("Scan")
        self._scan_progress.hide()
        self._scan_status.setText(f"Scanned {scanned} items, {hits} hit(s)")
        self._scan_cache[self._drive_combo.currentData()] = True

    def _display_cached_results(self, drive):
        pass

    # ------------------------------------------------------------------
    # Slots – manual table rows (with ACL operations)
    # ------------------------------------------------------------------

    def _on_add_files(self):
        paths, _ = QFileDialog.getOpenFileNames(
            self, "Select files", "", "All Files (*)"
        )
        for p in paths:
            try:
                AppContainer.add_acl(p, self._sid, "M")
                self._add_table_row(p, "Modify")
            except Exception as e:
                QMessageBox.warning(self, "Grant failed", str(e))

    def _on_add_folder(self):
        path = QFileDialog.getExistingDirectory(
            self, "Select folder"
        )
        if path:
            try:
                AppContainer.add_acl(path, self._sid, "M")
                self._add_table_row(path, "Modify")
            except Exception as e:
                QMessageBox.warning(self, "Grant failed", str(e))

    def _add_table_row(self, path, rights):
        row = self._result_table.rowCount()
        self._result_table.insertRow(row)
        icon = (self.style().standardIcon(QStyle.SP_DirIcon)
                if os.path.isdir(path)
                else self.style().standardIcon(QStyle.SP_FileIcon))
        path_item = QTableWidgetItem(path)
        path_item.setIcon(icon)
        self._result_table.setItem(row, 0, path_item)
        self._result_table.setItem(row, 1, QTableWidgetItem(rights))

    def _on_remove_rows(self):
        rows = sorted(set(item.row() for item in self._result_table.selectedItems()), reverse=True)
        for row in rows:
            path = self._result_table.item(row, 0).text()
            try:
                AppContainer.remove_acl(path, self._sid)
            except Exception as e:
                QMessageBox.warning(self, "Remove failed", str(e))
            self._result_table.removeRow(row)


def _resolve_arg(arg: str):
    """Return ``(sid_string, profile_name)`` from a command-line argument."""
    if _SID_RE.match(arg):
        profiles = AppContainer.enumerate_appcontainer_profiles()
        matched_name = arg
        for name, sid in profiles:
            if sid == arg:
                matched_name = name
                break
        return arg, matched_name
    else:
        sid = AppContainer._resolve_profile_sid(arg)
        return sid, arg


def main():
    app = QApplication(sys.argv)
    app.setStyle(
        "windowsvista" if "windowsvista" in QStyleFactory.keys()
        else "Fusion"
    )

    if len(sys.argv) > 1:
        sid, name = _resolve_arg(sys.argv[1])
    else:
        profiles = AppContainer.enumerate_appcontainer_profiles()
        if not profiles:
            QMessageBox.critical(
                None, "No Profiles",
                "No AppContainer profiles found on this system."
            )
            sys.exit(1)
        sel = ProfileSelectionDialog(profiles)
        if sel.exec_() == QDialog.Rejected:
            sys.exit(0)
        sid, name = sel.selected_sid, sel.selected_name

    dialog = AppContainerPropertiesDialog(sid, name)
    dialog.show()
    sys.exit(app.exec_())


if __name__ == "__main__":
    main()