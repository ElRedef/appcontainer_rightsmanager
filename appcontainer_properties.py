import os
import re
import sys
import string

from PyQt5.QtWidgets import (
    QApplication, QDialog, QVBoxLayout, QHBoxLayout, QFormLayout,
    QTabWidget, QWidget, QListWidget, QListWidgetItem, QFrame,
    QPushButton, QFileDialog, QLabel, QProgressBar, QLineEdit,
    QStyle, QStyleFactory, QMessageBox, QAbstractItemView,
    QCheckBox, QComboBox, QTableWidget, QTableWidgetItem, QHeaderView,
)
from PyQt5.QtCore import Qt, QThread, QTimer, pyqtSignal

from appcontainer import AppContainer
from sid_rights_scanner import check_path
import win32security


_SID_RE = re.compile(r"^S-\d+-\d+-\d+")

# How many entries to scan between progress updates.
_PROGRESS_INTERVAL = 200


class ScanWorker(QThread):
    found = pyqtSignal(str, str)
    progress = pyqtSignal(int, int)
    # Named scan_finished (not "finished") to avoid shadowing QThread's own
    # built-in no-argument `finished` signal.
    scan_finished = pyqtSignal(int, int, bool)

    def __init__(self, root, target_pysid, parent=None):
        super().__init__(parent)
        self._root = root
        self._target_pysid = target_pysid

    def run(self):
        scanned = 0
        hit_count = 0
        interrupted = False
        for current_root, dirs, files in os.walk(self._root, onerror=lambda e: None):
            if self.isInterruptionRequested():
                interrupted = True
                break
            entries = [current_root] + [os.path.join(current_root, f) for f in files]
            for entry in entries:
                if self.isInterruptionRequested():
                    interrupted = True
                    break
                scanned += 1
                hits = check_path(entry, self._target_pysid)
                if hits:
                    hit_count += 1
                    rights = "; ".join(h.replace("ERLAUBT: ", "").replace("VERWEIGERT", "Deny") for h in hits)
                    self.found.emit(entry, rights)
                if scanned % _PROGRESS_INTERVAL == 0:
                    self.progress.emit(scanned, hit_count)
            if interrupted:
                break
        self.scan_finished.emit(scanned, hit_count, not interrupted)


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

        # Per-drive scan cache: {drive: {"rows": [(path, rights), ...],
        # "scanned": int, "hits": int}}
        self._scan_cache = {}
        # Raw, unfiltered result list backing the currently displayed drive
        # (either a scan in progress or a cached result): (path, rights, is_dir).
        # is_dir is computed once, here, rather than re-stat'ing the
        # filesystem on every re-render (e.g. on every keystroke in the
        # path filter). The table is only ever a filtered *view* derived
        # from this list — the filter never touches _active_rows itself,
        # so it can never affect what a scan collects.
        self._active_rows = []
        self._scanning_drive = None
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

        self._storage_path = (
            f"{os.environ.get('LOCALAPPDATA', '%LOCALAPPDATA%')}"
            f"\\Packages\\{self._profile_name}"
        )
        form.addRow("Storage path:", QLabel(self._storage_path))

        layout.addLayout(form)
        layout.addStretch()

        btn_row = QHBoxLayout()
        btn_row.addStretch()

        open_storage_btn = QPushButton("Open Storage Folder")
        open_storage_btn.setIcon(self.style().standardIcon(QStyle.SP_DirIcon))
        open_storage_btn.clicked.connect(self._on_open_storage_folder)
        btn_row.addWidget(open_storage_btn)

        delete_btn = QPushButton("Delete Profile…")
        delete_btn.setIcon(self.style().standardIcon(QStyle.SP_TrashIcon))
        delete_btn.clicked.connect(self._on_delete_profile)
        btn_row.addWidget(delete_btn)

        layout.addLayout(btn_row)

        self.tabs.addTab(tab, "General")

    def _build_file_system_tab(self):
        self._fs_tab = QWidget()
        layout = QVBoxLayout(self._fs_tab)
        layout.setContentsMargins(10, 10, 10, 10)
        layout.setSpacing(6)

        scan_title = QLabel("Scan Results")
        scan_title.setStyleSheet("font-size: 14pt; font-weight: 600;")
        layout.addWidget(scan_title)

        scan_subtitle = QLabel(
            f"Where <code>{self._profile_name}</code> has file-system permissions"
        )
        scan_subtitle.setStyleSheet("color: palette(dark);")
        layout.addWidget(scan_subtitle)

        self._result_table = QTableWidget(0, 2)
        self._result_table.setHorizontalHeaderLabels(["Path", "Rights"])
        self._result_table.horizontalHeader().setSectionResizeMode(0, QHeaderView.Stretch)
        self._result_table.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeToContents)
        self._result_table.setAlternatingRowColors(True)
        self._result_table.setSelectionBehavior(QAbstractItemView.SelectRows)
        self._result_table.verticalHeader().setVisible(False)
        self._result_table.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self._result_table.setSortingEnabled(False)
        # ResizeToContents otherwise sizes the column exactly to the text,
        # leaving the Rights column glued against the table's right edge.
        self._result_table.setStyleSheet("QTableWidget::item { padding: 2px 10px; }")
        layout.addWidget(self._result_table, stretch=1)

        self._scan_status = QLabel("")
        layout.addWidget(self._scan_status)

        filter_frame = QFrame()
        filter_frame.setObjectName("filterFrame")
        filter_frame.setStyleSheet(
            "#filterFrame { border: 1px solid palette(mid); border-radius: 8px; }"
        )
        filter_row = QHBoxLayout(filter_frame)
        filter_row.setContentsMargins(10, 8, 10, 8)
        filter_row.setSpacing(8)

        self._dirs_only_cb = QCheckBox("Show only folders")
        self._dirs_only_cb.setChecked(True)
        self._dirs_only_cb.toggled.connect(self._render_table)
        filter_row.addWidget(self._dirs_only_cb)

        filter_row.addWidget(QLabel("Filter:"))
        self._path_filter_edit = QLineEdit()
        self._path_filter_edit.setPlaceholderText("Filter by path…")
        # Debounced: re-rendering on every keystroke is what made typing feel
        # slow with a large result set (each row costs a filesystem stat +
        # fresh QTableWidgetItems). Wait for a short pause in typing instead;
        # Enter applies immediately.
        self._filter_timer = QTimer(self)
        self._filter_timer.setSingleShot(True)
        self._filter_timer.setInterval(250)
        self._filter_timer.timeout.connect(self._render_table)
        self._path_filter_edit.textChanged.connect(lambda _: self._filter_timer.start())
        self._path_filter_edit.returnPressed.connect(self._apply_filter_now)
        filter_row.addWidget(self._path_filter_edit, stretch=1)

        filter_row.addWidget(QLabel("Rights:"))
        self._rights_filter_combo = QComboBox()
        self._rights_filter_combo.addItem("All", None)
        for label in ("Full Control", "Modify", "Write", "Read", "Execute", "Delete", "Deny"):
            self._rights_filter_combo.addItem(label, label.lower())
        self._rights_filter_combo.currentIndexChanged.connect(self._render_table)
        filter_row.addWidget(self._rights_filter_combo)

        layout.addWidget(filter_frame)

        bottom_row = QHBoxLayout()
        bottom_row.setSpacing(6)

        remove_btn = QPushButton("Remove")
        remove_btn.clicked.connect(self._on_remove_rows)
        remove_btn.setIcon(self.style().standardIcon(QStyle.SP_TrashIcon))
        bottom_row.addWidget(remove_btn)

        bottom_row.addWidget(QLabel("Grant:"))
        self._rights_combo = QComboBox()
        self._rights_combo.addItem("Read", "R")
        self._rights_combo.addItem("Modify", "M")
        self._rights_combo.addItem("Full Control", "F")
        self._rights_combo.setCurrentIndex(1)
        bottom_row.addWidget(self._rights_combo)

        add_file_btn = QPushButton("Add File…")
        add_file_btn.clicked.connect(self._on_add_files)
        add_file_btn.setIcon(self.style().standardIcon(QStyle.SP_FileIcon))
        bottom_row.addWidget(add_file_btn)

        add_folder_btn = QPushButton("Add Folder…")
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
        self._scan_btn.clicked.connect(lambda: self._start_scan(force=True))
        self._scan_btn.setFixedWidth(70)
        bottom_row.addWidget(self._scan_btn)

        self._cancel_btn = QPushButton("Cancel")
        self._cancel_btn.clicked.connect(self._cancel_scan)
        self._cancel_btn.hide()
        bottom_row.addWidget(self._cancel_btn)

        self._scan_progress = QProgressBar()
        self._scan_progress.setRange(0, 0)
        self._scan_progress.setFixedWidth(100)
        self._scan_progress.setTextVisible(False)
        self._scan_progress.hide()
        bottom_row.addWidget(self._scan_progress)

        layout.addLayout(bottom_row)

        # Connected last so it doesn't fire while the combo is still being
        # populated above.
        self._drive_combo.currentIndexChanged.connect(self._on_drive_changed)

        self.tabs.addTab(self._fs_tab, "File System")

    # ------------------------------------------------------------------
    # Tab switching
    # ------------------------------------------------------------------

    def _on_tab_changed(self, index):
        if index == 1 and not self._fs_tab_initialized:
            self._fs_tab_initialized = True
            self._start_scan()

    # ------------------------------------------------------------------
    # General tab actions
    # ------------------------------------------------------------------

    def _on_open_storage_folder(self):
        if os.path.isdir(self._storage_path):
            os.startfile(self._storage_path)
        else:
            QMessageBox.information(
                self, "Storage Folder",
                f"Folder does not exist:\n{self._storage_path}",
            )

    def _on_delete_profile(self):
        if QMessageBox.question(
            self, "Delete Profile",
            f"Permanently delete the AppContainer profile '{self._profile_name}' "
            "and its private storage?\nThis cannot be undone.",
            QMessageBox.Yes | QMessageBox.No, QMessageBox.No,
        ) != QMessageBox.Yes:
            return
        try:
            AppContainer.delete_profile(self._profile_name)
        except Exception as e:
            QMessageBox.warning(self, "Delete failed", str(e))
            return
        self.accept()

    # ------------------------------------------------------------------
    # Scan logic (non-blocking via ScanWorker)
    # ------------------------------------------------------------------

    def _stop_running_worker(self):
        if self._worker and self._worker.isRunning():
            self._worker.requestInterruption()
            self._worker.wait()
        self._scan_btn.setEnabled(True)
        self._scan_btn.setText("Scan")
        self._scan_progress.hide()
        self._cancel_btn.hide()

    def _on_drive_changed(self):
        self._stop_running_worker()
        drive = self._drive_combo.currentData()
        if drive in self._scan_cache:
            self._display_cached_results(drive)
        else:
            self._active_rows = []
            self._result_table.setRowCount(0)
            self._scan_status.setText("")

    def _start_scan(self, force=False):
        drive = self._drive_combo.currentData()
        if not drive or not os.path.exists(drive):
            QMessageBox.warning(self, "Scan", f"Drive {drive} is not available.")
            return

        self._stop_running_worker()

        if not force and drive in self._scan_cache:
            self._display_cached_results(drive)
            return

        self._scan_cache.pop(drive, None)
        self._active_rows = []
        self._scanning_drive = drive

        self._scan_btn.setEnabled(False)
        self._scan_btn.setText("Scanning…")
        self._cancel_btn.show()
        self._scan_progress.show()
        self._scan_status.setText("Scanning…")
        self._result_table.setSortingEnabled(False)
        self._result_table.setRowCount(0)

        self._worker = ScanWorker(drive, self._target_pysid, self)
        self._worker.found.connect(self._on_found)
        self._worker.progress.connect(self._on_progress)
        self._worker.scan_finished.connect(self._on_scan_done)
        self._worker.start()

    def _cancel_scan(self):
        if self._worker and self._worker.isRunning():
            self._scan_status.setText("Cancelling…")
            self._worker.requestInterruption()

    def _on_found(self, path, rights):
        # is_dir is computed once here and reused for every future render
        # (see _active_rows). The raw result is recorded unconditionally —
        # the filter has no say in what a scan collects, only in what gets
        # rendered below.
        is_dir = os.path.isdir(path)
        self._active_rows.append((path, rights, is_dir))
        if self._row_matches_filters(path, is_dir, rights):
            self._add_table_row(path, rights, is_dir)

    def _on_progress(self, scanned, hits):
        self._scan_status.setText(f"Scanned {scanned} items, {hits} hit(s)…")

    def _row_matches_filters(self, path, is_dir, rights):
        if self._dirs_only_cb.isChecked() and not is_dir:
            return False
        needle = self._path_filter_edit.text().strip().lower()
        if needle and needle not in path.lower():
            return False
        rights_needle = self._rights_filter_combo.currentData()
        if rights_needle and rights_needle not in rights.lower():
            return False
        return True

    def _apply_filter_now(self):
        self._filter_timer.stop()
        self._render_table()

    def _render_table(self):
        """Rebuild the table view from _active_rows under the current
        filter. A full rebuild (rather than toggling hidden rows) means a
        loosened filter always reveals everything it should, even rows
        that were never inserted under a stricter filter."""
        self._result_table.setSortingEnabled(False)
        self._result_table.setRowCount(0)
        for path, rights, is_dir in self._active_rows:
            if self._row_matches_filters(path, is_dir, rights):
                self._add_table_row(path, rights, is_dir)
        self._result_table.setSortingEnabled(True)

    def _on_scan_done(self, scanned, hits, completed):
        self._scan_btn.setEnabled(True)
        self._scan_btn.setText("Scan")
        self._scan_progress.hide()
        self._cancel_btn.hide()
        self._result_table.setSortingEnabled(True)

        if completed:
            self._scan_status.setText(f"Scanned {scanned} items, {hits} hit(s)")
            self._scan_cache[self._scanning_drive] = {
                "rows": list(self._active_rows),
                "scanned": scanned,
                "hits": hits,
            }
        else:
            self._scan_status.setText(f"Cancelled after {scanned} items, {hits} hit(s)")

    def _display_cached_results(self, drive):
        cached = self._scan_cache.get(drive)
        if not cached:
            return
        self._active_rows = list(cached["rows"])
        self._render_table()
        self._scan_status.setText(
            f"Scanned {cached['scanned']} items, {cached['hits']} hit(s) (cached)"
        )

    # ------------------------------------------------------------------
    # Slots – manual table rows (with ACL operations)
    # ------------------------------------------------------------------

    def _on_add_files(self):
        paths, _ = QFileDialog.getOpenFileNames(
            self, "Select files", "", "All Files (*)"
        )
        rights_letter = self._rights_combo.currentData()
        rights_label = self._rights_combo.currentText()
        for p in paths:
            try:
                AppContainer.add_acl(p, self._sid, rights_letter)
                self._active_rows.append((p, rights_label, False))
                self._add_table_row(p, rights_label, False)
            except Exception as e:
                QMessageBox.warning(self, "Grant failed", str(e))

    def _on_add_folder(self):
        path = QFileDialog.getExistingDirectory(
            self, "Select folder"
        )
        if path:
            rights_letter = self._rights_combo.currentData()
            rights_label = self._rights_combo.currentText()
            try:
                AppContainer.add_acl(path, self._sid, rights_letter)
                self._active_rows.append((path, rights_label, True))
                self._add_table_row(path, rights_label, True)
            except Exception as e:
                QMessageBox.warning(self, "Grant failed", str(e))

    def _add_table_row(self, path, rights, is_dir=None):
        if is_dir is None:
            is_dir = os.path.isdir(path)

        # Sorting must be off while a row is being assembled, or the table
        # can reorder itself between insertRow() and the second setItem()
        # call, landing the "rights" text on the wrong row.
        was_sorting = self._result_table.isSortingEnabled()
        if was_sorting:
            self._result_table.setSortingEnabled(False)

        row = self._result_table.rowCount()
        self._result_table.insertRow(row)
        icon = (self.style().standardIcon(QStyle.SP_DirIcon)
                if is_dir
                else self.style().standardIcon(QStyle.SP_FileIcon))
        path_item = QTableWidgetItem(path)
        path_item.setIcon(icon)
        self._result_table.setItem(row, 0, path_item)
        self._result_table.setItem(row, 1, QTableWidgetItem(rights))

        if was_sorting:
            self._result_table.setSortingEnabled(True)
        return row

    def _on_remove_rows(self):
        rows = sorted(set(item.row() for item in self._result_table.selectedItems()), reverse=True)
        if not rows:
            return
        paths = [self._result_table.item(r, 0).text() for r in rows]
        if len(paths) == 1:
            question = f"Remove {self._profile_name}'s access to:\n{paths[0]}?"
        else:
            question = (
                f"Remove {self._profile_name}'s access to {len(paths)} "
                "selected items?"
            )
        if QMessageBox.question(
            self, "Confirm Remove", question,
            QMessageBox.Yes | QMessageBox.No, QMessageBox.No,
        ) != QMessageBox.Yes:
            return

        for row in rows:
            path = self._result_table.item(row, 0).text()
            try:
                AppContainer.remove_acl(path, self._sid)
            except Exception as e:
                QMessageBox.warning(self, "Remove failed", str(e))
            # Keep _active_rows in sync, or the next filter re-render would
            # resurrect this row from the stale raw list.
            self._active_rows = [r for r in self._active_rows if r[0] != path]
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
