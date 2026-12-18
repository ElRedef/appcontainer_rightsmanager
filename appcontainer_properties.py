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
    QInputDialog,
)
from PyQt5.QtCore import Qt, QThread, QTimer, pyqtSignal

from collections import namedtuple

from appcontainer import AppContainer
from sid_rights_scanner import inspect_path
import win32security


_SID_RE = re.compile(r"^S-\d+-\d+-\d+")

# How many entries to scan between progress updates.
_PROGRESS_INTERVAL = 200

# ACE inheritance flags (winnt.h).
_OBJECT_INHERIT = 0x01
_CONTAINER_INHERIT = 0x02
_NO_PROPAGATE_INHERIT = 0x04
_INHERIT_ONLY = 0x08
_INHERIT_BITS = _OBJECT_INHERIT | _CONTAINER_INHERIT | _NO_PROPAGATE_INHERIT | _INHERIT_ONLY

# One scan result.
#   explicit  - rights set on this very path ("" if none)
#   inherited - rights it merely received from a parent ("" if none)
#   sigs      - the explicit ACEs as ((rights text, ace flags), ...), what
#               "covered" is decided from
#   covered   - True if the access of this path is already provided by a
#               parent folder (inherited only, or an explicit copy of what a
#               parent passes down anyway). Uncovered rows are the places
#               where access was actually granted.
Row = namedtuple("Row", "path explicit inherited is_dir sigs covered")


def _clean_text(hit):
    """ACE description -> display text ("ERLAUBT: Read" -> "Read")."""
    return hit.replace("ERLAUBT: ", "").replace("VERWEIGERT", "Deny")


def _join_rights(texts):
    """Join rights texts into one display string ("" if there are none)."""
    return "; ".join(texts)


def _split_hits(hits):
    """``inspect_path`` hits -> ``(explicit, inherited, sigs)`` for a Row."""
    explicit_hits = [h for h in hits if not h[1]]
    explicit = _join_rights(_clean_text(t) for t, _i, _f in explicit_hits)
    inherited = _join_rights(_clean_text(t) for t, i, _f in hits if i)
    sigs = tuple((_clean_text(t), f & _INHERIT_BITS) for t, _i, f in explicit_hits)
    return explicit, inherited, sigs


def _icacls_inherit(flags):
    """ACE inheritance flags -> icacls spec, e.g. 0x03 -> ``"(OI)(CI)"``.

    Used to change an entry's rights without changing where it applies: the
    new entry is written with exactly the flags the old one had.
    """
    spec = ""
    if flags & _OBJECT_INHERIT:
        spec += "(OI)"
    if flags & _CONTAINER_INHERIT:
        spec += "(CI)"
    if flags & _INHERIT_ONLY:
        spec += "(IO)"
    if flags & _NO_PROPAGATE_INHERIT:
        spec += "(NP)"
    return spec


def _preset_index_for(text, labels):
    """Best guess which preset ("Read"/"Modify"/"Full Control") describes a
    scanned rights text - only used to pre-select the choice in the dialog."""
    if "Full Control" in text:
        wanted = "Full Control"
    elif "Delete" in text and "Write" in text:
        wanted = "Modify"
    else:
        wanted = "Read"
    return labels.index(wanted) if wanted in labels else 0


def _norm(path):
    return os.path.normcase(os.path.normpath(path))


def _sig_covered(sig, path, is_dir, index, blocked):
    """True if an ancestor of *path* already passes *sig* down to it.

    That makes an explicit entry on *path* redundant: the access is the same
    with or without it. Typical case: a right that was once set on every
    folder of a tree separately - explicit everywhere, yet the root alone
    already gives the same access to everything below.

    *sig* is ``(rights text, ace flags)``; *index* maps a normalised folder
    path to the sigs explicitly set on it; *blocked* holds the normalised
    paths whose DACL does not inherit from their parent.
    """
    text, flags = sig
    # a folder inherits via CONTAINER_INHERIT, a file via OBJECT_INHERIT
    needs = _CONTAINER_INHERIT if is_dir else _OBJECT_INHERIT
    cur = _norm(path)
    distance = 0
    while True:
        if cur in blocked:
            return False  # cur does not inherit from its parent: chain broken
        parent = os.path.dirname(cur)
        if not parent or parent == cur:
            return False
        distance += 1
        for a_text, a_flags in index.get(parent, ()):
            if a_text != text or not a_flags & needs:
                continue
            if a_flags & _NO_PROPAGATE_INHERIT and distance > 1:
                continue  # only reaches the direct children
            if (flags & _INHERIT_BITS) & ~a_flags:
                continue  # this entry would pass down more than the ancestor's
            return True
        cur = parent


def _row_covered(path, is_dir, explicit, sigs, index, blocked):
    if not explicit:
        return True   # inherited only: by definition it comes from a parent
    if not sigs:
        return False  # explicit, but nothing known to compare (e.g. just granted here)
    return all(_sig_covered(s, path, is_dir, index, blocked) for s in sigs)


class ScanWorker(QThread):
    # (path, explicit_rights, inherited_rights, sigs) - either rights string
    # may be empty. Everything is always reported (inherited and redundant
    # entries too), so the "Show covered entries" toggle can reveal them
    # without a rescan; deciding what is covered happens on the GUI side,
    # which sees the whole tree.
    found = pyqtSignal(str, str, str, object)
    # A path whose DACL does not inherit from its parent. Reported even when
    # it has no entry for the SID itself: it still breaks the inheritance
    # chain for everything beneath it.
    blocked = pyqtSignal(str)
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
        # Counts paths with an explicit entry of their own (the GUI narrows
        # this down to the ones that are not mere copies of a parent's).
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
                hits, protected = inspect_path(entry, self._target_pysid)
                if protected:
                    self.blocked.emit(entry)
                if hits:
                    explicit, inherited, sigs = _split_hits(hits)
                    if explicit:
                        hit_count += 1
                    self.found.emit(entry, explicit, inherited, sigs)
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

        # Per-drive scan cache: {drive: {"rows": [Row, ...], "blocked": set,
        # "scanned": int, "hits": int}}
        self._scan_cache = {}
        # Raw, unfiltered result list backing the currently displayed drive
        # (either a scan in progress or a cached result), as Row tuples (see
        # Row). is_dir is computed once, when a row arrives, rather than
        # re-stat'ing the filesystem on every re-render (e.g. on every
        # keystroke in the path filter). The table is only ever a filtered
        # *view* derived from this list — the filters never touch
        # _active_rows itself, so they can never affect what a scan collects.
        self._active_rows = []
        # What "covered" is decided from: normalised folder path -> the
        # explicit (rights text, ace flags) entries set on it, and the paths
        # whose DACL does not inherit from their parent. Both belong to the
        # displayed drive, like _active_rows.
        self._sig_index = {}
        self._blocked = set()
        # Rows that are not covered, i.e. the places where access was really
        # granted - what the status line and the default view are about.
        self._root_count = 0
        # (scanned, note) of the last finished scan, for re-wording the status
        # line when "Show covered entries" is toggled. None = nothing to show.
        self._last_scan = None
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
        # Not in-cell editing: a rights change runs icacls, so it goes through
        # a confirmation first (see _on_cell_double_clicked).
        self._result_table.cellDoubleClicked.connect(self._on_cell_double_clicked)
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

        # Off by default: a grant on one folder reaches everything beneath
        # it, which would otherwise bury the single place where the right was
        # actually set under thousands of rows - inherited copies, and
        # explicit entries that merely repeat what a parent already passes
        # down.
        self._show_covered_cb = QCheckBox("Show covered entries")
        self._show_covered_cb.setChecked(False)
        self._show_covered_cb.setToolTip(
            "Also list entries whose access already comes from a parent folder:\n"
            "  - (inherited): only received from above\n"
            "  - (duplicate of parent): set explicitly, but identical to what the\n"
            "    parent passes down anyway\n"
            "Off: only the places where access was actually granted."
        )
        self._show_covered_cb.toggled.connect(self._render_table)
        self._show_covered_cb.toggled.connect(self._refresh_scan_status)
        filter_row.addWidget(self._show_covered_cb)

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

        # One rights choice serves both "change the selected entries to this"
        # and "grant this on a new file/folder" - hence "New rights", not
        # "Grant" (and not "Rights", which the filter above already uses).
        bottom_row.addWidget(QLabel("New rights:"))
        self._rights_combo = QComboBox()
        self._rights_combo.addItem("Read", "R")
        self._rights_combo.addItem("Modify", "M")
        self._rights_combo.addItem("Full Control", "F")
        self._rights_combo.setCurrentIndex(1)
        bottom_row.addWidget(self._rights_combo)

        set_btn = QPushButton("Set Rights")
        set_btn.setToolTip(
            "Change the rights of the selected entries to the one chosen in "
            "'New rights'.\nOnly the rights change, not where they apply. "
            "(Double-click a Rights cell to change a single entry.)"
        )
        set_btn.clicked.connect(self._on_set_rights)
        bottom_row.addWidget(set_btn)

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
            self._reset_rows()
            self._result_table.setRowCount(0)
            self._scan_status.setText("")

    def _reset_rows(self):
        self._active_rows = []
        self._sig_index = {}
        self._blocked = set()
        self._root_count = 0
        self._last_scan = None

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
        self._reset_rows()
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
        self._worker.blocked.connect(self._on_blocked)
        self._worker.progress.connect(self._on_progress)
        self._worker.scan_finished.connect(self._on_scan_done)
        self._worker.start()

    def _cancel_scan(self):
        if self._worker and self._worker.isRunning():
            self._scan_status.setText("Cancelling…")
            self._worker.requestInterruption()

    def _on_blocked(self, path):
        self._blocked.add(_norm(path))

    def _on_found(self, path, explicit, inherited, sigs):
        # is_dir is computed once here and reused for every future render
        # (see _active_rows). The raw result is recorded unconditionally —
        # the filters have no say in what a scan collects, only in what gets
        # rendered below.
        is_dir = os.path.isdir(path)
        # os.walk is top-down, so every ancestor of this path has already
        # been seen and is in the index - only ancestors count for "covered",
        # so the entry is looked up *before* it is added itself.
        covered = _row_covered(path, is_dir, explicit, sigs, self._sig_index, self._blocked)
        row = Row(path, explicit, inherited, is_dir, tuple(sigs), covered)
        self._active_rows.append(row)
        if sigs:
            self._sig_index[_norm(path)] = frozenset(sigs)
        if not covered:
            self._root_count += 1
        rights = self._visible_rights(row)
        if rights is not None:
            self._add_table_row(path, rights, is_dir)

    def _on_progress(self, scanned, hits):
        self._scan_status.setText(
            f"Scanned {scanned} items, {self._root_count} place(s) with access granted…"
        )

    def _visible_rights(self, row):
        """Rights text to show for a row under the current filters, or None
        if the row is filtered out.

        A row is *covered* when a parent folder already provides its access:
        either it only inherits it, or its explicit entry merely repeats what
        the parent passes down anyway. Covered rows are hidden unless "Show
        covered entries" is on - and then marked as such, so the place where
        access was really granted can still be told apart from its copies.
        """
        if row.covered:
            if not self._show_covered_cb.isChecked():
                return None
            if row.explicit:
                rights = f"{row.explicit}   (duplicate of parent)"
            else:
                rights = f"{row.inherited}   (inherited)"
        elif row.explicit and row.inherited and self._show_covered_cb.isChecked():
            rights = f"{row.explicit}   (also inherited: {row.inherited})"
        else:
            rights = row.explicit

        if self._dirs_only_cb.isChecked() and not row.is_dir:
            return None
        needle = self._path_filter_edit.text().strip().lower()
        if needle and needle not in row.path.lower():
            return None
        rights_needle = self._rights_filter_combo.currentData()
        if rights_needle and rights_needle not in rights.lower():
            return None
        return rights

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
        for row in self._active_rows:
            rights = self._visible_rights(row)
            if rights is not None:
                self._add_table_row(row.path, rights, row.is_dir)
        self._result_table.setSortingEnabled(True)

    def _rebuild_index(self):
        """Recreate _sig_index from _active_rows (after rows changed other
        than by a scan streaming in)."""
        self._sig_index = {
            _norm(r.path): frozenset(r.sigs) for r in self._active_rows if r.sigs
        }

    def _recompute_covered(self):
        """Re-decide "covered" for every row. Needed after a removal: an
        explicit entry that merely repeated a parent's grant stops being
        redundant the moment that parent's grant is gone - and then it is
        exactly what still gives access."""
        self._rebuild_index()
        self._active_rows = [
            r._replace(covered=_row_covered(
                r.path, r.is_dir, r.explicit, r.sigs, self._sig_index, self._blocked))
            for r in self._active_rows
        ]
        self._root_count = sum(1 for r in self._active_rows if not r.covered)

    def _set_scan_summary(self, scanned, note=""):
        """Show the scan result and remember it, so toggling "Show covered
        entries" can re-word the status line without a rescan."""
        self._last_scan = (scanned, note)
        self._refresh_scan_status()

    def _refresh_scan_status(self):
        if self._last_scan is None:
            return
        scanned, note = self._last_scan
        covered = len(self._active_rows) - self._root_count
        text = f"Scanned {scanned} items: {self._root_count} place(s) with access granted"
        if covered:
            state = "shown" if self._show_covered_cb.isChecked() else "hidden"
            text += f"; {covered} more covered by a parent ({state})"
        self._scan_status.setText(text + note)

    def _on_scan_done(self, scanned, hits, completed):
        self._scan_btn.setEnabled(True)
        self._scan_btn.setText("Scan")
        self._scan_progress.hide()
        self._cancel_btn.hide()
        self._result_table.setSortingEnabled(True)

        if completed:
            self._set_scan_summary(scanned)
            self._scan_cache[self._scanning_drive] = {
                "rows": list(self._active_rows),
                "blocked": set(self._blocked),
                "scanned": scanned,
                "hits": hits,
            }
        else:
            self._set_scan_summary(scanned, note=" (cancelled)")

    def _display_cached_results(self, drive):
        cached = self._scan_cache.get(drive)
        if not cached:
            return
        self._active_rows = list(cached["rows"])
        self._blocked = set(cached["blocked"])
        self._rebuild_index()
        self._root_count = sum(1 for r in self._active_rows if not r.covered)
        self._render_table()
        self._set_scan_summary(cached["scanned"], note=" (cached)")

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
                self._add_granted_row(p, rights_label, False)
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
                self._add_granted_row(path, rights_label, True)
            except Exception as e:
                QMessageBox.warning(self, "Grant failed", str(e))

    def _add_granted_row(self, path, rights_label, is_dir):
        """Record a right the user just granted here. Shown as granted, not
        covered: with no scanned ACE flags there is nothing to compare it to,
        and a fresh explicit grant is what the user wants to see."""
        self._active_rows.append(Row(path, rights_label, "", is_dir, (), False))
        self._root_count += 1
        self._add_table_row(path, rights_label, is_dir)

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

        explicit_by_path = {r.path: bool(r.explicit) for r in self._active_rows}
        skipped = []
        removed_any = False
        for path in paths:
            # An inherited entry cannot be removed on the child - the
            # permission lives on the parent and only goes away there.
            # icacls would report success without changing anything, so the
            # row would vanish from the list while the access stays.
            if not explicit_by_path.get(path, True):
                skipped.append(path)
                continue
            try:
                AppContainer.remove_acl(path, self._sid)
            except Exception as e:
                QMessageBox.warning(self, "Remove failed", str(e))
                continue
            self._refresh_row(path)
            removed_any = True

        if removed_any:
            # Re-decide "covered": entries that only repeated the removed
            # grant are the ones still providing access now, and must show up.
            self._recompute_covered()
            self._mark_outdated("removal")
        # Re-render instead of removeRow(): which rows are visible can change
        # for many rows at once.
        self._render_table()
        self._refresh_scan_status()

        if skipped:
            QMessageBox.information(
                self, "Inherited access",
                f"{len(skipped)} selected item(s) only inherit access from a "
                "parent folder and cannot be removed here.\n\n"
                "Remove the entry on the folder where it was granted instead "
                "(turn off \"Show covered entries\" to see those folders).",
            )

    def _mark_outdated(self, what):
        """Flag the status line: rows beneath a changed path were not
        re-read and may no longer match reality."""
        if self._last_scan is not None:
            scanned, _note = self._last_scan
            self._last_scan = (
                scanned,
                f" - outdated after {what}: entries below may no longer "
                "apply, rescan to refresh",
            )

    # ------------------------------------------------------------------
    # Slots – changing the rights of existing entries
    # ------------------------------------------------------------------

    def _on_set_rights(self):
        """"Set Rights": give the selected entries the rights chosen in
        "New rights"."""
        rows = sorted(set(item.row() for item in self._result_table.selectedItems()))
        paths = [self._result_table.item(r, 0).text() for r in rows]
        if not paths:
            QMessageBox.information(
                self, "Set Rights",
                "Select one or more entries first, then choose the new rights "
                "next to the button.",
            )
            return
        self._change_rights(
            paths, self._rights_combo.currentData(), self._rights_combo.currentText()
        )

    def _on_cell_double_clicked(self, row, column):
        """Double-click on a Rights cell: pick new rights for that one entry."""
        if column != 1:
            return
        path = self._result_table.item(row, 0).text()
        current = self._result_table.item(row, 1).text()
        labels = [self._rights_combo.itemText(i) for i in range(self._rights_combo.count())]
        label, accepted = QInputDialog.getItem(
            self, "Change rights",
            f"New rights for {self._profile_name} on:\n{path}",
            labels, _preset_index_for(current, labels), False,
        )
        if not accepted:
            return
        self._change_rights([path], self._rights_combo.itemData(labels.index(label)), label)

    def _change_rights(self, paths, letter, label):
        """Replace the rights of the explicit entries on *paths* with *letter*
        (an icacls simple right: R/M/F).

        Only the rights change; where an entry applies (its inheritance flags)
        is carried over from the scanned entry, so a folder entry stays a
        folder-and-everything-below entry and an "applies to this folder only"
        entry stays that. Entries that cannot be changed safely are skipped and
        reported rather than half-handled.
        """
        by_path = {r.path: r for r in self._active_rows}
        todo, inherited_only, deny_only, ambiguous = [], [], [], []
        for p in paths:
            r = by_path.get(p)
            if r is None or not r.explicit:
                inherited_only.append(p)  # lives on a parent - nothing here to change
                continue
            allows = [s for s in r.sigs if not s[0].startswith("Deny")]
            if r.sigs and not allows:
                deny_only.append(p)
                continue
            if len(allows) > 1:
                # /grant:r collapses all explicit grants of the SID into one;
                # with differing inheritance that would silently lose some.
                ambiguous.append(p)
                continue
            # None: a right just granted here, no scanned flags - use the
            # same default as "Add Folder/File".
            todo.append((p, allows[0][1] if allows else None))

        if todo:
            what = todo[0][0] if len(todo) == 1 else f"{len(todo)} selected items"
            if QMessageBox.question(
                self, "Confirm change",
                f"Set {self._profile_name}'s rights to {label} on:\n{what}?\n\n"
                "Only the rights change, not where they apply.",
                QMessageBox.Yes | QMessageBox.No, QMessageBox.No,
            ) != QMessageBox.Yes:
                return

            roots_before = {r.path for r in self._active_rows if not r.covered}
            changed = []
            for p, flags in todo:
                spec = "(OI)(CI)" if flags is None else _icacls_inherit(flags)
                try:
                    AppContainer.replace_acl(p, self._sid, letter, spec)
                except Exception as e:
                    QMessageBox.warning(self, "Change failed", f"{p}\n\n{e}")
                    continue
                self._refresh_row(p)
                changed.append(p)

            if changed:
                self._recompute_covered()
                self._mark_outdated("change")
                # Entries further down that repeated the OLD rights were
                # "duplicates of the parent" a moment ago. They are not
                # anymore: they keep granting the old rights on their own, and
                # must be visible, or the change would look complete when it
                # is not.
                newly = [r for r in self._active_rows
                         if not r.covered and r.path not in roots_before
                         and r.path not in changed]
                self._render_table()
                self._refresh_scan_status()
                if newly:
                    QMessageBox.information(
                        self, "Entries below keep the old rights",
                        f"{len(newly)} entr{'y' if len(newly) == 1 else 'ies'} further "
                        "down were separate copies of the old rights. They still "
                        "apply on their own and are listed now.\n\n"
                        "Select them and use Set Rights again to change those too.",
                    )

        notes = []
        if inherited_only:
            notes.append(
                f"{len(inherited_only)} item(s) only inherit their access from a "
                "parent folder - change it on the folder where it was granted "
                "(turn off \"Show covered entries\" to see those folders)."
            )
        if deny_only:
            notes.append(
                f"{len(deny_only)} item(s) have only a Deny entry - Set Rights "
                "changes grants. Use Remove to drop a Deny."
            )
        if ambiguous:
            notes.append(
                f"{len(ambiguous)} item(s) have several explicit grants with "
                "different inheritance - changing one would silently drop the "
                "others. Adjust those with icacls."
            )
        if notes:
            QMessageBox.information(self, "Not changed", "\n\n".join(notes))

    def _refresh_row(self, path):
        """Re-read this one path's real ACL after an entry on it was changed
        or removed, and update (or drop) its row accordingly.

        Only this path is re-read; the rows beneath it are left as they were.
        Predicting them would mean guessing whether some higher folder still
        passes the same right down, and for a tool whose job is to show where
        access exists, a stale extra row is the safe mistake - hiding access
        that is still there is not. They are flagged as outdated instead.
        """
        key = _norm(path)
        hits, protected = inspect_path(path, self._target_pysid)
        if protected:
            self._blocked.add(key)
        else:
            self._blocked.discard(key)

        rows = []
        for r in self._active_rows:
            if _norm(r.path) != key:
                rows.append(r)
            elif hits:
                explicit, inherited, sigs = _split_hits(hits)
                rows.append(r._replace(explicit=explicit, inherited=inherited, sigs=sigs))
            # no ACE for the SID left on this path: drop the row
        self._active_rows = rows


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
