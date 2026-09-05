import os
import re
import sys

from PyQt5.QtWidgets import (
    QApplication, QDialog, QVBoxLayout, QHBoxLayout, QFormLayout,
    QTabWidget, QWidget, QListWidget, QListWidgetItem,
    QPushButton, QFileDialog, QDialogButtonBox, QLabel,
    QStyle, QStyleFactory, QMessageBox, QAbstractItemView,
)
from PyQt5.QtCore import Qt, QEvent

from appcontainer import AppContainer


_SID_RE = re.compile(r"^S-\d+-\d+-\d+")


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

        self.setWindowTitle(f"Properties of {profile_name}")
        self.setWindowIcon(
            self.style().standardIcon(QStyle.SP_FileDialogDetailedView)
        )
        self.resize(560, 480)
        self.setMinimumSize(460, 380)

        if "windowsvista" in QStyleFactory.keys():
            self.setStyle(QStyleFactory.create("windowsvista"))

        self._setup_ui()

    def _setup_ui(self):
        main_layout = QVBoxLayout(self)
        main_layout.setContentsMargins(10, 10, 10, 10)
        main_layout.setSpacing(8)

        self.tabs = QTabWidget(self)
        self._build_general_tab()
        self._build_file_system_tab()
        self._build_others_tab()
        main_layout.addWidget(self.tabs)

        self._build_button_bar()
        main_layout.addLayout(self._button_layout)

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
        tab = QWidget()
        layout = QVBoxLayout(tab)
        layout.setContentsMargins(10, 10, 10, 10)
        layout.setSpacing(6)

        hint = QLabel("Add the files and folders you want to include:")
        layout.addWidget(hint)

        self.file_list = QListWidget()
        self.file_list.setSelectionMode(
            QAbstractItemView.ExtendedSelection
        )
        self.file_list.setAlternatingRowColors(True)
        self.file_list.setSpacing(2)
        layout.addWidget(self.file_list, stretch=1)

        btn_row = QHBoxLayout()
        btn_row.setSpacing(6)

        add_file_btn = QPushButton("Add File\u2026")
        add_file_btn.clicked.connect(self._on_add_files)
        add_file_btn.setIcon(
            self.style().standardIcon(QStyle.SP_FileIcon)
        )

        add_folder_btn = QPushButton("Add Folder\u2026")
        add_folder_btn.clicked.connect(self._on_add_folder)
        add_folder_btn.setIcon(
            self.style().standardIcon(QStyle.SP_DirIcon)
        )

        remove_btn = QPushButton("Remove")
        remove_btn.clicked.connect(self._on_remove_selected)
        remove_btn.setIcon(
            self.style().standardIcon(QStyle.SP_TrashIcon)
        )

        btn_row.addWidget(add_file_btn)
        btn_row.addWidget(add_folder_btn)
        btn_row.addStretch()
        btn_row.addWidget(remove_btn)

        layout.addLayout(btn_row)
        self.file_list.installEventFilter(self)
        self.tabs.addTab(tab, "File System")

    def _build_others_tab(self):
        tab = QWidget()
        layout = QVBoxLayout(tab)
        layout.addStretch()
        label = QLabel("(other settings go here)")
        label.setAlignment(Qt.AlignCenter)
        layout.addWidget(label)
        layout.addStretch()
        self.tabs.addTab(tab, "Others")

    def _build_button_bar(self):
        self._button_layout = QHBoxLayout()
        self._button_layout.setSpacing(6)
        self._button_layout.addStretch()

        self.btn_box = QDialogButtonBox(self)
        self.btn_box.setStandardButtons(
            QDialogButtonBox.Ok |
            QDialogButtonBox.Cancel |
            QDialogButtonBox.Apply
        )
        self.btn_box.button(QDialogButtonBox.Ok).setText("OK")
        self.btn_box.button(QDialogButtonBox.Cancel).setText("Cancel")
        self.btn_box.button(QDialogButtonBox.Apply).setText("Apply")

        self.btn_box.accepted.connect(self.accept)
        self.btn_box.rejected.connect(self.reject)
        self.btn_box.button(QDialogButtonBox.Apply).clicked.connect(
            self._on_apply
        )
        self._button_layout.addWidget(self.btn_box)

    def _on_add_files(self):
        paths, _ = QFileDialog.getOpenFileNames(
            self, "Select files", "", "All Files (*)"
        )
        for p in paths:
            self._add_list_item(p)

    def _on_add_folder(self):
        path = QFileDialog.getExistingDirectory(
            self, "Select folder"
        )
        if path:
            self._add_list_item(path)

    def _add_list_item(self, path):
        item = QListWidgetItem(path)
        if os.path.isdir(path):
            item.setIcon(
                self.style().standardIcon(QStyle.SP_DirIcon)
            )
        else:
            item.setIcon(
                self.style().standardIcon(QStyle.SP_FileIcon)
            )
        self.file_list.addItem(item)

    def _on_remove_selected(self):
        for item in self.file_list.selectedItems():
            row = self.file_list.row(item)
            self.file_list.takeItem(row)

    def _on_apply(self):
        QMessageBox.information(
            self,
            "Apply",
            "Changes would be applied here.",
        )

    def eventFilter(self, obj, event):
        if (obj is self.file_list
                and event.type() == QEvent.KeyPress
                and event.key() == Qt.Key_Delete):
            self._on_remove_selected()
            return True
        return super().eventFilter(obj, event)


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