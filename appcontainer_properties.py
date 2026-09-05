import sys
import os

from PyQt5.QtWidgets import (
    QApplication, QDialog, QVBoxLayout, QHBoxLayout,
    QTabWidget, QWidget, QListWidget, QListWidgetItem,
    QPushButton, QFileDialog, QDialogButtonBox, QLabel,
    QStyle, QStyleFactory, QMessageBox, QAbstractItemView,
)
from PyQt5.QtCore import Qt, QSize, QEvent
from PyQt5.QtGui import QIcon, QFont


class FilePropertiesDialog(QDialog):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("Properties")
        self.setWindowIcon(
            self.style().standardIcon(QStyle.SP_FileDialogDetailedView)
        )
        self.resize(520, 450)
        self.setMinimumSize(420, 350)

        # Use Windows-native style if available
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

        # Tabs
        self.tabs = QTabWidget(self)
        self._build_file_system_tab()
        self._build_others_tab()
        main_layout.addWidget(self.tabs)

        # Button bar
        self._build_button_bar()
        main_layout.addLayout(self._button_layout)

    def _build_file_system_tab(self):
        tab = QWidget()
        layout = QVBoxLayout(tab)
        layout.setContentsMargins(10, 10, 10, 10)
        layout.setSpacing(6)

        # Top hint label
        hint = QLabel(
            "Add the files and folders you want to include:"
        )
        layout.addWidget(hint)

        # List widget
        self.file_list = QListWidget()
        self.file_list.setSelectionMode(
            QAbstractItemView.ExtendedSelection
        )
        self.file_list.setAlternatingRowColors(True)
        self.file_list.setSpacing(2)
        layout.addWidget(self.file_list, stretch=1)

        # Buttons row
        btn_row = QHBoxLayout()
        btn_row.setSpacing(6)

        add_file_btn = QPushButton("Add File…")
        add_file_btn.clicked.connect(self._on_add_files)
        add_file_btn.setIcon(
            self.style().standardIcon(QStyle.SP_FileIcon)
        )

        add_folder_btn = QPushButton("Add Folder…")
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

    # ------------------------------------------------------------------
    # Slots
    # ------------------------------------------------------------------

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
        # Placeholder – list is not persisted yet
        QMessageBox.information(
            self,
            "Apply",
            "Changes would be applied here.",
        )

    # ------------------------------------------------------------------
    # Keyboard: Delete removes selected items
    # ------------------------------------------------------------------

    def eventFilter(self, obj, event):
        if (obj is self.file_list
                and event.type() == QEvent.KeyPress
                and event.key() == Qt.Key_Delete):
            self._on_remove_selected()
            return True
        return super().eventFilter(obj, event)


def main():
    app = QApplication(sys.argv)
    app.setStyle(
        "windowsvista" if "windowsvista" in QStyleFactory.keys()
        else "Fusion"
    )
    dialog = FilePropertiesDialog()
    dialog.show()
    sys.exit(app.exec_())


if __name__ == "__main__":
    main()