import sys
from PyQt6.QtWidgets import QApplication
from ui_main import ArchitectureAnalyzerUI

if __name__ == "__main__":
    app = QApplication(sys.argv)
    window = ArchitectureAnalyzerUI()
    window.show()
    sys.exit(app.exec())