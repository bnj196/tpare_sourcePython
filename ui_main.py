import os
from PyQt6.QtWidgets import (QMainWindow, QWidget, QVBoxLayout, QHBoxLayout, 
                             QPushButton, QTextEdit, QLabel, QFileDialog, QSplitter)
from PyQt6.QtCore import Qt
from PyQt6.QtGui import QFont

# Import từ các module thuật toán
from core_parser import build_node_graph
from deductive_engine import DeductiveEngine

class ArchitectureAnalyzerUI(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("AI Deductive Architecture Analyzer")
        self.resize(1100, 750)
        
        main_widget = QWidget()
        self.setCentralWidget(main_widget)
        layout = QVBoxLayout(main_widget)
        
        # Header Controls
        header = QHBoxLayout()
        self.btn_load = QPushButton("📂 Phân tích Script Python (.py)")
        self.btn_load.clicked.connect(self.process_file)
        self.lbl_status = QLabel("Trạng thái: Đang chờ...")
        
        header.addWidget(self.btn_load)
        header.addWidget(self.lbl_status)
        header.addStretch()
        layout.addLayout(header)
        
        # Splitter Layout (Trái: Code gốc | Phải: Kết quả bóc tách)
        splitter = QSplitter(Qt.Orientation.Horizontal)
        
        self.txt_code = QTextEdit()
        self.txt_code.setFont(QFont("Consolas", 10))
        self.txt_code.setStyleSheet("background-color: #2b2b2b; color: #a9b7c6;")
        splitter.addWidget(self.txt_code)
        
        self.txt_analysis = QTextEdit()
        self.txt_analysis.setFont(QFont("Consolas", 10))
        self.txt_analysis.setReadOnly(True)
        splitter.addWidget(self.txt_analysis)
        
        splitter.setSizes([500, 600])
        layout.addWidget(splitter)

    def process_file(self):
        filepath, _ = QFileDialog.getOpenFileName(self, "Chọn Script Python", "", "Python Files (*.py)")
        if not filepath: return
            
        self.lbl_status.setText(f"Đang phân tích: {os.path.basename(filepath)}")
        
        try:
            with open(filepath, "r", encoding="utf-8") as f:
                source_code = f.read()
            self.txt_code.setPlainText(source_code)
            
            # --- CHẠY PIPELINE CHUẨN ---
            # 1. Parse AST -> Lấy CPG (Code Property Graph)
            parsed_data = build_node_graph(source_code)
            graph = parsed_data["graph"]
            properties = parsed_data["properties"]
            
            # 2. Extract Tri thức suy diễn
            engine = DeductiveEngine(parsed_data)
            knowledge = engine.analyze_architecture()
            
            # --- HIỂN THỊ KẾT QUẢ ---
            output = "==== DỮ LIỆU NỘI BỘ (CLASS STATE & PROPERTIES) ====\n"
            for cls_scope, props in properties.items():
                if not props: continue
                output += f"🏛️ Class '{cls_scope}':\n"
                for p in props:
                    output += f"  - {p}\n"
                output += "\n"

            output += "==== ĐỒ THỊ CALL-GRAPH (DANH SÁCH KỀ) ====\n"
            for node, edges in graph.items():
                if node == "Global" and not edges: continue
                if not edges: continue
                output += f"🔹 {node}\n"
                for edge in edges:
                    output += f"   ├── gọi ➔ {edge}\n"
                    
            output += "\n==== TRI THỨC SUY DIỄN KIẾN TRÚC ====\n"
            
            output += "🎯 1. LỚP ĐIỀU PHỐI (Facades - Logic nghiệp vụ chính):\n"
            if knowledge["facades"]:
                for f in knowledge["facades"]:
                    output += f"  - Hàm '{f['node']}' điều phối: {', '.join(f['orchestrates'])}\n"
            else:
                output += "  - Không phát hiện hàm sảnh rõ ràng.\n"
                
            output += "\n⚙️ 2. LỚP LÕI THỰC THI (Core Entities - Các thuật toán độc lập):\n"
            if knowledge["cores"]:
                for c in knowledge["cores"]:
                    output += f"  - {c}\n"
            else:
                output += "  - Không có.\n"
                
            output += "\n🔗 3. THƯ VIỆN & PHỤ THUỘC ẨN (External Dependencies):\n"
            if knowledge["dependencies"]:
                for d in knowledge["dependencies"]:
                    output += f"  - {d}\n"
            else:
                output += "  - Không có.\n"

            self.txt_analysis.setPlainText(output)
            
        except Exception as e:
            self.txt_analysis.setPlainText(f"❌ LỖI HỆ THỐNG TRONG QUÁ TRÌNH PARSE: {str(e)}")