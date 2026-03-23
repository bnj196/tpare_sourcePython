"""
UI Module - Interactive PyQt6 Interface with Graph Visualization
"""
import os
import json
from PyQt6.QtWidgets import (QMainWindow, QWidget, QVBoxLayout, QHBoxLayout, 
                             QPushButton, QTextEdit, QLabel, QFileDialog, QSplitter, 
                             QTabWidget, QTreeWidget, QTreeWidgetItem, QProgressBar,
                             QMessageBox, QComboBox, QGroupBox, QGridLayout,
                             QTableWidget, QTableWidgetItem, QHeaderView, QGraphicsView,
                             QGraphicsScene, QGraphicsItem, QGraphicsEllipseItem,
                             QGraphicsLineItem, QGraphicsTextItem)
from PyQt6.QtCore import Qt, QThread, pyqtSignal, QRectF, QPointF, QTimer
from PyQt6.QtGui import QFont, QColor, QPen, QBrush, QPainter, QWheelEvent

import pyqtgraph as pg
import numpy as np

from core_parser import build_universal_cpg
from deductive_engine import DeductiveEngineV3, PatternType


class AnalysisWorker(QThread):
    finished = pyqtSignal(dict)
    error = pyqtSignal(str)
    progress = pyqtSignal(int)
    
    def __init__(self, source_code):
        super().__init__()
        self.source_code = source_code
        
    def run(self):
        try:
            self.progress.emit(25)
            cpg_data = build_universal_cpg(self.source_code)
            
            if "error" in cpg_data:
                self.error.emit(cpg_data["error"])
                return
                
            self.progress.emit(75)
            engine = DeductiveEngineV3(cpg_data)
            result = engine.analyze()
            result["_raw_cpg"] = cpg_data
            
            self.progress.emit(100)
            self.finished.emit(result)
        except Exception as e:
            self.error.emit(str(e))


class InteractiveCallGraph(QGraphicsView):
    nodeClicked = pyqtSignal(str)
    
    def __init__(self, parent=None):
        super().__init__(parent)
        self.scene = QGraphicsScene()
        self.setScene(self.scene)
        self.setRenderHint(QPainter.RenderHint.Antialiasing)
        self.setDragMode(QGraphicsView.DragMode.ScrollHandDrag)
        self.setTransformationAnchor(QGraphicsView.ViewportAnchor.AnchorUnderMouse)
        
        self.nodes = {}
        self.edges = []
        self.node_positions = {}
        self.scale_factor = 1.0
        
        self.type_colors = {
            'FUNCTION': QColor(100, 149, 237),
            'METHOD': QColor(60, 179, 113),
            'CLASS': QColor(255, 165, 0),
            'LAMBDA': QColor(221, 160, 221),
            'COROUTINE': QColor(255, 99, 71),
            'PURE': QColor(135, 206, 250),
            'IO_BOUND': QColor(255, 215, 0),
            'CPU_BOUND': QColor(220, 20, 60),
        }
        
    def load_graph(self, cpg_data: dict, patterns: dict = None):
        self.scene.clear()
        self.nodes.clear()
        self.edges.clear()
        
        nodes_data = cpg_data.get('nodes', {})
        if not nodes_data:
            return
            
        positions = self._calculate_layout(nodes_data)
        
        for name, node in nodes_data.items():
            for call in node.get('calls', [])[:5]:
                if call in positions:
                    self._draw_edge(positions[name], positions[call], 
                                  self._is_external(call, nodes_data))
                    
        for name, pos in positions.items():
            node_type = nodes_data[name].get('type', 'FUNCTION')
            pattern_color = self._get_pattern_color(name, patterns)
            self._draw_node(name, pos, node_type, pattern_color, 
                          nodes_data[name].get('complexity', 1))
                          
        self.scene.setSceneRect(self.scene.itemsBoundingRect().adjusted(-50, -50, 50, 50))
        
    def _calculate_layout(self, nodes: dict) -> dict:
        import random
        import math
        
        positions = {}
        width = 800
        height = 600
        
        for name in nodes:
            positions[name] = QPointF(
                random.uniform(100, width-100),
                random.uniform(100, height-100)
            )
            
        for _ in range(50):
            for n1, p1 in positions.items():
                for n2, p2 in positions.items():
                    if n1 != n2:
                        dx = p1.x() - p2.x()
                        dy = p1.y() - p2.y()
                        dist = math.sqrt(dx*dx + dy*dy) + 0.1
                        if dist < 150:
                            force = 500 / dist
                            positions[n1] = QPointF(p1.x() + dx/dist*force, 
                                                   p1.y() + dy/dist*force)
                            
            for name, node in nodes.items():
                for call in node.get('calls', []):
                    if call in positions:
                        p1 = positions[name]
                        p2 = positions[call]
                        dx = p2.x() - p1.x()
                        dy = p2.y() - p1.y()
                        dist = math.sqrt(dx*dx + dy*dy) + 0.1
                        force = dist * 0.01
                        positions[name] = QPointF(p1.x() + dx/dist*force,
                                                   p1.y() + dy/dist*force)
                        positions[call] = QPointF(p2.x() - dx/dist*force,
                                                  p2.y() - dy/dist*force)
                                                  
        return positions
        
    def _draw_node(self, name: str, pos: QPointF, node_type: str, 
                   color: QColor, complexity: int):
        size = 30 + min(complexity * 3, 30)
        
        ellipse = QGraphicsEllipseItem(pos.x() - size/2, pos.y() - size/2, size, size)
        ellipse.setBrush(QBrush(color))
        ellipse.setPen(QPen(Qt.GlobalColor.black, 2))
        ellipse.setData(0, name)
        ellipse.setFlag(QGraphicsItem.GraphicsItemFlag.ItemIsSelectable)
        ellipse.setCursor(Qt.CursorShape.PointingHandCursor)
        
        text = QGraphicsTextItem(name.split('.')[-1][:15])
        text.setPos(pos.x() - size/2, pos.y() + size/2 + 5)
        text.setFont(QFont("Arial", 8))
        
        type_indicator = QGraphicsEllipseItem(pos.x() + size/2 - 8, pos.y() - size/2, 8, 8)
        type_indicator.setBrush(QBrush(Qt.GlobalColor.white))
        
        self.scene.addItem(ellipse)
        self.scene.addItem(text)
        self.scene.addItem(type_indicator)
        self.nodes[name] = ellipse
        
    def _draw_edge(self, from_pos: QPointF, to_pos: QPointF, is_external: bool):
        line = QGraphicsLineItem(from_pos.x(), from_pos.y(), to_pos.x(), to_pos.y())
        
        if is_external:
            pen = QPen(QColor(255, 0, 0), 1, Qt.PenStyle.DashLine)
        else:
            pen = QPen(QColor(100, 100, 100), 1, Qt.PenStyle.SolidLine)
            
        line.setPen(pen)
        line.setZValue(-1)
        self.scene.addItem(line)
        self.edges.append(line)
        
    def _is_external(self, call: str, nodes: dict) -> bool:
        return call not in nodes
        
    def _get_pattern_color(self, name: str, patterns: dict) -> QColor:
        if not patterns:
            return self.type_colors.get('FUNCTION', QColor(200, 200, 200))
            
        for ptype, items in patterns.items():
            for item in items:
                if item.get('node') == name or item.get('name') == name:
                    if ptype == PatternType.PURE.name:
                        return self.type_colors['PURE']
                    elif ptype == PatternType.IO_BOUND.name:
                        return self.type_colors['IO_BOUND']
                    elif ptype == PatternType.CPU_BOUND.name:
                        return self.type_colors['CPU_BOUND']
                        
        return self.type_colors.get('FUNCTION', QColor(200, 200, 200))
        
    def mousePressEvent(self, event):
        item = self.itemAt(event.pos())
        if isinstance(item, QGraphicsEllipseItem):
            name = item.data(0)
            if name:
                self.nodeClicked.emit(name)
        super().mousePressEvent(event)
        
    def wheelEvent(self, event: QWheelEvent):
        zoom_in = 1.15
        zoom_out = 1 / zoom_in
        
        if event.angleDelta().y() > 0:
            self.scale(zoom_in, zoom_in)
            self.scale_factor *= zoom_in
        else:
            self.scale(zoom_out, zoom_out)
            self.scale_factor *= zoom_out


class ComplexityPlot(pg.PlotWidget):
    def __init__(self):
        super().__init__()
        self.setBackground('w')
        self.setTitle("Cyclomatic Complexity Distribution")
        self.setLabel('left', 'Number of Functions')
        self.setLabel('bottom', 'Complexity Score')
        self.showGrid(x=True, y=True)
        
    def update_plot(self, cpg_data: dict):
        complexities = [n.get('complexity', 1) for n in cpg_data.get('nodes', {}).values()]
        
        if not complexities:
            return
            
        y, x = np.histogram(complexities, bins=20)
        
        self.clear()
        bar = pg.BarGraphItem(x=x[:-1], height=y, width=0.8, brush='steelblue')
        self.addItem(bar)
        self.addLine(x=10, pen=pg.mkPen('r', width=2, style=Qt.PenStyle.DashLine))


class ArchitectureAnalyzerUIV3(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("AI Code Analyzer V3 - Universal Static Analysis")
        self.resize(1600, 1000)
        self.current_result = None
        self.setup_ui()
        
    def setup_ui(self):
        main_widget = QWidget()
        self.setCentralWidget(main_widget)
        layout = QVBoxLayout(main_widget)
        
        header = QGroupBox("Controls")
        header_layout = QHBoxLayout(header)
        
        self.btn_load = QPushButton("Load Python Script")
        self.btn_load.setStyleSheet("""
            QPushButton {
                padding: 10px 20px;
                font-weight: bold;
                background-color: #4CAF50;
                color: white;
                border-radius: 5px;
            }
            QPushButton:hover { background-color: #45a049; }
        """)
        self.btn_load.clicked.connect(self.load_file)
        
        self.btn_export = QPushButton("Export Report")
        self.btn_export.setEnabled(False)
        self.btn_export.clicked.connect(self.export_report)
        
        self.btn_mermaid = QPushButton("Export Mermaid")
        self.btn_mermaid.setEnabled(False)
        self.btn_mermaid.clicked.connect(self.export_mermaid)
        
        self.lbl_status = QLabel("Ready")
        self.lbl_status.setStyleSheet("font-weight: bold; color: #2196F3;")
        
        self.progress = QProgressBar()
        self.progress.setVisible(False)
        
        header_layout.addWidget(self.btn_load)
        header_layout.addWidget(self.btn_export)
        header_layout.addWidget(self.btn_mermaid)
        header_layout.addWidget(self.lbl_status)
        header_layout.addStretch()
        header_layout.addWidget(self.progress)
        
        layout.addWidget(header)
        
        splitter = QSplitter(Qt.Orientation.Horizontal)
        
        left_panel = QGroupBox("Source Code")
        left_layout = QVBoxLayout(left_panel)
        self.txt_code = QTextEdit()
        self.txt_code.setFont(QFont("JetBrains Mono", 10))
        self.txt_code.setStyleSheet("background-color: #1e1e1e; color: #d4d4d4;")
        left_layout.addWidget(self.txt_code)
        splitter.addWidget(left_panel)
        
        self.tabs = QTabWidget()
        self.setup_overview_tab()
        self.setup_architecture_tab()
        self.setup_graph_tab()
        self.setup_complexity_tab()
        self.setup_quality_tab()
        self.setup_rawdata_tab()
        
        splitter.addWidget(self.tabs)
        splitter.setSizes([500, 1100])
        layout.addWidget(splitter)
        
    def setup_overview_tab(self):
        tab = QWidget()
        layout = QVBoxLayout(tab)
        self.txt_overview = QTextEdit()
        self.txt_overview.setReadOnly(True)
        layout.addWidget(self.txt_overview)
        self.tabs.addTab(tab, "Overview")
        
    def setup_architecture_tab(self):
        tab = QWidget()
        layout = QVBoxLayout(tab)
        
        self.lbl_arch_type = QLabel("Architecture: Not analyzed")
        self.lbl_arch_type.setStyleSheet("font-size: 14pt; font-weight: bold; color: #673AB7;")
        layout.addWidget(self.lbl_arch_type)
        
        self.tree_arch = QTreeWidget()
        self.tree_arch.setHeaderLabels(["Component", "Type", "Confidence", "Details"])
        self.tree_arch.setColumnWidth(0, 300)
        layout.addWidget(self.tree_arch)
        
        self.tabs.addTab(tab, "Architecture")
        
    def setup_graph_tab(self):
        tab = QWidget()
        layout = QVBoxLayout(tab)
        
        controls = QHBoxLayout()
        self.combo_layout = QComboBox()
        self.combo_layout.addItems(["Force-Directed", "Hierarchical", "Circular"])
        self.combo_layout.currentTextChanged.connect(self.reload_graph)
        
        self.combo_filter = QComboBox()
        self.combo_filter.addItems(["All", "Pure Functions", "IO Bound", "CPU Bound", "Recursive"])
        self.combo_filter.currentTextChanged.connect(self.reload_graph)
        
        controls.addWidget(QLabel("Layout:"))
        controls.addWidget(self.combo_layout)
        controls.addWidget(QLabel("Filter:"))
        controls.addWidget(self.combo_filter)
        controls.addStretch()
        
        layout.addLayout(controls)
        
        self.graph_view = InteractiveCallGraph()
        self.graph_view.nodeClicked.connect(self.on_node_clicked)
        layout.addWidget(self.graph_view)
        
        self.lbl_node_details = QLabel("Click a node to view details")
        self.lbl_node_details.setStyleSheet("padding: 10px; background-color: #f0f0f0;")
        layout.addWidget(self.lbl_node_details)
        
        self.tabs.addTab(tab, "Interactive Graph")
        
    def setup_complexity_tab(self):
        tab = QWidget()
        layout = QVBoxLayout(tab)
        
        self.complexity_plot = ComplexityPlot()
        layout.addWidget(self.complexity_plot)
        
        self.table_complexity = QTableWidget()
        self.table_complexity.setColumnCount(3)
        self.table_complexity.setHorizontalHeaderLabels(["Function", "Complexity", "Risk"])
        layout.addWidget(self.table_complexity)
        
        self.tabs.addTab(tab, "Complexity")
        
    def setup_quality_tab(self):
        tab = QWidget()
        layout = QVBoxLayout(tab)
        
        self.lbl_quality_score = QLabel("Score: -")
        self.lbl_quality_score.setStyleSheet("font-size: 16pt; font-weight: bold;")
        self.lbl_quality_score.setAlignment(Qt.AlignmentFlag.AlignCenter)
        layout.addWidget(self.lbl_quality_score)
        
        split = QSplitter(Qt.Orientation.Vertical)
        
        issues_group = QGroupBox("Issues")
        issues_layout = QVBoxLayout(issues_group)
        self.txt_issues = QTextEdit()
        self.txt_issues.setReadOnly(True)
        issues_layout.addWidget(self.txt_issues)
        split.addWidget(issues_group)
        
        security_group = QGroupBox("Security")
        security_layout = QVBoxLayout(security_group)
        self.txt_security = QTextEdit()
        self.txt_security.setReadOnly(True)
        security_layout.addWidget(self.txt_security)
        split.addWidget(security_group)
        
        recs_group = QGroupBox("Recommendations")
        recs_layout = QVBoxLayout(recs_group)
        self.txt_recs = QTextEdit()
        self.txt_recs.setReadOnly(True)
        recs_layout.addWidget(self.txt_recs)
        split.addWidget(recs_group)
        
        layout.addWidget(split)
        self.tabs.addTab(tab, "Quality")
        
    def setup_rawdata_tab(self):
        tab = QWidget()
        layout = QVBoxLayout(tab)
        self.txt_raw = QTextEdit()
        self.txt_raw.setReadOnly(True)
        self.txt_raw.setFont(QFont("Consolas", 9))
        layout.addWidget(self.txt_raw)
        self.tabs.addTab(tab, "Raw Data")
        
    def load_file(self):
        filepath, _ = QFileDialog.getOpenFileName(
            self, "Select Python Script", "", 
            "Python Files (*.py);;All Files (*)"
        )
        if not filepath:
            return
            
        try:
            with open(filepath, "r", encoding="utf-8") as f:
                source_code = f.read()
            self.txt_code.setPlainText(source_code)
            self.lbl_status.setText(f"Analyzing: {os.path.basename(filepath)}...")
            self.progress.setVisible(True)
            self.progress.setValue(0)
            
            self.worker = AnalysisWorker(source_code)
            self.worker.progress.connect(self.progress.setValue)
            self.worker.finished.connect(self.on_analysis_complete)
            self.worker.error.connect(self.on_analysis_error)
            self.worker.start()
            
        except Exception as e:
            QMessageBox.critical(self, "Error", f"Failed to load: {str(e)}")
            
    def on_analysis_complete(self, result):
        self.current_result = result
        self.progress.setVisible(False)
        self.lbl_status.setText("Analysis Complete")
        self.btn_export.setEnabled(True)
        self.btn_mermaid.setEnabled(True)
        self.update_ui(result)
        
    def on_analysis_error(self, error_msg):
        self.progress.setVisible(False)
        self.lbl_status.setText("Analysis Failed")
        QMessageBox.critical(self, "Error", error_msg)
        
    def update_ui(self, result):
        cpg = result.get("_raw_cpg", {})
        arch = result.get("architecture", {})
        patterns = result.get("patterns", {})
        quality = result.get("quality", {})
        
        self.update_overview(cpg, arch, patterns)
        self.update_architecture(arch)
        self.update_graph(cpg, patterns)
        self.update_complexity(cpg)
        self.update_quality(quality, result.get("security", []), result.get("recommendations", []))
        self.txt_raw.setPlainText(json.dumps(result, indent=2, default=str))
        
    def update_overview(self, cpg, arch, patterns):
        stats = cpg.get("statistics", {})
        text = f"""
<h2>Analysis Overview</h2>
<h3>Statistics</h3>
<ul>
<li>Functions: {stats.get('functions', 0)}</li>
<li>Classes: {stats.get('classes', 0)}</li>
<li>Methods: {stats.get('methods', 0)}</li>
<li>Avg Complexity: {stats.get('avg_complexity', 0):.2f}</li>
</ul>
<h3>Architecture: {arch.get('type', 'Unknown')}</h3>
"""
        self.txt_overview.setHtml(text)
        
    def update_architecture(self, arch):
        self.lbl_arch_type.setText(f"Architecture: {arch.get('type', 'Unknown')}")
        self.tree_arch.clear()
        
        for layer_name, items in arch.items():
            if isinstance(items, list) and layer_name != 'type':
                item = QTreeWidgetItem(self.tree_arch)
                item.setText(0, layer_name.replace('_', ' ').title())
                item.setText(1, "Layer")
                
                for node in items:
                    child = QTreeWidgetItem(item)
                    child.setText(0, node.get('name', 'Unknown'))
                    child.setText(1, node.get('type', 'Unknown'))
                    child.setText(2, str(node.get('confidence', 0)))
                    
        self.tree_arch.expandAll()
        
    def update_graph(self, cpg, patterns):
        self.graph_view.load_graph(cpg, patterns)
        
    def reload_graph(self):
        if self.current_result:
            self.update_graph(self.current_result.get("_raw_cpg", {}), 
                            self.current_result.get("patterns", {}))
                            
    def on_node_clicked(self, node_name):
        cpg = self.current_result.get("_raw_cpg", {})
        node = cpg.get("nodes", {}).get(node_name, {})
        
        details = f"""
<b>{node_name}</b><br>
Type: {node.get('type', 'Unknown')}<br>
Complexity: {node.get('complexity', 1)}<br>
Lines: {node.get('line_start', 0)}-{node.get('line_end', 0)}<br>
Calls: {len(node.get('calls', []))}<br>
Called by: {len(node.get('called_by', []))}
"""
        self.lbl_node_details.setText(details)
        
    def update_complexity(self, cpg):
        self.complexity_plot.update_plot(cpg)
        
        nodes = [(n, info.get('complexity', 1)) 
                for n, info in cpg.get('nodes', {}).items()]
        nodes.sort(key=lambda x: x[1], reverse=True)
        
        self.table_complexity.setRowCount(min(len(nodes), 20))
        for i, (name, cpx) in enumerate(nodes[:20]):
            self.table_complexity.setItem(i, 0, QTableWidgetItem(name))
            self.table_complexity.setItem(i, 1, QTableWidgetItem(str(cpx)))
            risk = "High" if cpx > 10 else "Medium" if cpx > 5 else "Low"
            self.table_complexity.setItem(i, 2, QTableWidgetItem(risk))
            
    def update_quality(self, quality, security, recs):
        score = quality.get("score", 0)
        color = "#4CAF50" if score >= 80 else "#FF9800" if score >= 60 else "#f44336"
        self.lbl_quality_score.setText(f"Quality Score: {score}/100")
        self.lbl_quality_score.setStyleSheet(f"color: {color}; font-size: 16pt; font-weight: bold;")
        
        issues = "\\n".join([f"⚠️ {i}" for i in quality.get("issues", [])]) or "✅ No issues"
        self.txt_issues.setPlainText(issues)
        
        sec = "\\n\\n".join([f"🔴 [{s.get('severity')}] {s.get('risk')}" for s in security]) or "✅ No security risks"
        self.txt_security.setPlainText(sec)
        
        recs_text = "\\n".join([f"💡 {r}" for r in recs]) or "✅ No recommendations"
        self.txt_recs.setPlainText(recs_text)
        
    def export_report(self):
        if not self.current_result:
            return
        filepath, _ = QFileDialog.getSaveFileName(
            self, "Export Report", "report.json", "JSON (*.json)"
        )
        if filepath:
            with open(filepath, 'w') as f:
                json.dump(self.current_result, f, indent=2, default=str)
            QMessageBox.information(self, "Success", "Report exported!")
            
    def export_mermaid(self):
        if not self.current_result:
            return
            
        cpg = self.current_result.get("_raw_cpg", {})
        lines = ["graph TD"]
        
        for name, node in cpg.get("nodes", {}).items():
            safe_name = name.replace('.', '_').replace('<', '_').replace('>', '_')
            lines.append(f"    {safe_name}[{name}]")
            
            for call in node.get("calls", [])[:5]:
                safe_call = call.replace('.', '_').replace('<', '_').replace('>', '_')
                lines.append(f"    {safe_name} --> {safe_call}")
                
        mermaid = "\\n".join(lines)
        
        filepath, _ = QFileDialog.getSaveFileName(
            self, "Export Mermaid", "graph.mmd", "Mermaid (*.mmd)"
        )
        if filepath:
            with open(filepath, 'w') as f:
                f.write(mermaid)
            QMessageBox.information(self, "Success", "Mermaid diagram exported!")
