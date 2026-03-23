"""
UI Module - Interactive PyQt6 Interface with Graph & Semantic Visualization
"""
import os
import json
from PyQt6.QtWidgets import (QMainWindow, QWidget, QVBoxLayout, QHBoxLayout, 
                             QPushButton, QTextEdit, QLabel, QFileDialog, QSplitter, 
                             QTabWidget, QTreeWidget, QTreeWidgetItem, QProgressBar,
                             QMessageBox, QComboBox, QGroupBox, QTableWidget, 
                             QTableWidgetItem, QGraphicsView, QGraphicsScene, 
                             QGraphicsItem, QGraphicsEllipseItem, QGraphicsLineItem, 
                             QGraphicsTextItem)
from PyQt6.QtCore import Qt, QThread, pyqtSignal, QPointF
from PyQt6.QtGui import QFont, QColor, QPen, QBrush, QPainter, QWheelEvent

import pyqtgraph as pg
import numpy as np

from core_parser import build_advanced_cpg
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
            cpg_data = build_advanced_cpg(self.source_code)
            
            if "error" in cpg_data:
                self.error.emit(cpg_data["error"])
                return
                
            self.progress.emit(60)
            engine = DeductiveEngineV3(cpg_data)
            result = engine.analyze()
            result["_raw_cpg"] = cpg_data  # Gắn kèm raw data để UI dùng
            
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
        self.scale_factor = 1.0
        
        # Cập nhật màu sắc theo Pattern Kiến trúc (Semantic Colors)
        self.semantic_colors = {
            'CONTROLLER': QColor(156, 39, 176),   # Tím
            'SERVICE': QColor(33, 150, 243),      # Xanh dương
            'REPOSITORY': QColor(76, 175, 80),    # Xanh lá
            'FACTORY': QColor(255, 152, 0),       # Cam
            'STRATEGY': QColor(255, 87, 34),      # Cam đậm
            'PURE': QColor(0, 188, 212),          # Cyan
            'IO_BOUND': QColor(244, 67, 54),      # Đỏ (Nguy hiểm / Chậm)
            'DEFAULT': QColor(158, 158, 158)      # Xám
        }
        
    def load_graph(self, cpg_data: dict, patterns: dict = None):
        self.scene.clear()
        self.nodes.clear()
        self.edges.clear()
        
        nodes_data = cpg_data.get('nodes', {})
        if not nodes_data:
            return
            
        positions = self._calculate_layout(nodes_data)
        
        # Vẽ Edges (Data/Call flow)
        for name, node in nodes_data.items():
            for call in node.get('calls', [])[:10]: # Giới hạn vẽ 10 edges mỗi node để tránh rối
                if call in positions:
                    self._draw_edge(positions[name], positions[call], self._is_external(call, nodes_data))
                    
        # Vẽ Nodes
        for name, pos in positions.items():
            pattern_color = self._get_pattern_color(name, patterns)
            self._draw_node(name, pos, pattern_color, nodes_data[name].get('complexity', 1))
                          
        self.scene.setSceneRect(self.scene.itemsBoundingRect().adjusted(-50, -50, 50, 50))
        
    def _calculate_layout(self, nodes: dict) -> dict:
        import random, math
        positions = {}
        width, height = 1000, 800
        
        for name in nodes:
            positions[name] = QPointF(random.uniform(100, width-100), random.uniform(100, height-100))
            
        # Simple Force-directed layout
        for _ in range(40):
            # Lực đẩy (Repulsion)
            for n1, p1 in positions.items():
                for n2, p2 in positions.items():
                    if n1 != n2:
                        dx, dy = p1.x() - p2.x(), p1.y() - p2.y()
                        dist = math.sqrt(dx*dx + dy*dy) + 0.1
                        if dist < 120:
                            force = 300 / dist
                            positions[n1] = QPointF(p1.x() + dx/dist*force, p1.y() + dy/dist*force)
            # Lực kéo (Attraction) từ Calls
            for name, node in nodes.items():
                for call in node.get('calls', []):
                    if call in positions:
                        p1, p2 = positions[name], positions[call]
                        dx, dy = p2.x() - p1.x(), p2.y() - p1.y()
                        dist = math.sqrt(dx*dx + dy*dy) + 0.1
                        force = dist * 0.015
                        positions[name] = QPointF(p1.x() + dx/dist*force, p1.y() + dy/dist*force)
                        positions[call] = QPointF(p2.x() - dx/dist*force, p2.y() - dy/dist*force)
        return positions
        
    def _draw_node(self, name: str, pos: QPointF, color: QColor, complexity: int):
        size = 25 + min(complexity * 2, 25)
        
        ellipse = QGraphicsEllipseItem(pos.x() - size/2, pos.y() - size/2, size, size)
        ellipse.setBrush(QBrush(color))
        ellipse.setPen(QPen(Qt.GlobalColor.white, 2))
        ellipse.setData(0, name)
        ellipse.setFlag(QGraphicsItem.GraphicsItemFlag.ItemIsSelectable)
        ellipse.setCursor(Qt.CursorShape.PointingHandCursor)
        
        text = QGraphicsTextItem(name.split('.')[-1][:15])
        text.setDefaultTextColor(Qt.GlobalColor.white)
        text.setPos(pos.x() - size/2, pos.y() + size/2)
        text.setFont(QFont("Arial", 8, QFont.Weight.Bold))
        
        self.scene.addItem(ellipse)
        self.scene.addItem(text)
        self.nodes[name] = ellipse
        
    def _draw_edge(self, from_pos: QPointF, to_pos: QPointF, is_external: bool):
        line = QGraphicsLineItem(from_pos.x(), from_pos.y(), to_pos.x(), to_pos.y())
        pen = QPen(QColor(255, 87, 34) if is_external else QColor(100, 100, 100, 150), 1)
        if is_external: pen.setStyle(Qt.PenStyle.DashLine)
        line.setPen(pen)
        line.setZValue(-1)
        self.scene.addItem(line)
        self.edges.append(line)
        
    def _is_external(self, call: str, nodes: dict) -> bool:
        return call not in nodes
        
    def _get_pattern_color(self, name: str, patterns: dict) -> QColor:
        if not patterns: return self.semantic_colors['DEFAULT']
        # Ưu tiên màu theo thứ tự kiến trúc
        priority = ['CONTROLLER', 'SERVICE', 'REPOSITORY', 'FACTORY', 'IO_BOUND', 'PURE']
        found_types = []
        for ptype, items in patterns.items():
            for item in items:
                if item.get('node') == name:
                    found_types.append(ptype)
        
        for p in priority:
            if p in found_types:
                return self.semantic_colors.get(p, self.semantic_colors['DEFAULT'])
                
        return self.semantic_colors['DEFAULT']
        
    def mousePressEvent(self, event):
        item = self.itemAt(event.pos())
        if isinstance(item, QGraphicsEllipseItem):
            name = item.data(0)
            if name: self.nodeClicked.emit(name)
        super().mousePressEvent(event)
        
    def wheelEvent(self, event: QWheelEvent):
        zoom_in, zoom_out = 1.15, 1 / 1.15
        if event.angleDelta().y() > 0:
            self.scale(zoom_in, zoom_in)
            self.scale_factor *= zoom_in
        else:
            self.scale(zoom_out, zoom_out)
            self.scale_factor *= zoom_out


class ComplexityPlot(pg.PlotWidget):
    def __init__(self):
        super().__init__()
        self.setBackground('#2b2b2b')
        self.setTitle("Cyclomatic Complexity Distribution", color='w')
        self.setLabel('left', 'Number of Functions', color='w')
        self.setLabel('bottom', 'Complexity Score', color='w')
        self.showGrid(x=True, y=True, alpha=0.3)
        
    def update_plot(self, cpg_data: dict):
        complexities = [n.get('complexity', 1) for n in cpg_data.get('nodes', {}).values()]
        if not complexities: return
        y, x = np.histogram(complexities, bins=15)
        self.clear()
        bar = pg.BarGraphItem(x=x[:-1], height=y, width=0.8, brush='#4CAF50')
        self.addItem(bar)
        self.addLine(x=10, pen=pg.mkPen('r', width=2, style=Qt.PenStyle.DashLine))


class ArchitectureAnalyzerUIV3(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("AI Code Analyzer V3 - Semantic & Graph-based")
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
        self.btn_load.setStyleSheet("padding: 10px; font-weight: bold; background-color: #4CAF50; color: white; border-radius: 4px;")
        self.btn_load.clicked.connect(self.load_file)
        
        self.btn_export = QPushButton("Export JSON")
        self.btn_export.setEnabled(False)
        self.btn_export.clicked.connect(self.export_report)
        
        self.btn_mermaid = QPushButton("Export Mermaid")
        self.btn_mermaid.setEnabled(False)
        self.btn_mermaid.clicked.connect(self.export_mermaid)
        
        self.lbl_status = QLabel("Ready")
        self.lbl_status.setStyleSheet("font-weight: bold; color: #64B5F6;")
        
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
        splitter.setSizes([550, 1050])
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
        self.tree_arch = QTreeWidget()
        self.tree_arch.setHeaderLabels(["Component", "Node / Pattern", "Confidence", "Evidence"])
        self.tree_arch.setColumnWidth(0, 200)
        self.tree_arch.setColumnWidth(1, 200)
        self.tree_arch.setColumnWidth(2, 80)
        layout.addWidget(self.tree_arch)
        self.tabs.addTab(tab, "Architecture Patterns")
        
    def setup_graph_tab(self):
        tab = QWidget()
        layout = QVBoxLayout(tab)
        self.graph_view = InteractiveCallGraph()
        self.graph_view.nodeClicked.connect(self.on_node_clicked)
        layout.addWidget(self.graph_view, stretch=3)
        
        self.lbl_node_details = QTextEdit()
        self.lbl_node_details.setReadOnly(True)
        self.lbl_node_details.setMaximumHeight(200)
        self.lbl_node_details.setHtml("<p style='padding:10px;'>Click a node on the graph to view semantic details...</p>")
        layout.addWidget(self.lbl_node_details, stretch=1)
        self.tabs.addTab(tab, "Semantic Graph")
        
    def setup_complexity_tab(self):
        tab = QWidget()
        layout = QVBoxLayout(tab)
        self.complexity_plot = ComplexityPlot()
        layout.addWidget(self.complexity_plot)
        self.table_complexity = QTableWidget()
        self.table_complexity.setColumnCount(3)
        self.table_complexity.setHorizontalHeaderLabels(["Node Function", "Cyclomatic Complexity", "Risk Level"])
        layout.addWidget(self.table_complexity)
        self.tabs.addTab(tab, "Complexity")
        
    def setup_quality_tab(self):
        tab = QWidget()
        layout = QVBoxLayout(tab)
        
        self.lbl_quality_score = QLabel("Score: -")
        self.lbl_quality_score.setAlignment(Qt.AlignmentFlag.AlignCenter)
        layout.addWidget(self.lbl_quality_score)
        
        split = QSplitter(Qt.Orientation.Vertical)
        
        sec_group = QGroupBox("Security & Taint Analysis (Dangerous Flows)")
        sec_layout = QVBoxLayout(sec_group)
        self.txt_security = QTextEdit(); self.txt_security.setReadOnly(True)
        sec_layout.addWidget(self.txt_security)
        split.addWidget(sec_group)
        
        recs_group = QGroupBox("Architectural Recommendations")
        recs_layout = QVBoxLayout(recs_group)
        self.txt_recs = QTextEdit(); self.txt_recs.setReadOnly(True)
        recs_layout.addWidget(self.txt_recs)
        split.addWidget(recs_group)
        
        layout.addWidget(split)
        self.tabs.addTab(tab, "Quality & Security")
        
    def setup_rawdata_tab(self):
        tab = QWidget()
        layout = QVBoxLayout(tab)
        self.txt_raw = QTextEdit(); self.txt_raw.setReadOnly(True)
        self.txt_raw.setFont(QFont("Consolas", 9))
        layout.addWidget(self.txt_raw)
        self.tabs.addTab(tab, "Raw CPG JSON")
        
    def load_file(self):
        filepath, _ = QFileDialog.getOpenFileName(self, "Select Python Script", "", "Python Files (*.py)")
        if not filepath: return
        try:
            with open(filepath, "r", encoding="utf-8") as f:
                source_code = f.read()
            self.txt_code.setPlainText(source_code)
            self.lbl_status.setText(f"Analyzing: {os.path.basename(filepath)}...")
            self.progress.setVisible(True); self.progress.setValue(0)
            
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
        self.btn_export.setEnabled(True); self.btn_mermaid.setEnabled(True)
        self.update_ui(result)
        
    def on_analysis_error(self, error_msg):
        self.progress.setVisible(False)
        self.lbl_status.setText("Analysis Failed")
        QMessageBox.critical(self, "Error", error_msg)
        
    def update_ui(self, result):
        cpg = result.get("_raw_cpg", {})
        patterns = result.get("patterns", {})
        
        self.update_overview(result)
        self.update_architecture(patterns)
        self.graph_view.load_graph(cpg, patterns)
        self.update_complexity(cpg)
        self.update_quality(result)
        self.txt_raw.setPlainText(json.dumps(result, indent=2, default=str))
        
    def update_overview(self, result):
        stats = result.get("statistics", {})
        deps = result.get("dependencies", {})
        text = f"""
        <h2 style='color: #4CAF50;'>Semantic Analysis Overview</h2>
        <h3>Codebase Statistics</h3>
        <ul>
            <li><b>Total Nodes:</b> {stats.get('total_nodes', 0)}</li>
            <li><b>Functions/Methods:</b> {stats.get('functions', 0) + stats.get('methods', 0)}</li>
            <li><b>Classes:</b> {stats.get('classes', 0)}</li>
            <li><b>Average Complexity:</b> {stats.get('avg_complexity', 0):.2f}</li>
            <li><b>Pattern Coverage:</b> {stats.get('pattern_coverage', 0)*100:.1f}%</li>
        </ul>
        <h3>Dependencies</h3>
        <ul>
            <li><b>Entry Points:</b> {len(deps.get('entry_points', []))}</li>
            <li><b>External Dependencies:</b> {len(deps.get('external', []))}</li>
            <li><b>Circular Dependencies:</b> {len(deps.get('circular_dependencies', []))}</li>
        </ul>
        """
        self.txt_overview.setHtml(text)
        
    def update_architecture(self, patterns):
        self.tree_arch.clear()
        for p_type, items in patterns.items():
            if not items: continue
            
            parent = QTreeWidgetItem(self.tree_arch)
            parent.setText(0, p_type)
            parent.setText(1, f"{len(items)} nodes")
            
            for item in items:
                child = QTreeWidgetItem(parent)
                child.setText(0, "")
                child.setText(1, item.get('node', 'Unknown'))
                child.setText(2, str(item.get('confidence', 0)))
                # Join evidences with a separator
                evidences = " | ".join(item.get('evidence', []))
                child.setText(3, evidences)
        self.tree_arch.expandAll()
        
    def on_node_clicked(self, node_name):
        cpg = self.current_result.get("_raw_cpg", {})
        node = cpg.get("nodes", {}).get(node_name, {})
        patterns = self.current_result.get("patterns", {})
        
        # Lấy Patterns liên quan đến node này
        node_patterns = []
        for p_type, items in patterns.items():
            for item in items:
                if item.get('node') == node_name:
                    evidence_html = "<ul>" + "".join([f"<li>{e}</li>" for e in item.get('evidence', [])]) + "</ul>"
                    node_patterns.append(f"<b>{p_type}</b> (Confidence: {item.get('confidence')}): {evidence_html}")
                    
        pattern_str = "<br>".join(node_patterns) if node_patterns else "<i>No specific architectural patterns detected.</i>"
        
        details = f"""
        <h3 style='color: #64B5F6;'>{node_name}</h3>
        <b>Type:</b> {node.get('type', 'Unknown')} &nbsp;|&nbsp; <b>Complexity:</b> {node.get('complexity', 1)}<br>
        <b>Dependencies:</b> Calls {len(node.get('calls', []))} nodes, Called by {len(node.get('called_by', []))} nodes.<br>
        <hr>
        <h4 style='color: #FF9800;'>Detected Patterns & Semantic Evidence:</h4>
        {pattern_str}
        """
        self.lbl_node_details.setHtml(details)
        
    def update_complexity(self, cpg):
        self.complexity_plot.update_plot(cpg)
        nodes = [(n, info.get('complexity', 1)) for n, info in cpg.get('nodes', {}).items()]
        nodes.sort(key=lambda x: x[1], reverse=True)
        
        self.table_complexity.setRowCount(min(len(nodes), 20))
        for i, (name, cpx) in enumerate(nodes[:20]):
            self.table_complexity.setItem(i, 0, QTableWidgetItem(name))
            self.table_complexity.setItem(i, 1, QTableWidgetItem(str(cpx)))
            risk = "HIGH" if cpx > 10 else "MEDIUM" if cpx > 5 else "LOW"
            risk_item = QTableWidgetItem(risk)
            risk_item.setForeground(QColor("red") if risk == "HIGH" else QColor("orange") if risk == "MEDIUM" else QColor("green"))
            self.table_complexity.setItem(i, 2, risk_item)
            
    def update_quality(self, result):
        cpg = result.get("_raw_cpg", {})
        stats = result.get("statistics", {})
        recs = result.get("recommendations", [])
        taint = cpg.get("taint_analysis", {})
        dangerous_flows = taint.get("dangerous_flows", [])
        
        # Chấm điểm tự động dựa trên Data
        score = 100
        high_cpx = sum(1 for n in cpg.get('nodes', {}).values() if n.get('complexity', 1) > 10)
        score -= (high_cpx * 5)
        score -= (len(dangerous_flows) * 15)
        score -= (len(result.get('dependencies', {}).get('circular_dependencies', [])) * 10)
        score = max(0, min(100, score))
        
        color = "#4CAF50" if score >= 80 else "#FF9800" if score >= 60 else "#f44336"
        self.lbl_quality_score.setText(f"Codebase Health Score: {score}/100")
        self.lbl_quality_score.setStyleSheet(f"color: {color}; font-size: 16pt; font-weight: bold; padding: 10px;")
        
        # Security & Taint
        if dangerous_flows:
            sec_text = ""
            for flow in dangerous_flows:
                sec_text += f"🔴 <b>[{flow.get('risk_level', 'HIGH')}] {flow.get('sink_type')}</b> at line {flow.get('line')}\n"
                sec_text += f"   - Sink Function: {flow.get('sink_function')}\n"
                sec_text += f"   - Tainted Arg: {flow.get('tainted_arg')}\n"
                sec_text += f"   - Propagation Chain: {' -> '.join(flow.get('propagation_chain', []))}\n\n"
        else:
            sec_text = "✅ No critical security data flows detected."
        self.txt_security.setHtml(sec_text.replace('\n', '<br>'))
        
        # Recommendations
        recs_text = "<br><br>".join([f"💡 {r}" for r in recs]) or "✅ Architecture looks clean. No major recommendations."
        self.txt_recs.setHtml(recs_text)
        
    def export_report(self):
        if not self.current_result: return
        filepath, _ = QFileDialog.getSaveFileName(self, "Export Report", "report.json", "JSON (*.json)")
        if filepath:
            with open(filepath, 'w', encoding='utf-8') as f:
                json.dump(self.current_result, f, indent=2, default=str)
            QMessageBox.information(self, "Success", "Report exported!")
            
    def export_mermaid(self):
        if not self.current_result: return
        cpg = self.current_result.get("_raw_cpg", {})
        lines = ["graph TD"]
        for name, node in cpg.get("nodes", {}).items():
            safe_name = name.replace('.', '_').replace('<', '_').replace('>', '_')
            lines.append(f"    {safe_name}[{name}]")
            for call in node.get("calls", [])[:8]:
                safe_call = call.replace('.', '_').replace('<', '_').replace('>', '_')
                lines.append(f"    {safe_name} --> {safe_call}")
                
        filepath, _ = QFileDialog.getSaveFileName(self, "Export Mermaid", "graph.mmd", "Mermaid (*.mmd)")
        if filepath:
            with open(filepath, 'w', encoding='utf-8') as f:
                f.write("\n".join(lines))
            QMessageBox.information(self, "Success", "Mermaid diagram exported!")