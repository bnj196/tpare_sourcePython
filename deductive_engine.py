"""
Deductive Engine Module - Pattern Recognition & Architecture Analysis (Semantic & Graph-based)
"""
from typing import Dict, List, Set, Any, Tuple, Optional
from dataclasses import dataclass, field
from enum import Enum, auto
from collections import defaultdict
import re


class PatternType(Enum):
    FACADE = auto()
    STRATEGY = auto()
    FACTORY = auto()
    SINGLETON = auto()
    OBSERVER = auto()
    DECORATOR = auto()
    COMMAND = auto()
    REPOSITORY = auto()
    SERVICE = auto()
    CONTROLLER = auto()
    UTILS = auto()
    MAIN = auto()
    RECURSIVE = auto()
    ITERATIVE = auto()
    GENERATOR = auto()
    ASYNC = auto()
    PURE = auto()
    IMPURE = auto()
    IO_BOUND = auto()
    CPU_BOUND = auto()
    DATA_PROCESSOR = auto()
    ORCHESTRATOR = auto()


@dataclass
class InferenceRule:
    name: str
    condition: callable
    weight: float = 1.0
    description: str = ""


@dataclass
class DetectedPattern:
    pattern_type: PatternType
    node_name: str
    confidence: float
    evidence: List[str]
    related_nodes: List[str]


class DeductiveEngineV3:
    """Engine suy diễn động - phát hiện patterns dựa trên Semantic Graph & Data Flow"""
    
    def __init__(self, cpg_data: Dict[str, Any]):
        self.nodes = cpg_data.get('nodes', {})
        self.imports = cpg_data.get('imports', {})
        self.class_hierarchy = cpg_data.get('class_hierarchy', {})
        self.taint_analysis = cpg_data.get('taint_analysis', {})
        self.patterns: List[DetectedPattern] = []
        self.rules: List[InferenceRule] = self._init_rules()
        
    def _init_rules(self) -> List[InferenceRule]:
        return [
            InferenceRule("FacadeDetector", self._detect_facade, 0.9, "Điều phối luồng qua nhiều internal nodes"),
            InferenceRule("FactoryDetector", self._detect_factory, 0.85, "Khởi tạo đối tượng qua CFG branches"),
            InferenceRule("StrategyDetector", self._detect_strategy, 0.9, "Tham số đầu vào được thực thi như callable"),
            InferenceRule("SingletonDetector", self._detect_singleton, 0.8, "Kiểm soát instance qua class state"),
            InferenceRule("RepositoryDetector", self._detect_repository, 0.9, "Luồng dữ liệu chạm vào DB/IO Sinks"),
            InferenceRule("ServiceDetector", self._detect_service, 0.8, "Chứa business logic, gọi repository"),
            InferenceRule("ControllerDetector", self._detect_controller, 0.8, "Entry point của request, gọi service"),
            InferenceRule("ObserverDetector", self._detect_observer, 0.85, "State mutation (register) & Iterative notification"),
            InferenceRule("RecursiveDetector", self._detect_recursive, 1.0, "Graph cycle trên call edges"),
            InferenceRule("MainLoopDetector", self._detect_main_loop, 0.9, "CFG chứa loop điều khiển flow chính"),
            InferenceRule("GeneratorDetector", self._detect_generator, 1.0, "Tạo lazy sequence (yield)"),
            InferenceRule("AsyncDetector", self._detect_async, 1.0, "Coroutines / await operations"),
            InferenceRule("PureFunctionDetector", self._detect_pure_function, 0.9, "Taint Level CLEAN, không global side-effects"),
            InferenceRule("IOBoundDetector", self._detect_io_bound, 0.9, "Chứa IO Sinks/Sources"),
            InferenceRule("CPUBoundDetector", self._detect_cpu_bound, 0.8, "Nested loops trong CFG, heavy logic symbols"),
            InferenceRule("DataProcessorDetector", self._detect_data_processor, 0.85, "Biến đổi map/reduce trên data flow"),
            InferenceRule("MainEntryDetector", self._detect_main_entry, 0.95, "Entry block của chương trình"),
            InferenceRule("UtilsDetector", self._detect_utils, 0.75, "Hàm pure được gọi từ nhiều context"),
        ]

    # --- GRAPH TRAVERSAL HELPERS ---
    
    def _trace_data_flow(self, var_name: str, expressions: List[Dict]) -> List[str]:
        """Truy vết xem một biến đi qua những phép toán/biến nào (Forward Trace)"""
        flow_path = [var_name]
        visited = set()
        
        while True:
            added = False
            for expr in expressions:
                edges = expr.get('data_flow_edges', [])
                for src, tgt in edges:
                    if src in flow_path and tgt not in flow_path and tgt not in visited:
                        flow_path.append(tgt)
                        visited.add(tgt)
                        added = True
            if not added:
                break
        return flow_path

    def _is_executed(self, var_name: str, expressions: List[Dict]) -> bool:
        """Kiểm tra xem một biến có bị gọi như một hàm không (ví dụ: var_name())"""
        flow_path = self._trace_data_flow(var_name, expressions)
        for expr in expressions:
            if expr.get('operator') == 'call':
                # Nếu biến nằm trong flow_path được sử dụng làm target của một call
                operands = expr.get('operands', [])
                for op in operands:
                    if op.get('name') in flow_path and op.get('type') == 'variable':
                        return True
        return False

    def _has_cfg_branches(self, cfg_blocks: Dict) -> bool:
        """Kiểm tra xem Control Flow Graph có cấu trúc rẽ nhánh (If/Else, Try/Except) không"""
        branch_types = {'if', 'else', 'except'}
        return any(block.get('type') in branch_types for block in cfg_blocks.values())

    # --- SEMANTIC DETECTION RULES ---

    def _detect_strategy(self, name: str, node: Dict) -> Tuple[bool, List[str], List[str]]:
        args = node.get('args', [])
        expressions = node.get('atomic_expressions', [])
        
        for arg in args:
            if self._is_executed(arg, expressions):
                evidence = [f"Tham số '{arg}' được truyền theo luồng dữ liệu và thực thi (Callable execution)"]
                return True, evidence, []
                
        return False, [], []

    def _detect_factory(self, name: str, node: Dict) -> Tuple[bool, List[str], List[str]]:
        cfg_blocks = node.get('cfg_blocks', {})
        expressions = node.get('atomic_expressions', [])
        returns = node.get('returns', [])
        
        has_branch = self._has_cfg_branches(cfg_blocks)
        has_instantiation = False
        
        # Dò tìm instantiation qua atomic_expressions (các phép gán có call nhưng không phải built-in)
        for expr in expressions:
            if expr.get('operator') == 'call':
                for op in expr.get('operands', []):
                    # Heuristic: Các call có tên viết hoa thường là Class Instantiation
                    if op.get('type') == 'variable' and op.get('name')[0].isupper():
                        has_instantiation = True
                        break
        
        name_hint = any(h in name.lower() for h in ['create', 'make', 'factory'])
        
        if has_instantiation and (has_branch or name_hint) and returns:
            evidence = ["Phát hiện luồng khởi tạo Object (Instantiation)"]
            if has_branch:
                evidence.append("Quá trình khởi tạo được quyết định qua các nhánh rẽ CFG (If/Else)")
            return True, evidence, []
            
        return False, [], []

    def _detect_observer(self, name: str, node: Dict) -> Tuple[bool, List[str], List[str]]:
            cfg_blocks = node.get('cfg_blocks', {})
            methods = node.get('accesses', {}).keys()
            
            # 1. Bắt theo Naming Convention chuẩn (Strict)
            has_register = any('register' in m or 'subscribe' in m or 'attach' in m for m in methods)
            has_notify = any('notify' in m or 'update' in m or 'emit' in m for m in methods)
            
            if has_register and has_notify:
                evidence = ["Dựa trên Naming convention chuẩn (register/subscribe + notify)"]
                return True, evidence, []
                
            # 2. Bắt theo Semantic: Có vòng lặp để gọi trigger VÀ mảng đó phải có mùi "listener/observer"
            has_loop = any(b.get('is_loop') for b in cfg_blocks.values())
            has_listener_collection = any(
                op[0] in ['CREATE', 'UPDATE'] and any(k in op[1].lower() for k in ['listener', 'observer', 'handler', 'callback'])
                for op in node.get('crud_operations', [])
            )
            
            if has_loop and has_listener_collection:
                evidence = [
                    "Lưu trữ danh sách Callbacks/Listeners",
                    "Phát hiện vòng lặp CFG duyệt qua tập dữ liệu để thực thi sự kiện"
                ]
                return True, evidence, []
                
            return False, [], []

    def _detect_repository(self, name: str, node: Dict) -> Tuple[bool, List[str], List[str]]:
        # Tận dụng Taint Analysis để xem node này có tương tác với các Sink về DB không
        sinks = self.taint_analysis.get('sinks', [])
        has_db_sink = False
        
        for sink in sinks:
            if sink.get('type') == 'sql_execute' and sink.get('function') in node.get('calls', []):
                has_db_sink = True
                break
                
        crud = node.get('crud_operations', [])
        is_data_layer = len(crud) > 2
        
        if has_db_sink:
            return True, ["Luồng dữ liệu chạm trực tiếp vào DB Sinks (sql_execute)"], []
        elif is_data_layer and any('db' in c or 'query' in c for c in node.get('calls', [])):
            return True, ["Lớp trừu tượng truy xuất dữ liệu với các CRUD operations"], []
            
        return False, [], []

    def _detect_pure_function(self, name: str, node: Dict) -> Tuple[bool, List[str], List[str]]:
        expressions = node.get('atomic_expressions', [])
        crud = node.get('crud_operations', [])
        
        has_side_effect = any(c[0] in ['CREATE', 'UPDATE', 'DELETE'] and not c[1].startswith('var:') for c in crud)
        global_vars = node.get('global_vars', [])
        
        # Nếu mọi biểu thức đều có result_taint là CLEAN, và không có side effect
        all_clean = all(e.get('result_taint') == 'CLEAN' for e in expressions) if expressions else False
        
        if not has_side_effect and not global_vars and all_clean and node.get('returns'):
            evidence = [
                "Luồng dữ liệu nguyên thủy (Taint Level: CLEAN)",
                "Không có side effects hoặc phụ thuộc biến global"
            ]
            return True, evidence, []
            
        return False, [], []

    def _detect_facade(self, name: str, node: Dict) -> Tuple[bool, List[str], List[str]]:
        calls = set(node.get('calls', []))
        internal_calls = [c for c in calls if c in self.nodes and not self._is_external(c)]
        is_called_by_many = len(node.get('called_by', [])) >= 2
        orchestrates_many = len(internal_calls) >= 3
        
        if orchestrates_many or (len(internal_calls) >= 2 and is_called_by_many):
            evidence = [
                f"Điều phối đồ thị qua {len(internal_calls)} internal nodes: {', '.join(internal_calls[:3])}",
                f"Được gọi bởi {len(node.get('called_by', []))} nodes" if is_called_by_many else "Đóng vai trò Gateway"
            ]
            return True, evidence, internal_calls
        return False, [], []

    def _detect_service(self, name: str, node: Dict) -> Tuple[bool, List[str], List[str]]:
        calls = node.get('calls', [])
        repo_calls = [c for c in calls if any(r in c.lower() for r in ['repo', 'dao', 'db'])]
        name_match = any(h in name.lower() for h in ['service', 'business', 'logic'])
        
        if len(repo_calls) >= 1 or name_match:
            evidence = [f"Phân lớp Business Logic (gọi {len(repo_calls)} data nodes)"]
            return True, evidence, []
        return False, [], []

    def _detect_controller(self, name: str, node: Dict) -> Tuple[bool, List[str], List[str]]:
            # Loại bỏ các chữ chung chung như 'view', 'handler' dễ bắt nhầm các hàm CLI/Print
            name_hints = ['controller', 'endpoint', 'route', 'api', 'router']
            name_match = any(h in name.lower() for h in name_hints)
            
            service_calls = [c for c in node.get('calls', []) if 'service' in c.lower() or 'manager' in c.lower()]
            
            if name_match or (len(service_calls) >= 1 and node.get('returns')):
                evidence = ["Đóng vai trò Request Handler/Router, điều hướng logic qua Services layer"]
                return True, evidence, service_calls
                
            return False, [], []

    def _detect_singleton(self, name: str, node: Dict) -> Tuple[bool, List[str], List[str]]:
        if node.get('type') == 'CLASS':
            methods = self.class_hierarchy.get(name, [])
            if '__new__' in methods or any('instance' in m.lower() for m in methods):
                return True, ["Quản lý state/instance ở class-level (Override __new__)"], []
        return False, [], []

    def _detect_recursive(self, name: str, node: Dict) -> Tuple[bool, List[str], List[str]]:
        if node.get('has_recursion'):
            return True, ["Đồ thị Call Graph có chu trình vòng qua chính nó (Direct recursion)"], []
        return False, [], []

    def _detect_main_loop(self, name: str, node: Dict) -> Tuple[bool, List[str], List[str]]:
        cfg_blocks = node.get('cfg_blocks', {})
        has_loop = any(b.get('is_loop') for b in cfg_blocks.values())
        internal_calls = [c for c in node.get('calls', []) if c in self.nodes]
        
        if has_loop and len(internal_calls) >= 2:
            evidence = [f"Chứa CFG Loop Block điều phối {len(internal_calls)} internal calls"]
            return True, evidence, internal_calls
        return False, [], []

    def _detect_generator(self, name: str, node: Dict) -> Tuple[bool, List[str], List[str]]:
        if node.get('has_generator'):
            return True, ["Sử dụng Yield để tạo lazy sequence tree"], []
        return False, [], []

    def _detect_async(self, name: str, node: Dict) -> Tuple[bool, List[str], List[str]]:
        if node.get('is_async'):
            return True, ["Đồ thị thực thi dạng Coroutine (Async/Await)"], []
        return False, [], []

    def _detect_io_bound(self, name: str, node: Dict) -> Tuple[bool, List[str], List[str]]:
        sinks = self.taint_analysis.get('sinks', [])
        for sink in sinks:
            if sink.get('type') in ['file_write', 'network_send'] and sink.get('function') in node.get('calls', []):
                return True, [f"Taint Sink '{sink.get('type')}' phát hiện ở luồng thực thi"], []
                
        io_keywords = ['open', 'read', 'write', 'socket', 'request', 'fetch', 'send', 'recv']
        if any(any(k in c.lower() for k in io_keywords) for c in node.get('calls', [])):
            return True, ["Phát hiện các điểm giao tiếp IO/Network"], []
        return False, [], []

    def _detect_cpu_bound(self, name: str, node: Dict) -> Tuple[bool, List[str], List[str]]:
            cfg_blocks = node.get('cfg_blocks', {})
            loops = [b for b in cfg_blocks.values() if b.get('is_loop')]
            calls = node.get('calls', [])
            
            # Đếm các hàm tính toán nặng
            math_calls = sum(1 for c in calls if 'math.' in c or 'numpy.' in c or 'sort' in c.lower())
            # Đếm các hàm I/O (Làm nghẽn CPU)
            io_calls = sum(1 for c in calls if c in ['print', 'input', 'open', 'read', 'write', 'send', 'recv'])
            
            complexity = node.get('complexity', 1)
            
            # Đồ thị có xử lý nặng VÀ không bị chi phối bởi I/O
            is_heavy_computation = (len(loops) >= 2 or math_calls >= 1 or complexity >= 8)
            
            if is_heavy_computation and io_calls <= 2: 
                evidence = ["Đồ thị CFG chứa tính toán nặng/Vòng lặp sâu mà không bị thắt nút bởi tác vụ I/O"]
                return True, evidence, []
                
            return False, [], []

    def _detect_data_processor(self, name: str, node: Dict) -> Tuple[bool, List[str], List[str]]:
        symbols = node.get('symbol_chain', [])
        # Nhận diện qua Symbol Chain (Toán học/Biểu tượng hóa)
        if '↦' in symbols or '⊢' in symbols or 'Σ' in symbols: # Map, Filter, Reduce symbols
            evidence = ["Luồng xử lý khớp với mẫu Symbolic (Map/Filter/Reduce Transform)"]
            return True, evidence, []
            
        data_ops = ['map', 'filter', 'reduce', 'zip', 'sorted']
        if any(op in c for c in node.get('calls', []) for op in data_ops):
            return True, ["Thực thi các chuỗi Data Transformation nội bộ"], []
        return False, [], []

    def _detect_main_entry(self, name: str, node: Dict) -> Tuple[bool, List[str], List[str]]:
        if name == 'main' or name.endswith('.main'):
            return True, ["Entry node chính của đồ thị thực thi"], []
        if node.get('type') == 'FUNCTION' and not node.get('called_by'):
            if len(node.get('calls', [])) >= 3:
                return True, ["Node gốc (Root Node) không có parent, kích hoạt module"], []
        return False, [], []

    def _detect_utils(self, name: str, node: Dict) -> Tuple[bool, List[str], List[str]]:
        called_by = node.get('called_by', [])
        is_pure, _, _ = self._detect_pure_function(name, node)
        if is_pure and len(called_by) >= 3:
            return True, [f"Node lá đa luồng: Pure function phục vụ {len(called_by)} callers khác"], called_by
        return False, [], []

    def _is_external(self, name: str) -> bool:
        return name not in self.nodes
    
    # --- REPORTING & ANALYSIS RUNNER ---

    def analyze(self) -> Dict[str, Any]:
        """Chạy full analysis"""
        self.patterns = []
        
        for name, node in self.nodes.items():
            for rule in self.rules:
                try:
                    detected, evidence, related = rule.condition(name, node)
                    if detected:
                        confidence = self._calculate_confidence(rule, node, evidence)
                        self.patterns.append(DetectedPattern(
                            pattern_type=self._get_pattern_type(rule.name),
                            node_name=name,
                            confidence=confidence,
                            evidence=evidence,
                            related_nodes=related
                        ))
                except Exception:
                    continue
        
        return self._build_report()
    
    def _calculate_confidence(self, rule: InferenceRule, node: Dict, evidence: List[str]) -> float:
        base = rule.weight
        evidence_boost = min(len(evidence) * 0.05, 0.15)
        usage_boost = min(len(node.get('called_by', [])) * 0.02, 0.1)
        
        if not node.get('calls') and not node.get('called_by'):
            base -= 0.2
            
        return min(base + evidence_boost + usage_boost, 1.0)
    
    def _get_pattern_type(self, rule_name: str) -> PatternType:
        mapping = {
            "FacadeDetector": PatternType.FACADE, "FactoryDetector": PatternType.FACTORY,
            "StrategyDetector": PatternType.STRATEGY, "SingletonDetector": PatternType.SINGLETON,
            "RepositoryDetector": PatternType.REPOSITORY, "ServiceDetector": PatternType.SERVICE,
            "ControllerDetector": PatternType.CONTROLLER, "ObserverDetector": PatternType.OBSERVER,
            "RecursiveDetector": PatternType.RECURSIVE, "MainLoopDetector": PatternType.ITERATIVE,
            "GeneratorDetector": PatternType.GENERATOR, "AsyncDetector": PatternType.ASYNC,
            "PureFunctionDetector": PatternType.PURE, "IOBoundDetector": PatternType.IO_BOUND,
            "CPUBoundDetector": PatternType.CPU_BOUND, "DataProcessorDetector": PatternType.DATA_PROCESSOR,
            "MainEntryDetector": PatternType.MAIN, "UtilsDetector": PatternType.UTILS,
        }
        return mapping.get(rule_name, PatternType.SERVICE)
    
    def _build_report(self) -> Dict[str, Any]:
        grouped = defaultdict(list)
        for p in self.patterns:
            grouped[p.pattern_type].append(p)
        
        for pt in grouped:
            grouped[pt].sort(key=lambda x: x.confidence, reverse=True)
        
        architecture = {
            'entry_points': self._get_nodes_by_types([PatternType.MAIN]),
            'facades': self._get_nodes_by_types([PatternType.FACADE]),
            'services': self._get_nodes_by_types([PatternType.SERVICE, PatternType.CONTROLLER]),
            'repositories': self._get_nodes_by_types([PatternType.REPOSITORY]),
            'cores': self._get_nodes_by_types([PatternType.FACTORY, PatternType.STRATEGY, PatternType.SINGLETON]),
            'utils': self._get_nodes_by_types([PatternType.UTILS, PatternType.PURE]),
        }
        
        algorithms = {
            'recursive': self._get_nodes_by_types([PatternType.RECURSIVE]),
            'iterative': self._get_nodes_by_types([PatternType.ITERATIVE]),
            'generators': self._get_nodes_by_types([PatternType.GENERATOR]),
            'async': self._get_nodes_by_types([PatternType.ASYNC]),
            'data_processors': self._get_nodes_by_types([PatternType.DATA_PROCESSOR]),
        }
        
        characteristics = {
            'io_bound': self._get_nodes_by_types([PatternType.IO_BOUND]),
            'cpu_bound': self._get_nodes_by_types([PatternType.CPU_BOUND]),
            'pure_functions': self._get_nodes_by_types([PatternType.PURE]),
        }
        
        return {
            'patterns': {
                pt.name: [
                    {'node': p.node_name, 'confidence': round(p.confidence, 2),
                     'evidence': p.evidence, 'related': p.related_nodes}
                    for p in grouped.get(pt, [])
                ] for pt in PatternType
            },
            'architecture': architecture,
            'algorithms': algorithms,
            'characteristics': characteristics,
            'crud_report': self._analyze_crud(),
            'dependencies': self._build_dependency_graph(),
            'data_flows': self._analyze_data_flows(),
            'statistics': self._calculate_statistics(),
            'recommendations': self._generate_recommendations()
        }
    
    def _get_nodes_by_types(self, types: List[PatternType]) -> List[Dict]:
        result = []
        for p in self.patterns:
            if p.pattern_type in types:
                node_data = self.nodes.get(p.node_name, {})
                result.append({
                    'name': p.node_name,
                    'confidence': round(p.confidence, 2),
                    'type': node_data.get('type', 'UNKNOWN'),
                    'line': node_data.get('line_start', 0),
                    'evidence': p.evidence,
                    'complexity': node_data.get('complexity', 1)
                })
        return result
    
    def _analyze_crud(self) -> Dict[str, Any]:
        report = {}
        for name, node in self.nodes.items():
            crud_ops = node.get('crud_operations', [])
            if not crud_ops: continue
                
            ops_by_type = {'CREATE': [], 'READ': [], 'UPDATE': [], 'DELETE': []}
            for op, target in crud_ops: ops_by_type[op].append(target)
            
            counts = {k: len(v) for k, v in ops_by_type.items()}
            dominant = max(counts, key=counts.get) if max(counts.values()) > 0 else 'PURE'
            
            report[name] = {
                'dominant_operation': dominant,
                'operations': ops_by_type,
                'is_pure': dominant == 'PURE' or (counts['READ'] > 0 and sum([counts['CREATE'], counts['UPDATE'], counts['DELETE']]) == 0),
            }
        return report
    
    def _build_dependency_graph(self) -> Dict[str, Any]:
        internal_deps = {name: [c for c in node.get('calls', []) if c in self.nodes] for name, node in self.nodes.items()}
        external_deps = set(c for node in self.nodes.values() for c in node.get('calls', []) if c not in self.nodes)
        
        circular = []
        for name in self.nodes:
            visited, stack = set(), [name]
            while stack:
                current = stack.pop()
                if current in visited:
                    if current == name: circular.append(name)
                    continue
                visited.add(current)
                for dep in internal_deps.get(current, []):
                    if dep == name: circular.append(name)
                    elif dep not in visited: stack.append(dep)
        
        return {
            'internal': internal_deps,
            'external': sorted(external_deps),
            'circular_dependencies': list(set(circular)),
            'entry_points': [n for n, node in self.nodes.items() if not node.get('called_by')],
            'leaf_nodes': [n for n, node in self.nodes.items() if not node.get('calls')]
        }
    
    def _analyze_data_flows(self) -> List[Dict]:
        flows = [{'from': df['source'], 'to': df['target'], 'operation': df['operation'], 'line': df['line'], 'context': name}
                 for name, node in self.nodes.items() for df in node.get('data_flows', [])]
        
        return {
            'flows': flows,
            'sources': list(set(f['from'] for f in flows if f['from'] not in [ff['to'] for ff in flows])),
            'sinks': list(set(f['to'] for f in flows if f['to'] not in [ff['from'] for ff in flows])),
        }
    
    def _calculate_statistics(self) -> Dict[str, Any]:
        total_nodes = len(self.nodes)
        complexities = [n.get('complexity', 1) for n in self.nodes.values()]
        
        return {
            'total_nodes': total_nodes,
            'functions': sum(1 for n in self.nodes.values() if n.get('type') == 'FUNCTION'),
            'classes': sum(1 for n in self.nodes.values() if n.get('type') == 'CLASS'),
            'methods': sum(1 for n in self.nodes.values() if n.get('type') == 'METHOD'),
            'avg_complexity': round(sum(complexities) / len(complexities), 2) if complexities else 0,
            'max_complexity': max(complexities) if complexities else 0,
            'pattern_coverage': len(self.patterns) / total_nodes if total_nodes > 0 else 0
        }
    
    def _generate_recommendations(self) -> List[str]:
        recs = []
        high_cpx = [n for n, node in self.nodes.items() if node.get('complexity', 1) > 10]
        if high_cpx: recs.append(f"⚠️ {len(high_cpx)} hàm có cyclomatic complexity > 10 cần refactor")
        
        deps = self._build_dependency_graph()
        if deps['circular_dependencies']: recs.append(f"🔄 Giải quyết {len(deps['circular_dependencies'])} vòng lặp phụ thuộc (circular dependencies)")
        
        for name, node in self.nodes.items():
            if len(node.get('calls', [])) > 15:
                recs.append(f"🏛️ '{name}' là God Object với quá nhiều dependencies ({len(node.get('calls'))})")
        return recs

def analyze_architecture(cpg_data: Dict[str, Any]) -> Dict[str, Any]:
    engine = DeductiveEngineV3(cpg_data)
    return engine.analyze()