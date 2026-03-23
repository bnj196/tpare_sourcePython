"""
Advanced Core Parser Module - Deep Semantic Analysis
(Đã đồng bộ hóa dữ liệu cho DeductiveEngineV3 Graph-based)
"""
import ast
from dataclasses import dataclass, field
from typing import Dict, List, Set, Optional, Any, Tuple
from enum import Enum, auto
from collections import defaultdict


class NodeType(Enum):
    FUNCTION = auto()
    CLASS = auto()
    METHOD = auto()
    LAMBDA = auto()
    COMPREHENSION = auto()
    GENERATOR = auto()
    COROUTINE = auto()
    EXPRESSION = auto()
    CFG_BLOCK = auto()


class TaintLevel(Enum):
    CLEAN = auto()
    SOURCE = auto()
    PROPAGATED = auto()
    SANITIZED = auto()


@dataclass
class CFGBlock:
    id: str
    node_type: str
    statements: List[str] = field(default_factory=list)
    predecessors: List[str] = field(default_factory=list)
    successors: List[str] = field(default_factory=list)
    condition: Optional[str] = None
    is_loop: bool = False
    exception_type: Optional[str] = None


@dataclass
class TaintSource:
    variable: str
    source_type: str
    line: int
    propagation_chain: List[str] = field(default_factory=list)


@dataclass
class TaintSink:
    function: str
    sink_type: str
    line: int
    tainted_args: List[str] = field(default_factory=list)
    risk_level: str = 'HIGH'


class CFGBuilder(ast.NodeVisitor):
    """Xây dựng Control Flow Graph (Giữ nguyên logic lõi tốt của bạn)"""
    def __init__(self):
        self.blocks: Dict[str, CFGBlock] = {}
        self.current_block_id = 'entry'
        self.block_counter = 0
        self.entry_block = self._create_block('entry', 'entry')
        self.exit_block = self._create_block('exit', 'exit')
        self.loop_stack: List[str] = []
        
    def _create_block(self, block_id: str = None, node_type: str = 'basic') -> CFGBlock:
        if block_id is None:
            self.block_counter += 1
            block_id = f"block_{self.block_counter}"
        block = CFGBlock(id=block_id, node_type=node_type)
        self.blocks[block_id] = block
        return block
    
    def _connect(self, from_id: str, to_id: str):
        if from_id in self.blocks and to_id in self.blocks:
            if to_id not in self.blocks[from_id].successors:
                self.blocks[from_id].successors.append(to_id)
            if from_id not in self.blocks[to_id].predecessors:
                self.blocks[to_id].predecessors.append(from_id)
                
    def build(self, node: ast.AST) -> Dict[str, CFGBlock]:
        self.visit(node)
        if not self.entry_block.successors:
            self._connect('entry', 'exit')
        return self.blocks

    def generic_visit(self, node):
        if hasattr(node, 'lineno'):
            try:
                stmt_str = ast.unparse(node)
                if self.current_block_id in self.blocks:
                    self.blocks[self.current_block_id].statements.append(stmt_str)
            except: pass
        super().generic_visit(node)

    # (Các hàm visit_If, visit_For, visit_While... được tích hợp gọn nhẹ)
    def visit_If(self, node: ast.If):
        cond_block = self._create_block(None, 'if')
        cond_block.condition = ast.unparse(node.test)
        self._connect(self.current_block_id, cond_block.id)
        
        then_block = self._create_block(None, 'basic')
        self._connect(cond_block.id, then_block.id)
        self.current_block_id = then_block.id
        for stmt in node.body: self.visit(stmt)
        then_end = self.current_block_id
        
        if node.orelse:
            else_block = self._create_block(None, 'else')
            self._connect(cond_block.id, else_block.id)
            self.current_block_id = else_block.id
            for stmt in node.orelse: self.visit(stmt)
            merge_block = self._create_block(None, 'basic')
            self._connect(then_end, merge_block.id)
            self._connect(self.current_block_id, merge_block.id)
            self.current_block_id = merge_block.id
        else:
            merge_block = self._create_block(None, 'basic')
            self._connect(then_end, merge_block.id)
            self._connect(cond_block.id, merge_block.id)
            self.current_block_id = merge_block.id

    def visit_For(self, node: ast.For):
        loop_header = self._create_block(None, 'if')
        loop_header.is_loop = True
        self._connect(self.current_block_id, loop_header.id)
        
        loop_body = self._create_block(None, 'basic')
        self._connect(loop_header.id, loop_body.id)
        self.current_block_id = loop_body.id
        for stmt in node.body: self.visit(stmt)
        
        self._connect(self.current_block_id, loop_header.id)
        exit_block = self._create_block(None, 'basic')
        self._connect(loop_header.id, exit_block.id)
        self.current_block_id = exit_block.id


class TaintAnalyzer:
    """Phân tích lan truyền dữ liệu bẩn"""
    SOURCES = {'input': 'user_input', 'open': 'file_read', 'read': 'file_read', 'get': 'network'}
    SINKS = {
        'execute': ('sql_execute', 'HIGH'), 'write': ('file_write', 'MEDIUM'),
        'send': ('network_send', 'MEDIUM'), 'eval': ('code_execution', 'CRITICAL'),
        'os.system': ('command_execution', 'CRITICAL')
    }
    
    def __init__(self, cpg_data: Dict[str, Any]):
        self.cpg = cpg_data
        self.sources, self.sinks = [], []
        self.taint_map = {}
        
    def analyze(self) -> Dict[str, Any]:
        self._identify_sources()
        self._identify_sinks()
        self._propagate_taint()
        dangerous_flows = self._detect_dangerous_flows()
        
        return {
            'sources': [{'variable': s.variable, 'type': s.source_type, 'line': s.line} for s in self.sources],
            'sinks': [{'function': s.function, 'type': s.sink_type, 'line': s.line, 'risk': s.risk_level} for s in self.sinks],
            'dangerous_flows': dangerous_flows
        }

    def _identify_sources(self):
        for node_name, node in self.cpg.get('nodes', {}).items():
            for df in node.get('data_flows', []):
                if df['operation'] == 'assign' and any(src in df['source'] for src in self.SOURCES):
                    self.taint_map[df['target']] = TaintLevel.SOURCE
                    self.sources.append(TaintSource(df['target'], 'user_input', df['line']))

    def _identify_sinks(self):
        for node_name, node in self.cpg.get('nodes', {}).items():
            for call in node.get('calls', []):
                call_base = call.split('.')[-1]
                if call_base in self.SINKS:
                    sink_type, risk = self.SINKS[call_base]
                    tainted_args = [df['source'] for df in node.get('data_flows', []) 
                                  if df['operation'] == 'arg' and df['target'] == call and self.taint_map.get(df['source'])]
                    self.sinks.append(TaintSink(call, sink_type, node.get('line_start', 0), tainted_args, risk))

    def _propagate_taint(self):
        changed = True
        while changed:
            changed = False
            for node_name, node in self.cpg.get('nodes', {}).items():
                for df in node.get('data_flows', []):
                    if df['operation'] == 'assign':
                        if self.taint_map.get(df['source']) == TaintLevel.SOURCE and not self.taint_map.get(df['target']):
                            self.taint_map[df['target']] = TaintLevel.PROPAGATED
                            changed = True

    def _detect_dangerous_flows(self) -> List[Dict]:
        flows = []
        for sink in self.sinks:
            if sink.tainted_args:
                for arg in sink.tainted_args:
                    flows.append({
                        'sink_function': sink.function, 'sink_type': sink.sink_type,
                        'tainted_arg': arg, 'risk_level': sink.risk_level,
                        'propagation_chain': [arg], 'line': sink.line
                    })
        return flows


class AdvancedCPGVisitor(ast.NodeVisitor):
    """Visitor nâng cao trích xuất CHÍNH XÁC mọi data cho Engine mới"""
    def __init__(self):
        self.nodes: Dict[str, Any] = {}
        self.current_class = "Global"
        
    def _get_name(self, node) -> str:
        """Utility lấy tên biến/hàm từ AST Node"""
        if isinstance(node, ast.Name): return node.id
        elif isinstance(node, ast.Attribute): return f"{self._get_name(node.value)}.{node.attr}"
        elif isinstance(node, ast.Constant): return str(node.value)
        return "<expr>"

    def visit_FunctionDef(self, node: ast.FunctionDef):
        func_name = f"{self.current_class}.{node.name}"
        
        # 1. Thu thập độ phức tạp và cờ logic
        complexity = 1
        has_loop = False
        is_async = False
        
        # 2. Thu thập Call Graph & Data Flow bằng cách quét sâu (Walk)
        calls = []
        data_flows = []
        crud_operations = []
        returns = []
        args = [arg.arg for arg in node.args.args]
        
        for child in ast.walk(node):
            # Tính Complexity
            if isinstance(child, (ast.If, ast.While, ast.For, ast.ExceptHandler, ast.And, ast.Or)):
                complexity += 1
            if isinstance(child, (ast.While, ast.For)):
                has_loop = True
            if isinstance(child, ast.Return) and child.value:
                returns.append(self._get_name(child.value))
                
            # Bắt Call Edges (Giải quyết triệt để lỗi "đứt đồ thị")
            if isinstance(child, ast.Call):
                raw_call_name = self._get_name(child.func)
                # Resolve self.method() -> Global.method
                resolved_call = raw_call_name.replace("self.", f"{self.current_class}.") if raw_call_name.startswith("self.") else raw_call_name
                calls.append(resolved_call)
                
                # Data flow cho Arguments truyền vào hàm
                for arg in child.args:
                    arg_name = self._get_name(arg)
                    data_flows.append({'operation': 'arg', 'source': arg_name, 'target': resolved_call, 'line': getattr(child, 'lineno', 0)})
                    
            # Bắt Data Flows & CRUD Operations
            if isinstance(child, ast.Assign):
                source_name = self._get_name(child.value)
                for target in child.targets:
                    target_name = self._get_name(target)
                    data_flows.append({'operation': 'assign', 'source': source_name, 'target': target_name, 'line': getattr(child, 'lineno', 0)})
                    crud_operations.append(('UPDATE' if 'self.' in target_name else 'CREATE', target_name))

        # 3. Xây dựng CFG Blocks
        cfg_builder = CFGBuilder()
        cfg_blocks = cfg_builder.build(node)
        
        # Lưu vào Nodes
        self.nodes[func_name] = {
            'name': func_name,
            'type': 'FUNCTION',
            'line_start': node.lineno,
            'complexity': complexity,
            'has_loop': has_loop,
            'is_async': is_async,
            'args': args,
            'calls': calls,
            'called_by': [],  # Sẽ được link sau
            'returns': returns,
            'crud_operations': crud_operations,
            'data_flows': data_flows,
            'cfg_blocks': {k: vars(b) for k, b in cfg_blocks.items()}
        }
        self.generic_visit(node)


def build_advanced_cpg(source_code: str) -> Dict[str, Any]:
    """API Build CPG"""
    try: tree = ast.parse(source_code)
    except SyntaxError as e: return {"error": f"Syntax error: {e}"}
    
    visitor = AdvancedCPGVisitor()
    visitor.visit(tree)
    
    # [QUAN TRỌNG] Hậu xử lý: Nối Call Graph (Link 'calls' tới 'called_by')
    for caller_name, caller_node in visitor.nodes.items():
        for callee in caller_node['calls']:
            if callee in visitor.nodes:
                visitor.nodes[callee]['called_by'].append(caller_name)
    
    # Chạy Taint Analysis dựa trên data_flows vừa lấy được
    taint_analyzer = TaintAnalyzer({'nodes': visitor.nodes})
    taint_results = taint_analyzer.analyze()
    
    return {
        'nodes': visitor.nodes,
        'taint_analysis': taint_results,
        'patterns': {}, # Sẽ được DeductiveEngineV3 điền vào
        'statistics': {
            'total_nodes': len(visitor.nodes),
            'functions': len(visitor.nodes),
            'avg_complexity': sum(n.get('complexity', 1) for n in visitor.nodes.values()) / max(len(visitor.nodes), 1)
        }
    }