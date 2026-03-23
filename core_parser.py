"""
Advanced Core Parser Module - Deep Semantic Analysis
Tính năng:
- Expression Atomicity: Phân rã biểu thức toán học/logic thành dependencies
- Control Flow Graph (CFG): Xây dựng graph các nhánh thực thi
- Taint Analysis: Theo dõi luồng dữ liệu "bẩn" từ sources đến sinks
- Symbolic Mapping: Ánh xạ cú pháp Python thành ký hiệu logic
"""
import ast
import operator
from dataclasses import dataclass, field
from typing import Dict, List, Set, Optional, Any, Tuple, Union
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
    EXPRESSION = auto()  # Mới: Biểu thức đơn lẻ
    CFG_BLOCK = auto()   # Mới: Khối điều khiển


class TaintLevel(Enum):
    """Mức độ "bẩn" của dữ liệu"""
    CLEAN = auto()       # Dữ liệu an toàn (hardcoded, computed)
    SOURCE = auto()      # Nguồn đầu vào (user input, file read, network)
    PROPAGATED = auto() # Lan truyền từ source qua toán tử
    SANITIZED = auto()   # Đã được làm sạch (validation, escaping)


@dataclass
class AtomicOperand:
    """Toán hạng nguyên tử trong biểu thức"""
    name: str
    value_type: str  # 'variable', 'constant', 'call', 'subexpression'
    source_line: int
    taint_level: TaintLevel = TaintLevel.CLEAN
    dependencies: List[str] = field(default_factory=list)  # Các biến phụ thuộc


@dataclass
class AtomicExpression:
    """Biểu thức đã được phân rã nguyên tử"""
    target: str                    # Biến kết quả
    operator: str                  # Toán tử (+, -, *, /, and, or, etc.)
    operands: List[AtomicOperand]  # Các toán hạng
    result_taint: TaintLevel       # Mức độ bẩn của kết quả
    data_flow_edges: List[Tuple[str, str]] = field(default_factory=list)  # (source, target)


@dataclass
class CFGBlock:
    """Khối điều khiển trong Control Flow Graph"""
    id: str
    node_type: str  # 'entry', 'exit', 'basic', 'if', 'else', 'except', 'finally'
    statements: List[str] = field(default_factory=list)
    predecessors: List[str] = field(default_factory=list)
    successors: List[str] = field(default_factory=list)
    condition: Optional[str] = None  # Điều kiện cho if/while/for
    is_loop: bool = False
    exception_type: Optional[str] = None  # Cho except blocks


@dataclass
class TaintSource:
    """Nguồn dữ liệu "bẩn"""
    variable: str
    source_type: str  # 'input', 'file_read', 'network', 'env_var', 'db_read'
    line: int
    propagation_chain: List[str] = field(default_factory=list)


@dataclass
class TaintSink:
    """Điểm nhạy cảm (nơi dữ liệu bẩn nguy hiểm)"""
    function: str
    sink_type: str    # 'sql_execute', 'file_write', 'network_send', 'eval', 'exec'
    line: int
    tainted_args: List[str] = field(default_factory=list)
    risk_level: str = 'HIGH'  # 'HIGH', 'MEDIUM', 'LOW'


@dataclass
class SymbolicOperation:
    """Ký hiệu logic cho suy diễn"""
    symbol: str       # 'Σ', 'Π', '∃', '∀', '→', '∧', '∨', '¬'
    meaning: str      # 'sum', 'product', 'exists', 'forall', 'implies', 'and', 'or', 'not'
    python_equivalent: str
    algorithm_intent: Optional[str] = None  # 'aggregation', 'filter', 'search', 'transform'


class ExpressionAnalyzer(ast.NodeVisitor):
    """Phân tích biểu thức thành atomic operands và dependencies"""
    
    BINARY_OPS = {
        ast.Add: ('+', 'arithmetic', 'addition'),
        ast.Sub: ('-', 'arithmetic', 'subtraction'),
        ast.Mult: ('*', 'arithmetic', 'multiplication'),
        ast.Div: ('/', 'arithmetic', 'division'),
        ast.FloorDiv: ('//', 'arithmetic', 'floor_division'),
        ast.Mod: ('%', 'arithmetic', 'modulo'),
        ast.Pow: ('**', 'arithmetic', 'power'),
        ast.BitOr: ('|', 'bitwise', 'or'),
        ast.BitXor: ('^', 'bitwise', 'xor'),
        ast.BitAnd: ('&', 'bitwise', 'and'),
        ast.LShift: ('<<', 'bitwise', 'left_shift'),
        ast.RShift: ('>>', 'bitwise', 'right_shift'),
        ast.And: ('and', 'logical', 'conjunction'),
        ast.Or: ('or', 'logical', 'disjunction'),
        ast.Eq: ('==', 'comparison', 'equality'),
        ast.NotEq: ('!=', 'comparison', 'inequality'),
        ast.Lt: ('<', 'comparison', 'less_than'),
        ast.LtE: ('<=', 'comparison', 'less_equal'),
        ast.Gt: ('>', 'comparison', 'greater_than'),
        ast.GtE: ('>=', 'comparison', 'greater_equal'),
        ast.Is: ('is', 'identity', 'identity'),
        ast.IsNot: ('is not', 'identity', 'neg_identity'),
        ast.In: ('in', 'membership', 'membership'),
        ast.NotIn: ('not in', 'membership', 'neg_membership'),
    }
    
    UNARY_OPS = {
        ast.UAdd: ('+', 'arithmetic', 'positive'),
        ast.USub: ('-', 'arithmetic', 'negation'),
        ast.Invert: ('~', 'bitwise', 'inversion'),
        ast.Not: ('not', 'logical', 'negation'),
    }
    
    def __init__(self, scope_vars: Dict[str, TaintLevel] = None):
        self.scope_vars = scope_vars or {}
        self.expressions: List[AtomicExpression] = []
        self.temp_counter = 0
        
    def analyze(self, node: ast.AST, target: str = None) -> AtomicExpression:
        """Phân tích một biểu thức AST"""
        self.temp_counter = 0
        operands, op_type, op_symbol = self._decompose(node)
        
        # Tính taint level kết quả
        result_taint = self._compute_result_taint(operands)
        
        # Xây dựng data flow edges
        edges = []
        for op in operands:
            if op.value_type == 'variable':
                edges.append((op.name, target or '<result>'))
            for dep in op.dependencies:
                edges.append((dep, op.name))
        
        expr = AtomicExpression(
            target=target or '<result>',
            operator=op_symbol,
            operands=operands,
            result_taint=result_taint,
            data_flow_edges=edges
        )
        self.expressions.append(expr)
        return expr
    
    def _decompose(self, node: ast.AST) -> Tuple[List[AtomicOperand], str, str]:
        """Phân rã biểu thức thành toán hạng"""
        operands = []
        op_type = 'unknown'
        op_symbol = '?'
        
        if isinstance(node, ast.BinOp):
            op_info = self.BINARY_OPS.get(type(node.op), ('?', 'unknown', 'unknown'))
            op_symbol, op_type, _ = op_info
            
            # Phân rã đệ quy
            left_ops, _, _ = self._decompose(node.left)
            right_ops, _, _ = self._decompose(node.right)
            
            operands.extend(left_ops)
            operands.extend(right_ops)
            
        elif isinstance(node, ast.UnaryOp):
            op_info = self.UNARY_OPS.get(type(node.op), ('?', 'unknown', 'unknown'))
            op_symbol, op_type, _ = op_info
            
            sub_ops, _, _ = self._decompose(node.operand)
            operands.extend(sub_ops)
            
        elif isinstance(node, ast.BoolOp):
            op_symbol = 'and' if isinstance(node.op, ast.And) else 'or'
            op_type = 'logical'
            
            for value in node.values:
                sub_ops, _, _ = self._decompose(value)
                operands.extend(sub_ops)
                
        elif isinstance(node, ast.Compare):
            op_symbol = 'compare'
            op_type = 'comparison'
            
            left_ops, _, _ = self._decompose(node.left)
            operands.extend(left_ops)
            
            for comparator in node.comparators:
                sub_ops, _, _ = self._decompose(comparator)
                operands.extend(sub_ops)
                
        elif isinstance(node, ast.Name):
            var_name = node.id
            taint = self.scope_vars.get(var_name, TaintLevel.CLEAN)
            operands.append(AtomicOperand(
                name=var_name,
                value_type='variable',
                source_line=node.lineno if hasattr(node, 'lineno') else 0,
                taint_level=taint
            ))
            
        elif isinstance(node, ast.Constant):
            operands.append(AtomicOperand(
                name=repr(node.value),
                value_type='constant',
                source_line=node.lineno if hasattr(node, 'lineno') else 0,
                taint_level=TaintLevel.CLEAN
            ))
            
        elif isinstance(node, ast.Call):
            # Tạo tên tạm cho kết quả call
            self.temp_counter += 1
            temp_name = f"<call_{self.temp_counter}>"
            operands.append(AtomicOperand(
                name=temp_name,
                value_type='call',
                source_line=node.lineno if hasattr(node, 'lineno') else 0,
                taint_level=TaintLevel.PROPAGATED  # Giả định call trả về propagated
            ))
            
        elif isinstance(node, ast.ListComp) or isinstance(node, ast.SetComp):
            op_symbol = 'comprehension'
            op_type = 'collection'
            operands.append(AtomicOperand(
                name='<comprehension>',
                value_type='subexpression',
                source_line=node.lineno if hasattr(node, 'lineno') else 0,
                taint_level=TaintLevel.CLEAN
            ))
            
        elif isinstance(node, ast.DictComp):
            op_symbol = 'dict_comprehension'
            op_type = 'collection'
            operands.append(AtomicOperand(
                name='<dict_comprehension>',
                value_type='subexpression',
                source_line=node.lineno if hasattr(node, 'lineno') else 0,
                taint_level=TaintLevel.CLEAN
            ))
            
        elif isinstance(node, ast.Subscript):
            # array[index]
            value_ops, _, _ = self._decompose(node.value)
            slice_ops, _, _ = self._decompose(node.slice)
            operands.extend(value_ops)
            operands.extend(slice_ops)
            op_symbol = 'subscript'
            op_type = 'access'
            
        elif isinstance(node, ast.Attribute):
            # obj.attr
            operands.append(AtomicOperand(
                name=f"{self._get_attr_path(node)}",
                value_type='variable',
                source_line=node.lineno if hasattr(node, 'lineno') else 0,
                taint_level=self.scope_vars.get(node.attr, TaintLevel.CLEAN)
            ))
            op_symbol = 'attribute_access'
            op_type = 'access'
            
        return operands, op_type, op_symbol
    
    def _get_attr_path(self, node: ast.Attribute) -> str:
        """Lấy đường dẫn đầy đủ của attribute"""
        if isinstance(node.value, ast.Name):
            return f"{node.value.id}.{node.attr}"
        elif isinstance(node.value, ast.Attribute):
            return f"{self._get_attr_path(node.value)}.{node.attr}"
        return f"<expr>.{node.attr}"
    
    def _compute_result_taint(self, operands: List[AtomicOperand]) -> TaintLevel:
        """Tính mức độ bẩn của kết quả dựa trên các toán hạng"""
        has_source = any(op.taint_level == TaintLevel.SOURCE for op in operands)
        has_propagated = any(op.taint_level == TaintLevel.PROPAGATED for op in operands)
        all_clean = all(op.taint_level == TaintLevel.CLEAN for op in operands)
        
        if has_source:
            return TaintLevel.PROPAGATED  # Source qua toán tử -> Propagated
        elif has_propagated:
            return TaintLevel.PROPAGATED
        elif all_clean:
            return TaintLevel.CLEAN
        return TaintLevel.CLEAN


class CFGBuilder(ast.NodeVisitor):
    """Xây dựng Control Flow Graph"""
    
    def __init__(self):
        self.blocks: Dict[str, CFGBlock] = {}
        self.current_block_id = 'entry'
        self.block_counter = 0
        self.entry_block = self._create_block('entry', 'entry')
        self.exit_block = self._create_block('exit', 'exit')
        self.loop_stack: List[str] = []  # Stack cho break/continue
        
    def _create_block(self, block_id: str = None, node_type: str = 'basic') -> CFGBlock:
        """Tạo một khối CFG mới"""
        if block_id is None:
            self.block_counter += 1
            block_id = f"block_{self.block_counter}"
        
        block = CFGBlock(id=block_id, node_type=node_type)
        self.blocks[block_id] = block
        return block
    
    def _connect(self, from_id: str, to_id: str):
        """Kết nối hai khối"""
        if from_id in self.blocks and to_id in self.blocks:
            if to_id not in self.blocks[from_id].successors:
                self.blocks[from_id].successors.append(to_id)
            if from_id not in self.blocks[to_id].predecessors:
                self.blocks[to_id].predecessors.append(from_id)
    
    def build(self, node: ast.AST) -> Dict[str, CFGBlock]:
        """Xây dựng CFG từ AST"""
        self.visit(node)
        # Kết nối entry với block đầu tiên
        if self.entry_block.successors:
            pass
        else:
            # Nếu không có successors, kết nối với exit
            self._connect('entry', 'exit')
        return self.blocks
    
    def visit_FunctionDef(self, node: ast.FunctionDef):
        """Xây dựng CFG cho function"""
        func_entry = self._create_block(f"func_{node.name}_entry", 'entry')
        self._connect(self.current_block_id, func_entry.id)
        self.current_block_id = func_entry.id
        
        # Visit body
        for stmt in node.body:
            self.visit(stmt)
        
        func_exit = self._create_block(f"func_{node.name}_exit", 'exit')
        self._connect(self.current_block_id, func_exit.id)
        self._connect(func_exit.id, 'exit')
    
    def visit_If(self, node: ast.If):
        """Xây dựng CFG cho if-else"""
        # Khối condition
        cond_block = self._create_block(None, 'if')
        cond_block.condition = ast.unparse(node.test)
        self._connect(self.current_block_id, cond_block.id)
        
        # Khối then (body của if)
        then_block = self._create_block(None, 'basic')
        self._connect(cond_block.id, then_block.id)
        
        # Lưu và visit then
        prev_block = self.current_block_id
        self.current_block_id = then_block.id
        for stmt in node.body:
            self.visit(stmt)
        then_end = self.current_block_id
        
        # Khối else (nếu có)
        if node.orelse:
            else_block = self._create_block(None, 'else')
            self._connect(cond_block.id, else_block.id)
            self.current_block_id = else_block.id
            for stmt in node.orelse:
                self.visit(stmt)
            else_end = self.current_block_id
            
            # Merge block
            merge_block = self._create_block(None, 'basic')
            self._connect(then_end, merge_block.id)
            self._connect(else_end, merge_block.id)
            self.current_block_id = merge_block.id
        else:
            # Không có else, nối then với block sau
            merge_block = self._create_block(None, 'basic')
            self._connect(then_end, merge_block.id)
            self._connect(cond_block.id, merge_block.id)  # Path không vào if
            self.current_block_id = merge_block.id
    
    def visit_While(self, node: ast.While):
        """Xây dựng CFG cho while loop"""
        # Khối loop header
        loop_header = self._create_block(None, 'if')
        loop_header.condition = ast.unparse(node.test)
        loop_header.is_loop = True
        self._connect(self.current_block_id, loop_header.id)
        
        # Khối loop body
        loop_body = self._create_block(None, 'basic')
        self._connect(loop_header.id, loop_body.id)
        
        # Push loop stack cho break/continue
        self.loop_stack.append((loop_header.id, loop_body.id))
        
        # Visit body
        prev_block = self.current_block_id
        self.current_block_id = loop_body.id
        for stmt in node.body:
            self.visit(stmt)
        
        # Nối cuối body về header
        self._connect(self.current_block_id, loop_header.id)
        
        # Pop loop stack
        self.loop_stack.pop()
        
        # Exit block
        exit_block = self._create_block(None, 'basic')
        self._connect(loop_header.id, exit_block.id)
        self.current_block_id = exit_block.id
    
    def visit_For(self, node: ast.For):
        """Xây dựng CFG cho for loop"""
        # Khối init (gán iterator)
        init_block = self._create_block(None, 'basic')
        init_block.statements.append(f"iter = {ast.unparse(node.iter)}")
        self._connect(self.current_block_id, init_block.id)
        
        # Khối loop header
        loop_header = self._create_block(None, 'if')
        loop_header.condition = f"next(iter)"
        loop_header.is_loop = True
        self._connect(init_block.id, loop_header.id)
        
        # Khối loop body
        loop_body = self._create_block(None, 'basic')
        loop_body.statements.append(f"{ast.unparse(node.target)} = next(iter)")
        self._connect(loop_header.id, loop_body.id)
        
        # Push loop stack
        self.loop_stack.append((loop_header.id, loop_body.id))
        
        # Visit body
        self.current_block_id = loop_body.id
        for stmt in node.body:
            self.visit(stmt)
        
        # Nối về header
        self._connect(self.current_block_id, loop_header.id)
        self.loop_stack.pop()
        
        # Exit
        exit_block = self._create_block(None, 'basic')
        self._connect(loop_header.id, exit_block.id)
        self.current_block_id = exit_block.id
    
    def visit_Try(self, node: ast.Try):
        """Xây dựng CFG cho try-except-finally"""
        # Khối try
        try_block = self._create_block(None, 'basic')
        self._connect(self.current_block_id, try_block.id)
        
        # Visit try body
        self.current_block_id = try_block.id
        for stmt in node.body:
            self.visit(stmt)
        try_end = self.current_block_id
        
        # Các khối except
        except_blocks = []
        for handler in node.handlers:
            except_block = self._create_block(None, 'except')
            except_block.exception_type = ast.unparse(handler.type) if handler.type else 'Exception'
            except_blocks.append(except_block)
            
            self.current_block_id = except_block.id
            for stmt in handler.body:
                self.visit(stmt)
        
        # Khối finally (nếu có)
        if node.finalbody:
            finally_block = self._create_block(None, 'finally')
            # Nối tất cả paths vào finally
            self._connect(try_end, finally_block.id)
            for eb in except_blocks:
                self._connect(self.current_block_id, finally_block.id)
            
            self.current_block_id = finally_block.id
            for stmt in node.finalbody:
                self.visit(stmt)
        else:
            # Merge block sau try/except
            merge_block = self._create_block(None, 'basic')
            self._connect(try_end, merge_block.id)
            for eb in except_blocks:
                self._connect(self.current_block_id, merge_block.id)
            self.current_block_id = merge_block.id
    
    def visit_Break(self, node: ast.Break):
        """Xử lý break"""
        if self.loop_stack:
            loop_header, _ = self.loop_stack[-1]
            # Break nhảy ra khỏi loop
            # Tìm block sau loop (cần lưu thêm thông tin)
            pass
    
    def visit_Continue(self, node: ast.Continue):
        """Xử lý continue"""
        if self.loop_stack:
            loop_header, _ = self.loop_stack[-1]
            self._connect(self.current_block_id, loop_header)
    
    def visit_Return(self, node: ast.Return):
        """Xử lý return"""
        if node.value:
            self.blocks[self.current_block_id].statements.append(
                f"return {ast.unparse(node.value)}"
            )
        else:
            self.blocks[self.current_block_id].statements.append("return")
        # Nối với exit
        self._connect(self.current_block_id, 'exit')
    
    def generic_visit(self, node):
        """Xử lý các statement thông thường"""
        if hasattr(node, 'lineno'):
            try:
                stmt_str = ast.unparse(node)
                self.blocks[self.current_block_id].statements.append(stmt_str)
            except:
                pass
        super().generic_visit(node)


class TaintAnalyzer:
    """Phân tích lan truyền dữ liệu bẩn"""
    
    SOURCES = {
        'input': 'user_input',
        'open': 'file_read',
        'read': 'file_read',
        'readline': 'file_read',
        'readlines': 'file_read',
        'recv': 'network',
        'recvfrom': 'network',
        'accept': 'network',
        'get': 'network',  # requests.get
        'post': 'network',
        'fetchone': 'db_read',
        'fetchall': 'db_read',
        'os.environ.get': 'env_var',
        'os.getenv': 'env_var',
    }
    
    SINKS = {
        'execute': ('sql_execute', 'HIGH'),
        'executemany': ('sql_execute', 'HIGH'),
        'write': ('file_write', 'MEDIUM'),
        'writelines': ('file_write', 'MEDIUM'),
        'send': ('network_send', 'MEDIUM'),
        'sendall': ('network_send', 'MEDIUM'),
        'eval': ('code_execution', 'CRITICAL'),
        'exec': ('code_execution', 'CRITICAL'),
        'compile': ('code_execution', 'HIGH'),
        '__import__': ('code_execution', 'HIGH'),
        'subprocess.call': ('command_execution', 'CRITICAL'),
        'os.system': ('command_execution', 'CRITICAL'),
        'pickle.loads': ('deserialization', 'HIGH'),
        'yaml.load': ('deserialization', 'MEDIUM'),
    }
    
    SANITIZERS = {
        'escape': 'sql',
        'quote': 'sql',
        'parameterized': 'sql',
        'validate': 'input',
        'sanitize': 'general',
        'html.escape': 'xss',
        ' bleach.clean': 'xss',
    }
    
    def __init__(self, cpg_data: Dict[str, Any]):
        self.cpg = cpg_data
        self.sources: List[TaintSource] = []
        self.sinks: List[TaintSink] = []
        self.taint_map: Dict[str, TaintLevel] = {}
        self.propagation_graph: Dict[str, List[str]] = defaultdict(list)
        
    def analyze(self) -> Dict[str, Any]:
        """Phân tích taint flow toàn bộ codebase"""
        # Bước 1: Xác định sources
        self._identify_sources()
        
        # Bước 2: Xác định sinks
        self._identify_sinks()
        
        # Bước 3: Lan truyền taint qua data flow
        self._propagate_taint()
        
        # Bước 4: Phát hiện flow nguy hiểm
        dangerous_flows = self._detect_dangerous_flows()
        
        return {
            'sources': [
                {
                    'variable': s.variable,
                    'type': s.source_type,
                    'line': s.line,
                    'chain': s.propagation_chain
                }
                for s in self.sources
            ],
            'sinks': [
                {
                    'function': s.function,
                    'type': s.sink_type,
                    'line': s.line,
                    'tainted_args': s.tainted_args,
                    'risk': s.risk_level
                }
                for s in self.sinks
            ],
            'taint_map': {k: v.name for k, v in self.taint_map.items()},
            'dangerous_flows': dangerous_flows,
            'recommendations': self._generate_security_recommendations(dangerous_flows)
        }
    
    def _identify_sources(self):
        """Xác định các nguồn dữ liệu bẩn"""
        for node_name, node in self.cpg.get('nodes', {}).items():
            for call in node.get('calls', []):
                call_base = call.split('.')[-1]
                if call_base in self.SOURCES:
                    # Tìm biến nhận kết quả
                    for df in node.get('data_flows', []):
                        if df['operation'] == 'assign' and df['source'] == call:
                            var_name = df['target']
                            self.taint_map[var_name] = TaintLevel.SOURCE
                            self.sources.append(TaintSource(
                                variable=var_name,
                                source_type=self.SOURCES[call_base],
                                line=node.get('line_start', 0)
                            ))
    
    def _identify_sinks(self):
        """Xác định các điểm nhạy cảm"""
        for node_name, node in self.cpg.get('nodes', {}).items():
            for call in node.get('calls', []):
                call_base = call.split('.')[-1]
                if call_base in self.SINKS:
                    sink_type, risk = self.SINKS[call_base]
                    
                    # Tìm các argument bị nhiễm
                    tainted_args = []
                    for df in node.get('data_flows', []):
                        if df['operation'] == 'arg':
                            arg_var = df['source']
                            if self.taint_map.get(arg_var) in [TaintLevel.SOURCE, TaintLevel.PROPAGATED]:
                                tainted_args.append(arg_var)
                    
                    self.sinks.append(TaintSink(
                        function=call,
                        sink_type=sink_type,
                        line=node.get('line_start', 0),
                        tainted_args=tainted_args,
                        risk_level=risk if tainted_args else 'LOW'
                    ))
    
    def _propagate_taint(self):
        """Lan truyền taint qua các toán tử"""
        changed = True
        while changed:
            changed = False
            for node_name, node in self.cpg.get('nodes', {}).items():
                # Xử lý assignments
                for df in node.get('data_flows', []):
                    if df['operation'] == 'assign':
                        source = df['source']
                        target = df['target']
                        
                        source_taint = self.taint_map.get(source, TaintLevel.CLEAN)
                        target_taint = self.taint_map.get(target, TaintLevel.CLEAN)
                        
                        # Propagation rules
                        if source_taint == TaintLevel.SOURCE and target_taint != TaintLevel.PROPAGATED:
                            self.taint_map[target] = TaintLevel.PROPAGATED
                            changed = True
                        elif source_taint == TaintLevel.PROPAGATED and target_taint == TaintLevel.CLEAN:
                            self.taint_map[target] = TaintLevel.PROPAGATED
                            changed = True
                
                # Xử lý CRUD operations
                for crud_op, target in node.get('crud_operations', []):
                    if crud_op == 'READ':
                        # Check nếu target là variable
                        if target.startswith('var:'):
                            var_name = target[4:]
                            # Check nếu read từ source
                            for source in self.sources:
                                if source.variable in str(target):
                                    if self.taint_map.get(var_name) != TaintLevel.SOURCE:
                                        self.taint_map[var_name] = TaintLevel.SOURCE
                                        changed = True
    
    def _detect_dangerous_flows(self) -> List[Dict]:
        """Phát hiện các luồng dữ liệu nguy hiểm"""
        flows = []
        
        for sink in self.sinks:
            if sink.tainted_args:
                # Truy ngược propagation chain
                for arg in sink.tainted_args:
                    chain = self._trace_back(arg)
                    flows.append({
                        'sink_function': sink.function,
                        'sink_type': sink.sink_type,
                        'tainted_arg': arg,
                        'risk_level': sink.risk_level,
                        'propagation_chain': chain,
                        'line': sink.line
                    })
        
        return flows
    
    def _trace_back(self, var: str, visited: Set[str] = None) -> List[str]:
        """Truy ngược nguồn gốc của biến bị nhiễm"""
        if visited is None:
            visited = set()
        
        if var in visited:
            return []
        visited.add(var)
        
        chain = [var]
        
        # Tìm trong data flows
        for node_name, node in self.cpg.get('nodes', {}).items():
            for df in node.get('data_flows', []):
                if df['target'] == var and df['operation'] == 'assign':
                    source = df['source']
                    if source != '<expression>' and source != '<return>':
                        chain.extend(self._trace_back(source, visited))
        
        return chain
    
    def _generate_security_recommendations(self, flows: List[Dict]) -> List[str]:
        """Tạo khuyến nghị bảo mật"""
        recs = []
        
        for flow in flows:
            sink_type = flow['sink_type']
            risk = flow['risk_level']
            
            if sink_type == 'sql_execute' and risk == 'HIGH':
                recs.append(f"🔴 CRITICAL: SQL Injection risk at line {flow['line']}. "
                          f"Use parameterized queries or ORM.")
            elif sink_type == 'code_execution':
                recs.append(f"🔴 CRITICAL: Code execution sink at line {flow['line']}. "
                          f"Never pass user input to eval/exec.")
            elif sink_type == 'command_execution':
                recs.append(f"🔴 CRITICAL: Command injection at line {flow['line']}. "
                          f"Use subprocess with shell=False and validate arguments.")
            elif sink_type == 'file_write':
                recs.append(f"🟡 WARNING: File write with tainted data at line {flow['line']}. "
                          f"Validate path to prevent path traversal.")
            elif sink_type == 'deserialization':
                recs.append(f"🔴 CRITICAL: Insecure deserialization at line {flow['line']}. "
                          f"Use safe_load or validate data before unpickling.")
        
        return list(set(recs))  # Remove duplicates


class SymbolicMapper:
    """Ánh xạ cú pháp Python thành ký hiệu logic"""
    
    SYMBOLS = {
        # Aggregation
        'sum': SymbolicOperation('Σ', 'sum', 'sum()', 'aggregation'),
        'prod': SymbolicOperation('Π', 'product', 'math.prod()', 'aggregation'),
        'len': SymbolicOperation('#', 'count', 'len()', 'aggregation'),
        'count': SymbolicOperation('#', 'count', 'count()', 'aggregation'),
        
        # Quantifiers
        'any': SymbolicOperation('∃', 'exists', 'any()', 'search'),
        'all': SymbolicOperation('∀', 'forall', 'all()', 'verification'),
        
        # Logic
        'and': SymbolicOperation('∧', 'and', 'and', 'conjunction'),
        'or': SymbolicOperation('∨', 'or', 'or', 'disjunction'),
        'not': SymbolicOperation('¬', 'not', 'not', 'negation'),
        
        # Comparison
        '==': SymbolicOperation('=', 'equality', '==', 'comparison'),
        '!=': SymbolicOperation('≠', 'inequality', '!=', 'comparison'),
        '<': SymbolicOperation('<', 'less', '<', 'comparison'),
        '>': SymbolicOperation('>', 'greater', '>', 'comparison'),
        
        # Implication/Flow
        'if': SymbolicOperation('→', 'implies', 'if', 'condition'),
        'return': SymbolicOperation('⇒', 'yields', 'return', 'output'),
        
        # Collection operations
        'map': SymbolicOperation('↦', 'transform', 'map()', 'transform'),
        'filter': SymbolicOperation('⊢', 'filter', 'filter()', 'filter'),
        'reduce': SymbolicOperation('⊕', 'reduce', 'functools.reduce()', 'aggregation'),
        'sorted': SymbolicOperation('⇅', 'order', 'sorted()', 'ordering'),
        
        # Set operations
        'union': SymbolicOperation('∪', 'union', '|', 'set_operation'),
        'intersection': SymbolicOperation('∩', 'intersection', '&', 'set_operation'),
        'difference': SymbolicOperation('\\', 'difference', '-', 'set_operation'),
        
        # List comprehensions
        'listcomp': SymbolicOperation('[...]', 'comprehension', '[x for x in ...]', 'construction'),
        'dictcomp': SymbolicOperation('{...}', 'mapping', '{k:v for ...}', 'construction'),
        
        # Dunder methods
        '__iter__': SymbolicOperation('⟳', 'iterate', 'for x in y', 'iteration'),
        '__next__': SymbolicOperation('→', 'advance', 'next()', 'iteration'),
        '__contains__': SymbolicOperation('∈', 'membership', 'in', 'search'),
        '__getitem__': SymbolicOperation('[]', 'access', 'x[i]', 'access'),
        '__setitem__': SymbolicOperation('[]=', 'assign', 'x[i] = v', 'mutation'),
    }
    
    ALGORITHM_PATTERNS = {
        'Σ + map': ('Map-Reduce', 'Transform then aggregate'),
        'filter + Σ': ('Filter-Aggregate', 'Selective aggregation'),
        '∀ + ==': ('Verification', 'Check all elements match'),
        '∃ + ==': ('Search', 'Find matching element'),
        'sorted + [0]': ('Min/Max Selection', 'Order then select'),
        '↦ + filter': ('Extract-Filter', 'Transform then filter'),
        '⊢ + Σ': ('Conditional Sum', 'Sum of filtered elements'),
        '⇅ + binary_search': ('Binary Search', 'Search in ordered data'),
        '⟳ + accumulate': ('Prefix Sum', 'Running total'),
    }
    
    def map_node(self, node_type: str, operation: str = None) -> Optional[SymbolicOperation]:
        """Ánh xạ một node thành ký hiệu logic"""
        key = operation or node_type
        return self.SYMBOLS.get(key)
    
    def infer_algorithm(self, symbol_chain: List[str]) -> Optional[Tuple[str, str]]:
        """Suy diễn thuật toán từ chuỗi ký hiệu"""
        chain_str = ' + '.join(symbol_chain)
        
        for pattern, (algo_name, description) in self.ALGORITHM_PATTERNS.items():
            if pattern in chain_str:
                return (algo_name, description)
        
        # Heuristic: đếm tần suất symbols
        symbol_counts = {}
        for s in symbol_chain:
            symbol_counts[s] = symbol_counts.get(s, 0) + 1
        
        if symbol_counts.get('Σ', 0) > 0:
            return ('Aggregation', 'Summing values')
        if symbol_counts.get('↦', 0) > 0:
            return ('Transformation', 'Mapping elements')
        if symbol_counts.get('⊢', 0) > 0:
            return ('Filtering', 'Selecting elements')
        if symbol_counts.get('⇅', 0) > 0:
            return ('Sorting', 'Ordering elements')
        
        return None
    
    def map_comprehension(self, node: ast.comprehension) -> List[SymbolicOperation]:
        """Ánh xạ list/dict comprehension thành ký hiệu"""
        symbols = []
        
        # Iterator
        symbols.append(self.SYMBOLS['__iter__'])
        
        # Conditions (if any)
        for if_clause in node.ifs:
            symbols.append(self.SYMBOLS['filter'])
        
        return [s for s in symbols if s]


class AdvancedCPGVisitor(ast.NodeVisitor):
    """Visitor nâng cao với Expression Atomicity, CFG, và Taint Analysis"""
    
    def __init__(self):
        self.nodes: Dict[str, Any] = {}
        self.current_scope: List[str] = ["Global"]
        self.scope_stack: List[Dict[str, TaintLevel]] = [{}]
        self.class_hierarchy: Dict[str, List[str]] = {}
        self.imports: Dict[str, str] = {}
        
        # Expression analysis
        self.expression_analyzer = ExpressionAnalyzer()
        
        # CFG
        self.cfg_builder = None
        self.current_cfg_blocks: Dict[str, CFGBlock] = {}
        
        # Symbolic mapping
        self.symbolic_mapper = SymbolicMapper()
        self.symbol_chains: Dict[str, List[str]] = {}
        
    def current_path(self) -> str:
        return ".".join(self.current_scope) if len(self.current_scope) > 1 else self.current_scope[0]
    
    def current_node(self) -> Optional[Any]:
        return self.nodes.get(self.current_path())
    
    def add_node(self, name: str, node_type: NodeType, **kwargs):
        full_name = f"{self.current_path()}.{name}" if self.current_path() != "Global" else name
        if full_name not in self.nodes:
            self.nodes[full_name] = {
                'name': full_name,
                'type': node_type.name,
                **kwargs
            }
        return self.nodes[full_name]
    
    def enter_scope(self, name: str, node_type: NodeType = NodeType.FUNCTION):
        self.current_scope.append(name)
        self.scope_stack.append({})
        
    def exit_scope(self):
        if len(self.current_scope) > 1:
            self.current_scope.pop()
            self.scope_stack.pop()
    
    def visit_FunctionDef(self, node: ast.FunctionDef):
        """Xử lý function với CFG và expression analysis"""
        func_name = node.name
        
        if len(self.current_scope) > 1 and self.current_scope[-1] in self.class_hierarchy:
            node_type = NodeType.METHOD
            self.class_hierarchy[self.current_scope[-1]].append(func_name)
        else:
            node_type = NodeType.FUNCTION
        
        self.enter_scope(func_name, node_type)
        
        # Xây dựng CFG cho function
        cfg_builder = CFGBuilder()
        cfg_blocks = cfg_builder.build(node)
        
        # Phân tích expressions trong body
        atomic_expressions = []
        for stmt in node.body:
            if isinstance(stmt, ast.Assign):
                for target in stmt.targets:
                    if isinstance(target, ast.Name):
                        target_name = target.id
                        self.scope_stack[-1][target_name] = TaintLevel.CLEAN
                        
                        # Phân tích biểu thức
                        analyzer = ExpressionAnalyzer(self.scope_stack[-1])
                        expr = analyzer.analyze(stmt.value, target_name)
                        atomic_expressions.append(expr)
                        
                        # Cập nhật taint level
                        self.scope_stack[-1][target_name] = expr.result_taint
        
        # Tạo node với thông tin nâng cao
        func_node = self.add_node(
            func_name,
            node_type,
            line_start=node.lineno,
            line_end=node.end_lineno if hasattr(node, 'end_lineno') else node.lineno,
            cfg_blocks={k: {
                'id': b.id,
                'type': b.node_type,
                'statements': b.statements,
                'successors': b.successors,
                'predecessors': b.predecessors,
                'condition': b.condition,
                'is_loop': b.is_loop
            } for k, b in cfg_blocks.items()},
            atomic_expressions=[
                {
                    'target': e.target,
                    'operator': e.operator,
                    'operands': [
                        {'name': o.name, 'type': o.value_type, 'taint': o.taint_level.name}
                        for o in e.operands
                    ],
                    'result_taint': e.result_taint.name,
                    'data_flow_edges': e.data_flow_edges
                }
                for e in atomic_expressions
            ],
            symbol_chain=self._build_symbol_chain(node)
        )
        
        # Visit children
        for stmt in node.body:
            self.visit(stmt)
        
        self.exit_scope()
    
    def _build_symbol_chain(self, node: ast.FunctionDef) -> List[str]:
        """Xây dựng chuỗi ký hiệu logic cho function"""
        symbols = []
        
        for stmt in node.body:
            if isinstance(stmt, ast.For):
                sym = self.symbolic_mapper.map_node('__iter__')
                if sym:
                    symbols.append(sym.symbol)
                    
            elif isinstance(stmt, ast.If):
                sym = self.symbolic_mapper.map_node('if')
                if sym:
                    symbols.append(sym.symbol)
                    
            elif isinstance(stmt, ast.Return):
                sym = self.symbolic_mapper.map_node('return')
                if sym:
                    symbols.append(sym.symbol)
                    
            elif isinstance(stmt, ast.ListComp):
                sym = self.symbolic_mapper.map_node('listcomp')
                if sym:
                    symbols.append(sym.symbol)
        
        return symbols


def build_advanced_cpg(source_code: str) -> Dict[str, Any]:
    """Build CPG nâng cao với Deep Semantic Analysis"""
    try:
        tree = ast.parse(source_code)
    except SyntaxError as e:
        return {"error": f"Syntax error: {e}"}
    
    # Phase 1: Basic CPG
    visitor = AdvancedCPGVisitor()
    visitor.visit(tree)
    
    # Phase 2: Taint Analysis
    basic_cpg = {
        'nodes': visitor.nodes,
        'imports': visitor.imports,
        'class_hierarchy': visitor.class_hierarchy
    }
    
    taint_analyzer = TaintAnalyzer(basic_cpg)
    taint_results = taint_analyzer.analyze()
    
    # Phase 3: Algorithm Inference từ symbol chains
    algorithm_inferences = {}
    for node_name, node in visitor.nodes.items():
        if 'symbol_chain' in node:
            chain = node['symbol_chain']
            inference = visitor.symbolic_mapper.infer_algorithm(chain)
            if inference:
                algorithm_inferences[node_name] = {
                    'algorithm': inference[0],
                    'description': inference[1],
                    'symbol_chain': chain
                }
    
    return {
        'nodes': visitor.nodes,
        'imports': visitor.imports,
        'class_hierarchy': visitor.class_hierarchy,
        'taint_analysis': taint_results,
        'algorithm_inferences': algorithm_inferences,
        'statistics': {
            'total_nodes': len(visitor.nodes),
            'functions': len([n for n in visitor.nodes.values() if n['type'] == 'FUNCTION']),
            'classes': len([n for n in visitor.nodes.values() if n['type'] == 'CLASS']),
            'methods': len([n for n in visitor.nodes.values() if n['type'] == 'METHOD']),
            'taint_sources': len(taint_results['sources']),
            'taint_sinks': len(taint_results['sinks']),
            'dangerous_flows': len(taint_results['dangerous_flows'])
        }
    }
