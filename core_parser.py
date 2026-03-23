"""
Core Parser Module - Universal Code Property Graph Builder
Hỗ trợ: OOP, Procedural, Functional, Async/Await
"""
import ast
import re
from dataclasses import dataclass, field
from typing import Dict, List, Set, Optional, Any, Tuple
from enum import Enum, auto


class NodeType(Enum):
    FUNCTION = auto()
    CLASS = auto()
    METHOD = auto()
    LAMBDA = auto()
    COMPREHENSION = auto()
    GENERATOR = auto()
    COROUTINE = auto()
    DECORATED = auto()
    GLOBAL = auto()


class CRUDType(Enum):
    CREATE = auto()
    READ = auto()
    UPDATE = auto()
    DELETE = auto()
    PURE = auto()


@dataclass
class DataFlow:
    source: str
    target: str
    operation: str
    line: int = 0


@dataclass
class NodeMetadata:
    name: str
    node_type: NodeType
    line_start: int = 0
    line_end: int = 0
    complexity: int = 0
    returns: List[str] = field(default_factory=list)
    yields: List[str] = field(default_factory=list)
    raises: List[str] = field(default_factory=list)
    decorators: List[str] = field(default_factory=list)
    args: List[str] = field(default_factory=list)
    kwargs: Dict[str, Any] = field(default_factory=dict)
    has_loop: bool = False
    has_recursion: bool = False
    has_generator: bool = False
    is_async: bool = False
    is_property: bool = False
    is_staticmethod: bool = False
    is_classmethod: bool = False
    crud_operations: List[Tuple[CRUDType, str]] = field(default_factory=list)
    data_flows: List[DataFlow] = field(default_factory=list)
    local_vars: Set[str] = field(default_factory=set)
    global_vars: Set[str] = field(default_factory=set)
    nonlocal_vars: Set[str] = field(default_factory=set)
    calls: Set[str] = field(default_factory=set)
    called_by: Set[str] = field(default_factory=set)
    imports: Set[str] = field(default_factory=set)
    assigns: Dict[str, List[str]] = field(default_factory=dict)
    accesses: Dict[str, List[str]] = field(default_factory=dict)


class UniversalCPGVisitor(ast.NodeVisitor):
    """Visitor AST toàn năng - hỗ trợ cả OOP và Procedural"""
    
    BUILTINS = {
        'print', 'len', 'range', 'enumerate', 'zip', 'map', 'filter', 'sum', 
        'min', 'max', 'abs', 'round', 'int', 'float', 'str', 'list', 'dict',
        'set', 'tuple', 'open', 'input', 'sorted', 'reversed', 'any', 'all',
        'isinstance', 'hasattr', 'getattr', 'setattr', 'delattr', 'type',
        'id', 'hash', 'repr', 'eval', 'exec', 'compile', 'globals', 'locals',
        'vars', 'dir', 'help', 'breakpoint', 'next', 'iter', 'aiter', 'anext',
        'ascii', 'bin', 'bool', 'bytearray', 'bytes', 'callable', 'chr',
        'classmethod', 'complex', 'delattr', 'divmod', 'format', 'frozenset',
        'hex', 'memoryview', 'oct', 'ord', 'pow', 'property', 'staticmethod',
        'slice', 'super', 'vars', '__import__'
    }
    
    OBJ_METHODS = {
        'append', 'extend', 'insert', 'remove', 'pop', 'clear', 'copy',
        'sort', 'reverse', 'index', 'count', 'get', 'items', 'keys', 'values',
        'update', 'setdefault', 'popitem', 'join', 'split', 'replace', 'strip',
        'lstrip', 'rstrip', 'lower', 'upper', 'capitalize', 'title', 'find',
        'rfind', 'startswith', 'endswith', 'format', 'encode', 'decode',
        'read', 'write', 'readline', 'readlines', 'seek', 'tell', 'close',
        'flush', 'truncate', 'writelines', '__iter__', '__next__', '__enter__',
        '__exit__', '__len__', '__getitem__', '__setitem__', '__delitem__',
        '__contains__', '__add__', '__mul__', '__eq__', '__ne__', '__lt__',
        '__le__', '__gt__', '__ge__', '__hash__', '__str__', '__repr__'
    }
    
    IO_OPERATIONS = {
        'open', 'read', 'write', 'readline', 'readlines', 'writelines',
        'os.remove', 'os.unlink', 'os.rename', 'os.mkdir', 'os.makedirs',
        'os.rmdir', 'shutil.copy', 'shutil.move', 'shutil.rmtree',
        'json.load', 'json.dump', 'json.loads', 'json.dumps',
        'pickle.load', 'pickle.dump', 'csv.reader', 'csv.writer',
        'sqlite3.connect', 'db.cursor', 'cursor.execute', 'cursor.fetchall',
        'requests.get', 'requests.post', 'requests.put', 'requests.delete',
        'urllib.request.urlopen', 'http.client.HTTPConnection'
    }
    
    DB_OPERATIONS = {
        'execute', 'executemany', 'executescript', 'commit', 'rollback',
        'fetchone', 'fetchall', 'fetchmany', 'close', 'create_table',
        'drop_table', 'insert', 'select', 'update', 'delete', 'where'
    }

    def __init__(self):
        self.nodes: Dict[str, NodeMetadata] = {}
        self.current_scope: List[str] = ["Global"]
        self.scope_stack: List[Dict[str, Any]] = [{}]
        self.global_scope = self.scope_stack[0]
        self.class_hierarchy: Dict[str, List[str]] = {}
        self.imports: Dict[str, str] = {}
        self.from_imports: Set[str] = set()
        self.module_level_calls: List[Tuple[str, int]] = []
        
    def current_path(self) -> str:
        return ".".join(self.current_scope) if len(self.current_scope) > 1 else self.current_scope[0]
    
    def current_node(self) -> Optional[NodeMetadata]:
        path = self.current_path()
        return self.nodes.get(path)
    
    def add_node(self, name: str, node_type: NodeType, **kwargs) -> NodeMetadata:
        full_name = f"{self.current_path()}.{name}" if self.current_path() != "Global" else name
        if full_name not in self.nodes:
            self.nodes[full_name] = NodeMetadata(
                name=full_name,
                node_type=node_type,
                **kwargs
            )
        return self.nodes[full_name]
    
    def enter_scope(self, name: str, node_type: NodeType = NodeType.FUNCTION):
        self.current_scope.append(name)
        self.scope_stack.append({})
        
    def exit_scope(self):
        if len(self.current_scope) > 1:
            self.current_scope.pop()
            self.scope_stack.pop()
    
    def resolve_name(self, node: ast.AST) -> Optional[str]:
        """Resolve tên đầy đủ từ AST node"""
        if isinstance(node, ast.Name):
            name = node.id
            for scope in reversed(self.scope_stack):
                if name in scope:
                    return scope[name]
            if name in self.imports:
                return self.imports[name]
            return name
            
        elif isinstance(node, ast.Attribute):
            value = node.value
            attr = node.attr
            
            if isinstance(value, ast.Name):
                base = value.id
                if base == 'self' and len(self.current_scope) >= 2:
                    return f"{self.current_scope[-2]}.{attr}"
                elif base == 'cls' and len(self.current_scope) >= 2:
                    return f"{self.current_scope[-2]}.{attr}"
                for scope in reversed(self.scope_stack):
                    if base in scope:
                        base_type = scope[base]
                        return f"{base_type}.{attr}"
                if base in self.imports:
                    return f"{self.imports[base]}.{attr}"
                return f"{base}.{attr}"
                
            elif isinstance(value, ast.Attribute):
                base = self.resolve_name(value)
                if base:
                    return f"{base}.{attr}"
            elif isinstance(value, ast.Call):
                return f"<return_value>.{attr}"
            elif isinstance(value, ast.Subscript):
                return f"<subscript>.{attr}"
                
        return None
    
    def is_external(self, name: str) -> bool:
        """Kiểm tra xem có phải external dependency không"""
        if not name:
            return False
        parts = name.split('.')
        base = parts[0]
        
        if base in self.BUILTINS:
            return True
        if len(parts) > 1 and parts[-1] in self.OBJ_METHODS:
            return True
        if base in self.imports:
            return True
        if name not in self.nodes:
            return True
        return False
    
    def analyze_crud(self, node: ast.AST, context: str = "") -> List[Tuple[CRUDType, str]]:
        """Phân tích CRUD operation từ AST node"""
        operations = []
        
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name):
                    var_name = target.id
                    if isinstance(node.value, ast.Call):
                        operations.append((CRUDType.CREATE, f"var:{var_name}"))
                        call_name = self.resolve_name(node.value.func)
                        if call_name and any(io in call_name for io in self.IO_OPERATIONS):
                            if 'read' in call_name or 'load' in call_name or 'fetch' in call_name:
                                operations.append((CRUDType.READ, call_name))
                            elif 'write' in call_name or 'dump' in call_name or 'save' in call_name:
                                operations.append((CRUDType.CREATE, call_name))
                    else:
                        operations.append((CRUDType.UPDATE, f"var:{var_name}"))
                        
                elif isinstance(target, ast.Attribute):
                    attr_path = self.resolve_name(target)
                    if attr_path:
                        operations.append((CRUDType.UPDATE, f"attr:{attr_path}"))
                        
                elif isinstance(target, ast.Subscript):
                    operations.append((CRUDType.UPDATE, "subscript_assignment"))
                    
        elif isinstance(node, ast.AugAssign):
            operations.append((CRUDType.UPDATE, "augmented_assign"))
            
        elif isinstance(node, ast.Delete):
            for target in node.targets:
                if isinstance(target, ast.Name):
                    operations.append((CRUDType.DELETE, f"var:{target.id}"))
                    
        elif isinstance(node, ast.Call):
            call_name = self.resolve_name(node.func) if hasattr(node, 'func') else None
            if call_name:
                call_lower = call_name.lower()
                if any(x in call_lower for x in ['get', 'read', 'fetch', 'select', 'find', 'load']):
                    operations.append((CRUDType.READ, call_name))
                elif any(x in call_lower for x in ['set', 'write', 'save', 'insert', 'create', 'add', 'append']):
                    operations.append((CRUDType.CREATE, call_name))
                elif any(x in call_lower for x in ['delete', 'remove', 'clear', 'pop', 'drop']):
                    operations.append((CRUDType.DELETE, call_name))
                elif any(x in call_lower for x in ['update', 'modify', 'edit', 'change']):
                    operations.append((CRUDType.UPDATE, call_name))
                    
        return operations

    def visit_Module(self, node: ast.Module):
        self.generic_visit(node)
        for name, metadata in self.nodes.items():
            for called in metadata.calls:
                if called in self.nodes:
                    self.nodes[called].called_by.add(name)
    
    def visit_Import(self, node: ast.Import):
        for alias in node.names:
            name = alias.asname if alias.asname else alias.name
            self.imports[name] = alias.name
        self.generic_visit(node)
    
    def visit_ImportFrom(self, node: ast.ImportFrom):
        module = node.module or ""
        for alias in node.names:
            name = alias.asname if alias.asname else alias.name
            full_name = f"{module}.{alias.name}" if module else alias.name
            self.imports[name] = full_name
            self.from_imports.add(full_name)
        self.generic_visit(node)
    
    def visit_Global(self, node: ast.Global):
        current = self.current_node()
        if current:
            for name in node.names:
                current.global_vars.add(name)
    
    def visit_Nonlocal(self, node: ast.Nonlocal):
        current = self.current_node()
        if current:
            for name in node.names:
                current.nonlocal_vars.add(name)
    
    def visit_ClassDef(self, node: ast.ClassDef):
        class_name = node.name
        self.enter_scope(class_name, NodeType.CLASS)
        self.class_hierarchy[class_name] = []
        
        decorators = []
        for dec in node.decorator_list:
            dec_name = self.resolve_name(dec)
            if dec_name:
                decorators.append(dec_name)
        
        bases = []
        for base in node.bases:
            base_name = self.resolve_name(base)
            if base_name:
                bases.append(base_name)
        
        class_node = self.add_node(
            class_name,
            NodeType.CLASS,
            line_start=node.lineno,
            line_end=node.end_lineno if hasattr(node, 'end_lineno') else node.lineno,
            decorators=decorators
        )
        class_node.kwargs['bases'] = bases
        
        for item in node.body:
            self.visit(item)
            
        self.exit_scope()
    
    def visit_FunctionDef(self, node: ast.FunctionDef):
        self._process_function(node, is_async=False)
    
    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef):
        self._process_function(node, is_async=True)
    
    def _process_function(self, node, is_async: bool):
        func_name = node.name
        
        if len(self.current_scope) > 1 and self.current_scope[-1] in self.class_hierarchy:
            node_type = NodeType.METHOD
            self.class_hierarchy[self.current_scope[-1]].append(func_name)
        else:
            node_type = NodeType.FUNCTION
            
        decorators = []
        is_property = False
        is_static = False
        is_class = False
        
        for dec in node.decorator_list:
            dec_name = self.resolve_name(dec)
            if dec_name:
                decorators.append(dec_name)
                if dec_name == 'property':
                    is_property = True
                elif dec_name == 'staticmethod':
                    is_static = True
                elif dec_name == 'classmethod':
                    is_class = True
        
        args = []
        defaults_start = len(node.args.args) - len(node.args.defaults)
        
        for i, arg in enumerate(node.args.args):
            arg_name = arg.arg
            if i >= defaults_start:
                default = node.args.defaults[i - defaults_start]
                try:
                    default_val = ast.unparse(default)
                    args.append(f"{arg_name}={default_val}")
                except:
                    args.append(arg_name)
            else:
                args.append(arg_name)
                
        if node.args.vararg:
            args.append(f"*{node.args.vararg.arg}")
        if node.args.kwarg:
            args.append(f"**{node.args.kwarg.arg}")
            
        enter_scope_name = func_name
        self.enter_scope(enter_scope_name, node_type)
        
        metadata = self.add_node(
            func_name,
            node_type,
            line_start=node.lineno,
            line_end=node.end_lineno if hasattr(node, 'end_lineno') else node.lineno,
            decorators=decorators,
            args=args,
            is_async=is_async,
            is_property=is_property,
            is_staticmethod=is_static,
            is_classmethod=is_class
        )
        
        for arg in node.args.args:
            self.scope_stack[-1][arg.arg] = arg.arg
        if node.args.vararg:
            self.scope_stack[-1][node.args.vararg.arg] = node.args.vararg.arg
        if node.args.kwarg:
            self.scope_stack[-1][node.args.kwarg.arg] = node.args.kwarg.arg
            
        complexity = 1
        for stmt in node.body:
            complexity += self._count_branches(stmt)
            self.visit(stmt)
            
        metadata.complexity = complexity
        self.exit_scope()
    
    def _count_branches(self, node: ast.AST) -> int:
        """Đếm số nhánh cho cyclomatic complexity"""
        count = 0
        if isinstance(node, (ast.If, ast.While, ast.For, ast.comprehension)):
            count += 1
        elif isinstance(node, ast.ExceptHandler):
            count += 1
        elif isinstance(node, ast.With):
            count += 1
        elif isinstance(node, ast.Assert):
            count += 1
            
        for child in ast.iter_child_nodes(node):
            count += self._count_branches(child)
        return count
    
    def visit_Lambda(self, node: ast.Lambda):
        lambda_name = f"<lambda_{node.lineno}>"
        self.enter_scope(lambda_name, NodeType.LAMBDA)
        
        metadata = self.add_node(
            lambda_name,
            NodeType.LAMBDA,
            line_start=node.lineno
        )
        
        for arg in node.args.args:
            self.scope_stack[-1][arg.arg] = arg.arg
            
        self.visit(node.body)
        self.exit_scope()
    
    def visit_GeneratorExp(self, node: ast.GeneratorExp):
        self._process_comprehension(node, NodeType.GENERATOR)
    
    def visit_ListComp(self, node: ast.ListComp):
        self._process_comprehension(node, NodeType.COMPREHENSION)
    
    def visit_SetComp(self, node: ast.SetComp):
        self._process_comprehension(node, NodeType.COMPREHENSION)
    
    def visit_DictComp(self, node: ast.DictComp):
        self._process_comprehension(node, NodeType.COMPREHENSION)
    
    def _process_comprehension(self, node, node_type: NodeType):
        comp_name = f"<{node_type.name.lower()}_{node.lineno}>"
        self.enter_scope(comp_name, node_type)
        
        metadata = self.add_node(
            comp_name,
            node_type,
            line_start=node.lineno,
            has_generator=True
        )
        
        for gen in node.generators:
            self.scope_stack[-1][gen.target.id if isinstance(gen.target, ast.Name) else "<target>"] = "iterator"
            self.visit(gen.iter)
            for if_clause in gen.ifs:
                self.visit(if_clause)
                
        self.visit(node.elt if hasattr(node, 'elt') else (node.key if hasattr(node, 'key') else None))
        self.exit_scope()
    
    def visit_For(self, node: ast.For):
        current = self.current_node()
        if current:
            current.has_loop = True
            
            iter_name = self.resolve_name(node.iter)
            if iter_name:
                current.data_flows.append(DataFlow(
                    source=iter_name,
                    target="<loop_var>",
                    operation="iteration",
                    line=node.lineno
                ))
            
        if isinstance(node.target, ast.Name):
            self.scope_stack[-1][node.target.id] = f"iter:{self.resolve_name(node.iter) or 'unknown'}"
        elif isinstance(node.target, ast.Tuple):
            for elt in node.target.elts:
                if isinstance(elt, ast.Name):
                    self.scope_stack[-1][elt.id] = "iter_item"
                    
        self.generic_visit(node)
    
    def visit_While(self, node: ast.While):
        current = self.current_node()
        if current:
            current.has_loop = True
        self.generic_visit(node)
    
    def visit_If(self, node: ast.If):
        self.generic_visit(node)
    
    def visit_Try(self, node: ast.Try):
        current = self.current_node()
        if current:
            for handler in node.handlers:
                if handler.type:
                    exc_type = self.resolve_name(handler.type)
                    if exc_type:
                        current.raises.append(exc_type)
        self.generic_visit(node)
    
    def visit_Raise(self, node: ast.Raise):
        current = self.current_node()
        if current and node.exc:
            exc = self.resolve_name(node.exc) if hasattr(node.exc, 'id') else str(type(node.exc).__name__)
            current.raises.append(exc or "Exception")
        self.generic_visit(node)
    
    def visit_Return(self, node: ast.Return):
        current = self.current_node()
        if current and node.value:
            try:
                return_val = ast.unparse(node.value)
                current.returns.append(return_val)
                
                if isinstance(node.value, ast.Call):
                    call_name = self.resolve_name(node.value.func)
                    current.data_flows.append(DataFlow(
                        source=call_name or "<unknown>",
                        target="<return>",
                        operation="return",
                        line=node.lineno
                    ))
                elif isinstance(node.value, ast.Name):
                    current.data_flows.append(DataFlow(
                        source=node.value.id,
                        target="<return>",
                        operation="return",
                        line=node.lineno
                    ))
            except:
                current.returns.append("<expression>")
        self.generic_visit(node)
    
    def visit_Yield(self, node: ast.Yield):
        current = self.current_node()
        if current:
            current.has_generator = True
            if node.value:
                try:
                    yield_val = ast.unparse(node.value)
                    current.yields.append(yield_val)
                except:
                    pass
        self.generic_visit(node)
    
    def visit_YieldFrom(self, node: ast.YieldFrom):
        current = self.current_node()
        if current:
            current.has_generator = True
        self.generic_visit(node)
    
    def visit_Await(self, node: ast.Await):
        current = self.current_node()
        if current:
            current.is_async = True
        self.generic_visit(node)
    
    def visit_Assign(self, node: ast.Assign):
        current = self.current_node()
        
        # Chỉ xử lý nếu đang trong một function/method
        if current:
            crud_ops = self.analyze_crud(node)
            current.crud_operations.extend(crud_ops)
            
            for target in node.targets:
                if isinstance(target, ast.Name):
                    var_name = target.id
                    current.local_vars.add(var_name)
                    
                    try:
                        value_str = ast.unparse(node.value)
                        if var_name not in current.assigns:
                            current.assigns[var_name] = []
                        current.assigns[var_name].append(value_str)
                        
                        if isinstance(node.value, ast.Call):
                            source = self.resolve_name(node.value.func)
                            current.data_flows.append(DataFlow(
                                source=source or "<expression>",
                                target=var_name,
                                operation="assign",
                                line=node.lineno
                            ))
                    except:
                        pass
                        
                elif isinstance(target, ast.Attribute):
                    attr_path = self.resolve_name(target)
                    if attr_path:
                        current.crud_operations.append((CRUDType.UPDATE, f"attr:{attr_path}"))
        
        # Luôn visit children để xử lý nested expressions
        self.generic_visit(node)
    
    def visit_AnnAssign(self, node: ast.AnnAssign):
        if node.value:
            self.visit_Assign(ast.Assign(targets=[node.target], value=node.value))
    
    def visit_AugAssign(self, node: ast.AugAssign):
        current = self.current_node()
        if current:
            current.crud_operations.append((CRUDType.UPDATE, "augmented"))
        self.generic_visit(node)
    
    def visit_Call(self, node: ast.Call):
        current = self.current_node()
        call_name = self.resolve_name(node.func)
        
        if call_name and current:
            if call_name == current.name or call_name == current.name.split('.')[-1]:
                current.has_recursion = True
                
            parts = call_name.split('.')
            method_name = parts[-1]
            base_name = parts[0] if len(parts) > 1 else call_name
            
            if method_name not in self.OBJ_METHODS and base_name not in self.BUILTINS:
                current.calls.add(call_name)
                
                crud_ops = self.analyze_crud(node)
                current.crud_operations.extend(crud_ops)
                
                for arg in node.args:
                    if isinstance(arg, ast.Name):
                        current.data_flows.append(DataFlow(
                            source=arg.id,
                            target=call_name,
                            operation="arg",
                            line=node.lineno
                        ))
                    elif isinstance(arg, ast.Call):
                        arg_call = self.resolve_name(arg.func)
                        current.data_flows.append(DataFlow(
                            source=arg_call or "<nested_call>",
                            target=call_name,
                            operation="arg",
                            line=node.lineno
                        ))
        
        for arg in node.args:
            self.visit(arg)
        for keyword in node.keywords:
            self.visit(keyword.value)
    
    def visit_Name(self, node: ast.Name):
        current = self.current_node()
        if current and isinstance(node.ctx, ast.Load):
            if node.id not in current.local_vars and node.id not in self.BUILTINS:
                if node.id not in current.accesses:
                    current.accesses[node.id] = []
                current.accesses[node.id].append("read")
        self.generic_visit(node)
    
    def visit_Attribute(self, node: ast.Attribute):
        current = self.current_node()
        if current and isinstance(node.ctx, ast.Load):
            attr_path = self.resolve_name(node)
            if attr_path:
                base = attr_path.split('.')[0]
                if base not in current.accesses:
                    current.accesses[base] = []
                current.accesses[base].append(f"attr:{node.attr}")
        self.generic_visit(node)


def build_universal_cpg(source_code: str) -> Dict[str, Any]:
    """Build Code Property Graph universal cho mọi loại Python code"""
    try:
        tree = ast.parse(source_code)
    except SyntaxError as e:
        return {"error": f"Syntax error: {e}", "nodes": {}, "imports": {}}
    
    visitor = UniversalCPGVisitor()
    visitor.visit(tree)
    
    nodes_dict = {}
    for name, metadata in visitor.nodes.items():
        nodes_dict[name] = {
            'name': metadata.name,
            'type': metadata.node_type.name,
            'line_start': metadata.line_start,
            'line_end': metadata.line_end,
            'complexity': metadata.complexity,
            'returns': metadata.returns,
            'yields': metadata.yields,
            'raises': metadata.raises,
            'decorators': metadata.decorators,
            'args': metadata.args,
            'kwargs': metadata.kwargs,
            'has_loop': metadata.has_loop,
            'has_recursion': metadata.has_recursion,
            'has_generator': metadata.has_generator,
            'is_async': metadata.is_async,
            'is_property': metadata.is_property,
            'is_staticmethod': metadata.is_staticmethod,
            'is_classmethod': metadata.is_classmethod,
            'crud_operations': [(op[0].name, op[1]) for op in metadata.crud_operations],
            'data_flows': [
                {'source': df.source, 'target': df.target, 'operation': df.operation, 'line': df.line}
                for df in metadata.data_flows
            ],
            'local_vars': list(metadata.local_vars),
            'global_vars': list(metadata.global_vars),
            'nonlocal_vars': list(metadata.nonlocal_vars),
            'calls': list(metadata.calls),
            'called_by': list(metadata.called_by),
            'imports': list(metadata.imports),
            'assigns': metadata.assigns,
            'accesses': metadata.accesses
        }
    
    return {
        'nodes': nodes_dict,
        'imports': visitor.imports,
        'from_imports': list(visitor.from_imports),
        'class_hierarchy': visitor.class_hierarchy,
        'global_scope': list(visitor.global_scope.keys()),
        'statistics': {
            'total_nodes': len(nodes_dict),
            'functions': len([n for n in nodes_dict.values() if n['type'] == 'FUNCTION']),
            'classes': len([n for n in nodes_dict.values() if n['type'] == 'CLASS']),
            'methods': len([n for n in nodes_dict.values() if n['type'] == 'METHOD']),
            'avg_complexity': sum(n['complexity'] for n in nodes_dict.values()) / max(len(nodes_dict), 1)
        }
    }
