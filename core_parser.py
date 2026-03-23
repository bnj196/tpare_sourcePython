import ast

# Danh sách rác cần lọc
BUILT_INS = {"print", "len", "int", "float", "str", "list", "dict", "set", "tuple",
             "range", "enumerate", "sum", "max", "min", "abs", "round", "input",
             "sorted", "open", "type", "isinstance", "getattr", "setattr", "del"}

OBJ_METHODS = {"append", "extend", "pop", "remove", "clear", "copy", "get", "items", 
               "keys", "values", "update", "sort", "reverse", "join", "split", "replace", "lower", "upper"}

class CPGVisitor(ast.NodeVisitor):
    def __init__(self):
        self.graph = {} 
        self.properties = {} 
        self.defined_methods = set() # [CHUẨN]: Lưu các hàm thực sự được định nghĩa
        self.context_stack = ["Global"] 
        self.add_node("Global")
        self.defined_methods.add("Global")

    def current_scope(self):
        return ".".join(self.context_stack)

    def add_node(self, name):
        if name not in self.graph:
            self.graph[name] = set()

    def visit_ClassDef(self, node):
        self.context_stack.append(node.name)
        scope = self.current_scope()
        self.add_node(scope)
        self.defined_methods.add(scope) # Ghi nhận Class là code nội bộ
        self.properties[scope] = []
        self.generic_visit(node)
        self.context_stack.pop()

    def visit_FunctionDef(self, node):
        self.context_stack.append(node.name)
        scope = self.current_scope()
        self.add_node(scope)
        self.defined_methods.add(scope) # Ghi nhận Function là code nội bộ
        self.generic_visit(node)
        self.context_stack.pop()

    def visit_Assign(self, node):
        for target in node.targets:
            if isinstance(target, ast.Attribute) and isinstance(target.value, ast.Name) and target.value.id == "self":
                class_scope = ".".join(self.context_stack[:-1]) if len(self.context_stack) > 1 else "Global"
                attr_name = target.attr
                try:
                    value_str = ast.unparse(node.value)
                    if class_scope in self.properties:
                        self.properties[class_scope].append(f"self.{attr_name} = {value_str}")
                except Exception:
                    pass
        self.generic_visit(node)

    def visit_Call(self, node):
        caller = self.current_scope()
        self.add_node(caller)
        
        callee = self.resolve_call_name(node.func)
        
        # [CHUẨN]: Đã bọc if callee để chống lỗi NoneType.split()
        if callee:
            method_name = callee.split(".")[-1]
            if callee not in BUILT_INS and method_name not in OBJ_METHODS:
                self.graph[caller].add(callee)
                if callee not in self.graph:
                    self.graph[callee] = set()
                
        self.generic_visit(node)

    def resolve_call_name(self, func_node):
            if isinstance(func_node, ast.Name):
                return func_node.id 
            elif isinstance(func_node, ast.Attribute):
                value = func_node.value
                if isinstance(value, ast.Name):
                    # [FIXED]: Sửa lỗi mất kết nối Scope
                    if value.id == "self" and len(self.context_stack) >= 2:
                        # Nối toàn bộ đường dẫn Class thay vì chỉ lấy phần tử -2
                        class_scope = ".".join(self.context_stack[:-1]) 
                        return f"{class_scope}.{func_node.attr}"
                    
                    return f"{value.id}.{func_node.attr}"
                elif isinstance(value, ast.Attribute):
                    return func_node.attr
            return None

def build_node_graph(source_code):
    tree = ast.parse(source_code)
    visitor = CPGVisitor()
    visitor.visit(tree)
    
    return {
        "graph": {k: list(v) for k, v in visitor.graph.items()},
        "properties": visitor.properties,
        "defined_nodes": list(visitor.defined_methods) # [CHUẨN]: Trả về danh sách nhà làm
    }