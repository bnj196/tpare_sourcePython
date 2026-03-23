import ast

class CallGraphVisitor(ast.NodeVisitor):
    def __init__(self):
        self.graph = {} 
        self.context_stack = ["Global"] 
        self.add_node("Global") # [FIXED 1]: Khởi tạo sẵn node Global ngay từ đầu

    def current_scope(self):
        """Trả về tên đầy đủ của context hiện tại (VD: FishingGame.fish)"""
        return ".".join(self.context_stack)

    def add_node(self, name):
        if name not in self.graph:
            self.graph[name] = set()

    def visit_ClassDef(self, node):
        self.context_stack.append(node.name)
        self.add_node(self.current_scope())
        self.generic_visit(node)
        self.context_stack.pop()

    def visit_FunctionDef(self, node):
        self.context_stack.append(node.name)
        scope = self.current_scope()
        self.add_node(scope)
        self.generic_visit(node)
        self.context_stack.pop()

    def visit_Call(self, node):
        caller = self.current_scope()
        self.add_node(caller) # [FIXED 2]: Bảo hiểm tuyệt đối, tự động tạo node caller nếu chưa có
        
        callee = self.resolve_call_name(node.func)
        if callee:
            self.graph[caller].add(callee)
            if callee not in self.graph:
                self.graph[callee] = set()
                
        self.generic_visit(node)

    def resolve_call_name(self, func_node):
        """Giải mã tên hàm được gọi"""
        if isinstance(func_node, ast.Name):
            return func_node.id 
            
        elif isinstance(func_node, ast.Attribute):
            value = func_node.value
            if isinstance(value, ast.Name):
                if value.id == "self" and len(self.context_stack) >= 2:
                    class_name = self.context_stack[-2]
                    return f"{class_name}.{func_node.attr}"
                return f"{value.id}.{func_node.attr}"
                
        return None

def build_node_graph(source_code):
    tree = ast.parse(source_code)
    visitor = CallGraphVisitor()
    visitor.visit(tree)
    return {k: list(v) for k, v in visitor.graph.items()}