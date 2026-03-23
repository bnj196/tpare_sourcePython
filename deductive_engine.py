class DeductiveEngine:
    def __init__(self, parser_data):
        self.graph = parser_data["graph"]
        self.properties = parser_data["properties"]
        
        # [CHUẨN]: Lấy danh sách hàm nội bộ từ Parser, không lộn xộn với keys của Graph
        self.defined_nodes = set(parser_data["defined_nodes"]) 
        
        self.called_nodes = set()
        for edges in self.graph.values():
            self.called_nodes.update(edges)

    def analyze_architecture(self):
        knowledge = {
            "state_data": self.properties,
            "facades": [],
            "cores": [],
            "dependencies": []
        }

        # [SUY DIỄN 1]: Thư viện ngoài = Bị gọi NHƯNG KHÔNG nằm trong danh sách nội bộ
        knowledge["dependencies"] = list(self.called_nodes - self.defined_nodes)

        # [CHUẨN]: Chỉ quét các node nội bộ để tìm Sảnh/Lõi, bỏ qua os.system, random...
        for node in self.defined_nodes:
            if node == "Global": continue
            
            edges = self.graph.get(node, [])
            internal_calls = [e for e in edges if e in self.defined_nodes]
            
            # [SUY DIỄN 2]: Hàm Sảnh
            if len(internal_calls) >= 2:
                knowledge["facades"].append({
                    "node": node,
                    "orchestrates": internal_calls
                })
                
            # [SUY DIỄN 3]: Hàm Lõi
            if len(internal_calls) == 0 and node in self.called_nodes:
                knowledge["cores"].append(node)

        return knowledge