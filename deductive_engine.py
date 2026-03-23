class DeductiveEngine:
    def __init__(self, graph):
        self.graph = graph
        self.defined_nodes = set(self.graph.keys())
        
        # Tìm tất cả các node bị gọi ít nhất 1 lần
        self.called_nodes = set()
        for edges in self.graph.values():
            self.called_nodes.update(edges)

    def analyze_architecture(self):
        """Chạy toàn bộ tập luật suy diễn"""
        knowledge = {
            "facades": [],     # Hàm sảnh (Điều phối)
            "cores": [],       # Hàm lõi (Thực thi)
            "dependencies": [] # Thư viện bên ngoài
        }

        # Suy diễn 1: Nhận diện Dependency
        # Những node bị gọi nhưng không có định nghĩa bên trong file
        knowledge["dependencies"] = list(self.called_nodes - self.defined_nodes)

        for node, edges in self.graph.items():
            if node == "Global": continue
            
            # Lọc các lời gọi đến node nội bộ (bỏ qua external deps và các hàm build-in như print)
            internal_calls = [e for e in edges if e in self.defined_nodes and e not in ["print", "input", "len", "sum", "int", "max", "min"]]
            
            # Luật 1: Hàm Điều Phối (Facade)
            # Là hàm gọi nhiều hàm nội bộ khác (Out-degree >= 3)
            if len(internal_calls) >= 3:
                knowledge["facades"].append({
                    "node": node,
                    "orchestrates": internal_calls
                })
                
            # Luật 2: Hàm Lõi/Tiện ích (Core Entity)
            # Là hàm bị hàm khác gọi (In-degree > 0), nhưng KHÔNG gọi bất kỳ hàm nội bộ nào (Out-degree = 0)
            if len(internal_calls) == 0 and node in self.called_nodes:
                knowledge["cores"].append(node)

        return knowledge