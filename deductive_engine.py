"""
Deductive Engine Module - Pattern Recognition & Architecture Analysis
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
    """Engine suy diễn động - phát hiện patterns dựa trên evidence"""
    
    def __init__(self, cpg_data: Dict[str, Any]):
        self.nodes = cpg_data.get('nodes', {})
        self.imports = cpg_data.get('imports', {})
        self.class_hierarchy = cpg_data.get('class_hierarchy', {})
        self.patterns: List[DetectedPattern] = []
        self.rules: List[InferenceRule] = self._init_rules()
        
    def _init_rules(self) -> List[InferenceRule]:
        """Khởi tạo tập luật suy diễn"""
        return [
            InferenceRule("FacadeDetector", self._detect_facade, 0.9,
                         "Node gọi >= 3 internal nodes và điều phối flow"),
            InferenceRule("FactoryDetector", self._detect_factory, 0.85,
                         "Tạo instances và return objects"),
            InferenceRule("StrategyDetector", self._detect_strategy, 0.8,
                         "Nhận callable làm argument và execute nó"),
            InferenceRule("SingletonDetector", self._detect_singleton, 0.75,
                         "Class có instance tracking hoặc __new__ override"),
            InferenceRule("RepositoryDetector", self._detect_repository, 0.85,
                         "Abstract data access với CRUD operations"),
            InferenceRule("ServiceDetector", self._detect_service, 0.8,
                         "Business logic layer, gọi repositories/utils"),
            InferenceRule("ControllerDetector", self._detect_controller, 0.8,
                         "Handle requests, gọi services, return responses"),
            InferenceRule("ObserverDetector", self._detect_observer, 0.75,
                         "Register/unregister listeners và notify events"),
            InferenceRule("RecursiveDetector", self._detect_recursive, 1.0,
                         "Function gọi chính nó"),
            InferenceRule("MainLoopDetector", self._detect_main_loop, 0.9,
                         "Vòng lặp chính với nhiều conditional branches"),
            InferenceRule("GeneratorDetector", self._detect_generator, 1.0,
                         "Sử dụng yield để produce lazy sequences"),
            InferenceRule("AsyncDetector", self._detect_async, 1.0,
                         "Sử dụng async/await"),
            InferenceRule("PureFunctionDetector", self._detect_pure_function, 0.85,
                         "No side effects, chỉ transform input -> output"),
            InferenceRule("IOBoundDetector", self._detect_io_bound, 0.9,
                         "File, network, DB operations"),
            InferenceRule("CPUBoundDetector", self._detect_cpu_bound, 0.8,
                         "Heavy computation, nested loops, math operations"),
            InferenceRule("DataProcessorDetector", self._detect_data_processor, 0.8,
                         "Transform data structures, map/filter/reduce patterns"),
            InferenceRule("MainEntryDetector", self._detect_main_entry, 0.95,
                         "if __name__ == '__main__' block hoặc main function"),
            InferenceRule("UtilsDetector", self._detect_utils, 0.7,
                         "Helper functions, pure computation, được gọi từ nhiều nơi"),
        ]
    
    def _detect_facade(self, name: str, node: Dict) -> Tuple[bool, List[str], List[str]]:
        calls = set(node.get('calls', []))
        internal_calls = [c for c in calls if c in self.nodes and not self._is_external(c)]
        is_called_by_many = len(node.get('called_by', [])) >= 2
        orchestrates_many = len(internal_calls) >= 3
        
        if orchestrates_many or (len(internal_calls) >= 2 and is_called_by_many):
            evidence = [
                f"Điều phối {len(internal_calls)} internal nodes: {', '.join(internal_calls[:5])}",
                f"Được gọi bởi {len(node.get('called_by', []))} nodes" if is_called_by_many else "Là entry point chính"
            ]
            return True, evidence, internal_calls
        return False, [], []
    
    def _detect_factory(self, name: str, node: Dict) -> Tuple[bool, List[str], List[str]]:
        returns = node.get('returns', [])
        has_new_instance = any(
            '(' in r and not r.startswith('self.') and not r.startswith('cls.')
            for r in returns
        )
        name_hints = ['create', 'make', 'build', 'new', 'factory', 'generate']
        name_match = any(h in name.lower() for h in name_hints)
        
        if has_new_instance or name_match:
            evidence = [f"Return new instances: {returns[:3]}"]
            if name_match:
                evidence.append(f"Tên function chứa factory hint: {name}")
            return True, evidence, []
        return False, [], []
    
    def _detect_strategy(self, name: str, node: Dict) -> Tuple[bool, List[str], List[str]]:
        args = node.get('args', [])
        has_callable_arg = any(
            'func' in a or 'callback' in a or 'handler' in a or 'strategy' in a
            for a in args
        )
        calls = node.get('calls', [])
        has_varargs = any('*' in a for a in args)
        
        if has_callable_arg or (has_varargs and len(calls) > 3):
            evidence = [f"Nhận callable arguments: {args}"]
            return True, evidence, []
        return False, [], []
    
    def _detect_singleton(self, name: str, node: Dict) -> Tuple[bool, List[str], List[str]]:
        if node.get('type') == 'CLASS':
            methods = self.class_hierarchy.get(name, [])
            has_new = '__new__' in methods
            has_instance_attr = any('instance' in m.lower() for m in methods)
            
            if has_new or has_instance_attr:
                evidence = ["Override __new__ hoặc có instance tracking"]
                return True, evidence, []
        return False, [], []
    
    def _detect_repository(self, name: str, node: Dict) -> Tuple[bool, List[str], List[str]]:
        crud = node.get('crud_operations', [])
        crud_types = [c[0] for c in crud]
        has_crud = all(t in crud_types for t in ['CREATE', 'READ', 'UPDATE', 'DELETE'])
        has_db_calls = any(
            'db' in c or 'database' in c or 'sql' in c or 'query' in c or 'session' in c
            for c in node.get('calls', [])
        )
        name_hints = ['repo', 'repository', 'dao', 'dataaccess']
        name_match = any(h in name.lower() for h in name_hints)
        
        if has_crud or has_db_calls or name_match:
            evidence = [f"CRUD operations: {len(crud)}", "Database calls detected" if has_db_calls else "Repository naming"]
            return True, evidence, []
        return False, [], []
    
    def _detect_service(self, name: str, node: Dict) -> Tuple[bool, List[str], List[str]]:
        calls = node.get('calls', [])
        repo_calls = [c for c in calls if any(r in c.lower() for r in ['repo', 'dao', 'db'])]
        util_calls = [c for c in calls if any(u in c.lower() for u in ['util', 'helper', 'common'])]
        name_hints = ['service', 'business', 'logic', 'manager']
        name_match = any(h in name.lower() for h in name_hints)
        
        if len(repo_calls) >= 1 or (len(util_calls) >= 2 and name_match):
            evidence = [f"Gọi {len(repo_calls)} repositories", f"Gọi {len(util_calls)} utils"]
            return True, evidence, []
        return False, [], []
    
    def _detect_controller(self, name: str, node: Dict) -> Tuple[bool, List[str], List[str]]:
        name_hints = ['controller', 'handler', 'endpoint', 'route', 'api', 'view']
        name_match = any(h in name.lower() for h in name_hints)
        calls = node.get('calls', [])
        service_calls = [c for c in calls if 'service' in c.lower()]
        has_return = len(node.get('returns', [])) > 0
        
        if name_match or (len(service_calls) >= 1 and has_return):
            evidence = ["Request handling pattern", f"Gọi {len(service_calls)} services"]
            return True, evidence, []
        return False, [], []
    
    def _detect_observer(self, name: str, node: Dict) -> Tuple[bool, List[str], List[str]]:
        methods = node.get('accesses', {}).keys()
        has_register = any('register' in m or 'subscribe' in m or 'attach' in m for m in methods)
        has_notify = any('notify' in m or 'update' in m or 'emit' in m for m in methods)
        
        if has_register and has_notify:
            evidence = ["Register/subscribe và notify/update methods"]
            return True, evidence, []
        return False, [], []
    
    def _detect_recursive(self, name: str, node: Dict) -> Tuple[bool, List[str], List[str]]:
        if node.get('has_recursion'):
            evidence = ["Function gọi chính nó (direct recursion)"]
            return True, evidence, []
        
        calls = node.get('calls', [])
        for call in calls:
            if call in self.nodes:
                callee_calls = self.nodes[call].get('calls', [])
                if name in callee_calls:
                    evidence = [f"Indirect recursion qua {call}"]
                    return True, evidence, [call]
        return False, [], []
    
    def _detect_main_loop(self, name: str, node: Dict) -> Tuple[bool, List[str], List[str]]:
        if not node.get('has_loop'):
            return False, [], []
            
        complexity = node.get('complexity', 1)
        internal_calls = [c for c in node.get('calls', []) if c in self.nodes]
        
        if complexity >= 3 and len(internal_calls) >= 2:
            evidence = [
                f"Cyclomatic complexity: {complexity}",
                f"Vòng lặp với {len(internal_calls)} internal calls",
                "Điều khiển flow chính của chương trình"
            ]
            return True, evidence, internal_calls
        return False, [], []
    
    def _detect_generator(self, name: str, node: Dict) -> Tuple[bool, List[str], List[str]]:
        if node.get('has_generator'):
            yields = node.get('yields', [])
            evidence = [f"Yield {len(yields)} values", "Lazy sequence generation"]
            return True, evidence, []
        return False, [], []
    
    def _detect_async(self, name: str, node: Dict) -> Tuple[bool, List[str], List[str]]:
        if node.get('is_async'):
            evidence = ["Async function với await"]
            return True, evidence, []
        return False, [], []
    
    def _detect_pure_function(self, name: str, node: Dict) -> Tuple[bool, List[str], List[str]]:
        crud = node.get('crud_operations', [])
        has_side_effect = any(
            c[0] in ['CREATE', 'UPDATE', 'DELETE'] and not c[1].startswith('var:')
            for c in crud
        )
        global_vars = node.get('global_vars', [])
        nonlocal_vars = node.get('nonlocal_vars', [])
        
        if not has_side_effect and not global_vars and not nonlocal_vars and node.get('returns'):
            calls = node.get('calls', [])
            evidence = [
                "No side effects (CRUD chỉ trên local vars)",
                "No global/nonlocal dependencies",
                f"Return values: {len(node.get('returns'))}"
            ]
            return True, evidence, []
        return False, [], []
    
    def _detect_io_bound(self, name: str, node: Dict) -> Tuple[bool, List[str], List[str]]:
        calls = node.get('calls', [])
        io_keywords = ['open', 'read', 'write', 'socket', 'http', 'request', 
                      'db', 'sql', 'fetch', 'load', 'save', 'send', 'recv',
                      'accept', 'connect', 'close', 'flush']
        io_calls = [c for c in calls if any(k in c.lower() for k in io_keywords)]
        
        if io_calls:
            evidence = [f"IO operations: {', '.join(io_calls[:3])}"]
            return True, evidence, []
        return False, [], []
    
    def _detect_cpu_bound(self, name: str, node: Dict) -> Tuple[bool, List[str], List[str]]:
        complexity = node.get('complexity', 1)
        has_nested_loop = complexity >= 4
        calls = node.get('calls', [])
        math_calls = [c for c in calls if any(m in c for m in ['math.', 'numpy.', 'calc', 'compute'])]
        
        if has_nested_loop or len(math_calls) >= 2:
            evidence = [f"High complexity: {complexity}", f"Math operations: {len(math_calls)}"]
            return True, evidence, []
        return False, [], []
    
    def _detect_data_processor(self, name: str, node: Dict) -> Tuple[bool, List[str], List[str]]:
        calls = node.get('calls', [])
        data_ops = ['map', 'filter', 'reduce', 'zip', 'enumerate', 'sorted', 'groupby']
        has_data_ops = any(op in c for c in calls for op in data_ops)
        node_type = node.get('type', '')
        is_comprehension = node_type in ['COMPREHENSION', 'LAMBDA']
        name_hints = ['transform', 'process', 'parse', 'convert', 'map', 'filter']
        name_match = any(h in name.lower() for h in name_hints)
        
        if has_data_ops or is_comprehension or name_match:
            evidence = ["Data transformation operations"]
            return True, evidence, []
        return False, [], []
    
    def _detect_main_entry(self, name: str, node: Dict) -> Tuple[bool, List[str], List[str]]:
        if name == 'main' or name.endswith('.main'):
            evidence = ["Main entry point"]
            return True, evidence, []
        
        if node.get('type') == 'FUNCTION' and len(node.get('called_by', [])) == 0:
            calls = node.get('calls', [])
            if len(calls) >= 3:
                evidence = ["Module initialization / Entry point"]
                return True, evidence, []
        return False, [], []
    
    def _detect_utils(self, name: str, node: Dict) -> Tuple[bool, List[str], List[str]]:
        called_by = node.get('called_by', [])
        is_widely_used = len(called_by) >= 3
        is_pure, _, _ = self._detect_pure_function(name, node)
        name_hints = ['util', 'helper', 'common', 'shared', 'tools']
        name_match = any(h in name.lower() for h in name_hints)
        
        if (is_pure and is_widely_used) or name_match:
            evidence = [f"Được gọi bởi {len(called_by)} functions", "Pure utility function"]
            return True, evidence, called_by
        return False, [], []
    
    def _is_external(self, name: str) -> bool:
        return name not in self.nodes
    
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
        
        if len(node.get('calls', [])) == 0 and len(node.get('called_by', [])) == 0:
            base -= 0.2
        
        return min(base + evidence_boost + usage_boost, 1.0)
    
    def _get_pattern_type(self, rule_name: str) -> PatternType:
        mapping = {
            "FacadeDetector": PatternType.FACADE,
            "FactoryDetector": PatternType.FACTORY,
            "StrategyDetector": PatternType.STRATEGY,
            "SingletonDetector": PatternType.SINGLETON,
            "RepositoryDetector": PatternType.REPOSITORY,
            "ServiceDetector": PatternType.SERVICE,
            "ControllerDetector": PatternType.CONTROLLER,
            "ObserverDetector": PatternType.OBSERVER,
            "RecursiveDetector": PatternType.RECURSIVE,
            "MainLoopDetector": PatternType.ITERATIVE,
            "GeneratorDetector": PatternType.GENERATOR,
            "AsyncDetector": PatternType.ASYNC,
            "PureFunctionDetector": PatternType.PURE,
            "IOBoundDetector": PatternType.IO_BOUND,
            "CPUBoundDetector": PatternType.CPU_BOUND,
            "DataProcessorDetector": PatternType.DATA_PROCESSOR,
            "MainEntryDetector": PatternType.MAIN,
            "UtilsDetector": PatternType.UTILS,
        }
        return mapping.get(rule_name, PatternType.SERVICE)
    
    def _build_report(self) -> Dict[str, Any]:
        """Xây dựng báo cáo phân tích"""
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
                    {
                        'node': p.node_name,
                        'confidence': round(p.confidence, 2),
                        'evidence': p.evidence,
                        'related': p.related_nodes
                    }
                    for p in grouped.get(pt, [])
                ]
                for pt in PatternType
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
            if not crud_ops:
                continue
                
            ops_by_type = {'CREATE': [], 'READ': [], 'UPDATE': [], 'DELETE': []}
            for op, target in crud_ops:
                ops_by_type[op].append(target)
            
            counts = {k: len(v) for k, v in ops_by_type.items()}
            dominant = max(counts, key=counts.get) if max(counts.values()) > 0 else 'PURE'
            
            report[name] = {
                'dominant_operation': dominant,
                'operations': ops_by_type,
                'is_pure': dominant == 'PURE' or (counts['READ'] > 0 and counts['CREATE'] == 0 
                         and counts['UPDATE'] == 0 and counts['DELETE'] == 0),
                'data_sources': list(set(
                    re.findall(r'[\w\.]+', ' '.join(ops_by_type['READ']))
                )) if ops_by_type['READ'] else [],
                'data_targets': list(set(
                    re.findall(r'[\w\.]+', ' '.join(ops_by_type['CREATE'] + ops_by_type['UPDATE']))
                )) if (ops_by_type['CREATE'] or ops_by_type['UPDATE']) else []
            }
        return report
    
    def _build_dependency_graph(self) -> Dict[str, Any]:
        internal_deps = {}
        external_deps = set()
        
        for name, node in self.nodes.items():
            calls = node.get('calls', [])
            internal = [c for c in calls if c in self.nodes]
            external = [c for c in calls if c not in self.nodes]
            internal_deps[name] = internal
            external_deps.update(external)
        
        circular = []
        for name in self.nodes:
            visited = set()
            stack = [name]
            while stack:
                current = stack[-1]
                if current in visited:
                    if current == name:
                        circular.append(name)
                    break
                visited.add(current)
                for dep in internal_deps.get(current, []):
                    if dep not in visited:
                        stack.append(dep)
                    elif dep == name:
                        circular.append(name)
        
        return {
            'internal': internal_deps,
            'external': sorted(external_deps),
            'circular_dependencies': list(set(circular)),
            'entry_points': [n for n, node in self.nodes.items() if len(node.get('called_by', [])) == 0],
            'leaf_nodes': [n for n, node in self.nodes.items() if len(node.get('calls', [])) == 0]
        }
    
    def _analyze_data_flows(self) -> List[Dict]:
        flows = []
        for name, node in self.nodes.items():
            for df in node.get('data_flows', []):
                flows.append({
                    'from': df['source'],
                    'to': df['target'],
                    'operation': df['operation'],
                    'line': df['line'],
                    'context': name
                })
        
        sources = set(f['from'] for f in flows if f['from'] not in [ff['to'] for ff in flows])
        sinks = set(f['to'] for f in flows if f['to'] not in [ff['from'] for ff in flows])
        
        return {
            'flows': flows,
            'sources': list(sources),
            'sinks': list(sinks),
            'transformations': [
                f for f in flows 
                if f['operation'] in ['assign', 'call'] and f['from'] != '<return>'
            ]
        }
    
    def _calculate_statistics(self) -> Dict[str, Any]:
        total_nodes = len(self.nodes)
        func_nodes = [n for n, node in self.nodes.items() if node.get('type') == 'FUNCTION']
        class_nodes = [n for n, node in self.nodes.items() if node.get('type') == 'CLASS']
        method_nodes = [n for n, node in self.nodes.items() if node.get('type') == 'METHOD']
        
        complexities = [node.get('complexity', 1) for node in self.nodes.values()]
        
        return {
            'total_nodes': total_nodes,
            'functions': len(func_nodes),
            'classes': len(class_nodes),
            'methods': len(method_nodes),
            'avg_complexity': round(sum(complexities) / len(complexities), 2) if complexities else 0,
            'max_complexity': max(complexities) if complexities else 0,
            'external_dependencies': len(self.imports),
            'pattern_coverage': len(self.patterns) / total_nodes if total_nodes > 0 else 0
        }
    
    def _generate_recommendations(self) -> List[str]:
        recs = []
        
        high_complexity = [
            name for name, node in self.nodes.items() 
            if node.get('complexity', 1) > 10
        ]
        if high_complexity:
            recs.append(f"⚠️ {len(high_complexity)} functions có cyclomatic complexity > 10 cần refactor")
        
        deps = self._build_dependency_graph()
        if deps['circular_dependencies']:
            recs.append(f"🔄 Phát hiện {len(deps['circular_dependencies'])} circular dependencies cần giải quyết")
        
        for name, node in self.nodes.items():
            if len(node.get('calls', [])) > 20:
                recs.append(f"🏛️ '{name}' là God Object với {len(node.get('calls', []))} dependencies")
        
        dead_code = [
            name for name, node in self.nodes.items()
            if len(node.get('called_by', [])) == 0 and name != 'main' and not name.startswith('<')
        ]
        if dead_code:
            recs.append(f"💀 {len(dead_code)} functions có thể là dead code (không được gọi)")
        
        for name, node in self.nodes.items():
            if node.get('has_loop'):
                io_ops = [c for c in node.get('calls', []) 
                         if any(k in c for k in ['open', 'read', 'write', 'db', 'sql'])]
                if io_ops:
                    recs.append(f"🐌 '{name}' chứa IO operations trong vòng lặp - cân nhắc batching")
        
        return recs


def analyze_architecture(cpg_data: Dict[str, Any]) -> Dict[str, Any]:
    """API chính để phân tích"""
    engine = DeductiveEngineV3(cpg_data)
    return engine.analyze()
