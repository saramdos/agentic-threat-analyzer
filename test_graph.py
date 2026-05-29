from config_loader import load_config
from ica_integration.context_manager import ContextManager
from core.graph_engine import AttackGraphEngine


config = load_config()

cm = ContextManager(config)

engine = AttackGraphEngine(cm.get_context_data())

graph = engine.build_graph()

print("Nodes:", graph.number_of_nodes())
print("Edges:", graph.number_of_edges())

paths = engine.find_attack_paths()

print("\nAttack Paths:")

for path in paths:
    print(" -> ".join(path))