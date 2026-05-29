import networkx as nx


class AttackGraphEngine:

    def __init__(self, context):
        self.context = context
        self.graph = nx.DiGraph()

    def build_graph(self):
        """
        Build attack graph from context data
        """

        users = self.context.get("users", [])
        devices = self.context.get("devices", [])
        vulns = self.context.get("vulnerabilities", [])
        access = self.context.get("access", [])
        assets = self.context.get("assets", [])

        # Users
        for user in users:
            self.graph.add_node(
                user["id"],
                type="user",
                name=user.get("name")
            )

        # Devices
        for device in devices:
            self.graph.add_node(
                device["id"],
                type="device",
                name=device.get("name")
            )

        # Vulnerabilities
        for vuln in vulns:
            self.graph.add_node(
                vuln["id"],
                type="vulnerability",
                cvss=vuln.get("cvss", 0)
            )

        # Assets
        for asset in assets:
            self.graph.add_node(
                asset["id"],
                type="asset",
                criticality=asset.get("criticality", "Low")
            )

        # User → Device access
        for relation in access:
            self.graph.add_edge(
                relation["from"],
                relation["to"],
                relation=relation.get("type", "access")
            )

        # Device → Vulnerability
        for device in devices:
            for vuln_id in device.get("vulnerabilities", []):
                self.graph.add_edge(
                    device["id"],
                    vuln_id,
                    relation="has_vulnerability"
                )

        # Vulnerability → Asset (CRITICAL LINK)
        for vuln in vulns:
            for asset in assets:
                self.graph.add_edge(
                    vuln["id"],
                    asset["id"],
                    relation="impacts_asset"
                )

        return self.graph

    def find_attack_paths(self):
        """
        Find all attack paths from users to assets
        """

        paths = []

        users = [
            n for n, d in self.graph.nodes(data=True)
            if d.get("type") == "user"
        ]

        assets = [
            n for n, d in self.graph.nodes(data=True)
            if d.get("type") == "asset"
        ]

        for user in users:
            for asset in assets:
                try:
                    for path in nx.all_simple_paths(
                        self.graph,
                        source=user,
                        target=asset,
                        cutoff=6
                    ):
                        paths.append(path)
                except:
                    continue

        return paths