"""
Domain Graph Entity Relational Tracking (Phase 55)
Maps malicious host networks via shared registrars and infrastructure.
"""


class DomainGraphAnalyzer:
    def __init__(self):
        # Local mapping tables for nodes and relational edges
        self.nodes: dict[str, dict] = {}
        self.edges: list[dict] = []

    def add_domain_node(
        self,
        domain: str,
        ip_address: str | None,
        registrar: str | None,
        is_malicious: bool = False,
    ):
        """Append node and infrastructure edges, replacing any prior edges for `domain`."""
        clean = domain.lower().strip()
        self.edges = [e for e in self.edges if e.get("source") != clean]
        self.nodes[clean] = {
            "type": "domain",
            "ip": ip_address,
            "registrar": registrar,
            "is_malicious": is_malicious,
        }
        if ip_address:
            self.edges.append(
                {"source": clean, "target": ip_address, "relation": "resolves_to"}
            )
        if registrar:
            self.edges.append(
                {"source": clean, "target": registrar, "relation": "registered_with"}
            )

    def cluster_analysis(self, origin_domain: str) -> dict:
        """
        Traverse network graph to identify if origin_domain shares infrastructure
        (IP or registrar) with known malicious domains or large shared clusters.
        """
        clean = origin_domain.lower().strip()
        if clean not in self.nodes:
            return {
                "network_threat": False,
                "cluster_id": None,
                "related_malicious_domains": [],
            }

        target_ip = self.nodes[clean].get("ip")
        target_reg = self.nodes[clean].get("registrar")
        shared_ip_domains = (
            [d for d, data in self.nodes.items() if data.get("ip") == target_ip]
            if target_ip
            else []
        )
        shared_reg_domains = (
            [d for d, data in self.nodes.items() if data.get("registrar") == target_reg]
            if target_reg
            else []
        )
        related_malicious = list(
            dict.fromkeys(
                d
                for d in (shared_ip_domains + shared_reg_domains)
                if d != clean and self.nodes[d].get("is_malicious")
            )
        )

        return {
            "network_threat": len(shared_ip_domains) > 5 or len(related_malicious) > 0,
            "cluster_id": (
                f"IP_Cluster_{target_ip}" if target_ip else f"Reg_{target_reg}"
            ),
            "related_malicious_domains": related_malicious,
        }


domain_graph = DomainGraphAnalyzer()
