"""
simulation/attack_simulator.py
================================
Simulates a virtual network (Digital Twin) and launches
configurable cyber-attack scenarios against it.

Attack scenarios implemented:
  - Port Scan
  - Brute Force
  - DDoS
  - SQL Injection
  - Man-in-the-Middle (MITM)
  - Ransomware
  - Insider Threat
"""

import json
import logging
import random
import time
import numpy as np
from pathlib import Path
from datetime import datetime, timezone

logger = logging.getLogger(__name__)


# ─────────────────────────────────────────────
# Virtual Network Node
# ─────────────────────────────────────────────

class NetworkNode:
    """Represents a device in the virtual network."""

    TYPES = ["server", "workstation", "router", "firewall", "iot_device", "database"]

    def __init__(self, node_id: int):
        self.node_id = node_id
        self.ip = f"192.168.{random.randint(1, 10)}.{random.randint(1, 254)}"
        self.node_type = random.choice(self.TYPES)
        self.open_ports = self._generate_ports()
        self.is_compromised = False
        self.alerts = []

    def _generate_ports(self) -> list:
        common_ports = [22, 80, 443, 3306, 5432, 8080, 3389, 21, 25, 53]
        return random.sample(common_ports, k=random.randint(2, 6))

    def add_alert(self, alert: dict):
        self.alerts.append(alert)
        if alert.get("severity") in ("HIGH", "CRITICAL"):
            self.is_compromised = True

    def to_dict(self) -> dict:
        return {
            "node_id": self.node_id,
            "ip": self.ip,
            "type": self.node_type,
            "open_ports": self.open_ports,
            "is_compromised": self.is_compromised,
            "alert_count": len(self.alerts),
        }


# ─────────────────────────────────────────────
# Attack Simulator
# ─────────────────────────────────────────────

class AttackSimulator:
    """
    Simulates a virtual network and runs configurable attack scenarios.
    Generates a detailed JSON report of each simulation run.
    """

    def __init__(self, config: dict):
        sim_cfg = config.get("simulation", {})
        self.n_nodes = sim_cfg.get("network_nodes", 50)
        self.duration = sim_cfg.get("simulation_duration_seconds", 300)
        self.scenarios = sim_cfg.get("attack_scenarios", [
            "port_scan", "brute_force", "ddos",
            "sql_injection", "mitm", "ransomware", "insider_threat"
        ])
        self.seed = sim_cfg.get("seed", 42)
        random.seed(self.seed)
        np.random.seed(self.seed)

        self.network = self._build_network()
        self.report = {
            "run_timestamp": datetime.now(timezone.utc).isoformat(),
            "network_nodes": self.n_nodes,
            "simulation_duration_s": self.duration,
            "scenarios": []
        }

        logger.info(
            f"AttackSimulator ready — {self.n_nodes} nodes, "
            f"{len(self.scenarios)} scenarios"
        )

    def _build_network(self) -> list:
        """Instantiate the virtual network topology."""
        nodes = [NetworkNode(i) for i in range(self.n_nodes)]
        logger.info(f"Virtual network built with {len(nodes)} nodes.")
        return nodes

    # ─────────────────────────────────────────────
    # Orchestration
    # ─────────────────────────────────────────────

    def run_all_scenarios(self):
        """Execute all configured attack scenarios sequentially."""
        logger.info(f"Running {len(self.scenarios)} attack scenario(s)...")
        scenario_map = {
            "port_scan":    self.simulate_port_scan,
            "brute_force":  self.simulate_brute_force,
            "ddos":         self.simulate_ddos,
            "sql_injection":self.simulate_sql_injection,
            "mitm":         self.simulate_mitm,
            "ransomware":   self.simulate_ransomware,
            "insider_threat":self.simulate_insider_threat,
        }
        for name in self.scenarios:
            fn = scenario_map.get(name)
            if fn:
                logger.info(f"  → Running scenario: {name}")
                result = fn()
                self.report["scenarios"].append(result)
            else:
                logger.warning(f"  Unknown scenario: {name}, skipping.")

        compromised = sum(1 for n in self.network if n.is_compromised)
        self.report["nodes_compromised"] = compromised
        self.report["compromise_rate"] = round(compromised / self.n_nodes, 4)
        logger.info(
            f"All scenarios complete. "
            f"Nodes compromised: {compromised}/{self.n_nodes} "
            f"({self.report['compromise_rate']*100:.1f}%)"
        )

    # ─────────────────────────────────────────────
    # Attack Scenarios
    # ─────────────────────────────────────────────

    def simulate_port_scan(self) -> dict:
        """Simulate a systematic port scan across the network."""
        target = random.choice(self.network)
        scanned_ports = list(range(1, 1025))
        detected_open = [p for p in scanned_ports if p in target.open_ports]
        detected = random.random() < 0.7  # 70% detection rate

        alert = {
            "type": "PORT_SCAN",
            "severity": "MEDIUM",
            "source_ip": f"10.0.0.{random.randint(1,254)}",
            "target_ip": target.ip,
            "ports_scanned": len(scanned_ports),
            "open_ports_found": detected_open,
            "detected": detected,
            "timestamp": datetime.now(timezone.utc).isoformat()
        }
        if detected:
            target.add_alert(alert)

        return {
            "scenario": "port_scan",
            "target_node": target.node_id,
            "target_ip": target.ip,
            "open_ports_found": len(detected_open),
            "detected": detected,
            "severity": "MEDIUM"
        }

    def simulate_brute_force(self) -> dict:
        """Simulate SSH/RDP brute-force credential attack."""
        # Target servers/workstations with SSH or RDP
        servers = [n for n in self.network if n.node_type in ("server", "workstation")]
        target = random.choice(servers) if servers else random.choice(self.network)
        attempts = random.randint(500, 5000)
        success = random.random() < 0.2  # 20% success rate
        detected = random.random() < 0.85

        alert = {
            "type": "BRUTE_FORCE",
            "severity": "HIGH" if success else "MEDIUM",
            "target_ip": target.ip,
            "login_attempts": attempts,
            "success": success,
            "detected": detected,
            "timestamp": datetime.now(timezone.utc).isoformat()
        }
        target.add_alert(alert)

        return {
            "scenario": "brute_force",
            "target_node": target.node_id,
            "attempts": attempts,
            "success": success,
            "detected": detected,
            "severity": "HIGH" if success else "MEDIUM"
        }

    def simulate_ddos(self) -> dict:
        """Simulate a Distributed Denial-of-Service (DDoS) attack."""
        target = random.choice([n for n in self.network if n.node_type in ("server", "router")] or self.network)
        attacker_count = random.randint(100, 10000)
        packets_per_second = attacker_count * random.randint(100, 1000)
        mitigated = random.random() < 0.6
        detected = random.random() < 0.95  # DDoS is almost always detected

        alert = {
            "type": "DDOS",
            "severity": "CRITICAL",
            "target_ip": target.ip,
            "attacker_count": attacker_count,
            "packets_per_second": packets_per_second,
            "mitigated": mitigated,
            "detected": detected,
            "timestamp": datetime.now(timezone.utc).isoformat()
        }
        target.add_alert(alert)

        return {
            "scenario": "ddos",
            "target_node": target.node_id,
            "attacker_bots": attacker_count,
            "pps": packets_per_second,
            "mitigated": mitigated,
            "detected": detected,
            "severity": "CRITICAL"
        }

    def simulate_sql_injection(self) -> dict:
        """Simulate an SQL injection attack against a database node."""
        dbs = [n for n in self.network if n.node_type == "database"]
        target = random.choice(dbs) if dbs else random.choice(self.network)
        payloads = [
            "' OR '1'='1",
            "'; DROP TABLE users; --",
            "' UNION SELECT * FROM credentials --",
            "admin'--",
        ]
        payload = random.choice(payloads)
        success = random.random() < 0.3
        detected = random.random() < 0.75

        alert = {
            "type": "SQL_INJECTION",
            "severity": "HIGH" if success else "MEDIUM",
            "target_ip": target.ip,
            "payload": payload,
            "data_exfiltrated": success,
            "detected": detected,
            "timestamp": datetime.now(timezone.utc).isoformat()
        }
        if success:
            target.add_alert(alert)

        return {
            "scenario": "sql_injection",
            "target_node": target.node_id,
            "payload": payload,
            "data_exfiltrated": success,
            "detected": detected,
            "severity": "HIGH" if success else "MEDIUM"
        }

    def simulate_mitm(self) -> dict:
        """Simulate a Man-in-the-Middle (MITM) / ARP spoofing attack."""
        node_a, node_b = random.sample(self.network, 2)
        intercepted_packets = random.randint(100, 10000)
        credentials_captured = random.random() < 0.4
        detected = random.random() < 0.5  # Hard to detect

        alert = {
            "type": "MITM",
            "severity": "HIGH",
            "node_a": node_a.ip,
            "node_b": node_b.ip,
            "intercepted_packets": intercepted_packets,
            "credentials_captured": credentials_captured,
            "detected": detected,
            "timestamp": datetime.now(timezone.utc).isoformat()
        }
        node_a.add_alert(alert)

        return {
            "scenario": "mitm",
            "between_nodes": [node_a.node_id, node_b.node_id],
            "packets_intercepted": intercepted_packets,
            "credentials_captured": credentials_captured,
            "detected": detected,
            "severity": "HIGH"
        }

    def simulate_ransomware(self) -> dict:
        """Simulate ransomware propagation across the network."""
        patient_zero = random.choice([
            n for n in self.network if n.node_type == "workstation"
        ] or self.network)
        spread_count = int(np.random.exponential(5))
        spread_count = min(spread_count, self.n_nodes // 4)
        encrypted_files = random.randint(100, 100000)
        contained = random.random() < 0.55
        detected = random.random() < 0.8

        alert = {
            "type": "RANSOMWARE",
            "severity": "CRITICAL",
            "patient_zero": patient_zero.ip,
            "nodes_spread": spread_count,
            "files_encrypted": encrypted_files,
            "contained": contained,
            "detected": detected,
            "timestamp": datetime.now(timezone.utc).isoformat()
        }
        patient_zero.add_alert(alert)

        return {
            "scenario": "ransomware",
            "patient_zero_node": patient_zero.node_id,
            "nodes_infected": spread_count,
            "files_encrypted": encrypted_files,
            "contained": contained,
            "detected": detected,
            "severity": "CRITICAL"
        }

    def simulate_insider_threat(self) -> dict:
        """Simulate a malicious insider exfiltrating sensitive data."""
        insider_node = random.choice([
            n for n in self.network if n.node_type in ("workstation", "server")
        ] or self.network)
        data_exfiltrated_mb = random.uniform(0.5, 5000)
        method = random.choice(["USB", "Email", "Cloud Upload", "FTP", "DNS Tunneling"])
        detected = random.random() < 0.45

        alert = {
            "type": "INSIDER_THREAT",
            "severity": "HIGH",
            "source_ip": insider_node.ip,
            "data_exfiltrated_mb": round(data_exfiltrated_mb, 2),
            "exfiltration_method": method,
            "detected": detected,
            "timestamp": datetime.now(timezone.utc).isoformat()
        }
        insider_node.add_alert(alert)

        return {
            "scenario": "insider_threat",
            "source_node": insider_node.node_id,
            "data_exfiltrated_mb": round(data_exfiltrated_mb, 2),
            "method": method,
            "detected": detected,
            "severity": "HIGH"
        }

    # ─────────────────────────────────────────────
    # Reporting
    # ─────────────────────────────────────────────

    def export_report(self, path: str):
        """Export simulation results to a JSON file."""
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        self.report["network_state"] = [n.to_dict() for n in self.network]

        with open(path, "w") as f:
            json.dump(self.report, f, indent=2)

        logger.info(f"Simulation report saved to: {path}")

    def get_summary(self) -> dict:
        return {
            "total_scenarios": len(self.report.get("scenarios", [])),
            "nodes_compromised": self.report.get("nodes_compromised", 0),
            "compromise_rate": self.report.get("compromise_rate", 0),
        }
