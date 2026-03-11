"""
wormhole_attack.py
==================
Wormhole Attack Simulation Module — UPGRADED.

Supports:
  - Single wormhole tunnel injection (legacy)
  - Multiple wormhole tunnels (multi-wormhole)
  - Energy consumption model for packet transmission / reception
  - Packet metadata enriched with energy per-hop info
"""

import copy
import random
import networkx as nx
from wsn_network import (
    euclidean_distance,
    shortest_path,
    hop_count,
    estimate_delay,
)

# ---------------------------------------------------------------------------
# Energy Model Constants (nJ/bit based on first-order radio model)
# ---------------------------------------------------------------------------
E_ELEC    = 50e-9      # Electronics energy (J/bit)
E_AMP     = 100e-12    # Amplifier energy (J/bit/m^2)
E_RX      = 50e-9      # Receive energy (J/bit)
PACKET_BITS = 1024     # 1024-bit packets


def tx_energy(distance_m: float, bits: int = PACKET_BITS) -> float:
    """Energy (Joules) for transmitting *bits* over *distance_m* metres."""
    return E_ELEC * bits + E_AMP * bits * (distance_m ** 2)


def rx_energy(bits: int = PACKET_BITS) -> float:
    """Energy (Joules) for receiving *bits*."""
    return E_RX * bits


# ---------------------------------------------------------------------------
# Wormhole selection helpers
# ---------------------------------------------------------------------------

def select_wormhole_nodes(G: nx.Graph, positions: dict,
                          min_distance: float = 50.0,
                          seed: int = 99) -> tuple:
    """
    Automatically choose two legitimate nodes that are far apart
    (>= min_distance) to act as the malicious wormhole endpoints.
    """
    rng = random.Random(seed)
    nodes = list(G.nodes())
    rng.shuffle(nodes)

    for i in range(len(nodes)):
        for j in range(i + 1, len(nodes)):
            d = euclidean_distance(positions[nodes[i]], positions[nodes[j]])
            if d >= min_distance:
                return nodes[i], nodes[j]

    # Fallback: pick the two farthest nodes
    best_pair = (nodes[0], nodes[1])
    best_dist = 0
    for i in range(len(nodes)):
        for j in range(i + 1, len(nodes)):
            d = euclidean_distance(positions[nodes[i]], positions[nodes[j]])
            if d > best_dist:
                best_dist = d
                best_pair = (nodes[i], nodes[j])
    return best_pair


def select_multiple_wormhole_pairs(G: nx.Graph, positions: dict,
                                   num_tunnels: int = 2,
                                   min_distance: float = 40.0,
                                   seed: int = 99) -> list:
    """
    Select *num_tunnels* non-overlapping wormhole pairs.

    Returns
    -------
    list of (m1, m2) tuples
    """
    rng = random.Random(seed)
    nodes = list(G.nodes())
    rng.shuffle(nodes)
    used = set()
    pairs = []

    for i in range(len(nodes)):
        if nodes[i] in used:
            continue
        for j in range(i + 1, len(nodes)):
            if nodes[j] in used:
                continue
            d = euclidean_distance(positions[nodes[i]], positions[nodes[j]])
            if d >= min_distance:
                pairs.append((nodes[i], nodes[j]))
                used.add(nodes[i])
                used.add(nodes[j])
                if len(pairs) >= num_tunnels:
                    return pairs

    # Fallback: return as many as we have
    return pairs if pairs else [select_wormhole_nodes(G, positions, min_distance, seed)]


# ---------------------------------------------------------------------------
# Wormhole injection
# ---------------------------------------------------------------------------

def inject_wormhole(G: nx.Graph, m1: int, m2: int,
                    tunnel_weight: float = 1.0) -> nx.Graph:
    """
    Create a *copy* of the graph with a single wormhole tunnel edge
    between malicious nodes m1 and m2.
    """
    G_worm = copy.deepcopy(G)
    G_worm.add_edge(m1, m2, weight=tunnel_weight, wormhole=True)
    return G_worm


def inject_multiple_wormholes(G: nx.Graph, pairs: list,
                              tunnel_weight: float = 1.0) -> nx.Graph:
    """
    Inject multiple wormhole tunnels into a copy of G.

    Parameters
    ----------
    G : nx.Graph
    pairs : list of (m1, m2) tuples
    tunnel_weight : float

    Returns
    -------
    nx.Graph with all tunnel edges added.
    """
    G_worm = copy.deepcopy(G)
    for m1, m2 in pairs:
        G_worm.add_edge(m1, m2, weight=tunnel_weight, wormhole=True,
                        wormhole_pair=f"{m1}-{m2}")
    return G_worm


# ---------------------------------------------------------------------------
# Trust Score System
# ---------------------------------------------------------------------------

class TrustScoreSystem:
    """
    Lightweight trust scoring for each node.

    Trust starts at 1.0 and is updated based on:
      - Forwarding behaviour anomalies (hop/delay)
      - Whether the node is detected as part of a wormhole tunnel
    """

    def __init__(self, nodes: list, initial_trust: float = 1.0):
        self.scores = {n: initial_trust for n in nodes}
        self.history = {n: [] for n in nodes}

    def penalise(self, node_id: int, amount: float = 0.2):
        """Reduce trust for a suspicious node."""
        self.scores[node_id] = max(0.0, self.scores[node_id] - amount)
        self.history[node_id].append(('penalise', amount))

    def reward(self, node_id: int, amount: float = 0.05):
        """Slightly increase trust for a co-operative node."""
        self.scores[node_id] = min(1.0, self.scores[node_id] + amount)
        self.history[node_id].append(('reward', amount))

    def mark_malicious(self, node_id: int):
        """Set trust to 0 for confirmed malicious nodes."""
        self.scores[node_id] = 0.0
        self.history[node_id].append(('mark_malicious', 1.0))

    def get(self, node_id: int) -> float:
        return self.scores.get(node_id, 1.0)

    def all_scores(self) -> dict:
        return dict(self.scores)

    def low_trust_nodes(self, threshold: float = 0.4) -> list:
        """Return nodes whose trust is below *threshold*."""
        return [n for n, s in self.scores.items() if s < threshold]


# ---------------------------------------------------------------------------
# Rerouting / self-healing algorithm
# ---------------------------------------------------------------------------

def reroute_avoiding_nodes(G: nx.Graph, source: int, target: int,
                           blocked_nodes: list) -> tuple:
    """
    Find a path from *source* to *target* that avoids *blocked_nodes*.

    Uses a temporary subgraph with blocked nodes removed.

    Returns
    -------
    (path, weight) or (None, inf) if no safe path exists.
    """
    G_safe = G.copy()
    for n in blocked_nodes:
        if n != source and n != target and G_safe.has_node(n):
            G_safe.remove_node(n)

    return shortest_path(G_safe, source, target)


# ---------------------------------------------------------------------------
# Packet class
# ---------------------------------------------------------------------------

class Packet:
    """Represents a single data packet traversing the WSN."""

    def __init__(self, pkt_id: int, source: int, destination: int):
        self.pkt_id = pkt_id
        self.source = source
        self.destination = destination
        self.path = None
        self.hops = -1
        self.delay = float('inf')
        self.delivered = False
        self.through_wormhole = False
        self.energy_consumed = 0.0   # Joules
        self.energy_per_hop = []     # list of per-hop energy (J)

    def __repr__(self):
        status = "✓" if self.delivered else "✗"
        wh = " [WH]" if self.through_wormhole else ""
        return (f"Pkt#{self.pkt_id} {self.source}→{self.destination} "
                f"hops={self.hops} delay={self.delay:.6f}s "
                f"energy={self.energy_consumed*1e6:.2f}µJ {status}{wh}")


# ---------------------------------------------------------------------------
# Packet transmission simulation
# ---------------------------------------------------------------------------

def _wormhole_set_for_pairs(wormhole_pairs):
    """Convert list of (m1,m2) pairs to a set of frozensets for O(1) lookup."""
    if wormhole_pairs is None:
        return set()
    result = set()
    for pair in wormhole_pairs:
        result.add(frozenset(pair))
    return result


def simulate_transmission(G: nx.Graph, positions: dict,
                          source: int, destination: int,
                          pkt_id: int = 0,
                          wormhole_nodes: tuple = None,
                          wormhole_pairs: list = None) -> Packet:
    """
    Simulate a single packet from *source* to *destination*.

    Supports both single-tunnel (wormhole_nodes) and multi-tunnel
    (wormhole_pairs) detection.

    Energy is calculated per hop using the first-order radio model.
    """
    pkt = Packet(pkt_id, source, destination)
    path, weight = shortest_path(G, source, destination)

    if path is not None:
        pkt.path = path
        pkt.hops = hop_count(path)
        pkt.delay = estimate_delay(path, positions)
        pkt.delivered = True

        # ── Energy model ────────────────────────────────────────────────────
        total_energy = 0.0
        hop_energies = []
        for i in range(len(path) - 1):
            dist = euclidean_distance(positions[path[i]], positions[path[i + 1]])
            e = tx_energy(dist) + rx_energy()
            hop_energies.append(e)
            total_energy += e
        pkt.energy_consumed = total_energy
        pkt.energy_per_hop = hop_energies

        # ── Wormhole detection (single pair) ────────────────────────────────
        if wormhole_nodes is not None:
            m1, m2 = wormhole_nodes
            for i in range(len(path) - 1):
                if {path[i], path[i + 1]} == {m1, m2}:
                    pkt.through_wormhole = True
                    break

        # ── Wormhole detection (multiple pairs) ─────────────────────────────
        if not pkt.through_wormhole and wormhole_pairs:
            pair_set = _wormhole_set_for_pairs(wormhole_pairs)
            for i in range(len(path) - 1):
                edge = frozenset([path[i], path[i + 1]])
                if edge in pair_set:
                    pkt.through_wormhole = True
                    break

    return pkt


def simulate_batch(G: nx.Graph, positions: dict,
                   num_packets: int = 100,
                   wormhole_nodes: tuple = None,
                   wormhole_pairs: list = None,
                   seed: int = 7) -> list:
    """
    Simulate *num_packets* transmissions between random source-destination pairs.

    Works with both single and multiple wormhole pairs.
    When *wormhole_pairs* is provided it supersedes *wormhole_nodes*.

    Extra targeted packets are generated to ensure adequate positive samples
    for ML training (~30% positive rate).
    """
    rng = random.Random(seed)
    nodes = list(G.nodes())
    packets = []

    # Collect all malicious node IDs for targeted traffic generation
    all_malicious = set()
    effective_pairs = wormhole_pairs or ([wormhole_nodes] if wormhole_nodes else [])
    for pair in effective_pairs:
        all_malicious.update(pair)

    # ── Random traffic ───────────────────────────────────────────────────────
    for i in range(num_packets):
        src = rng.choice(nodes)
        dst = rng.choice(nodes)
        while dst == src:
            dst = rng.choice(nodes)
        pkt = simulate_transmission(G, positions, src, dst, pkt_id=i,
                                    wormhole_nodes=wormhole_nodes,
                                    wormhole_pairs=wormhole_pairs)
        packets.append(pkt)

    # ── Targeted wormhole traffic (for ML sample balance) ────────────────────
    if all_malicious and effective_pairs:
        wh_so_far = sum(1 for p in packets if p.through_wormhole)
        target_wh = max(int(num_packets * 0.30), 30) - wh_so_far
        target_wh = max(target_wh, 0)

        pkt_id = len(packets)
        for pair in effective_pairs:
            m1, m2 = pair
            m1_neighbours = [n for n in G.neighbors(m1) if n != m2]
            m2_neighbours = [n for n in G.neighbors(m2) if n != m1]

            if m1_neighbours and m2_neighbours:
                per_pair = max(1, target_wh // len(effective_pairs))
                for _ in range(per_pair):
                    src = rng.choice(m1_neighbours)
                    dst = rng.choice(m2_neighbours)
                    if src == dst:
                        continue
                    pkt = simulate_transmission(G, positions, src, dst,
                                                pkt_id=pkt_id,
                                                wormhole_nodes=wormhole_nodes,
                                                wormhole_pairs=wormhole_pairs)
                    packets.append(pkt)
                    pkt_id += 1

    return packets
