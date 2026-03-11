"""
wsn_network.py
==============
Wireless Sensor Network (WSN) Graph Construction Module.

This module handles:
  - Random deployment of sensor nodes in a 2D area
  - Edge creation based on communication range
  - Shortest-path routing using Dijkstra's algorithm
  - Utility helpers for neighbour lookup and path metrics
"""

import random
import math
import networkx as nx
import numpy as np


# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------
AREA_WIDTH = 100        # Width of the 2D deployment area (metres)
AREA_HEIGHT = 100       # Height of the 2D deployment area (metres)
COMM_RANGE = 25         # Communication range of each sensor node (metres)
PROPAGATION_SPEED = 3e8 # Speed of light (m/s) – used for delay estimation


def generate_positions(num_nodes: int, seed: int = 42) -> dict:
    """
    Randomly place *num_nodes* sensor nodes in a 2D rectangular area.

    Parameters
    ----------
    num_nodes : int
        Number of sensor nodes to deploy (30-50 recommended).
    seed : int
        Random seed for reproducibility.

    Returns
    -------
    dict
        Mapping  node_id -> (x, y)  with float coordinates.
    """
    rng = random.Random(seed)
    positions = {}
    for node_id in range(num_nodes):
        x = rng.uniform(0, AREA_WIDTH)
        y = rng.uniform(0, AREA_HEIGHT)
        positions[node_id] = (x, y)
    return positions


def euclidean_distance(pos1: tuple, pos2: tuple) -> float:
    """Return the Euclidean distance between two 2D points."""
    return math.sqrt((pos1[0] - pos2[0]) ** 2 + (pos1[1] - pos2[1]) ** 2)


def build_wsn_graph(positions: dict, comm_range: float = COMM_RANGE) -> nx.Graph:
    """
    Build an undirected graph where edges connect nodes within
    *comm_range* of each other.

    Edge weights are set to the Euclidean distance between nodes,
    which is later used for shortest-path computation and delay
    estimation.

    After building, the graph is checked for connectivity.  If it
    has multiple components, the shortest inter-component edges are
    added to ensure full connectivity (critical for routing).

    Parameters
    ----------
    positions : dict
        node_id -> (x, y)
    comm_range : float
        Maximum distance for two nodes to communicate.

    Returns
    -------
    nx.Graph
        The constructed WSN graph with edge attribute 'weight'.
    """
    G = nx.Graph()

    # Add every node with its position attribute
    for node_id, pos in positions.items():
        G.add_node(node_id, pos=pos)

    # Connect nodes that are within communication range
    node_ids = list(positions.keys())
    for i in range(len(node_ids)):
        for j in range(i + 1, len(node_ids)):
            n1, n2 = node_ids[i], node_ids[j]
            dist = euclidean_distance(positions[n1], positions[n2])
            if dist <= comm_range:
                G.add_edge(n1, n2, weight=dist)

    # ── Ensure full connectivity ──────────────────────────────────────
    # If the graph has multiple connected components, bridge them
    # by adding the shortest possible edge between each pair of
    # disconnected components.  This mimics a real-world scenario
    # where relay nodes or increased power would connect the network.
    _ensure_connected(G, positions)

    return G


def _ensure_connected(G: nx.Graph, positions: dict):
    """
    Bridge disconnected components by repeatedly adding the shortest
    inter-component edge until the graph is fully connected.

    This modifies the graph **in-place**.
    """
    while not nx.is_connected(G):
        components = list(nx.connected_components(G))

        # Find the shortest edge between the first component and any other
        comp_a = components[0]
        best_dist = float('inf')
        best_edge = None

        for comp_b in components[1:]:
            for n1 in comp_a:
                for n2 in comp_b:
                    d = euclidean_distance(positions[n1], positions[n2])
                    if d < best_dist:
                        best_dist = d
                        best_edge = (n1, n2)

        if best_edge:
            G.add_edge(best_edge[0], best_edge[1], weight=best_dist)


def shortest_path(G: nx.Graph, source: int, target: int):
    """
    Compute the shortest (minimum-weight) path between *source*
    and *target* using Dijkstra's algorithm.

    Returns
    -------
    tuple (path, total_weight)
        path        – list of node IDs from source to target
        total_weight – sum of edge weights along the path
    Returns (None, float('inf')) if no path exists.
    """
    try:
        path = nx.dijkstra_path(G, source, target, weight='weight')
        weight = nx.dijkstra_path_length(G, source, target, weight='weight')
        return path, weight
    except nx.NetworkXNoPath:
        return None, float('inf')


def hop_count(path: list) -> int:
    """Return the number of hops (edges) in a path."""
    if path is None:
        return -1
    return len(path) - 1


def estimate_delay(path: list, positions: dict,
                   per_hop_processing: float = 0.001) -> float:
    """
    Estimate end-to-end delay for a given path.

    Delay = sum of (propagation delay + processing delay) per hop.

    Parameters
    ----------
    path : list
        Ordered list of node IDs.
    positions : dict
        node_id -> (x, y).
    per_hop_processing : float
        Fixed processing delay per hop (seconds).

    Returns
    -------
    float
        Estimated delay in seconds.
    """
    if path is None or len(path) < 2:
        return float('inf')

    total = 0.0
    for i in range(len(path) - 1):
        dist = euclidean_distance(positions[path[i]], positions[path[i + 1]])
        propagation = dist / PROPAGATION_SPEED  # very small, but realistic
        total += propagation + per_hop_processing
    return total


def get_graph_info(G: nx.Graph) -> dict:
    """Return a summary dict with basic graph statistics."""
    return {
        'num_nodes': G.number_of_nodes(),
        'num_edges': G.number_of_edges(),
        'is_connected': nx.is_connected(G),
        'avg_degree': sum(dict(G.degree()).values()) / G.number_of_nodes(),
    }
