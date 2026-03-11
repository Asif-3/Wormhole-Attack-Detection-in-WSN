"""
app.py
======
Flask Web Application for Wormhole Attack Detection in WSN — UPGRADED.

Experiments:
  1. Normal WSN operation (no attack)
  2. WSN under wormhole attack
  3. WSN under attack with detection + self-healing routing

New features:
  - Multi-wormhole tunnel support
  - Energy consumption model
  - XGBoost + Ensemble ML classifier
  - Trust-score system per node
  - Self-healing rerouting (bypass low-trust nodes)
  - SHAP explainability data
"""

import json
import random
import math
import numpy as np
import networkx as nx
from flask import Flask, render_template, jsonify, request

# -- Project modules --
from wsn_network import (
    generate_positions, build_wsn_graph, get_graph_info,
    euclidean_distance, shortest_path, hop_count, estimate_delay,
    COMM_RANGE, AREA_WIDTH, AREA_HEIGHT,
)
from wormhole_attack import (
    select_wormhole_nodes, select_multiple_wormhole_pairs,
    inject_wormhole, inject_multiple_wormholes,
    simulate_batch, reroute_avoiding_nodes,
    TrustScoreSystem, tx_energy, rx_energy, PACKET_BITS,
)
from detection import (
    detect_hopcount_anomaly, detect_delay_anomaly,
    combined_detection, evaluate_detection,
    expected_hops as exp_hops_fn,
)
from ml_classifier import extract_features, train_and_evaluate
from visualization import compute_pdr, compute_throughput, compute_avg_delay

# -- Flask App --
app = Flask(__name__)

# -- Global simulation state --
sim_state = {
    'positions': None,
    'G_clean': None,
    'G_worm': None,
    'wormhole_nodes': None,
    'wormhole_pairs': None,
    'pkts_normal': None,
    'pkts_wormhole': None,
    'pkts_detected': None,
    'ml_results': None,
    'trust_system': None,
    'experiment': 1,
}


# ============================================================
# ROUTES
# ============================================================

@app.route('/')
def index():
    return render_template('index.html')


@app.route('/api/simulate', methods=['POST'])
def run_simulation():
    """Run the full simulation pipeline supporting 3 experiment modes."""
    data = request.get_json() or {}

    num_nodes       = max(10, min(80,  int(data.get('num_nodes', 40))))
    num_packets     = max(50, min(500, int(data.get('num_packets', 300))))
    comm_range      = max(10, min(50,  float(data.get('comm_range', 25))))
    tunnel_weight   = float(data.get('tunnel_weight', 1.0))
    min_wh_distance = float(data.get('min_wh_distance', 50.0))
    seed            = int(data.get('seed', 42))
    experiment      = int(data.get('experiment', 2))   # 1 | 2 | 3
    num_tunnels     = max(1, min(4, int(data.get('num_tunnels', 1))))

    # Manual wormhole node override (optional)
    manual_wh1 = data.get('wormhole_node1', None)
    manual_wh2 = data.get('wormhole_node2', None)
    try:
        manual_wh1 = int(manual_wh1) if manual_wh1 is not None and str(manual_wh1).strip() != '' else None
        manual_wh2 = int(manual_wh2) if manual_wh2 is not None and str(manual_wh2).strip() != '' else None
    except (TypeError, ValueError):
        manual_wh1 = None
        manual_wh2 = None

    # ── Step 1: Build WSN ────────────────────────────────────────────────────
    positions = generate_positions(num_nodes, seed=seed)
    G_clean   = build_wsn_graph(positions, comm_range=comm_range)
    info      = get_graph_info(G_clean)
    node_ids  = list(positions.keys())

    # ── Step 2: Normal traffic (Experiment 1 baseline) ───────────────────────
    pkts_normal = simulate_batch(G_clean, positions, num_packets=num_packets, seed=seed)

    # ── Step 3: Select wormhole nodes ────────────────────────────────────────
    use_manual = (
        manual_wh1 is not None and manual_wh2 is not None
        and manual_wh1 in node_ids and manual_wh2 in node_ids
        and manual_wh1 != manual_wh2
    )

    if experiment == 1:
        # Experiment 1: Normal – no attack at all
        G_worm   = G_clean
        wh_pairs = []
        m1, m2   = select_wormhole_nodes(G_clean, positions,
                                         min_distance=min_wh_distance, seed=seed)
        pkts_wormhole = pkts_normal   # same as normal packets for reference
        trust_system  = TrustScoreSystem(node_ids, initial_trust=1.0)
        pkts_detected = pkts_normal

    else:
        # Experiment 2 & 3: inject wormhole(s)
        if use_manual:
            m1, m2 = manual_wh1, manual_wh2
            wh_pairs = [(m1, m2)]
        else:
            if num_tunnels == 1:
                m1, m2 = select_wormhole_nodes(G_clean, positions,
                                               min_distance=min_wh_distance, seed=seed)
                wh_pairs = [(m1, m2)]
            else:
                wh_pairs = select_multiple_wormhole_pairs(
                    G_clean, positions,
                    num_tunnels=num_tunnels,
                    min_distance=min_wh_distance,
                    seed=seed
                )
                m1, m2 = wh_pairs[0]

        G_worm = inject_multiple_wormholes(G_clean, wh_pairs, tunnel_weight=tunnel_weight)

        pkts_wormhole = simulate_batch(
            G_worm, positions, num_packets=num_packets,
            wormhole_pairs=wh_pairs, seed=seed
        )

        # ── Trust score system ───────────────────────────────────────────────
        trust_system = TrustScoreSystem(node_ids, initial_trust=1.0)
        all_mal = set()
        for pair in wh_pairs:
            all_mal.update(pair)

        # Penalise nodes detected via hop anomaly
        hop_flags = detect_hopcount_anomaly(pkts_wormhole, positions, tolerance=0.5)
        for flag, pkt in zip(hop_flags, pkts_wormhole):
            if flag and pkt.path:
                for n in pkt.path:
                    trust_system.penalise(n, 0.15)

        # Confirmed malicious → trust = 0
        for n in all_mal:
            trust_system.mark_malicious(n)

        if experiment == 3:
            # Detect + reroute away from low-trust / malicious nodes
            blocked = trust_system.low_trust_nodes(threshold=0.5)
            rerouted_pkts = []
            for pkt in pkts_wormhole:
                if pkt.through_wormhole:
                    safe_path, _ = reroute_avoiding_nodes(
                        G_clean, pkt.source, pkt.destination, blocked
                    )
                    if safe_path:
                        from wormhole_attack import Packet, estimate_delay, hop_count
                        new_pkt = Packet(pkt.pkt_id, pkt.source, pkt.destination)
                        new_pkt.path = safe_path
                        new_pkt.hops = hop_count(safe_path)
                        new_pkt.delay = estimate_delay(safe_path, positions)
                        new_pkt.delivered = True
                        new_pkt.through_wormhole = False
                        # Recalculate energy
                        total_e = 0.0
                        for i in range(len(safe_path) - 1):
                            dist = euclidean_distance(positions[safe_path[i]], positions[safe_path[i+1]])
                            total_e += tx_energy(dist) + rx_energy()
                        new_pkt.energy_consumed = total_e
                        rerouted_pkts.append(new_pkt)
                    else:
                        rerouted_pkts.append(pkt)
                else:
                    rerouted_pkts.append(pkt)
            pkts_detected = rerouted_pkts
        else:
            pkts_detected = pkts_wormhole

    # ── Step 4: Detection evaluation ─────────────────────────────────────────
    hop_flags   = detect_hopcount_anomaly(pkts_wormhole, positions, tolerance=0.5)
    delay_flags = detect_delay_anomaly(pkts_wormhole, k=1.5)
    combo_flags = combined_detection(pkts_wormhole, positions, hop_tolerance=0.5, delay_k=1.5)

    hop_eval   = evaluate_detection(hop_flags,   pkts_wormhole)
    delay_eval = evaluate_detection(delay_flags, pkts_wormhole)
    combo_eval = evaluate_detection(combo_flags, pkts_wormhole)

    # ── Step 5: ML ───────────────────────────────────────────────────────────
    trust_scores_dict = trust_system.all_scores() if trust_system else {}
    X, y, _, feat_names = extract_features(pkts_wormhole, positions,
                                           trust_scores=trust_scores_dict)
    ml_results = train_and_evaluate(X, y, test_size=0.3, seed=seed)

    # ── Step 6: Energy analysis ───────────────────────────────────────────────
    energy_normal  = _compute_energy_stats(pkts_normal)
    energy_attack  = _compute_energy_stats(pkts_wormhole)
    energy_post    = _compute_energy_stats(pkts_detected)

    # Save state
    sim_state.update({
        'positions':       positions,
        'G_clean':         G_clean,
        'G_worm':          G_worm,
        'wormhole_nodes':  (m1, m2),
        'wormhole_pairs':  wh_pairs,
        'pkts_normal':     pkts_normal,
        'pkts_wormhole':   pkts_wormhole,
        'pkts_detected':   pkts_detected,
        'ml_results':      ml_results,
        'trust_system':    trust_system,
        'experiment':      experiment,
    })

    # ── Build topology JSON ───────────────────────────────────────────────────
    all_mal_nodes = set()
    for pair in wh_pairs:
        all_mal_nodes.update(pair)
    topology = _build_topology_json(G_worm, positions, all_mal_nodes,
                                    trust_system=trust_system)

    # ── Performance metrics ───────────────────────────────────────────────────
    pdr_n, pdr_w, pdr_d = (compute_pdr(pkts_normal),
                           compute_pdr(pkts_wormhole),
                           compute_pdr(pkts_detected))
    tp_n,  tp_w,  tp_d  = (compute_throughput(pkts_normal),
                           compute_throughput(pkts_wormhole),
                           compute_throughput(pkts_detected))
    dl_n,  dl_w,  dl_d  = (compute_avg_delay(pkts_normal),
                           compute_avg_delay(pkts_wormhole),
                           compute_avg_delay(pkts_detected))
    wh_count = sum(1 for p in pkts_wormhole if p.through_wormhole)

    # Packet logs (first 50 wormhole packets)
    packet_logs = []
    for pkt in pkts_wormhole[:50]:
        delay_ms = round(pkt.delay * 1000, 4) if pkt.delay != float('inf') else -1
        packet_logs.append({
            'id': pkt.pkt_id, 'source': pkt.source, 'destination': pkt.destination,
            'hops': pkt.hops, 'delay': delay_ms,
            'delivered': pkt.delivered, 'wormhole': pkt.through_wormhole,
            'path': pkt.path or [],
            'energy_uj': round(getattr(pkt, 'energy_consumed', 0) * 1e6, 4),
        })

    cm_rf  = ml_results['random_forest']['confusion_matrix']
    cm_svm = ml_results['svm']['confusion_matrix']
    cm_xgb = ml_results['xgboost']['confusion_matrix']
    cm_ens = ml_results['ensemble']['confusion_matrix']

    # Trust score summary
    trust_summary = {}
    if trust_system:
        ts = trust_system.all_scores()
        trust_summary = {
            'scores': {str(k): round(v, 3) for k, v in ts.items()},
            'low_trust_nodes': trust_system.low_trust_nodes(threshold=0.5),
            'malicious_confirmed': list(all_mal_nodes),
        }

    # SHAP
    shap_info = ml_results.get('shap', {})
    shap_payload = {
        'available': shap_info.get('available', False),
        'feature_names': shap_info.get('feature_names', feat_names),
        'mean_abs_shap': shap_info.get('mean_abs_shap', []),
    }

    # Wormhole pairs summary
    wh_pairs_info = []
    for pair in wh_pairs:
        p_m1, p_m2 = pair
        wh_pairs_info.append({
            'm1': p_m1, 'm2': p_m2,
            'distance': round(euclidean_distance(positions[p_m1], positions[p_m2]), 2),
        })

    response = {
        'experiment': experiment,
        'num_tunnels': len(wh_pairs),
        'network': {
            'num_nodes':     info['num_nodes'],
            'num_edges':     info['num_edges'],
            'is_connected':  info['is_connected'],
            'avg_degree':    round(info['avg_degree'], 2),
            'wormhole_nodes': [m1, m2],
            'wormhole_pairs': wh_pairs_info,
            'wormhole_distance': round(euclidean_distance(positions[m1], positions[m2]), 2),
            'wormhole_mode': 'manual' if use_manual else 'auto',
        },
        'topology': topology,
        'performance': {
            # Normal (Experiment 1 baseline)
            'pdr_normal':   round(pdr_n * 100, 2),
            'pdr_wormhole': round(pdr_w * 100, 2),
            'pdr_detected': round(pdr_d * 100, 2),
            'throughput_normal':   round(tp_n / 1000, 2),
            'throughput_wormhole': round(tp_w / 1000, 2),
            'throughput_detected': round(tp_d / 1000, 2),
            'delay_normal':   _safe_float(dl_n * 1000, 4),
            'delay_wormhole': _safe_float(dl_w * 1000, 4),
            'delay_detected': _safe_float(dl_d * 1000, 4),
            'packets_total':             num_packets,
            'packets_delivered_normal':  sum(1 for p in pkts_normal   if p.delivered),
            'packets_delivered_wormhole':sum(1 for p in pkts_wormhole if p.delivered),
            'packets_delivered_detected':sum(1 for p in pkts_detected if p.delivered),
            'packets_through_wormhole':  wh_count,
        },
        'energy': {
            'normal':  energy_normal,
            'attack':  energy_attack,
            'post_detection': energy_post,
        },
        'detection': {
            'hop_count': _clean_eval(hop_eval),
            'delay':     _clean_eval(delay_eval),
            'combined':  _clean_eval(combo_eval),
        },
        'ml': {
            'random_forest': _ml_metrics(ml_results['random_forest'], cm_rf),
            'svm':           _ml_metrics(ml_results['svm'], cm_svm),
            'xgboost':       _ml_metrics(ml_results['xgboost'], cm_xgb),
            'ensemble':      _ml_metrics(ml_results['ensemble'], cm_ens),
            'xgboost_available': ml_results['xgboost'].get('note') is None,
            'feature_count':    X.shape[1] if len(X.shape) > 1 and X.size else 7,
            'sample_count':     X.shape[0] if X.size else 0,
            'positive_samples': int(y.sum()) if y.size else 0,
            'feature_names':    feat_names,
            'rf_feature_importances': ml_results['random_forest'].get('feature_importances', []),
            'xgb_feature_importances': ml_results['xgboost'].get('feature_importances', []),
        },
        'shap': shap_payload,
        'trust': trust_summary,
        'packet_logs': packet_logs,
        'node_list': sorted(list(positions.keys())),
    }
    return jsonify(response)


@app.route('/api/step_simulation', methods=['POST'])
def step_simulation():
    """
    Self-contained manual simulation:
      1. Build WSN with default (or custom) params
      2. Inject wormhole at user-specified nodes M1, M2
      3. Route one packet (src → dst) on both clean & wormhole graphs
      4. Run detection + rerouting
      5. Return full result
    """
    data = request.get_json() or {}

    try:
        m1  = int(data['wormhole_node1'])
        m2  = int(data['wormhole_node2'])
        src = int(data['source'])
        dst = int(data['destination'])
    except (KeyError, TypeError, ValueError):
        return jsonify({'error': 'wormhole_node1, wormhole_node2, source, destination are required integers.'}), 400

    message    = str(data.get('message', 'Manual test packet'))[:200]
    num_nodes  = max(10, min(80, int(data.get('num_nodes', 40))))
    comm_range = max(10, min(50, float(data.get('comm_range', 25))))
    seed       = int(data.get('seed', 42))

    if m1 == m2:
        return jsonify({'error': 'M1 and M2 must be different nodes.'}), 400
    if src == dst:
        return jsonify({'error': 'Source and destination must differ.'}), 400

    max_node = num_nodes - 1
    for label, val in [('M1', m1), ('M2', m2), ('source', src), ('destination', dst)]:
        if val < 0 or val > max_node:
            return jsonify({'error': f'{label}={val} is out of range (0–{max_node}).'}), 400

    # Build fresh WSN
    positions = generate_positions(num_nodes, seed=seed)
    G_clean   = build_wsn_graph(positions, comm_range=comm_range)
    info      = get_graph_info(G_clean)

    # Inject wormhole
    G_worm = inject_wormhole(G_clean, m1, m2, tunnel_weight=1.0)
    wh_pairs = [(m1, m2)]

    # Trust system
    trust_system = TrustScoreSystem(list(positions.keys()), initial_trust=1.0)
    trust_system.mark_malicious(m1)
    trust_system.mark_malicious(m2)

    # Route on clean graph
    clean_path, _ = shortest_path(G_clean, src, dst)
    clean_hops  = hop_count(clean_path) if clean_path else -1
    clean_delay = estimate_delay(clean_path, positions) if clean_path else float('inf')

    # Route on wormhole graph
    worm_path, _ = shortest_path(G_worm, src, dst)
    worm_hops  = hop_count(worm_path) if worm_path else -1
    worm_delay = estimate_delay(worm_path, positions) if worm_path else float('inf')

    # Check if packet uses tunnel
    through_wormhole = False
    if worm_path:
        for i in range(len(worm_path) - 1):
            if {worm_path[i], worm_path[i + 1]} == {m1, m2}:
                through_wormhole = True
                break

    # Self-healing reroute
    safe_path, _ = reroute_avoiding_nodes(G_clean, src, dst, [m1, m2])
    safe_hops  = hop_count(safe_path) if safe_path else -1
    safe_delay = estimate_delay(safe_path, positions) if safe_path else float('inf')

    # Detection
    dist      = euclidean_distance(positions[src], positions[dst])
    exp_hops  = exp_hops_fn(dist)
    hop_anomaly   = bool(worm_hops > 0 and worm_hops < exp_hops * 0.5)
    delay_anomaly = False

    topology = _build_topology_json(G_worm, positions, {m1, m2}, trust_system=trust_system)

    packet_result = {
        'source': src, 'destination': dst, 'message': message,
        'worm_path':        worm_path  or [],
        'clean_path':       clean_path or [],
        'safe_path':        safe_path  or [],
        'worm_hops':        worm_hops,
        'clean_hops':       clean_hops,
        'safe_hops':        safe_hops,
        'worm_delay_ms':  round(worm_delay  * 1000, 4) if worm_delay  != float('inf') else -1,
        'clean_delay_ms': round(clean_delay * 1000, 4) if clean_delay != float('inf') else -1,
        'safe_delay_ms':  round(safe_delay  * 1000, 4) if safe_delay  != float('inf') else -1,
        'through_wormhole':  through_wormhole,
        'hop_anomaly':       hop_anomaly,
        'delay_anomaly':     delay_anomaly,
        'attack_detected':   hop_anomaly or through_wormhole,
        'expected_hops':     exp_hops,
        'src_dst_distance':  round(dist, 2),
        'wormhole_nodes':    [m1, m2],
        'delivered':         worm_path is not None,
        'trust_m1':          round(trust_system.get(m1), 3),
        'trust_m2':          round(trust_system.get(m2), 3),
    }

    return jsonify({
        'network': {
            'num_nodes':    info['num_nodes'],
            'num_edges':    info['num_edges'],
            'is_connected': info['is_connected'],
            'avg_degree':   round(info['avg_degree'], 2),
            'wormhole_nodes': [m1, m2],
        },
        'topology': topology,
        'packet_result': packet_result,
    })


@app.route('/api/send_packet', methods=['POST'])
def send_manual_packet():
    """Manual Packet Transfer Mode: route one packet between two user-specified nodes."""
    if sim_state['G_worm'] is None or sim_state['positions'] is None:
        return jsonify({'error': 'No simulation has been run yet. Please run the Automatic Simulation first.'}), 400

    data = request.get_json() or {}
    try:
        src = int(data.get('source'))
        dst = int(data.get('destination'))
        message = str(data.get('message', 'Hello WSN!'))[:200]
    except (TypeError, ValueError):
        return jsonify({'error': 'Invalid source or destination node ID.'}), 400

    positions = sim_state['positions']
    G_clean   = sim_state['G_clean']
    G_worm    = sim_state['G_worm']
    wh_nodes  = sim_state['wormhole_nodes']
    wh_pairs  = sim_state['wormhole_pairs'] or []
    trust_sys = sim_state['trust_system']

    if src not in positions or dst not in positions:
        return jsonify({'error': f'Invalid node IDs. Valid range: 0 to {len(positions)-1}.'}), 400
    if src == dst:
        return jsonify({'error': 'Source and destination must be different nodes.'}), 400

    clean_path, _ = shortest_path(G_clean, src, dst)
    clean_hops  = hop_count(clean_path) if clean_path else -1
    clean_delay = estimate_delay(clean_path, positions) if clean_path else float('inf')

    worm_path, _ = shortest_path(G_worm, src, dst)
    worm_hops  = hop_count(worm_path) if worm_path else -1
    worm_delay = estimate_delay(worm_path, positions) if worm_path else float('inf')

    # Check wormhole traversal (all pairs)
    through_wormhole = False
    if worm_path and wh_pairs:
        for pair in wh_pairs:
            pm1, pm2 = pair
            for i in range(len(worm_path) - 1):
                if {worm_path[i], worm_path[i + 1]} == {pm1, pm2}:
                    through_wormhole = True
                    break
            if through_wormhole:
                break

    # Self-healing reroute
    all_mal = []
    for pair in wh_pairs:
        all_mal.extend(pair)
    safe_path, _ = reroute_avoiding_nodes(G_clean, src, dst, all_mal)
    safe_delay = estimate_delay(safe_path, positions) if safe_path else float('inf')
    safe_hops  = hop_count(safe_path) if safe_path else -1

    # Detection
    dist      = euclidean_distance(positions[src], positions[dst])
    exp_hops  = exp_hops_fn(dist)
    hop_anomaly = bool(worm_hops > 0 and worm_hops < exp_hops * 0.5)

    all_pkts   = sim_state['pkts_wormhole'] or []
    all_delays = [p.delay for p in all_pkts if p.delivered and p.delay != float('inf')]
    delay_anomaly = False
    if all_delays and worm_delay != float('inf'):
        mean_d = float(np.mean(all_delays))
        std_d  = float(np.std(all_delays))
        delay_anomaly = bool(worm_delay < (mean_d - 1.5 * std_d))

    # Trust info for path
    path_nodes = []
    if worm_path:
        for n in worm_path:
            path_nodes.append({
                'id': n, 'x': positions[n][0], 'y': positions[n][1],
                'malicious': bool(n in all_mal),
                'trust': round(trust_sys.get(n), 3) if trust_sys else 1.0,
            })

    return jsonify({
        'source': src, 'destination': dst, 'message': message,
        'worm_path':  worm_path  or [],
        'clean_path': clean_path or [],
        'safe_path':  safe_path  or [],
        'worm_hops':  worm_hops,
        'clean_hops': clean_hops,
        'safe_hops':  safe_hops,
        'worm_delay_ms':  round(worm_delay  * 1000, 4) if worm_delay  != float('inf') else -1,
        'clean_delay_ms': round(clean_delay * 1000, 4) if clean_delay != float('inf') else -1,
        'safe_delay_ms':  round(safe_delay  * 1000, 4) if safe_delay  != float('inf') else -1,
        'through_wormhole': through_wormhole,
        'hop_anomaly':      hop_anomaly,
        'delay_anomaly':    delay_anomaly,
        'attack_detected':  hop_anomaly or delay_anomaly or through_wormhole,
        'expected_hops':    exp_hops,
        'src_dst_distance': round(dist, 2),
        'wormhole_nodes':   list(wh_nodes) if wh_nodes else [],
        'path_nodes':       path_nodes,
        'delivered':        worm_path is not None,
    })


@app.route('/api/network_state', methods=['GET'])
def get_network_state():
    """Return current network state for manual transfer mode."""
    if sim_state['positions'] is None:
        return jsonify({'ready': False})
    positions = sim_state['positions']
    wh_nodes  = sim_state['wormhole_nodes']
    return jsonify({
        'ready': True,
        'node_list': sorted(list(positions.keys())),
        'wormhole_nodes': list(wh_nodes) if wh_nodes else [],
        'num_nodes': len(positions),
    })


# ============================================================
# HELPERS
# ============================================================

def _build_topology_json(G, positions, wormhole_nodes_set,
                         trust_system=None):
    """Build vis-network compatible topology JSON."""
    nodes, edges = [], []
    mal_set = set(wormhole_nodes_set) if wormhole_nodes_set else set()

    for n in G.nodes():
        x, y = positions[n]
        mal = n in mal_set
        trust = trust_system.get(n) if trust_system else 1.0
        low_trust = (not mal) and trust < 0.5

        if mal:
            bg, border, hl_bg, hl_border = '#ef4444', '#dc2626', '#f87171', '#ef4444'
            node_size = 20
        elif low_trust:
            bg, border, hl_bg, hl_border = '#f59e0b', '#d97706', '#fbbf24', '#f59e0b'
            node_size = 15
        else:
            bg, border, hl_bg, hl_border = '#3b82f6', '#2563eb', '#60a5fa', '#3b82f6'
            node_size = 12

        nodes.append({
            'id': n, 'label': str(n),
            'x': x * 8, 'y': y * 8,
            'color': {
                'background': bg, 'border': border,
                'highlight': {'background': hl_bg, 'border': hl_border},
            },
            'size': node_size,
            'font': {'color': '#ffffff', 'size': 11},
            'borderWidth': 2 if (mal or low_trust) else 1,
            'shadow': mal,
            'malicious': mal,
            'trust': round(trust, 3),
            'title': f'Node {n} | Trust: {trust:.2f}',
        })

    for u, v, d in G.edges(data=True):
        wh = d.get('wormhole', False)
        edges.append({
            'from': u, 'to': v,
            'color': {
                'color':     '#ef4444' if wh else '#475569',
                'highlight': '#f87171' if wh else '#94a3b8',
            },
            'width': 4 if wh else 1,
            'dashes': [10, 5] if wh else False,
            'smooth': {'type': 'curvedCW', 'roundness': 0.1} if wh else False,
            'wormhole': wh,
        })

    return {'nodes': nodes, 'edges': edges}


def _compute_energy_stats(packets: list) -> dict:
    """Compute energy statistics for a batch of packets."""
    energies = [getattr(p, 'energy_consumed', 0.0) for p in packets if p.delivered]
    if not energies:
        return {'total_j': 0, 'avg_uj': 0, 'max_uj': 0, 'min_uj': 0}
    total = sum(energies)
    avg   = np.mean(energies)
    return {
        'total_j':   round(total, 9),
        'avg_uj':    round(avg * 1e6, 4),
        'max_uj':    round(max(energies) * 1e6, 4),
        'min_uj':    round(min(energies) * 1e6, 4),
        'num_packets': len(energies),
    }


def _ml_metrics(res: dict, cm) -> dict:
    return {
        'accuracy':  round(res['accuracy']  * 100, 2),
        'precision': round(res['precision'] * 100, 2),
        'recall':    round(res['recall']    * 100, 2),
        'f1':        round(res['f1']        * 100, 2),
        'confusion_matrix': cm.tolist() if cm is not None else None,
    }


def _safe_float(val, decimals=4):
    if math.isinf(val) or math.isnan(val):
        return 0
    return round(val, decimals)


def _clean_eval(ev):
    return {
        'accuracy':  round(ev['accuracy']  * 100, 2),
        'precision': round(ev['precision'] * 100, 2),
        'recall':    round(ev['recall']    * 100, 2),
        'f1':        round(ev['f1']        * 100, 2),
        'tp': ev['tp'], 'fp': ev['fp'],
        'tn': ev['tn'], 'fn': ev['fn'],
    }


# ============================================================
# MAIN
# ============================================================
import os

if __name__ == '__main__':
    port = int(os.environ.get('PORT', 5000))
    app.run(host='0.0.0.0', port=port, debug=True)
