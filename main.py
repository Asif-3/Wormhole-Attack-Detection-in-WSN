"""
main.py
=======
Entry Point – Wormhole Attack Detection in WSN Simulation.

This script orchestrates the full pipeline:
  1. Build the wireless sensor network
  2. Simulate normal packet transmissions
  3. Inject a wormhole attack
  4. Simulate packet transmissions under attack
  5. Detect the attack using hop-count & delay methods
  6. Train ML classifiers (Random Forest, SVM)
  7. Generate performance graphs and a summary dashboard

Run:
    python main.py
"""

import sys
import random
import numpy as np

# ── Project modules ──────────────────────────────────────────────────────────
from wsn_network import (
    generate_positions, build_wsn_graph, get_graph_info, COMM_RANGE,
)
from wormhole_attack import (
    select_wormhole_nodes, inject_wormhole, simulate_batch,
)
from detection import (
    detect_hopcount_anomaly, detect_delay_anomaly,
    combined_detection, evaluate_detection,
)
from ml_classifier import extract_features, train_and_evaluate
from visualization import (
    plot_topology, compute_pdr, plot_pdr,
    compute_throughput, plot_throughput,
    compute_avg_delay, plot_delay,
    plot_detection_accuracy, plot_ml_comparison,
    plot_confusion_matrix, plot_dashboard,
)

# ── Configuration ────────────────────────────────────────────────────────────
NUM_NODES = 40          # Number of sensor nodes (30-50 range)
NUM_PACKETS = 200       # Packets to simulate per scenario
SEED = 42               # Master random seed for reproducibility


def banner():
    """Print a nice banner."""
    print("=" * 65)
    print("  Wormhole Attack Detection in Wireless Sensor Networks (WSN)")
    print("  Python Simulation with NetworkX, Matplotlib & scikit-learn")
    print("=" * 65)
    print()


def main():
    banner()

    # ==================================================================
    # STEP 1: Build the WSN
    # ==================================================================
    print("[1/7] Generating WSN topology ...")
    positions = generate_positions(NUM_NODES, seed=SEED)
    G_clean = build_wsn_graph(positions, comm_range=COMM_RANGE)
    info = get_graph_info(G_clean)
    print(f"       Nodes: {info['num_nodes']}  |  Edges: {info['num_edges']}  "
          f"|  Connected: {info['is_connected']}  "
          f"|  Avg degree: {info['avg_degree']:.1f}")

    if not info['is_connected']:
        print("       ⚠  Network is not fully connected; some packets may fail.")
    print()

    # ==================================================================
    # STEP 2: Simulate normal (benign) traffic
    # ==================================================================
    print("[2/7] Simulating normal traffic ...")
    pkts_normal = simulate_batch(G_clean, positions,
                                 num_packets=NUM_PACKETS, seed=SEED)
    delivered_n = sum(1 for p in pkts_normal if p.delivered)
    print(f"       Delivered: {delivered_n}/{NUM_PACKETS}")
    print()

    # ==================================================================
    # STEP 3: Inject wormhole attack
    # ==================================================================
    print("[3/7] Injecting wormhole attack ...")
    m1, m2 = select_wormhole_nodes(G_clean, positions, min_distance=50.0)
    G_worm = inject_wormhole(G_clean, m1, m2, tunnel_weight=1.0)
    print(f"       Malicious nodes: {m1} ↔ {m2}")
    print(f"       Distance: {np.linalg.norm(np.array(positions[m1]) - np.array(positions[m2])):.1f} m")
    print()

    # ==================================================================
    # STEP 4: Simulate traffic under wormhole attack
    # ==================================================================
    print("[4/7] Simulating traffic under attack ...")
    pkts_wormhole = simulate_batch(G_worm, positions,
                                   num_packets=NUM_PACKETS,
                                   wormhole_nodes=(m1, m2), seed=SEED)
    delivered_w = sum(1 for p in pkts_wormhole if p.delivered)
    wh_count = sum(1 for p in pkts_wormhole if p.through_wormhole)
    print(f"       Delivered: {delivered_w}/{NUM_PACKETS}")
    print(f"       Packets through wormhole: {wh_count}")
    print()

    # ==================================================================
    # STEP 5: Detect wormhole – traditional methods
    # ==================================================================
    print("[5/7] Running detection algorithms ...")
    hop_flags = detect_hopcount_anomaly(pkts_wormhole, positions,
                                        tolerance=0.5)
    delay_flags = detect_delay_anomaly(pkts_wormhole, k=1.5)
    combo_flags = combined_detection(pkts_wormhole, positions,
                                      hop_tolerance=0.5, delay_k=1.5)

    hop_eval = evaluate_detection(hop_flags, pkts_wormhole)
    delay_eval = evaluate_detection(delay_flags, pkts_wormhole)
    combo_eval = evaluate_detection(combo_flags, pkts_wormhole)

    print(f"       Hop-Count  → Acc: {hop_eval['accuracy']:.2%}  "
          f"Prec: {hop_eval['precision']:.2%}  Rec: {hop_eval['recall']:.2%}")
    print(f"       Delay      → Acc: {delay_eval['accuracy']:.2%}  "
          f"Prec: {delay_eval['precision']:.2%}  Rec: {delay_eval['recall']:.2%}")
    print(f"       Combined   → Acc: {combo_eval['accuracy']:.2%}  "
          f"Prec: {combo_eval['precision']:.2%}  Rec: {combo_eval['recall']:.2%}")
    print()

    # ==================================================================
    # STEP 6: ML-based detection
    # ==================================================================
    print("[6/7] Training ML classifiers ...")
    X, y, indices = extract_features(pkts_wormhole, positions)
    print(f"       Feature matrix: {X.shape}  |  "
          f"Positive samples (wormhole): {y.sum()}")

    ml_results = train_and_evaluate(X, y, test_size=0.3, seed=SEED)

    for name in ('random_forest', 'svm'):
        r = ml_results[name]
        label = 'Random Forest' if name == 'random_forest' else 'SVM'
        print(f"       {label:15s} → Acc: {r['accuracy']:.2%}  "
              f"Prec: {r['precision']:.2%}  Rec: {r['recall']:.2%}  "
              f"F1: {r['f1']:.2%}")
    print()

    # ==================================================================
    # STEP 7: Generate visualisations
    # ==================================================================
    print("[7/7] Generating performance graphs ...")

    # -- Topology plots --
    plot_topology(G_clean, positions, title='WSN Topology (Clean)',
                  filename='topology_clean.png')
    plot_topology(G_worm, positions, wormhole_nodes=(m1, m2),
                  title='WSN Topology (With Wormhole)',
                  filename='topology_wormhole.png')

    # -- Performance metrics --
    pdr_n = compute_pdr(pkts_normal)
    pdr_w = compute_pdr(pkts_wormhole)
    plot_pdr(pdr_n, pdr_w)

    tp_n = compute_throughput(pkts_normal)
    tp_w = compute_throughput(pkts_wormhole)
    plot_throughput(tp_n, tp_w)

    delay_n = compute_avg_delay(pkts_normal)
    delay_w = compute_avg_delay(pkts_wormhole)
    plot_delay(delay_n, delay_w)

    # -- Detection accuracy comparison --
    detection_results = {
        'Hop-Count': hop_eval,
        'Delay': delay_eval,
        'Combined': combo_eval,
        'Random\nForest': ml_results['random_forest'],
        'SVM': ml_results['svm'],
    }
    plot_detection_accuracy(detection_results)

    # -- ML comparison --
    plot_ml_comparison(ml_results)

    # -- Confusion matrices --
    if ml_results['random_forest']['confusion_matrix'] is not None:
        plot_confusion_matrix(
            ml_results['random_forest']['confusion_matrix'],
            'Random Forest – Confusion Matrix',
            'cm_random_forest.png')
    if ml_results['svm']['confusion_matrix'] is not None:
        plot_confusion_matrix(
            ml_results['svm']['confusion_matrix'],
            'SVM – Confusion Matrix',
            'cm_svm.png')

    # -- Combined dashboard --
    plot_dashboard(pdr_n, pdr_w, tp_n, tp_w, delay_n, delay_w,
                   detection_results)

    print()
    print("=" * 65)
    print("  ✓  Simulation complete!  All graphs saved to ./results/")
    print("=" * 65)


if __name__ == '__main__':
    main()
