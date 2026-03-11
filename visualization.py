"""
visualization.py
================
Matplotlib-based Visualization Module.

Generates the following performance graphs:
  1. WSN Topology (with wormhole link highlighted)
  2. Packet Delivery Ratio comparison
  3. Throughput comparison
  4. End-to-End Delay comparison
  5. Detection Accuracy (hop-count vs delay vs combined vs ML)
  6. ML Classifier Comparison bar chart
  7. Confusion matrices for ML classifiers
"""

import os
import numpy as np
import matplotlib
matplotlib.use('Agg')          # Use non-interactive backend for saving
import matplotlib.pyplot as plt
import matplotlib.patches as mpatches
import networkx as nx

# Output directory for saved figures
OUTPUT_DIR = os.path.join(os.path.dirname(__file__), 'results')
os.makedirs(OUTPUT_DIR, exist_ok=True)


# ---------------------------------------------------------------------------
# 1. Network Topology Visualisation
# ---------------------------------------------------------------------------

def plot_topology(G: nx.Graph, positions: dict,
                  wormhole_nodes: tuple = None,
                  title: str = 'WSN Topology',
                  filename: str = 'topology.png'):
    """
    Draw the WSN graph.  Malicious (wormhole) nodes and the tunnel
    edge are highlighted in red.
    """
    fig, ax = plt.subplots(figsize=(10, 10))

    # Node colours
    node_colors = []
    for n in G.nodes():
        if wormhole_nodes and n in wormhole_nodes:
            node_colors.append('#e74c3c')   # red for malicious
        else:
            node_colors.append('#3498db')   # blue for normal

    # Edge colours
    edge_colors = []
    edge_widths = []
    for u, v, data in G.edges(data=True):
        if data.get('wormhole', False):
            edge_colors.append('#e74c3c')
            edge_widths.append(3.0)
        else:
            edge_colors.append('#95a5a6')
            edge_widths.append(0.8)

    nx.draw_networkx(
        G, pos=positions, ax=ax,
        node_color=node_colors, node_size=200,
        edge_color=edge_colors, width=edge_widths,
        font_size=7, font_color='white',
        with_labels=True,
    )

    # Legend
    normal_patch = mpatches.Patch(color='#3498db', label='Normal node')
    malicious_patch = mpatches.Patch(color='#e74c3c', label='Malicious node')
    ax.legend(handles=[normal_patch, malicious_patch],
              loc='upper left', fontsize=10)

    ax.set_title(title, fontsize=14, fontweight='bold')
    ax.set_facecolor('#f9f9f9')
    fig.tight_layout()
    fig.savefig(os.path.join(OUTPUT_DIR, filename), dpi=150)
    plt.close(fig)
    print(f"  [Saved] {filename}")


# ---------------------------------------------------------------------------
# 2. Packet Delivery Ratio (PDR)
# ---------------------------------------------------------------------------

def compute_pdr(packets: list) -> float:
    """Fraction of packets that were successfully delivered."""
    if not packets:
        return 0.0
    delivered = sum(1 for p in packets if p.delivered)
    return delivered / len(packets)


def plot_pdr(pdr_normal: float, pdr_wormhole: float,
             filename: str = 'pdr.png'):
    """Bar chart comparing PDR with and without wormhole."""
    fig, ax = plt.subplots(figsize=(7, 5))
    labels = ['Without\nWormhole', 'With\nWormhole']
    values = [pdr_normal * 100, pdr_wormhole * 100]
    colors = ['#2ecc71', '#e74c3c']

    bars = ax.bar(labels, values, color=colors, width=0.5, edgecolor='white')
    for bar, val in zip(bars, values):
        ax.text(bar.get_x() + bar.get_width() / 2, bar.get_height() + 1,
                f'{val:.1f}%', ha='center', fontsize=12, fontweight='bold')

    ax.set_ylabel('Packet Delivery Ratio (%)', fontsize=12)
    ax.set_title('Packet Delivery Ratio Comparison', fontsize=14,
                 fontweight='bold')
    ax.set_ylim(0, 110)
    ax.grid(axis='y', alpha=0.3)
    fig.tight_layout()
    fig.savefig(os.path.join(OUTPUT_DIR, filename), dpi=150)
    plt.close(fig)
    print(f"  [Saved] {filename}")


# ---------------------------------------------------------------------------
# 3. Throughput
# ---------------------------------------------------------------------------

def compute_throughput(packets: list, packet_size_bits: int = 1024,
                       sim_duration: float = 1.0) -> float:
    """
    Throughput = (delivered_packets × packet_size) / simulation_duration
    Returns bits per second.
    """
    delivered = sum(1 for p in packets if p.delivered)
    return (delivered * packet_size_bits) / sim_duration


def plot_throughput(tp_normal: float, tp_wormhole: float,
                    filename: str = 'throughput.png'):
    """Bar chart comparing throughput."""
    fig, ax = plt.subplots(figsize=(7, 5))
    labels = ['Without\nWormhole', 'With\nWormhole']
    values = [tp_normal / 1000, tp_wormhole / 1000]  # Kbps
    colors = ['#2ecc71', '#e74c3c']

    bars = ax.bar(labels, values, color=colors, width=0.5, edgecolor='white')
    for bar, val in zip(bars, values):
        ax.text(bar.get_x() + bar.get_width() / 2, bar.get_height() + 0.5,
                f'{val:.1f} Kbps', ha='center', fontsize=12, fontweight='bold')

    ax.set_ylabel('Throughput (Kbps)', fontsize=12)
    ax.set_title('Throughput Comparison', fontsize=14, fontweight='bold')
    ax.grid(axis='y', alpha=0.3)
    fig.tight_layout()
    fig.savefig(os.path.join(OUTPUT_DIR, filename), dpi=150)
    plt.close(fig)
    print(f"  [Saved] {filename}")


# ---------------------------------------------------------------------------
# 4. End-to-End Delay
# ---------------------------------------------------------------------------

def compute_avg_delay(packets: list) -> float:
    """Average end-to-end delay of delivered packets."""
    delays = [p.delay for p in packets if p.delivered]
    return np.mean(delays) if delays else 0.0


def plot_delay(delay_normal: float, delay_wormhole: float,
               filename: str = 'delay.png'):
    """Bar chart comparing average end-to-end delay."""
    fig, ax = plt.subplots(figsize=(7, 5))
    labels = ['Without\nWormhole', 'With\nWormhole']
    values = [delay_normal * 1000, delay_wormhole * 1000]  # ms
    colors = ['#2ecc71', '#e74c3c']

    bars = ax.bar(labels, values, color=colors, width=0.5, edgecolor='white')
    for bar, val in zip(bars, values):
        ax.text(bar.get_x() + bar.get_width() / 2, bar.get_height() + 0.05,
                f'{val:.2f} ms', ha='center', fontsize=12, fontweight='bold')

    ax.set_ylabel('Average End-to-End Delay (ms)', fontsize=12)
    ax.set_title('End-to-End Delay Comparison', fontsize=14, fontweight='bold')
    ax.grid(axis='y', alpha=0.3)
    fig.tight_layout()
    fig.savefig(os.path.join(OUTPUT_DIR, filename), dpi=150)
    plt.close(fig)
    print(f"  [Saved] {filename}")


# ---------------------------------------------------------------------------
# 5. Detection Accuracy
# ---------------------------------------------------------------------------

def plot_detection_accuracy(results: dict,
                            filename: str = 'detection_accuracy.png'):
    """
    Bar chart showing accuracy of different detection methods.

    Parameters
    ----------
    results : dict
        Keys are method names (str), values are dicts with 'accuracy'.
    """
    fig, ax = plt.subplots(figsize=(9, 5))
    methods = list(results.keys())
    accuracies = [results[m]['accuracy'] * 100 for m in methods]
    colors = ['#3498db', '#9b59b6', '#e67e22', '#1abc9c', '#e74c3c']

    bars = ax.bar(methods, accuracies,
                  color=colors[:len(methods)], width=0.5, edgecolor='white')
    for bar, val in zip(bars, accuracies):
        ax.text(bar.get_x() + bar.get_width() / 2, bar.get_height() + 1,
                f'{val:.1f}%', ha='center', fontsize=11, fontweight='bold')

    ax.set_ylabel('Accuracy (%)', fontsize=12)
    ax.set_title('Detection Accuracy by Method', fontsize=14,
                 fontweight='bold')
    ax.set_ylim(0, 110)
    ax.grid(axis='y', alpha=0.3)
    fig.tight_layout()
    fig.savefig(os.path.join(OUTPUT_DIR, filename), dpi=150)
    plt.close(fig)
    print(f"  [Saved] {filename}")


# ---------------------------------------------------------------------------
# 6. ML Classifier Comparison
# ---------------------------------------------------------------------------

def plot_ml_comparison(ml_results: dict,
                       filename: str = 'ml_comparison.png'):
    """
    Grouped bar chart comparing RF and SVM across multiple metrics.

    Parameters
    ----------
    ml_results : dict
        Keys: 'random_forest', 'svm'.  Each value has accuracy,
        precision, recall, f1.
    """
    fig, ax = plt.subplots(figsize=(9, 5))
    metrics = ['accuracy', 'precision', 'recall', 'f1']
    x = np.arange(len(metrics))
    width = 0.3

    rf_vals = [ml_results['random_forest'][m] * 100 for m in metrics]
    svm_vals = [ml_results['svm'][m] * 100 for m in metrics]

    bars1 = ax.bar(x - width / 2, rf_vals, width, label='Random Forest',
                   color='#2ecc71', edgecolor='white')
    bars2 = ax.bar(x + width / 2, svm_vals, width, label='SVM',
                   color='#3498db', edgecolor='white')

    for bar in bars1:
        ax.text(bar.get_x() + bar.get_width() / 2, bar.get_height() + 1,
                f'{bar.get_height():.1f}%', ha='center', fontsize=9)
    for bar in bars2:
        ax.text(bar.get_x() + bar.get_width() / 2, bar.get_height() + 1,
                f'{bar.get_height():.1f}%', ha='center', fontsize=9)

    ax.set_ylabel('Score (%)', fontsize=12)
    ax.set_title('ML Classifier Performance Comparison', fontsize=14,
                 fontweight='bold')
    ax.set_xticks(x)
    ax.set_xticklabels([m.capitalize() for m in metrics], fontsize=11)
    ax.set_ylim(0, 115)
    ax.legend(fontsize=11)
    ax.grid(axis='y', alpha=0.3)
    fig.tight_layout()
    fig.savefig(os.path.join(OUTPUT_DIR, filename), dpi=150)
    plt.close(fig)
    print(f"  [Saved] {filename}")


# ---------------------------------------------------------------------------
# 7. Confusion Matrix Heatmap
# ---------------------------------------------------------------------------

def plot_confusion_matrix(cm, title: str, filename: str):
    """Plot a 2×2 confusion matrix as a heatmap."""
    if cm is None:
        return
    fig, ax = plt.subplots(figsize=(5, 4))
    im = ax.imshow(cm, cmap='Blues', interpolation='nearest')
    fig.colorbar(im, ax=ax)

    labels = ['Normal', 'Wormhole']
    ax.set_xticks([0, 1])
    ax.set_yticks([0, 1])
    ax.set_xticklabels(labels, fontsize=11)
    ax.set_yticklabels(labels, fontsize=11)
    ax.set_xlabel('Predicted', fontsize=12)
    ax.set_ylabel('Actual', fontsize=12)
    ax.set_title(title, fontsize=13, fontweight='bold')

    # Annotate cells
    for i in range(2):
        for j in range(2):
            ax.text(j, i, str(cm[i, j]), ha='center', va='center',
                    fontsize=16, fontweight='bold',
                    color='white' if cm[i, j] > cm.max() / 2 else 'black')

    fig.tight_layout()
    fig.savefig(os.path.join(OUTPUT_DIR, filename), dpi=150)
    plt.close(fig)
    print(f"  [Saved] {filename}")


# ---------------------------------------------------------------------------
# 8. Combined Dashboard
# ---------------------------------------------------------------------------

def plot_dashboard(pdr_n, pdr_w, tp_n, tp_w, delay_n, delay_w,
                   detection_results: dict,
                   filename: str = 'dashboard.png'):
    """
    Generate a 2×2 summary dashboard combining the four key charts.
    """
    fig, axes = plt.subplots(2, 2, figsize=(14, 10))
    fig.suptitle('Wormhole Attack Detection – Performance Dashboard',
                 fontsize=16, fontweight='bold', y=1.02)

    # --- PDR ---
    ax = axes[0, 0]
    bars = ax.bar(['Normal', 'Wormhole'],
                  [pdr_n * 100, pdr_w * 100],
                  color=['#2ecc71', '#e74c3c'], edgecolor='white')
    for b, v in zip(bars, [pdr_n * 100, pdr_w * 100]):
        ax.text(b.get_x() + b.get_width() / 2, b.get_height() + 1,
                f'{v:.1f}%', ha='center', fontweight='bold')
    ax.set_title('Packet Delivery Ratio', fontweight='bold')
    ax.set_ylim(0, 110)
    ax.set_ylabel('%')
    ax.grid(axis='y', alpha=0.3)

    # --- Throughput ---
    ax = axes[0, 1]
    bars = ax.bar(['Normal', 'Wormhole'],
                  [tp_n / 1000, tp_w / 1000],
                  color=['#2ecc71', '#e74c3c'], edgecolor='white')
    for b, v in zip(bars, [tp_n / 1000, tp_w / 1000]):
        ax.text(b.get_x() + b.get_width() / 2, b.get_height() + 0.3,
                f'{v:.1f}', ha='center', fontweight='bold')
    ax.set_title('Throughput (Kbps)', fontweight='bold')
    ax.set_ylabel('Kbps')
    ax.grid(axis='y', alpha=0.3)

    # --- Delay ---
    ax = axes[1, 0]
    bars = ax.bar(['Normal', 'Wormhole'],
                  [delay_n * 1000, delay_w * 1000],
                  color=['#2ecc71', '#e74c3c'], edgecolor='white')
    for b, v in zip(bars, [delay_n * 1000, delay_w * 1000]):
        ax.text(b.get_x() + b.get_width() / 2, b.get_height() + 0.02,
                f'{v:.2f}', ha='center', fontweight='bold')
    ax.set_title('Avg End-to-End Delay (ms)', fontweight='bold')
    ax.set_ylabel('ms')
    ax.grid(axis='y', alpha=0.3)

    # --- Detection Accuracy ---
    ax = axes[1, 1]
    methods = list(detection_results.keys())
    accs = [detection_results[m]['accuracy'] * 100 for m in methods]
    colors = ['#3498db', '#9b59b6', '#e67e22', '#1abc9c', '#e74c3c']
    bars = ax.bar(methods, accs,
                  color=colors[:len(methods)], edgecolor='white')
    for b, v in zip(bars, accs):
        ax.text(b.get_x() + b.get_width() / 2, b.get_height() + 1,
                f'{v:.1f}%', ha='center', fontweight='bold', fontsize=9)
    ax.set_title('Detection Accuracy', fontweight='bold')
    ax.set_ylim(0, 110)
    ax.set_ylabel('%')
    ax.grid(axis='y', alpha=0.3)
    plt.setp(ax.get_xticklabels(), rotation=15, ha='right')

    fig.tight_layout()
    fig.savefig(os.path.join(OUTPUT_DIR, filename), dpi=150,
                bbox_inches='tight')
    plt.close(fig)
    print(f"  [Saved] {filename}")
