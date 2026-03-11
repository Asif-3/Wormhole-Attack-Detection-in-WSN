"""
detection.py
============
Wormhole Attack Detection Module.

Detection strategies implemented:
  1. **Hop-Count Anomaly Detection**
     In a wormhole attack the tunnel shortens the apparent path,
     so packets routed through it have significantly fewer hops
     than expected for the Euclidean distance between source and
     destination.  We flag a packet as suspicious when its hop
     count is below a threshold derived from the normal network.

  2. **End-to-End Delay Monitoring**
     The wormhole tunnel's artificially low weight produces
     abnormally short delays.  Packets whose delay falls below
     a statistical threshold (mean − k·std) are flagged.

Both methods output binary labels (normal / suspicious) that can
be compared against the ground-truth `through_wormhole` flag.
"""

import numpy as np
from wsn_network import euclidean_distance


# ---------------------------------------------------------------------------
# 1. Hop-Count Anomaly Detection
# ---------------------------------------------------------------------------

def expected_hops(distance: float, comm_range: float = 25.0) -> float:
    """
    Estimate the minimum number of hops needed to cover a given
    straight-line distance based on communication range.

    This is a simple geometric lower bound:
        expected_hops ≈ ceil(distance / comm_range)
    """
    return max(1, int(np.ceil(distance / comm_range)))


def detect_hopcount_anomaly(packets: list, positions: dict,
                            tolerance: float = 0.5) -> list:
    """
    Flag each packet as suspicious if its actual hop count is
    significantly lower than what the direct Euclidean distance
    between source and destination would require.

    A packet is suspicious when:
        actual_hops  <  expected_hops * (1 - tolerance)

    Parameters
    ----------
    packets : list[Packet]
        Simulated packets (must have .source, .destination, .hops).
    positions : dict
        node_id -> (x, y).
    tolerance : float
        Fraction below expected hops to tolerate (0.5 = 50%).

    Returns
    -------
    list[bool]
        True = suspicious (possible wormhole), False = normal.
    """
    flags = []
    for pkt in packets:
        if not pkt.delivered:
            flags.append(False)
            continue
        dist = euclidean_distance(positions[pkt.source],
                                  positions[pkt.destination])
        exp = expected_hops(dist)
        threshold = exp * (1.0 - tolerance)
        flags.append(pkt.hops < threshold)
    return flags


# ---------------------------------------------------------------------------
# 2. Delay-Based Detection
# ---------------------------------------------------------------------------

def detect_delay_anomaly(packets: list, k: float = 1.5) -> list:
    """
    Flag packets whose end-to-end delay is suspiciously low
    (below mean − k·std of all delivered packets).

    Parameters
    ----------
    packets : list[Packet]
    k : float
        Number of standard deviations below the mean.

    Returns
    -------
    list[bool]
        True = suspicious, False = normal.
    """
    delays = [pkt.delay for pkt in packets if pkt.delivered]
    if not delays:
        return [False] * len(packets)

    mean_d = np.mean(delays)
    std_d = np.std(delays)
    threshold = mean_d - k * std_d

    flags = []
    for pkt in packets:
        if not pkt.delivered:
            flags.append(False)
        else:
            flags.append(pkt.delay < threshold)
    return flags


# ---------------------------------------------------------------------------
# 3. Combined Detection (logical OR of both methods)
# ---------------------------------------------------------------------------

def combined_detection(packets: list, positions: dict,
                       hop_tolerance: float = 0.5,
                       delay_k: float = 1.5) -> list:
    """
    Combine hop-count and delay-based detection.
    A packet is flagged if *either* method flags it.

    Returns
    -------
    list[bool]
    """
    hop_flags = detect_hopcount_anomaly(packets, positions, hop_tolerance)
    delay_flags = detect_delay_anomaly(packets, delay_k)
    return [h or d for h, d in zip(hop_flags, delay_flags)]


# ---------------------------------------------------------------------------
# 4. Evaluation helpers
# ---------------------------------------------------------------------------

def evaluate_detection(flags: list, packets: list) -> dict:
    """
    Compare detection flags against ground-truth labels.

    Returns
    -------
    dict with keys:
        tp, fp, tn, fn, accuracy, precision, recall, f1
    """
    tp = fp = tn = fn = 0
    for flag, pkt in zip(flags, packets):
        actual = pkt.through_wormhole
        if flag and actual:
            tp += 1
        elif flag and not actual:
            fp += 1
        elif not flag and actual:
            fn += 1
        else:
            tn += 1

    total = tp + fp + tn + fn
    accuracy = (tp + tn) / total if total else 0
    precision = tp / (tp + fp) if (tp + fp) else 0
    recall = tp / (tp + fn) if (tp + fn) else 0
    f1 = (2 * precision * recall / (precision + recall)
          if (precision + recall) else 0)

    return {
        'tp': tp, 'fp': fp, 'tn': tn, 'fn': fn,
        'accuracy': accuracy,
        'precision': precision,
        'recall': recall,
        'f1': f1,
    }
