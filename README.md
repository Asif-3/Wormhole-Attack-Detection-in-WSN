<div align="center">

<!-- Animated SVG Banner -->
<img src="https://capsule-render.vercel.app/api?type=waving&color=0:0d1117,50:1a1b27,100:0d1117&height=300&section=header&text=🛡️%20Wormhole%20Attack%20Detection&fontSize=42&fontColor=58a6ff&fontAlignY=35&desc=in%20Wireless%20Sensor%20Networks%20(WSN)&descSize=18&descColor=8b949e&descAlignY=55&animation=fadeIn" width="100%" />

<!-- Animated Typing SVG -->
<a href="https://git.io/typing-svg">
  <img src="https://readme-typing-svg.demolab.com?font=Fira+Code&weight=600&size=22&duration=3000&pause=1000&color=58A6FF&center=true&vCenter=true&multiline=true&repeat=true&width=800&height=100&lines=🔬+ML-Powered+Wormhole+Attack+Detection;📡+Wireless+Sensor+Network+Simulation;🤖+Random+Forest+%26+SVM+Classification;📊+Real-Time+Interactive+Dashboard" alt="Typing SVG" />
</a>

<br/>

<!-- Animated Badges -->
<img src="https://img.shields.io/badge/Python-3.10+-3776AB?style=for-the-badge&logo=python&logoColor=white&labelColor=0d1117" alt="Python" />
<img src="https://img.shields.io/badge/Flask-3.0+-000000?style=for-the-badge&logo=flask&logoColor=white&labelColor=0d1117" alt="Flask" />
<img src="https://img.shields.io/badge/scikit--learn-1.3+-F7931E?style=for-the-badge&logo=scikit-learn&logoColor=white&labelColor=0d1117" alt="scikit-learn" />
<img src="https://img.shields.io/badge/NetworkX-3.0+-4B8BBE?style=for-the-badge&logo=python&logoColor=white&labelColor=0d1117" alt="NetworkX" />
<img src="https://img.shields.io/badge/NumPy-1.24+-013243?style=for-the-badge&logo=numpy&logoColor=white&labelColor=0d1117" alt="NumPy" />
<img src="https://img.shields.io/badge/Matplotlib-3.7+-11557C?style=for-the-badge&logo=plotly&logoColor=white&labelColor=0d1117" alt="Matplotlib" />

<br/><br/>

<!-- Status Badges -->
<img src="https://img.shields.io/badge/Status-Active-00e676?style=flat-square&labelColor=0d1117" alt="Status" />
<img src="https://img.shields.io/badge/License-MIT-blue?style=flat-square&labelColor=0d1117" alt="License" />
<img src="https://img.shields.io/badge/Build-Passing-brightgreen?style=flat-square&labelColor=0d1117" alt="Build" />
<img src="https://img.shields.io/badge/PRs-Welcome-ff69b4?style=flat-square&labelColor=0d1117" alt="PRs Welcome" />

<br/><br/>

<!-- Animated Divider -->
<img src="https://user-images.githubusercontent.com/73097560/115834477-dbab4500-a447-11eb-908a-139a6edaec5c.gif" width="100%" />

</div>

## <img src="https://media.giphy.com/media/iY8CRBdQXODJSCERIr/giphy.gif" width="30"> Overview

> **A comprehensive Python-based simulation framework** for detecting **Wormhole Attacks** in Wireless Sensor Networks using both **traditional anomaly detection** and **Machine Learning classification** techniques, featuring a **real-time interactive web dashboard**.

<div align="center">

```
   ╔══════════════════════════════════════════════════════════════╗
   ║                                                              ║
   ║   🌐  WSN Topology  ──→  💀  Wormhole Injection             ║
   ║           │                        │                         ║
   ║           ▼                        ▼                         ║
   ║   📦  Normal Traffic     📦  Attack Traffic                  ║
   ║           │                        │                         ║
   ║           └────────┬───────────────┘                         ║
   ║                    ▼                                         ║
   ║            🔍  Detection Engine                              ║
   ║           ╱        │          ╲                               ║
   ║          ▼         ▼           ▼                              ║
   ║   🔢 Hop-Count  ⏱️ Delay   🤖  ML                           ║
   ║     Analysis    Analysis   Classifiers                       ║
   ║          ╲         │          ╱                               ║
   ║           └────────┼─────────┘                               ║
   ║                    ▼                                         ║
   ║          📊  Dashboard & Graphs                              ║
   ║                                                              ║
   ╚══════════════════════════════════════════════════════════════╝
```

</div>

<img src="https://user-images.githubusercontent.com/73097560/115834477-dbab4500-a447-11eb-908a-139a6edaec5c.gif" width="100%" />

## <img src="https://media2.giphy.com/media/QssGEmpkyEOhBCb7e1/giphy.gif?cid=ecf05e47a0n3gi1bfqntqmob8g9aid1oyj2wr3ds3mg700bl&rid=giphy.gif" width="30"> What is a Wormhole Attack?

<table>
<tr>
<td width="50%">

### 🔴 The Threat

A **wormhole attack** is one of the most severe threats against wireless sensor networks. Two **colluding malicious nodes** establish a **low-latency tunnel** between distant parts of the network, creating the illusion of a direct link.

This causes:
- 📉 **Routing disruption** — packets are diverted through the tunnel
- 🕵️ **Eavesdropping** — attackers can intercept all tunneled data
- 🎯 **Selective forwarding** — attackers can drop critical packets
- 💀 **Network partition** — legitimate routes become unused

</td>
<td width="50%">

### 🟢 Our Solution

This project implements a **multi-layered detection system**:

| Layer | Method | Principle |
|:---:|:---|:---|
| 1️⃣ | **Hop-Count Analysis** | Wormhole paths have abnormally few hops |
| 2️⃣ | **Delay Monitoring** | Tunnel creates suspiciously low delays |
| 3️⃣ | **Combined Detection** | Logical OR of both methods |
| 4️⃣ | **Random Forest** | Ensemble ML classification |
| 5️⃣ | **SVM** | Kernel-based ML classification |

</td>
</tr>
</table>

<img src="https://user-images.githubusercontent.com/73097560/115834477-dbab4500-a447-11eb-908a-139a6edaec5c.gif" width="100%" />

## <img src="https://media.giphy.com/media/WUlplcMpOCEmTGBtBW/giphy.gif" width="30"> Features

<div align="center">

|  | Feature | Description |
|:---:|:---|:---|
| 🌐 | **WSN Topology Generation** | Random deployment of 30-80 sensor nodes with configurable communication range |
| 🔗 | **Graph Construction** | Automatic edge creation with connectivity guarantees via NetworkX |
| 💀 | **Wormhole Simulation** | Realistic attack injection with configurable tunnel weight |
| 📦 | **Packet Simulation** | Batch traffic simulation with Dijkstra shortest-path routing |
| 🔍 | **Anomaly Detection** | Hop-count & delay-based statistical methods |
| 🤖 | **ML Classification** | Random Forest & SVM with feature engineering |
| 📊 | **Visualization Suite** | 8 different chart types with Matplotlib |
| 🖥️ | **Web Dashboard** | Interactive Flask UI with real-time controls |
| ⚡ | **Performance Metrics** | PDR, Throughput, End-to-End Delay comparison |
| 🎯 | **Evaluation Metrics** | Accuracy, Precision, Recall, F1-Score, Confusion Matrix |

</div>

<img src="https://user-images.githubusercontent.com/73097560/115834477-dbab4500-a447-11eb-908a-139a6edaec5c.gif" width="100%" />

## <img src="https://media.giphy.com/media/j2pOGeGYKe2xCCKwfi/giphy.gif" width="30"> Project Architecture

```mermaid
graph TB
    subgraph "🌐 Network Layer"
        A[wsn_network.py] -->|Build Graph| B((WSN Graph))
        A -->|Generate Positions| C[Node Deployment]
        A -->|Dijkstra Routing| D[Shortest Path]
    end

    subgraph "💀 Attack Layer"
        E[wormhole_attack.py] -->|Inject Tunnel| F((Compromised Graph))
        E -->|Select Malicious Nodes| G[Attack Setup]
        E -->|Simulate Traffic| H[Packet Batch]
    end

    subgraph "🔍 Detection Layer"
        I[detection.py] -->|Hop-Count| J[Anomaly Flags]
        I -->|Delay-Based| K[Delay Flags]
        I -->|Combined| L[Final Detection]
    end

    subgraph "🤖 ML Layer"
        M[ml_classifier.py] -->|Extract Features| N[Feature Matrix]
        M -->|Train RF & SVM| O[Predictions]
        M -->|Evaluate| P[Metrics]
    end

    subgraph "📊 Output Layer"
        Q[visualization.py] -->|Generate| R[Charts & Graphs]
        S[app.py] -->|Serve| T[Web Dashboard]
        U[main.py] -->|Orchestrate| V[CLI Pipeline]
    end

    B --> E
    F --> I
    F --> M
    H --> I
    H --> M
    J --> Q
    K --> Q
    L --> Q
    O --> Q
    P --> Q
    J --> S
    O --> S

    style A fill:#1a1b27,stroke:#58a6ff,color:#c9d1d9
    style E fill:#1a1b27,stroke:#f85149,color:#c9d1d9
    style I fill:#1a1b27,stroke:#3fb950,color:#c9d1d9
    style M fill:#1a1b27,stroke:#d29922,color:#c9d1d9
    style Q fill:#1a1b27,stroke:#a371f7,color:#c9d1d9
    style S fill:#1a1b27,stroke:#a371f7,color:#c9d1d9
    style U fill:#1a1b27,stroke:#a371f7,color:#c9d1d9
```

<img src="https://user-images.githubusercontent.com/73097560/115834477-dbab4500-a447-11eb-908a-139a6edaec5c.gif" width="100%" />

## <img src="https://media.giphy.com/media/WFZvB7VIXBgiz3oDXE/giphy.gif" width="30"> Quick Start

### 📋 Prerequisites

<div align="center">

| Requirement | Version |
|:---:|:---:|
| <img src="https://img.shields.io/badge/Python-3776AB?style=for-the-badge&logo=python&logoColor=white" height="25" /> | `>= 3.10` |
| <img src="https://img.shields.io/badge/pip-3775A9?style=for-the-badge&logo=pypi&logoColor=white" height="25" /> | Latest |

</div>

### 🚀 Installation

```bash
# 1️⃣  Clone the repository
git clone https://github.com/your-username/wormhole-attack-detection-wsn.git
cd wormhole-attack-detection-wsn

# 2️⃣  Create a virtual environment (recommended)
python -m venv venv
source venv/bin/activate        # Linux/macOS
venv\Scripts\activate           # Windows

# 3️⃣  Install dependencies
pip install -r requirements.txt
```

### ▶️ Running the Project

<details>
<summary><b>🖥️ Option 1: Web Dashboard (Recommended)</b></summary>
<br/>

```bash
python app.py
```

Then open **http://127.0.0.1:5000** in your browser.

The dashboard provides:
- 🎛️ Interactive simulation controls (nodes, packets, range)
- 🌐 Real-time network topology visualization
- 📊 Live performance metrics with animated charts
- 🔍 Detection results & ML accuracy comparison
- 📋 Packet-level log viewer

</details>

<details>
<summary><b>⌨️ Option 2: Command-Line Interface</b></summary>
<br/>

```bash
python main.py
```

This runs the full 7-step simulation pipeline and saves all graphs to `./results/`.

**Output:**
```
=================================================================
  Wormhole Attack Detection in Wireless Sensor Networks (WSN)
  Python Simulation with NetworkX, Matplotlib & scikit-learn
=================================================================

[1/7] Generating WSN topology ...
       Nodes: 40  |  Edges: 120  |  Connected: True  |  Avg degree: 6.0

[2/7] Simulating normal traffic ...
       Delivered: 200/200

[3/7] Injecting wormhole attack ...
       Malicious nodes: 12 ↔ 37
       Distance: 78.3 m

[4/7] Simulating traffic under attack ...
       Delivered: 200/200
       Packets through wormhole: 68

[5/7] Running detection algorithms ...
       Hop-Count  → Acc: 85.20%  Prec: 79.10%  Rec: 91.00%
       Delay      → Acc: 82.30%  Prec: 76.50%  Rec: 88.20%
       Combined   → Acc: 88.70%  Prec: 81.30%  Rec: 95.60%

[6/7] Training ML classifiers ...
       Random Forest  → Acc: 96.80%  Prec: 95.20%  Rec: 97.10%  F1: 96.15%
       SVM            → Acc: 94.50%  Prec: 93.80%  Rec: 95.30%  F1: 94.54%

[7/7] Generating performance graphs ...

=================================================================
  ✓  Simulation complete!  All graphs saved to ./results/
=================================================================
```

</details>

<img src="https://user-images.githubusercontent.com/73097560/115834477-dbab4500-a447-11eb-908a-139a6edaec5c.gif" width="100%" />

## <img src="https://media.giphy.com/media/LnQjpWaON8nhr21vNW/giphy.gif" width="30"> Module Breakdown

<div align="center">

```mermaid
pie title Code Distribution by Module
    "wsn_network.py" : 202
    "wormhole_attack.py" : 239
    "detection.py" : 175
    "ml_classifier.py" : 169
    "visualization.py" : 379
    "app.py" : 296
    "main.py" : 211
```

</div>

<details>
<summary><b>📁 <code>wsn_network.py</code> — Network Construction</b></summary>
<br/>

| Function | Description |
|:---|:---|
| `generate_positions()` | Random 2D deployment of sensor nodes |
| `build_wsn_graph()` | Edge creation based on communication range |
| `shortest_path()` | Dijkstra's algorithm for minimum-weight routing |
| `estimate_delay()` | End-to-end delay calculation (propagation + processing) |
| `_ensure_connected()` | Bridges disconnected components automatically |

**Constants:** Area `100m × 100m` · Communication Range `25m` · Propagation Speed `3×10⁸ m/s`

</details>

<details>
<summary><b>💀 <code>wormhole_attack.py</code> — Attack Simulation</b></summary>
<br/>

| Function / Class | Description |
|:---|:---|
| `select_wormhole_nodes()` | Auto-select far-apart malicious nodes (≥50m) |
| `inject_wormhole()` | Add low-weight tunnel edge to graph copy |
| `Packet` | Data class with path, hops, delay, wormhole flag |
| `simulate_transmission()` | Single packet routing with ground-truth labeling |
| `simulate_batch()` | Batch simulation with targeted wormhole traffic |

</details>

<details>
<summary><b>🔍 <code>detection.py</code> — Anomaly Detection</b></summary>
<br/>

| Function | Description |
|:---|:---|
| `detect_hopcount_anomaly()` | Flag packets with abnormally few hops |
| `detect_delay_anomaly()` | Flag packets with suspiciously low delay |
| `combined_detection()` | Logical OR of hop-count & delay methods |
| `evaluate_detection()` | TP/FP/TN/FN, Accuracy, Precision, Recall, F1 |

</details>

<details>
<summary><b>🤖 <code>ml_classifier.py</code> — Machine Learning</b></summary>
<br/>

| Function | Description |
|:---|:---|
| `extract_features()` | 5-feature vector: hops, delay, distance, hop-ratio, delay-per-hop |
| `train_and_evaluate()` | Train/test split → Random Forest + SVM → metrics |

**Feature Engineering:**
| # | Feature | Rationale |
|:---:|:---|:---|
| 1 | `hop_count` | Wormhole shortens paths |
| 2 | `end_to_end_delay` | Tunnel creates low delays |
| 3 | `src_dst_distance` | Normalizes hop expectations |
| 4 | `hop_ratio` | Actual / expected hops |
| 5 | `delay_per_hop` | Delay divided by hop count |

</details>

<details>
<summary><b>📊 <code>visualization.py</code> — Charts & Graphs</b></summary>
<br/>

Generates **8 professional chart types:**

| Chart | File |
|:---|:---|
| 🌐 Clean Network Topology | `topology_clean.png` |
| 💀 Wormhole Network Topology | `topology_wormhole.png` |
| 📈 Packet Delivery Ratio | `pdr.png` |
| ⚡ Throughput Comparison | `throughput.png` |
| ⏱️ End-to-End Delay | `delay.png` |
| 🎯 Detection Accuracy | `detection_accuracy.png` |
| 🤖 ML Classifier Comparison | `ml_comparison.png` |
| 📊 Combined Dashboard | `dashboard.png` |

</details>

<details>
<summary><b>🖥️ <code>app.py</code> — Flask Web Dashboard</b></summary>
<br/>

| Route | Method | Description |
|:---|:---:|:---|
| `/` | GET | Serve the main dashboard |
| `/api/simulate` | POST | Run simulation with custom parameters |

**Configurable Parameters:**
- `num_nodes` (10–80)
- `num_packets` (50–500)
- `comm_range` (10–50m)
- `tunnel_weight` (wormhole strength)
- `min_wh_distance` (min distance between malicious nodes)
- `seed` (reproducibility)

</details>

<img src="https://user-images.githubusercontent.com/73097560/115834477-dbab4500-a447-11eb-908a-139a6edaec5c.gif" width="100%" />

## <img src="https://media.giphy.com/media/SWoSkN6DxTszqIKEqv/giphy.gif" width="30"> Detection Methods Deep Dive

<div align="center">

```mermaid
flowchart LR
    A[📦 Packet] --> B{Hop-Count<br/>Analysis}
    A --> C{Delay<br/>Analysis}
    
    B -->|hops < expected × 0.5| D[🔴 Suspicious]
    B -->|hops >= expected × 0.5| E[🟢 Normal]
    
    C -->|delay < μ - 1.5σ| F[🔴 Suspicious]
    C -->|delay >= μ - 1.5σ| G[🟢 Normal]
    
    D --> H{Combined<br/>OR Gate}
    F --> H
    E --> H
    G --> H
    
    H -->|Any flag| I[⚠️ ALERT]
    H -->|No flags| J[✅ CLEAR]

    style D fill:#f85149,stroke:#da3633,color:#fff
    style F fill:#f85149,stroke:#da3633,color:#fff
    style E fill:#3fb950,stroke:#2ea043,color:#fff
    style G fill:#3fb950,stroke:#2ea043,color:#fff
    style I fill:#d29922,stroke:#bb8009,color:#fff
    style J fill:#3fb950,stroke:#2ea043,color:#fff
```

</div>

### 📐 Mathematical Formulations

<table>
<tr>
<td>

**Hop-Count Anomaly:**
```
expected_hops = ⌈ distance / comm_range ⌉
threshold = expected_hops × (1 - tolerance)
suspicious = (actual_hops < threshold)
```

</td>
<td>

**Delay Anomaly:**
```
μ = mean(all_delays)
σ = std(all_delays)
threshold = μ - k × σ
suspicious = (delay < threshold)
```

</td>
</tr>
</table>

<img src="https://user-images.githubusercontent.com/73097560/115834477-dbab4500-a447-11eb-908a-139a6edaec5c.gif" width="100%" />

## 🗂️ Project Structure

```
📦 wormhole-attack-detection-wsn/
├── 🐍 wsn_network.py        # WSN graph construction & routing
├── 💀 wormhole_attack.py     # Attack simulation & packet model
├── 🔍 detection.py           # Traditional anomaly detection
├── 🤖 ml_classifier.py       # Random Forest & SVM classifiers
├── 📊 visualization.py       # Matplotlib chart generation
├── 🖥️ app.py                 # Flask web application
├── 🚀 main.py                # CLI entry point
├── 📋 requirements.txt       # Python dependencies
├── 📁 templates/
│   └── 🌐 index.html         # Dashboard HTML template
├── 📁 static/
│   ├── 📁 css/               # Stylesheets
│   └── 📁 js/
│       └── ⚡ app.js          # Frontend JavaScript
└── 📁 results/               # Generated graphs (auto-created)
```

<img src="https://user-images.githubusercontent.com/73097560/115834477-dbab4500-a447-11eb-908a-139a6edaec5c.gif" width="100%" />

## <img src="https://media.giphy.com/media/cj87CxfRtrUifF3Ryk/giphy.gif" width="30"> Tech Stack

<div align="center">

<table>
<tr>
<td align="center" width="120">
<img src="https://skillicons.dev/icons?i=python" width="48" height="48" alt="Python" />
<br/><b>Python</b>
<br/><sub>Core Language</sub>
</td>
<td align="center" width="120">
<img src="https://skillicons.dev/icons?i=flask" width="48" height="48" alt="Flask" />
<br/><b>Flask</b>
<br/><sub>Web Framework</sub>
</td>
<td align="center" width="120">
<img src="https://upload.wikimedia.org/wikipedia/commons/0/05/Scikit_learn_logo_small.svg" width="48" height="48" alt="scikit-learn" />
<br/><b>scikit-learn</b>
<br/><sub>ML Library</sub>
</td>
<td align="center" width="120">
<img src="https://skillicons.dev/icons?i=js" width="48" height="48" alt="JavaScript" />
<br/><b>JavaScript</b>
<br/><sub>Frontend</sub>
</td>
<td align="center" width="120">
<img src="https://skillicons.dev/icons?i=html" width="48" height="48" alt="HTML" />
<br/><b>HTML/CSS</b>
<br/><sub>Dashboard UI</sub>
</td>
</tr>
</table>

<table>
<tr>
<td align="center" width="150">

**NetworkX**
<br/>
Graph algorithms & WSN modeling

</td>
<td align="center" width="150">

**NumPy**
<br/>
Numerical computations

</td>
<td align="center" width="150">

**Matplotlib**
<br/>
Chart generation

</td>
<td align="center" width="150">

**vis.js**
<br/>
Interactive topology

</td>
</tr>
</table>

</div>

<img src="https://user-images.githubusercontent.com/73097560/115834477-dbab4500-a447-11eb-908a-139a6edaec5c.gif" width="100%" />

## ⚙️ Configuration

<div align="center">

| Parameter | Default | Range | Description |
|:---|:---:|:---:|:---|
| `NUM_NODES` | 40 | 10–80 | Number of sensor nodes |
| `NUM_PACKETS` | 200 | 50–500 | Packets per simulation |
| `COMM_RANGE` | 25m | 10–50m | Communication range |
| `AREA_SIZE` | 100×100m | — | Deployment area |
| `TUNNEL_WEIGHT` | 1.0 | — | Wormhole link weight (lower = more attractive) |
| `MIN_WH_DISTANCE` | 50m | — | Min distance between malicious nodes |
| `SEED` | 42 | — | Random seed for reproducibility |

</div>

<img src="https://user-images.githubusercontent.com/73097560/115834477-dbab4500-a447-11eb-908a-139a6edaec5c.gif" width="100%" />

## 📈 Expected Results

<div align="center">

```mermaid
xychart-beta
    title "Detection Accuracy Comparison"
    x-axis ["Hop-Count", "Delay", "Combined", "Random Forest", "SVM"]
    y-axis "Accuracy (%)" 0 --> 100
    bar [85, 82, 89, 97, 95]
```

</div>

| Method | Accuracy | Precision | Recall | F1-Score |
|:---|:---:|:---:|:---:|:---:|
| 🔢 Hop-Count | ~85% | ~79% | ~91% | ~84% |
| ⏱️ Delay | ~82% | ~76% | ~88% | ~82% |
| 🔗 Combined | ~89% | ~81% | ~96% | ~88% |
| 🌲 **Random Forest** | **~97%** | **~95%** | **~97%** | **~96%** |
| 🎯 **SVM** | **~95%** | **~94%** | **~95%** | **~95%** |

> 💡 **Key Insight:** ML-based methods significantly outperform traditional statistical methods, with Random Forest achieving the best overall performance.

<img src="https://user-images.githubusercontent.com/73097560/115834477-dbab4500-a447-11eb-908a-139a6edaec5c.gif" width="100%" />

## 🤝 Contributing

<div align="center">

Contributions are always welcome! Here's how you can help:

</div>

1. 🍴 **Fork** the repository
2. 🌿 **Create** a feature branch: `git checkout -b feature/amazing-feature`
3. 💾 **Commit** your changes: `git commit -m 'Add amazing feature'`
4. 📤 **Push** to the branch: `git push origin feature/amazing-feature`
5. 🔃 **Open** a Pull Request

<img src="https://user-images.githubusercontent.com/73097560/115834477-dbab4500-a447-11eb-908a-139a6edaec5c.gif" width="100%" />

## 📜 License

<div align="center">

Distributed under the **MIT License**. See `LICENSE` for more information.

</div>

<img src="https://user-images.githubusercontent.com/73097560/115834477-dbab4500-a447-11eb-908a-139a6edaec5c.gif" width="100%" />

## 💬 Contact

<div align="center">

<a href="https://github.com/your-username">
  <img src="https://img.shields.io/badge/GitHub-100000?style=for-the-badge&logo=github&logoColor=white" />
</a>

<br/><br/>

If you found this project useful, please consider giving it a ⭐!

</div>

<br/>

<!-- Animated Footer -->
<div align="center">
<img src="https://capsule-render.vercel.app/api?type=waving&color=0:0d1117,50:1a1b27,100:0d1117&height=150&section=footer&fontSize=20&fontColor=58a6ff&animation=fadeIn" width="100%" />
</div>

<div align="center">

<img src="https://readme-typing-svg.demolab.com?font=Fira+Code&weight=600&size=18&duration=4000&pause=2000&color=3FB950&center=true&vCenter=true&repeat=true&width=500&height=40&lines=Made+with+❤️+for+Network+Security+Research" alt="Footer" />

</div>
