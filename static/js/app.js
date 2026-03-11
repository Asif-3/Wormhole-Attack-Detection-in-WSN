/**
 * app.js
 * ======
 * Frontend logic for the WSN Wormhole Attack Detection Dashboard.
 *
 * Features:
 *   - Automatic Simulation Mode (full pipeline)
 *   - Manual Packet Transfer Mode (single-packet routing)
 *   - Interactive vis-network topology graph
 *   - Chart.js performance & detection charts
 *   - Animated metric counters
 *   - Packet log table
 *   - Transfer history
 */

// ═══════════════════════════════════════════════════════════════════════════
// GLOBAL STATE
// ═══════════════════════════════════════════════════════════════════════════
let simData = null;
let topologyNetwork = null;
let charts = {};
let manualHistory = [];
let selectedExperiment = 2;
let experimentResults = {}; // keyed by experiment number

// Chart.js global config
Chart.defaults.color = '#8b9cc8';
Chart.defaults.font.family = "'Inter', sans-serif";
Chart.defaults.plugins.legend.labels.usePointStyle = true;
Chart.defaults.plugins.legend.labels.pointStyle = 'circle';
Chart.defaults.plugins.legend.labels.padding = 20;

// ═══════════════════════════════════════════════════════════════════════════
// NAVIGATION
// ═══════════════════════════════════════════════════════════════════════════
document.querySelectorAll('.nav-item').forEach(item => {
    item.addEventListener('click', function (e) {
        e.preventDefault();
        scrollToSection(this.dataset.section);
    });
});

function scrollToSection(sectionId) {
    const el = document.getElementById(sectionId);
    if (!el) return;
    el.scrollIntoView({ behavior: 'smooth', block: 'start' });
    setActiveNav(sectionId);
}

function setActiveNav(sectionId) {
    document.querySelectorAll('.nav-item').forEach(n => n.classList.remove('active'));
    const nav = document.querySelector(`.nav-item[data-section="${sectionId}"]`);
    if (nav) nav.classList.add('active');
}

// Scroll-based active nav
const observer = new IntersectionObserver(entries => {
    entries.forEach(entry => {
        if (entry.isIntersecting) setActiveNav(entry.target.id);
    });
}, { threshold: 0.25, rootMargin: '-60px 0px -60px 0px' });

document.querySelectorAll('.section').forEach(s => observer.observe(s));

// ═══════════════════════════════════════════════════════════════════════════
// RANGE INPUT LABELS
// ═══════════════════════════════════════════════════════════════════════════
function updateRangeLabel(input) {
    const label = document.getElementById(input.id + '_val');
    if (label) label.textContent = input.value;
}

// ═══════════════════════════════════════════════════════════════════════════
// LOADING OVERLAY
// ═══════════════════════════════════════════════════════════════════════════
const loadingMessages = [
    'Deploying sensor nodes...',
    'Building network topology...',
    'Computing shortest paths...',
    'Simulating normal traffic...',
    'Injecting wormhole attack...',
    'Simulating attack traffic...',
    'Running hop-count detection...',
    'Analyzing delay anomalies...',
    'Training Random Forest model...',
    'Training SVM classifier...',
    'Generating visualizations...',
    'Finalizing results...',
];

function showLoading() {
    const overlay = document.getElementById('loadingOverlay');
    overlay.classList.remove('hidden');
    let step = 0;
    const interval = setInterval(() => {
        if (step >= loadingMessages.length) { clearInterval(interval); return; }
        document.getElementById('loadingText').textContent = loadingMessages[step];
        document.getElementById('loadingBar').style.width =
            ((step + 1) / loadingMessages.length * 100) + '%';
        step++;
    }, 350);
    return interval;
}

function hideLoading(interval) {
    clearInterval(interval);
    document.getElementById('loadingBar').style.width = '100%';
    setTimeout(() => document.getElementById('loadingOverlay').classList.add('hidden'), 400);
}

// ═══════════════════════════════════════════════════════════════════════════
// AUTOMATIC SIMULATION
// ═══════════════════════════════════════════════════════════════════════════
function selectExperiment(n) {
    selectedExperiment = n;
    [1, 2, 3].forEach(i => {
        const btn = document.getElementById('expBtn' + i);
        if (btn) btn.classList.toggle('exp-card-active', i === n);
    });
    const labels = {
        1: 'Experiment 1: Normal Network',
        2: 'Experiment 2: Under Attack',
        3: 'Experiment 3: Attack + AI Detection'
    };
    const badge = document.getElementById('currentExpBadge');
    if (badge) badge.textContent = labels[n] || '';
}

async function runSimulation() {
    const btn = document.getElementById('btnRun');
    btn.disabled = true;
    const loadingInterval = showLoading();

    const wh1Raw = document.getElementById('whNode1').value.trim();
    const wh2Raw = document.getElementById('whNode2').value.trim();
    const payload = {
        num_nodes: parseInt(document.getElementById('numNodes').value),
        num_packets: parseInt(document.getElementById('numPackets').value),
        comm_range: parseFloat(document.getElementById('commRange').value),
        tunnel_weight: parseFloat(document.getElementById('tunnelWeight').value),
        min_wh_distance: parseFloat(document.getElementById('minWhDistance').value),
        seed: parseInt(document.getElementById('seed').value),
        experiment: selectedExperiment,
        num_tunnels: parseInt(document.getElementById('numTunnels').value),
        wormhole_node1: wh1Raw !== '' ? parseInt(wh1Raw) : null,
        wormhole_node2: wh2Raw !== '' ? parseInt(wh2Raw) : null,
    };

    try {
        const res = await fetch('/api/simulate', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(payload),
        });
        if (!res.ok) throw new Error('Simulation failed: ' + res.statusText);
        simData = await res.json();

        // Store result for experiment comparison
        experimentResults[selectedExperiment] = simData;

        document.querySelectorAll('.hidden-section').forEach(s => s.classList.add('visible'));

        updateHeroStats();
        renderTopology();
        updatePerformanceMetrics();
        renderCharts();
        updateDetectionCards();
        updateMLSection();
        renderEnergySection();
        renderTrustSection();
        renderSHAPSection();
        renderExperimentComparison();
        renderPacketLogs();
        updateManualPanelStatus();

        hideLoading(loadingInterval);
        setTimeout(() => scrollToSection('topology'), 700);
    } catch (err) {
        hideLoading(loadingInterval);
        showToast('Simulation error: ' + err.message, 'error');
        console.error(err);
    } finally {
        btn.disabled = false;
    }
}

// ═══════════════════════════════════════════════════════════════════════════
// STEP-BY-STEP MANUAL SIMULATION
// ═══════════════════════════════════════════════════════════════════════════
async function runStepSimulation() {
    const m1Val = document.getElementById('stepM1').value.trim();
    const m2Val = document.getElementById('stepM2').value.trim();
    const srcVal = document.getElementById('stepSrc').value.trim();
    const dstVal = document.getElementById('stepDst').value.trim();
    const msgVal = document.getElementById('stepMsg').value.trim();

    if (!m1Val || !m2Val || !srcVal || !dstVal) {
        showToast('Please fill in all four node IDs (M1, M2, Source, Destination).', 'warn');
        return;
    }
    if (m1Val === m2Val) { showToast('M1 and M2 must be different nodes.', 'warn'); return; }
    if (srcVal === dstVal) { showToast('Source and Destination must be different.', 'warn'); return; }

    const btn = document.getElementById('btnStepRun');
    btn.disabled = true;
    btn.innerHTML = '<svg class="spin-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" width="18" height="18"><path d="M21 12a9 9 0 1 1-6.219-8.56"/></svg> Processing...';

    // Step indicator
    setStepActive(1);

    try {
        const res = await fetch('/api/step_simulation', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
                wormhole_node1: parseInt(m1Val),
                wormhole_node2: parseInt(m2Val),
                source: parseInt(srcVal),
                destination: parseInt(dstVal),
                message: msgVal || 'Manual test packet',
                num_nodes: 40,
                comm_range: 25,
                seed: 42,
            }),
        });
        const data = await res.json();
        if (!res.ok) { showToast(data.error || 'Step simulation failed.', 'error'); return; }

        setStepActive(3);
        displayStepResult(data);
    } catch (err) {
        showToast('Error: ' + err.message, 'error');
    } finally {
        btn.disabled = false;
        btn.innerHTML = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" width="18" height="18"><polygon points="5 3 19 12 5 21 5 3"/></svg> Run Detection';
    }
}

function setStepActive(step) {
    [1, 2, 3].forEach(n => {
        const el = document.getElementById('stepIndicator' + n);
        if (el) el.className = 'step-indicator ' + (n <= step ? 'step-active' : 'step-pending');
    });
}

function displayStepResult(data) {
    const result = data.packet_result;
    const network = data.network;

    // Show result panel
    const panel = document.getElementById('stepResultPanel');
    panel.classList.remove('hidden');

    // Network info
    setText('stepNetNodes', network.num_nodes);
    setText('stepNetEdges', network.num_edges);
    setText('stepNetWH', result.wormhole_nodes.join(' ↔ '));
    setText('stepNetDist', result.src_dst_distance + ' m');

    // Route info
    setText('stepResActualHops', result.worm_hops >= 0 ? result.worm_hops + ' hops' : 'N/A');
    setText('stepResExpHops', result.expected_hops + ' hops');
    setText('stepResActualDelay', result.worm_delay_ms >= 0 ? result.worm_delay_ms + ' ms' : 'N/A');
    setText('stepResCleanDelay', result.clean_delay_ms >= 0 ? result.clean_delay_ms + ' ms' : 'N/A');
    setText('stepResCleanHops', result.clean_hops >= 0 ? result.clean_hops + ' hops' : 'N/A');

    // Attack verdict
    const verdictEl = document.getElementById('stepVerdict');
    const isAttack = result.attack_detected || result.through_wormhole;
    verdictEl.textContent = isAttack ? '⚠ WORMHOLE ATTACK DETECTED' : '✓ PACKET DELIVERED SAFELY';
    verdictEl.className = 'step-verdict ' + (isAttack ? 'verdict-attack' : 'verdict-clean');

    // Detection breakdown
    const setFlag = (id, val) => {
        const el = document.getElementById(id);
        if (!el) return;
        el.textContent = val ? '⚠ Yes' : '✓ No';
        el.className = 'step-flag ' + (val ? 'flag-yes' : 'flag-no');
    };
    setFlag('stepFlagHop', result.hop_anomaly);
    setFlag('stepFlagDelay', result.delay_anomaly);
    setFlag('stepFlagTunnel', result.through_wormhole);

    // Paths
    renderPathVisual('stepWormPath', result.worm_path, result.wormhole_nodes, result.source, result.destination);
    renderPathVisual('stepCleanPath', result.clean_path, [], result.source, result.destination);
}

// ═══════════════════════════════════════════════════════════════════════════
// UPDATE HERO STATS
// ═══════════════════════════════════════════════════════════════════════════
function updateHeroStats() {
    animateValue('statNodes', 0, simData.network.num_nodes, '', 900);
    animateValue('statPackets', 0, simData.performance.packets_total, '', 900);
    const ml = simData.ml;
    const bestAcc = Math.max(
        ml.random_forest.accuracy, ml.svm.accuracy,
        ml.xgboost ? ml.xgboost.accuracy : 0,
        ml.ensemble ? ml.ensemble.accuracy : 0
    );
    animateValue('statAccuracy', 0, bestAcc, '%', 1300);
    animateValue('statDetected', 0, simData.performance.packets_through_wormhole, '', 900);
}

function animateValue(id, start, end, suffix, duration) {
    const el = document.getElementById(id);
    if (!el) return;
    const t0 = performance.now();
    const isFloat = !Number.isInteger(end);
    function step(now) {
        const p = Math.min((now - t0) / duration, 1);
        const eased = 1 - Math.pow(1 - p, 3);
        const cur = start + (end - start) * eased;
        el.textContent = (isFloat ? cur.toFixed(1) : Math.round(cur)) + suffix;
        if (p < 1) requestAnimationFrame(step);
    }
    requestAnimationFrame(step);
}

// ═══════════════════════════════════════════════════════════════════════════
// TOPOLOGY (vis-network)
// ═══════════════════════════════════════════════════════════════════════════
function renderTopology() {
    const net = simData.network;
    const topo = simData.topology;

    document.getElementById('topoNodes').textContent = net.num_nodes;
    document.getElementById('topoEdges').textContent = net.num_edges;
    document.getElementById('topoConnected').textContent = net.is_connected ? 'Yes ✓' : 'No ✗';
    document.getElementById('topoDegree').textContent = net.avg_degree;
    const modeTag = net.wormhole_mode === 'manual' ? ' 🔴 Manual' : ' 🤖 Auto';
    document.getElementById('topoWormhole').textContent =
        net.wormhole_nodes[0] + ' ↔ ' + net.wormhole_nodes[1] + modeTag;
    // Sync mode pill in controls
    const pill = document.getElementById('whModePill');
    if (pill) {
        pill.textContent = net.wormhole_mode || 'manual';
        pill.classList.toggle('auto-mode', net.wormhole_mode === 'auto');
    }


    if (topologyNetwork) { topologyNetwork.destroy(); topologyNetwork = null; }

    const container = document.getElementById('topologyGraph');
    const data = {
        nodes: new vis.DataSet(topo.nodes),
        edges: new vis.DataSet(topo.edges),
    };
    const options = {
        physics: {
            enabled: true,
            barnesHut: { gravitationalConstant: -3000, centralGravity: 0.3, springLength: 120, springConstant: 0.04, damping: 0.09 },
            stabilization: { iterations: 150 },
        },
        interaction: { hover: true, tooltipDelay: 100, zoomView: true, dragView: true },
        nodes: { shape: 'dot', font: { face: 'JetBrains Mono', size: 11 } },
        edges: { smooth: { type: 'continuous' } },
    };
    topologyNetwork = new vis.Network(container, data, options);
}

// ═══════════════════════════════════════════════════════════════════════════
// PERFORMANCE METRICS
// ═══════════════════════════════════════════════════════════════════════════
function updatePerformanceMetrics() {
    const p = simData.performance;
    animateValue('pdrNormal', 0, p.pdr_normal, '%', 1100);
    animateValue('pdrAttack', 0, p.pdr_wormhole, '%', 1100);
    animateValue('pdrDetected', 0, p.pdr_detected || p.pdr_wormhole, '%', 1100);
    animateValue('tpNormal', 0, p.throughput_normal, '', 1100);
    animateValue('tpAttack', 0, p.throughput_wormhole, '', 1100);
    animateValue('tpDetected', 0, p.throughput_detected || p.throughput_wormhole, '', 1100);
    animateValue('delayNormal', 0, p.delay_normal, '', 1100);
    animateValue('delayAttack', 0, p.delay_wormhole, '', 1100);
    animateValue('delayDetected', 0, p.delay_detected || p.delay_wormhole, '', 1100);
    animateValue('whPackets', 0, p.packets_through_wormhole, '', 900);
    animateValue('totalPackets', 0, p.packets_total, '', 900);
}

// ═══════════════════════════════════════════════════════════════════════════
// CHARTS
// ═══════════════════════════════════════════════════════════════════════════
function renderCharts() {
    destroyCharts();
    const p = simData.performance;
    const d = simData.detection;
    const ml = simData.ml;

    const pdrLabels = ['Normal', 'Attack', 'Post-Detection'];
    const pdrVals = [p.pdr_normal, p.pdr_wormhole, p.pdr_detected || p.pdr_wormhole];
    charts.pdr = makeBarChart('chartPDR', pdrLabels, pdrVals, 'PDR (%)', 110,
        ['rgba(16,185,129,0.75)', 'rgba(239,68,68,0.75)', 'rgba(139,92,246,0.75)'],
        ['#10b981', '#ef4444', '#8b5cf6']);

    const tpLabels = ['Normal', 'Attack', 'Post-Detection'];
    const tpVals = [p.throughput_normal, p.throughput_wormhole, p.throughput_detected || p.throughput_wormhole];
    charts.throughput = makeBarChart('chartThroughput', tpLabels, tpVals, 'Throughput (Kbps)', null,
        ['rgba(16,185,129,0.75)', 'rgba(239,68,68,0.75)', 'rgba(139,92,246,0.75)'],
        ['#10b981', '#ef4444', '#8b5cf6']);

    const dlLabels = ['Normal', 'Attack', 'Post-Detection'];
    const dlVals = [p.delay_normal, p.delay_wormhole, p.delay_detected || p.delay_wormhole];
    charts.delay = makeBarChart('chartDelay', dlLabels, dlVals, 'Avg Delay (ms)', null,
        ['rgba(16,185,129,0.75)', 'rgba(239,68,68,0.75)', 'rgba(139,92,246,0.75)'],
        ['#10b981', '#ef4444', '#8b5cf6']);

    const whCount = p.packets_through_wormhole;
    const normalCount = Math.max(0, p.packets_delivered_wormhole - whCount);
    const failedCount = Math.max(0, p.packets_total - p.packets_delivered_wormhole);
    charts.distribution = new Chart(document.getElementById('chartDistribution'), {
        type: 'doughnut',
        data: {
            labels: ['Safe Packets', 'Wormhole Routed', 'Failed'],
            datasets: [{
                data: [normalCount, whCount, failedCount],
                backgroundColor: ['rgba(59,130,246,0.75)', 'rgba(239,68,68,0.75)', 'rgba(100,116,139,0.4)'],
                borderColor: ['#3b82f6', '#ef4444', '#64748b'], borderWidth: 2, hoverOffset: 10
            }]
        },
        options: {
            responsive: true, plugins: { legend: { position: 'bottom' } },
            cutout: '68%', animation: { duration: 1400, easing: 'easeOutQuart' }
        }
    });

    // Detection accuracy – all methods including XGBoost + Ensemble
    const detLabels = ['Hop-Count', 'Delay', 'Combined', 'Rand Forest', 'SVM', 'XGBoost', 'Ensemble'];
    const detVals = [
        d.hop_count.accuracy, d.delay.accuracy, d.combined.accuracy,
        ml.random_forest.accuracy, ml.svm.accuracy,
        ml.xgboost ? ml.xgboost.accuracy : 0,
        ml.ensemble ? ml.ensemble.accuracy : 0,
    ];
    const detBg = ['rgba(59,130,246,0.75)', 'rgba(139,92,246,0.75)', 'rgba(245,158,11,0.75)',
        'rgba(16,185,129,0.75)', 'rgba(6,182,212,0.75)', 'rgba(245,101,37,0.75)', 'rgba(236,72,153,0.75)'];
    const detBorder = ['#3b82f6', '#8b5cf6', '#f59e0b', '#10b981', '#06b6d4', '#f56125', '#ec4899'];
    charts.detection = makeBarChart('chartDetection', detLabels, detVals,
        'Detection Accuracy (%)', 110, detBg, detBorder, true);

    // All-ML comparison chart (4 models)
    const mlMetrics = ['Accuracy', 'Precision', 'Recall', 'F1 Score'];
    charts.ml = new Chart(document.getElementById('chartML'), {
        type: 'bar',
        data: {
            labels: mlMetrics, datasets: [
                {
                    label: 'Random Forest',
                    data: [ml.random_forest.accuracy, ml.random_forest.precision, ml.random_forest.recall, ml.random_forest.f1],
                    backgroundColor: 'rgba(16,185,129,0.75)', borderColor: '#10b981', borderWidth: 2, borderRadius: 8
                },
                {
                    label: 'SVM',
                    data: [ml.svm.accuracy, ml.svm.precision, ml.svm.recall, ml.svm.f1],
                    backgroundColor: 'rgba(59,130,246,0.75)', borderColor: '#3b82f6', borderWidth: 2, borderRadius: 8
                },
                {
                    label: 'XGBoost',
                    data: ml.xgboost ? [ml.xgboost.accuracy, ml.xgboost.precision, ml.xgboost.recall, ml.xgboost.f1] : [0, 0, 0, 0],
                    backgroundColor: 'rgba(245,101,37,0.75)', borderColor: '#f56125', borderWidth: 2, borderRadius: 8
                },
                {
                    label: 'Ensemble',
                    data: ml.ensemble ? [ml.ensemble.accuracy, ml.ensemble.precision, ml.ensemble.recall, ml.ensemble.f1] : [0, 0, 0, 0],
                    backgroundColor: 'rgba(236,72,153,0.75)', borderColor: '#ec4899', borderWidth: 2, borderRadius: 8
                },
            ]
        },
        options: {
            ...chartOptions('Score (%)', 110),
            plugins: { legend: { display: true, position: 'top' } }
        }
    });
}

function makeBarChart(canvasId, labels, data, yLabel, suggestedMax, bgColors, borderColors, multiColor = false) {
    const dataset = multiColor ? {
        label: yLabel,
        data,
        backgroundColor: bgColors,
        borderColor: borderColors,
        borderWidth: 2, borderRadius: 8, barThickness: 52,
    } : {
        label: yLabel,
        data,
        backgroundColor: bgColors,
        borderColor: borderColors,
        borderWidth: 2, borderRadius: 8, barThickness: 62,
    };
    return new Chart(document.getElementById(canvasId), {
        type: 'bar',
        data: { labels, datasets: [dataset] },
        options: chartOptions(yLabel, suggestedMax),
    });
}

function chartOptions(yLabel, suggestedMax) {
    return {
        responsive: true,
        plugins: { legend: { display: false } },
        scales: {
            x: { grid: { color: 'rgba(139,156,200,0.06)' }, ticks: { font: { weight: 600 } } },
            y: {
                grid: { color: 'rgba(139,156,200,0.06)' },
                title: { display: true, text: yLabel, font: { weight: 600, size: 12 } },
                suggestedMax,
                beginAtZero: true,
            },
        },
        animation: { duration: 1300, easing: 'easeOutQuart' },
    };
}

function destroyCharts() {
    Object.values(charts).forEach(c => { if (c) c.destroy(); });
    charts = {};
}

// ═══════════════════════════════════════════════════════════════════════════
// DETECTION CARDS
// ═══════════════════════════════════════════════════════════════════════════
function updateDetectionCards() {
    const d = simData.detection;
    fillDetCard('hop', d.hop_count);
    fillDetCard('delay', d.delay);
    fillDetCard('combo', d.combined);
}

function fillDetCard(prefix, data) {
    setText(prefix + 'Accuracy', data.accuracy + '%');
    setText(prefix + 'Precision', data.precision + '%');
    setText(prefix + 'Recall', data.recall + '%');
    setText(prefix + 'F1', data.f1 + '%');
    setText(prefix + 'TP', data.tp);
    setText(prefix + 'FP', data.fp);
    setText(prefix + 'FN', data.fn);
    setText(prefix + 'TN', data.tn);
}

// ═══════════════════════════════════════════════════════════════════════════
// ML SECTION
// ═══════════════════════════════════════════════════════════════════════════
function updateMLSection() {
    const ml = simData.ml;
    setText('mlSamples', ml.sample_count);
    setText('mlPositive', ml.positive_samples);

    const fillModel = (prefix, data) => {
        if (!data) return;
        setText(prefix + 'Accuracy', data.accuracy + '%');
        setText(prefix + 'Precision', data.precision + '%');
        setText(prefix + 'Recall', data.recall + '%');
        setText(prefix + 'F1', data.f1 + '%');
        const ring = document.getElementById(prefix + 'Ring');
        if (ring) ring.style.setProperty('--pct', data.accuracy);
        if (data.confusion_matrix) {
            const cm = data.confusion_matrix;
            setText(prefix + 'TN', cm[0][0]); setText(prefix + 'FP', cm[0][1]);
            setText(prefix + 'FN', cm[1][0]); setText(prefix + 'TP', cm[1][1]);
        }
    };

    fillModel('rf', ml.random_forest);
    fillModel('svm', ml.svm);
    fillModel('xgb', ml.xgboost);
    fillModel('ens', ml.ensemble);

    if (ml.xgboost && ml.xgboost.accuracy === 0) {
        const note = document.getElementById('xgbNote');
        if (note && !ml.xgboost_available) note.textContent = 'Not installed – pip install xgboost';
    }
}

// ═══════════════════════════════════════════════════════════════════════════
// ENERGY SECTION
// ═══════════════════════════════════════════════════════════════════════════
function renderEnergySection() {
    const e = simData.energy || {};
    const fill = (prefix, data) => {
        if (!data) return;
        setText(prefix + 'Avg', (data.avg_uj || 0) + ' µJ');
        setText(prefix + 'Max', (data.max_uj || 0) + ' µJ');
        setText(prefix + 'Total', (data.total_j || 0) + ' J');
        setText(prefix + 'Pkts', data.num_packets || 0);
    };
    fill('energyNorm', e.normal);
    fill('energyAtk', e.attack);
    fill('energyDet', e.post_detection);

    if (charts.energy) { charts.energy.destroy(); }
    if (charts.energyDist) { charts.energyDist.destroy(); }

    const norm = e.normal || { avg_uj: 0 };
    const atk = e.attack || { avg_uj: 0 };
    const det = e.post_detection || { avg_uj: 0 };

    charts.energy = makeBarChart('chartEnergy',
        ['Normal', 'Under Attack', 'Post Detection'],
        [norm.avg_uj, atk.avg_uj, det.avg_uj],
        'Avg Energy per Packet (µJ)', null,
        ['rgba(16,185,129,0.75)', 'rgba(239,68,68,0.75)', 'rgba(139,92,246,0.75)'],
        ['#10b981', '#ef4444', '#8b5cf6']
    );

    charts.energyDist = new Chart(document.getElementById('chartEnergyDist'), {
        type: 'doughnut',
        data: {
            labels: ['Normal', 'Attack Overhead', 'Saved by Detection'],
            datasets: [{
                data: [
                    norm.avg_uj,
                    Math.max(0, atk.avg_uj - norm.avg_uj),
                    Math.max(0, atk.avg_uj - det.avg_uj),
                ],
                backgroundColor: ['rgba(16,185,129,0.75)', 'rgba(239,68,68,0.75)', 'rgba(139,92,246,0.75)'],
                borderColor: ['#10b981', '#ef4444', '#8b5cf6'],
                borderWidth: 2, hoverOffset: 8,
            }]
        },
        options: {
            responsive: true,
            plugins: { legend: { position: 'bottom' } },
            cutout: '62%',
            animation: { duration: 1200, easing: 'easeOutQuart' }
        }
    });
}

// ═══════════════════════════════════════════════════════════════════════════
// TRUST SECTION
// ═══════════════════════════════════════════════════════════════════════════
function renderTrustSection() {
    const t = simData.trust || {};
    const scores = t.scores || {};
    const nodeIds = Object.keys(scores).map(Number).sort((a, b) => a - b);
    const malNodes = t.malicious_confirmed || [];
    const lowNodes = t.low_trust_nodes || [];
    const goodNodes = nodeIds.filter(n => !malNodes.includes(n) && !lowNodes.includes(n));

    setText('trustMalCount', malNodes.length);
    setText('trustLowCount', lowNodes.length);
    setText('trustGoodCount', goodNodes.length);
    setText('trustTotalCount', nodeIds.length);

    // Trust score bar chart (show first 30 nodes)
    const displayNodes = nodeIds.slice(0, 30);
    const trustVals = displayNodes.map(n => scores[n]);
    const trustColors = displayNodes.map(n => {
        if (malNodes.includes(n)) return 'rgba(239,68,68,0.8)';
        if (lowNodes.includes(n)) return 'rgba(245,158,11,0.8)';
        return 'rgba(16,185,129,0.7)';
    });
    if (charts.trust) { charts.trust.destroy(); }
    charts.trust = new Chart(document.getElementById('chartTrust'), {
        type: 'bar',
        data: {
            labels: displayNodes.map(n => 'N' + n),
            datasets: [{
                label: 'Trust Score', data: trustVals,
                backgroundColor: trustColors,
                borderColor: trustColors.map(c => c.replace('0.8', '1').replace('0.7', '1')),
                borderWidth: 1, borderRadius: 4
            }]
        },
        options: {
            ...chartOptions('Trust Score (0–1)', 1.05),
            plugins: { legend: { display: false } }
        }
    });

    // Rerouting impact
    const p = simData.performance || {};
    if (charts.reroute) { charts.reroute.destroy(); }
    charts.reroute = makeBarChart('chartReroute',
        ['Attack PDR', 'Post-Detection PDR'],
        [p.pdr_wormhole || 0, p.pdr_detected || p.pdr_wormhole || 0],
        'PDR (%)', 110,
        ['rgba(239,68,68,0.75)', 'rgba(139,92,246,0.75)'],
        ['#ef4444', '#8b5cf6']);

    // Wormhole pairs table
    const pairs = simData.network.wormhole_pairs || [];
    const tableEl = document.getElementById('whPairsTable');
    if (tableEl && pairs.length) {
        tableEl.innerHTML = pairs.map((p, i) =>
            `<div class="wh-pair-row"><span class="wh-pair-idx">Tunnel ${i + 1}</span>
             <span class="wh-pair-nodes">Node ${p.m1} ↔ Node ${p.m2}</span>
             <span class="wh-pair-dist">${p.distance} m apart</span></div>`
        ).join('');
    } else if (tableEl) {
        tableEl.textContent = 'No wormhole tunnels in this experiment.';
    }
}

// ═══════════════════════════════════════════════════════════════════════════
// SHAP SECTION
// ═══════════════════════════════════════════════════════════════════════════
function renderSHAPSection() {
    const shap = simData.shap || {};
    const noteEl = document.getElementById('shapUnavailableNote');
    const contentEl = document.getElementById('shapContent');

    if (!shap.available) {
        if (noteEl) noteEl.classList.remove('hidden');
        if (contentEl) contentEl.style.display = 'none';
        return;
    }
    if (noteEl) noteEl.classList.add('hidden');
    if (contentEl) contentEl.style.display = '';

    const features = shap.feature_names || [];
    const shapVals = shap.mean_abs_shap || [];
    const rfImps = simData.ml.rf_feature_importances || [];

    // Colour by magnitude
    const shapColors = shapVals.map(v => {
        const max = Math.max(...shapVals, 0.001);
        const ratio = v / max;
        if (ratio > 0.66) return 'rgba(239,68,68,0.8)';
        if (ratio > 0.33) return 'rgba(245,158,11,0.8)';
        return 'rgba(59,130,246,0.75)';
    });

    if (charts.shap) { charts.shap.destroy(); }
    charts.shap = new Chart(document.getElementById('chartSHAP'), {
        type: 'bar',
        data: {
            labels: features,
            datasets: [{
                label: 'Mean |SHAP|', data: shapVals,
                backgroundColor: shapColors,
                borderColor: shapColors.map(c => c.replace('0.8', '1').replace('0.75', '1')),
                borderWidth: 2, borderRadius: 6
            }]
        },
        options: {
            ...chartOptions('Mean |SHAP| Value', null),
            indexAxis: 'y',
            plugins: { legend: { display: false } }
        }
    });

    if (charts.rfImportance) { charts.rfImportance.destroy(); }
    charts.rfImportance = new Chart(document.getElementById('chartRFImportance'), {
        type: 'bar',
        data: {
            labels: features,
            datasets: [{
                label: 'Gini Importance', data: rfImps,
                backgroundColor: 'rgba(16,185,129,0.75)',
                borderColor: '#10b981', borderWidth: 2, borderRadius: 6
            }]
        },
        options: {
            ...chartOptions('Feature Importance', null),
            indexAxis: 'y',
            plugins: { legend: { display: false } }
        }
    });
}

// ═══════════════════════════════════════════════════════════════════════════
// EXPERIMENT COMPARISON
// ═══════════════════════════════════════════════════════════════════════════
function renderExperimentComparison() {
    const grid = document.getElementById('expComparisonGrid');
    if (!grid) return;

    const expNames = { 1: 'E1 Normal', 2: 'E2 Attack', 3: 'E3 Detection' };
    const keys = Object.keys(experimentResults).map(Number).sort();
    if (keys.length === 0) return;

    grid.innerHTML = keys.map(k => {
        const d = experimentResults[k];
        const p = d.performance;
        const ml = d.ml;
        const bestAcc = Math.max(
            ml.random_forest.accuracy, ml.svm.accuracy,
            (ml.xgboost || {}).accuracy || 0, (ml.ensemble || {}).accuracy || 0
        );
        return `<div class="exp-compare-card">
            <div class="exp-compare-title">${expNames[k] || 'Exp ' + k}</div>
            <div class="exp-compare-row"><span>PDR</span><span>${p.pdr_normal}%</span></div>
            <div class="exp-compare-row"><span>Attack PDR</span><span>${p.pdr_wormhole}%</span></div>
            <div class="exp-compare-row"><span>Post-Det PDR</span><span>${p.pdr_detected || p.pdr_wormhole}%</span></div>
            <div class="exp-compare-row"><span>Throughput</span><span>${p.throughput_normal} Kbps</span></div>
            <div class="exp-compare-row"><span>Best ML Acc</span><span>${bestAcc.toFixed(1)}%</span></div>
            <div class="exp-compare-row"><span>WH Packets</span><span>${p.packets_through_wormhole}</span></div>
        </div>`;
    }).join('');

    // PDR comparison bar chart
    const pdrDatasets = [
        { label: 'Normal PDR', data: keys.map(k => experimentResults[k].performance.pdr_normal), backgroundColor: 'rgba(16,185,129,0.75)', borderColor: '#10b981', borderWidth: 2, borderRadius: 8 },
        { label: 'Attack PDR', data: keys.map(k => experimentResults[k].performance.pdr_wormhole), backgroundColor: 'rgba(239,68,68,0.75)', borderColor: '#ef4444', borderWidth: 2, borderRadius: 8 },
        { label: 'Detected PDR', data: keys.map(k => (experimentResults[k].performance.pdr_detected || experimentResults[k].performance.pdr_wormhole)), backgroundColor: 'rgba(139,92,246,0.75)', borderColor: '#8b5cf6', borderWidth: 2, borderRadius: 8 },
    ];
    if (charts.expComparison) { charts.expComparison.destroy(); }
    charts.expComparison = new Chart(document.getElementById('chartExpComparison'), {
        type: 'bar',
        data: { labels: keys.map(k => expNames[k] || 'Exp ' + k), datasets: pdrDatasets },
        options: { ...chartOptions('PDR (%)', 110), plugins: { legend: { display: true, position: 'top' } } }
    });
}

// ═══════════════════════════════════════════════════════════════════════════
// PACKET LOGS
// ═══════════════════════════════════════════════════════════════════════════
function renderPacketLogs() {
    const tbody = document.getElementById('logTableBody');
    const logs = simData.packet_logs;
    if (!logs || logs.length === 0) {
        tbody.innerHTML = '<tr><td colspan="9" class="empty-log">No packet data</td></tr>';
        return;
    }
    tbody.innerHTML = logs.map(pkt => {
        const rowClass = pkt.wormhole ? 'wormhole-row' : '';
        const statusBadge = pkt.delivered
            ? '<span class="status-badge status-delivered">Delivered</span>'
            : '<span class="status-badge status-failed">Failed</span>';
        const whBadge = pkt.wormhole
            ? '<span class="status-badge status-wormhole">⚠ Wormhole</span>'
            : '<span class="status-badge status-clean">Clean</span>';
        const pathStr = (pkt.path || []).join(' → ');
        return `<tr class="${rowClass}">
            <td>${pkt.id}</td><td>${pkt.source}</td><td>${pkt.destination}</td>
            <td>${pkt.hops}</td><td>${pkt.delay}</td><td>${pkt.energy_uj || 0}</td>
            <td>${statusBadge}</td><td>${whBadge}</td>
            <td><span class="path-text" title="${pathStr}">${pathStr}</span></td>
        </tr>`;
    }).join('');
}

// ═══════════════════════════════════════════════════════════════════════════
// MANUAL PACKET TRANSFER MODE
// ═══════════════════════════════════════════════════════════════════════════

/** Update the status badge in the manual panel after simulation runs. */
function updateManualPanelStatus() {
    if (!simData) return;
    const statusEl = document.getElementById('manualNetStatus');
    const rangeEl = document.getElementById('manualNodeRange');
    statusEl.textContent = '✓ Network ready';
    statusEl.className = 'net-status-badge net-status-ready';
    const nodeList = simData.node_list || [];
    if (nodeList.length > 0) {
        rangeEl.textContent = `Nodes: 0 – ${nodeList[nodeList.length - 1]}`;
    }
}

/** Send a manual packet and display the result. */
async function sendManualPacket() {
    const srcVal = document.getElementById('manualSrc').value.trim();
    const dstVal = document.getElementById('manualDst').value.trim();
    const msg = document.getElementById('manualMsg').value.trim();

    if (srcVal === '' || dstVal === '') {
        showToast('Please enter both Source and Destination node IDs.', 'warn');
        return;
    }

    const btn = document.getElementById('btnSendPacket');
    btn.disabled = true;
    btn.innerHTML = `<svg class="spin-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" width="18" height="18"><path d="M21 12a9 9 0 1 1-6.219-8.56"/></svg> Routing...`;

    try {
        const res = await fetch('/api/send_packet', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ source: parseInt(srcVal), destination: parseInt(dstVal), message: msg }),
        });
        const data = await res.json();

        if (!res.ok) {
            showToast(data.error || 'Packet transfer failed.', 'error');
            return;
        }
        displayManualResult(data);
        addToHistory(data);
    } catch (err) {
        showToast('Network error: ' + err.message, 'error');
        console.error(err);
    } finally {
        btn.disabled = false;
        btn.innerHTML = `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" width="20" height="20"><line x1="22" y1="2" x2="11" y2="13"/><polygon points="22 2 15 22 11 13 2 9 22 2"/></svg> Send Packet`;
    }
}

/** Render the result card with routing info and attack alerts. */
function displayManualResult(data) {
    // Show result panel
    const card = document.getElementById('manualResultCard');
    card.classList.add('has-result');
    document.getElementById('resultPlaceholder').classList.add('hidden');
    document.getElementById('resultContent').classList.remove('hidden');

    // Route header
    setText('resultSrc', data.source);
    setText('resultDst', data.destination);

    // Attack badge
    const badgeWrap = document.getElementById('attackBadgeWrap');
    if (data.attack_detected || data.through_wormhole) {
        badgeWrap.innerHTML = `<span class="badge-attack badge-attack-detected">⚠ Attack Detected</span>`;
    } else {
        badgeWrap.innerHTML = `<span class="badge-attack badge-attack-clean">✓ Clean Route</span>`;
    }

    // Metrics
    setText('rmActualHops', data.worm_hops >= 0 ? data.worm_hops + ' hops' : 'N/A');
    setText('rmExpectedHops', data.expected_hops + ' hops');
    setText('rmActualDelay', data.worm_delay_ms >= 0 ? data.worm_delay_ms + ' ms' : 'N/A');
    setText('rmCleanDelay', data.clean_delay_ms >= 0 ? data.clean_delay_ms + ' ms' : 'N/A');
    setText('rmDistance', data.src_dst_distance + ' m');
    setText('rmCleanHops', data.clean_hops >= 0 ? data.clean_hops + ' hops' : 'N/A');

    // Path visuals
    renderPathVisual('pathVisual', data.worm_path, data.wormhole_nodes, data.source, data.destination);
    renderPathVisual('cleanPathVisual', data.clean_path, [], data.source, data.destination);

    // Message
    setText('resultMessage', data.message || '—');

    // Alert box
    const alertBox = document.getElementById('manualAlertBox');
    const alertTitle = document.getElementById('alertTitle');
    const alertSubtitle = document.getElementById('alertSubtitle');
    const alertIconWrap = document.getElementById('alertIconWrap');

    if (data.attack_detected || data.through_wormhole) {
        alertBox.className = 'manual-alert-box alert-danger';
        alertIconWrap.className = 'alert-icon-wrap alert-icon-danger';
        alertTitle.textContent = '⚠ Wormhole Attack Detected!';
        alertSubtitle.textContent = 'Routing anomaly found in packet path';
    } else {
        alertBox.className = 'manual-alert-box alert-safe';
        alertIconWrap.className = 'alert-icon-wrap alert-icon-safe';
        alertTitle.textContent = '✓ Packet Delivered Safely';
        alertSubtitle.textContent = 'No wormhole anomaly detected';
    }

    // Alert icon
    document.getElementById('alertIcon').innerHTML = data.attack_detected || data.through_wormhole
        ? `<path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/>
           <line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/>`
        : `<path d="M22 11.08V12a10 10 0 1 1-5.93-9.14"/>
           <polyline points="22 4 12 14.01 9 11.01"/>`;

    // Alert details
    document.getElementById('alertHopAnomaly').textContent = data.hop_anomaly ? '⚠ Yes' : '✓ No';
    document.getElementById('alertDelayAnomaly').textContent = data.delay_anomaly ? '⚠ Yes' : '✓ No';
    document.getElementById('alertThroughWH').textContent = data.through_wormhole ? '⚠ Yes' : '✓ No';

    document.getElementById('alertHopAnomaly').className = 'alert-val ' + (data.hop_anomaly ? 'flag-yes' : 'flag-no');
    document.getElementById('alertDelayAnomaly').className = 'alert-val ' + (data.delay_anomaly ? 'flag-yes' : 'flag-no');
    document.getElementById('alertThroughWH').className = 'alert-val ' + (data.through_wormhole ? 'flag-yes' : 'flag-no');

    alertBox.classList.remove('hidden');

    // Highlight wormhole path in topology if visible
    if (topologyNetwork && data.worm_path && data.worm_path.length > 0) {
        highlightPathInTopology(data.worm_path, data.wormhole_nodes);
    }
}

/** Render a path as coloured node chips. */
function renderPathVisual(containerId, path, wormholeNodes, src, dst) {
    const container = document.getElementById(containerId);
    if (!container) return;
    if (!path || path.length === 0) {
        container.innerHTML = '<span style="color:var(--text-muted);font-size:0.8rem;">No path found</span>';
        return;
    }
    let html = '';
    path.forEach((nodeId, idx) => {
        const isMal = wormholeNodes && wormholeNodes.includes(nodeId);
        const isSrc = nodeId === src && idx === 0;
        const isDst = nodeId === dst && idx === path.length - 1;
        let cls = 'path-node-chip path-node-normal';
        if (isMal) cls = 'path-node-chip path-node-malicious';
        else if (isSrc) cls = 'path-node-chip path-node-src';
        else if (isDst) cls = 'path-node-chip path-node-dst';

        const label = isMal ? `${nodeId} ☠` : (isSrc ? `${nodeId} ↑` : (isDst ? `${nodeId} ↓` : nodeId));
        html += `<span class="${cls}">${label}</span>`;
        if (idx < path.length - 1) html += `<span class="path-arrow">›</span>`;
    });
    container.innerHTML = html;
}

/** Briefly highlight routed nodes in the topology graph. */
function highlightPathInTopology(path, wormholeNodes) {
    if (!topologyNetwork) return;
    try {
        const nodeUpdates = path.map(n => ({
            id: n,
            color: {
                background: (wormholeNodes && wormholeNodes.includes(n)) ? '#ef4444' : '#f59e0b',
                border: (wormholeNodes && wormholeNodes.includes(n)) ? '#dc2626' : '#d97706',
            },
            size: 18,
        }));
        topologyNetwork.body.data.nodes.update(nodeUpdates);
        setTimeout(() => {
            if (!simData) return;
            const resetUpdates = path.map(n => {
                const isMal = simData.network.wormhole_nodes.includes(n);
                return {
                    id: n,
                    color: {
                        background: isMal ? '#ef4444' : '#3b82f6',
                        border: isMal ? '#dc2626' : '#2563eb',
                    },
                    size: isMal ? 18 : 12,
                };
            });
            topologyNetwork.body.data.nodes.update(resetUpdates);
        }, 3500);
    } catch (e) { /* ignore */ }
}

// ── Manual History ──────────────────────────────────────────────────────────
function addToHistory(data) {
    manualHistory.unshift(data);
    if (manualHistory.length > 20) manualHistory.pop();
    renderHistory();
}

function clearManualHistory() {
    manualHistory = [];
    renderHistory();
}

function renderHistory() {
    const listEl = document.getElementById('manualHistoryList');
    if (manualHistory.length === 0) {
        listEl.innerHTML = '<div class="history-empty">No packets sent yet</div>';
        return;
    }
    listEl.innerHTML = manualHistory.map((d, i) => {
        const isAttack = d.attack_detected || d.through_wormhole;
        const itemClass = isAttack ? 'history-item hi-attack' : 'history-item hi-clean';
        const badge = isAttack
            ? '<span class="hi-badge hi-badge-attack">⚠ Attack</span>'
            : '<span class="hi-badge hi-badge-clean">✓ Clean</span>';
        return `<div class="${itemClass}">
            <div class="hi-route">
                <span class="hi-node hi-src">Node ${d.source}</span>
                <span class="hi-arrow">——›</span>
                <span class="hi-node hi-dst">Node ${d.destination}</span>
            </div>
            <div class="hi-meta">
                <span class="hi-stat">${d.worm_hops} hops</span>
                <span class="hi-stat">${d.worm_delay_ms >= 0 ? d.worm_delay_ms + ' ms' : 'N/A'}</span>
                ${badge}
            </div>
        </div>`;
    }).join('');
}

// ── Toast Notification ──────────────────────────────────────────────────────
function showToast(message, type = 'info') {
    let toast = document.getElementById('toastNotif');
    if (!toast) {
        toast = document.createElement('div');
        toast.id = 'toastNotif';
        toast.style.cssText = `
            position:fixed;bottom:28px;right:28px;z-index:9998;
            padding:14px 20px;border-radius:10px;font-size:0.88rem;font-weight:600;
            font-family:'Inter',sans-serif;max-width:360px;
            box-shadow:0 8px 32px rgba(0,0,0,0.5);
            transition:all 0.35s ease;transform:translateY(20px);opacity:0;
        `;
        document.body.appendChild(toast);
    }
    const colors = {
        error: { bg: 'rgba(239,68,68,0.15)', border: 'rgba(239,68,68,0.4)', color: '#f87171' },
        warn: { bg: 'rgba(245,158,11,0.15)', border: 'rgba(245,158,11,0.4)', color: '#fbbf24' },
        info: { bg: 'rgba(59,130,246,0.15)', border: 'rgba(59,130,246,0.4)', color: '#60a5fa' },
    };
    const c = colors[type] || colors.info;
    toast.style.background = c.bg;
    toast.style.border = `1px solid ${c.border}`;
    toast.style.color = c.color;
    toast.textContent = message;
    requestAnimationFrame(() => {
        toast.style.transform = 'translateY(0)';
        toast.style.opacity = '1';
    });
    setTimeout(() => {
        toast.style.transform = 'translateY(20px)';
        toast.style.opacity = '0';
    }, 4000);
}

// ═══════════════════════════════════════════════════════════════════════════
// UTILITY
// ═══════════════════════════════════════════════════════════════════════════
function setText(id, val) {
    const el = document.getElementById(id);
    if (el) el.textContent = val;
}

// Allow Enter key in manual inputs
['manualSrc', 'manualDst', 'manualMsg'].forEach(id => {
    const el = document.getElementById(id);
    if (el) el.addEventListener('keydown', e => { if (e.key === 'Enter') sendManualPacket(); });
});

/** Update the M1/M2 wormhole mode pill live as the user types. */
function updateWhModePill() {
    const wh1 = document.getElementById('whNode1').value.trim();
    const wh2 = document.getElementById('whNode2').value.trim();
    const pill = document.getElementById('whModePill');
    if (!pill) return;
    const isManual = wh1 !== '' && wh2 !== '' && wh1 !== wh2;
    pill.textContent = isManual ? 'manual' : 'auto';
    pill.classList.toggle('auto-mode', !isManual);
}

// ═══════════════════════════════════════════════════════════════════════════
// INITIALIZATION
// ═══════════════════════════════════════════════════════════════════════════
document.addEventListener('DOMContentLoaded', () => {
    document.querySelectorAll('.range-input').forEach(input => updateRangeLabel(input));

    // Add spin animation for send button loading state
    const style = document.createElement('style');
    style.textContent = `.spin-icon { animation: spin 0.8s linear infinite; }`;
    document.head.appendChild(style);

    // Check if a simulation is already running server-side
    fetch('/api/network_state')
        .then(r => r.json())
        .then(data => {
            if (data.ready) {
                const statusEl = document.getElementById('manualNetStatus');
                const rangeEl = document.getElementById('manualNodeRange');
                statusEl.textContent = '✓ Network ready';
                statusEl.className = 'net-status-badge net-status-ready';
                if (data.node_list && data.node_list.length > 0) {
                    rangeEl.textContent = `Nodes: 0 – ${data.node_list[data.node_list.length - 1]}`;
                }
            }
        })
        .catch(() => { });
});
