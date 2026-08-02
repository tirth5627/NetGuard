import './style.css';

// ============================================================
// Types
// ============================================================
interface PacketInfo {
  id: number;
  timestamp: string;
  src_mac: string;
  dst_mac: string;
  ether_type: string;
  src_ip: string;
  dst_ip: string;
  protocol: string;
  ttl: number;
  src_port: number | null;
  dst_port: number | null;
  tcp_flags: string | null;
  app_protocol: string | null;
  app_details: string | null;
  length: number;
  direction: string;
}

interface TrafficStats {
  total_packets: number;
  total_bytes: number;
  tcp_count: number;
  udp_count: number;
  icmp_count: number;
  arp_count: number;
  other_count: number;
  dns_count: number;
  http_count: number;
  tls_count: number;
  packets_per_second: number;
  top_talkers: [string, number][];
}

// ============================================================
// State
// ============================================================
const MAX_PACKETS = 600;
let packets: PacketInfo[] = [];
let paused = false;
let activeFilter = 'all';
let searchQuery = '';
let ws: WebSocket | null = null;
let reconnectTimer: ReturnType<typeof setTimeout> | null = null;

// Stats tracking
let localStats: TrafficStats = {
  total_packets: 0,
  total_bytes: 0,
  tcp_count: 0,
  udp_count: 0,
  icmp_count: 0,
  arp_count: 0,
  other_count: 0,
  dns_count: 0,
  http_count: 0,
  tls_count: 0,
  packets_per_second: 0,
  top_talkers: [],
};

// Rate tracking
let rateWindow: number[] = [];

// ============================================================
// DOM References
// ============================================================
const $tbody = document.getElementById('packet-tbody') as HTMLTableSectionElement;
const $table = document.getElementById('packet-table') as HTMLTableElement;
const $emptyState = document.getElementById('empty-state') as HTMLDivElement;
const $connectionStatus = document.getElementById('connection-status') as HTMLDivElement;
const $statusText = $connectionStatus.querySelector('.status-text') as HTMLSpanElement;
const $filterInput = document.getElementById('filter-input') as HTMLInputElement;
const $filterChips = document.getElementById('filter-chips') as HTMLDivElement;
const $btnPause = document.getElementById('btn-pause') as HTMLButtonElement;
const $pauseIcon = document.getElementById('pause-icon') as HTMLSpanElement;
const $btnClear = document.getElementById('btn-clear') as HTMLButtonElement;

// Stats elements
const $totalPackets = document.getElementById('total-packets') as HTMLSpanElement;
const $totalBytes = document.getElementById('total-bytes') as HTMLSpanElement;
const $packetsRate = document.getElementById('packets-rate') as HTMLSpanElement;
const $activeProtocols = document.getElementById('active-protocols') as HTMLSpanElement;

// Protocol bars
const $protoTcpCount = document.getElementById('proto-tcp-count') as HTMLSpanElement;
const $protoUdpCount = document.getElementById('proto-udp-count') as HTMLSpanElement;
const $protoIcmpCount = document.getElementById('proto-icmp-count') as HTMLSpanElement;
const $protoArpCount = document.getElementById('proto-arp-count') as HTMLSpanElement;
const $protoDnsCount = document.getElementById('proto-dns-count') as HTMLSpanElement;
const $protoTlsCount = document.getElementById('proto-tls-count') as HTMLSpanElement;

const $protoTcpBar = document.getElementById('proto-tcp-bar') as HTMLDivElement;
const $protoUdpBar = document.getElementById('proto-udp-bar') as HTMLDivElement;
const $protoIcmpBar = document.getElementById('proto-icmp-bar') as HTMLDivElement;
const $protoArpBar = document.getElementById('proto-arp-bar') as HTMLDivElement;
const $protoDnsBar = document.getElementById('proto-dns-bar') as HTMLDivElement;
const $protoTlsBar = document.getElementById('proto-tls-bar') as HTMLDivElement;

// Detail panel
const $detailPanel = document.getElementById('detail-panel') as HTMLDivElement;
const $detailOverlay = document.getElementById('detail-overlay') as HTMLDivElement;
const $detailClose = document.getElementById('detail-close') as HTMLButtonElement;
const $detailBody = document.getElementById('detail-body') as HTMLDivElement;

// ============================================================
// Formatting Helpers
// ============================================================
function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  if (bytes < 1024 * 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
  return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}

function formatNumber(n: number): string {
  return n.toLocaleString('en-US');
}

// ============================================================
// WebSocket Connection
// ============================================================
function connectWebSocket() {
  if (ws && (ws.readyState === WebSocket.CONNECTING || ws.readyState === WebSocket.OPEN)) {
    return;
  }

  ws = new WebSocket('ws://localhost:8080/ws');

  ws.onopen = () => {
    console.log('[WS] Connected');
    $connectionStatus.classList.add('connected');
    $statusText.textContent = 'Connected';
    if (reconnectTimer) {
      clearTimeout(reconnectTimer);
      reconnectTimer = null;
    }
  };

  ws.onmessage = (event) => {
    if (paused) return;

    try {
      const pkt: PacketInfo = JSON.parse(event.data);
      addPacket(pkt);
    } catch (err) {
      console.warn('[WS] Failed to parse packet:', err);
    }
  };

  ws.onclose = () => {
    console.log('[WS] Disconnected');
    $connectionStatus.classList.remove('connected');
    $statusText.textContent = 'Disconnected';
    scheduleReconnect();
  };

  ws.onerror = (err) => {
    console.error('[WS] Error:', err);
    ws?.close();
  };
}

function scheduleReconnect() {
  if (reconnectTimer) return;
  reconnectTimer = setTimeout(() => {
    reconnectTimer = null;
    connectWebSocket();
  }, 3000);
}

// ============================================================
// Packet Management
// ============================================================
function addPacket(pkt: PacketInfo) {
  packets.push(pkt);
  if (packets.length > MAX_PACKETS) {
    packets = packets.slice(-MAX_PACKETS);
  }

  // Update local stats
  localStats.total_packets++;
  localStats.total_bytes += pkt.length;
  switch (pkt.protocol) {
    case 'TCP': localStats.tcp_count++; break;
    case 'UDP': localStats.udp_count++; break;
    case 'ICMP': case 'ICMPv6': localStats.icmp_count++; break;
    case 'ARP': localStats.arp_count++; break;
    default: localStats.other_count++; break;
  }
  if (pkt.app_protocol) {
    if (pkt.app_protocol === 'DNS' || pkt.app_protocol === 'mDNS') localStats.dns_count++;
    if (pkt.app_protocol === 'HTTP' || pkt.app_protocol === 'HTTP*') localStats.http_count++;
    if (pkt.app_protocol === 'TLS/HTTPS' || pkt.app_protocol === 'HTTPS') localStats.tls_count++;
  }

  // Rate tracking
  const now = Date.now();
  rateWindow.push(now);
  rateWindow = rateWindow.filter(t => now - t < 1000);

  // Render if matches current filter
  if (matchesFilter(pkt)) {
    renderPacketRow(pkt, true);
  }

  updateStatsUI();
}

function matchesFilter(pkt: PacketInfo): boolean {
  // Protocol filter
  if (activeFilter !== 'all') {
    const filterUpper = activeFilter.toUpperCase();
    const protoMatch = pkt.protocol.toUpperCase() === filterUpper;
    const appMatch = pkt.app_protocol?.toUpperCase() === filterUpper ||
                     pkt.app_protocol?.toUpperCase().includes(filterUpper);
    if (!protoMatch && !appMatch) return false;
  }

  // Text search
  if (searchQuery) {
    const q = searchQuery.toLowerCase();
    const haystack = [
      pkt.src_ip, pkt.dst_ip, pkt.src_mac, pkt.dst_mac,
      pkt.protocol, pkt.app_protocol || '',
      pkt.app_details || '',
      pkt.src_port?.toString() || '',
      pkt.dst_port?.toString() || '',
      pkt.direction,
    ].join(' ').toLowerCase();
    if (!haystack.includes(q)) return false;
  }

  return true;
}

// ============================================================
// Rendering
// ============================================================
function renderPacketRow(pkt: PacketInfo, animate: boolean) {
  // Hide empty state
  $emptyState.classList.add('hidden');
  $table.classList.add('has-rows');

  const tr = document.createElement('tr');
  if (animate) tr.classList.add('new-row');
  tr.dataset.packetId = pkt.id.toString();

  // Direction badge class
  const dirClass = `dir-${pkt.direction.toLowerCase()}`;

  tr.innerHTML = `
    <td>${pkt.id}</td>
    <td>${pkt.timestamp}</td>
    <td><span class="dir-badge ${dirClass}">${pkt.direction.substring(0, 3).toUpperCase()}</span></td>
    <td title="${pkt.src_ip}">${pkt.src_ip}</td>
    <td title="${pkt.dst_ip}">${pkt.dst_ip}</td>
    <td><span class="proto-cell" data-proto="${pkt.protocol}">${pkt.protocol}</span></td>
    <td>${pkt.src_port ?? '—'}</td>
    <td>${pkt.dst_port ?? '—'}</td>
    <td><span class="app-cell" data-app="${pkt.app_protocol || ''}">${pkt.app_protocol || '—'}</span></td>
    <td>${pkt.length}</td>
    <td title="${pkt.app_details || ''}">${pkt.app_details || '—'}</td>
  `;

  tr.addEventListener('click', () => showPacketDetail(pkt));

  // Prepend to keep newest on top
  if ($tbody.firstChild) {
    $tbody.insertBefore(tr, $tbody.firstChild);
  } else {
    $tbody.appendChild(tr);
  }

  // Trim old rows
  while ($tbody.children.length > MAX_PACKETS) {
    $tbody.removeChild($tbody.lastChild!);
  }
}

function rebuildTable() {
  $tbody.innerHTML = '';
  const filtered = packets.filter(p => matchesFilter(p));
  
  if (filtered.length === 0) {
    $emptyState.classList.remove('hidden');
    $table.classList.remove('has-rows');
    return;
  }

  $emptyState.classList.add('hidden');
  $table.classList.add('has-rows');

  // Show newest first
  const toShow = filtered.slice(-MAX_PACKETS).reverse();
  for (const pkt of toShow) {
    renderPacketRow(pkt, false);
  }
}

// ============================================================
// Stats UI
// ============================================================
function updateStatsUI() {
  const s = localStats;

  $totalPackets.textContent = formatNumber(s.total_packets);
  $totalBytes.textContent = formatBytes(s.total_bytes);
  $packetsRate.textContent = `${rateWindow.length}/s`;

  // Top protocol
  const protoCounts = [
    { name: 'TCP', count: s.tcp_count },
    { name: 'UDP', count: s.udp_count },
    { name: 'ICMP', count: s.icmp_count },
    { name: 'ARP', count: s.arp_count },
  ].sort((a, b) => b.count - a.count);
  $activeProtocols.textContent = protoCounts[0]?.count > 0 ? protoCounts[0].name : '—';

  // Protocol counts
  $protoTcpCount.textContent = formatNumber(s.tcp_count);
  $protoUdpCount.textContent = formatNumber(s.udp_count);
  $protoIcmpCount.textContent = formatNumber(s.icmp_count);
  $protoArpCount.textContent = formatNumber(s.arp_count);
  $protoDnsCount.textContent = formatNumber(s.dns_count);
  $protoTlsCount.textContent = formatNumber(s.tls_count);

  // Protocol bars
  const total = s.tcp_count + s.udp_count + s.icmp_count + s.arp_count + s.other_count;
  if (total > 0) {
    $protoTcpBar.style.width = `${(s.tcp_count / total) * 100}%`;
    $protoUdpBar.style.width = `${(s.udp_count / total) * 100}%`;
    $protoIcmpBar.style.width = `${(s.icmp_count / total) * 100}%`;
    $protoArpBar.style.width = `${(s.arp_count / total) * 100}%`;
    // DNS and TLS as fraction of total too
    $protoDnsBar.style.width = `${(s.dns_count / total) * 100}%`;
    $protoTlsBar.style.width = `${(s.tls_count / total) * 100}%`;
  }
}

// ============================================================
// Detail Panel
// ============================================================
function showPacketDetail(pkt: PacketInfo) {
  $detailPanel.classList.add('open');
  $detailOverlay.classList.add('open');

  $detailBody.innerHTML = `
    <div class="detail-section">
      <div class="detail-section-title">L2 — Data Link Layer</div>
      ${detailRow('Source MAC', pkt.src_mac)}
      ${detailRow('Dest MAC', pkt.dst_mac)}
      ${detailRow('EtherType', pkt.ether_type)}
    </div>
    <div class="detail-section">
      <div class="detail-section-title">L3 — Network Layer</div>
      ${detailRow('Source IP', pkt.src_ip)}
      ${detailRow('Dest IP', pkt.dst_ip)}
      ${detailRow('Protocol', pkt.protocol)}
      ${detailRow('TTL / Hop Limit', pkt.ttl.toString())}
      ${detailRow('Direction', pkt.direction)}
    </div>
    <div class="detail-section">
      <div class="detail-section-title">L4 — Transport Layer</div>
      ${detailRow('Source Port', pkt.src_port?.toString() || 'N/A')}
      ${detailRow('Dest Port', pkt.dst_port?.toString() || 'N/A')}
      ${detailRow('TCP Flags', pkt.tcp_flags || 'N/A')}
    </div>
    <div class="detail-section">
      <div class="detail-section-title">L7 — Application Layer</div>
      ${detailRow('App Protocol', pkt.app_protocol || 'N/A')}
      ${detailRow('Details', pkt.app_details || 'N/A')}
    </div>
    <div class="detail-section">
      <div class="detail-section-title">Meta</div>
      ${detailRow('Packet #', pkt.id.toString())}
      ${detailRow('Timestamp', pkt.timestamp)}
      ${detailRow('Frame Length', `${pkt.length} bytes`)}
    </div>
  `;
}

function detailRow(key: string, value: string): string {
  return `
    <div class="detail-row">
      <span class="detail-key">${key}</span>
      <span class="detail-value">${value}</span>
    </div>
  `;
}

function closeDetailPanel() {
  $detailPanel.classList.remove('open');
  $detailOverlay.classList.remove('open');
}

// ============================================================
// Event Listeners
// ============================================================

// Filter chips
$filterChips.addEventListener('click', (e) => {
  const target = e.target as HTMLElement;
  if (target.classList.contains('chip')) {
    $filterChips.querySelectorAll('.chip').forEach(c => c.classList.remove('active'));
    target.classList.add('active');
    activeFilter = target.dataset.filter || 'all';
    rebuildTable();
  }
});

// Search input
$filterInput.addEventListener('input', () => {
  searchQuery = $filterInput.value;
  rebuildTable();
});

// Pause / Resume
$btnPause.addEventListener('click', () => {
  paused = !paused;
  $pauseIcon.textContent = paused ? '▶️' : '⏸️';
  $btnPause.classList.toggle('paused', paused);
  $btnPause.title = paused ? 'Resume capture' : 'Pause capture';
});

// Clear
$btnClear.addEventListener('click', () => {
  packets = [];
  $tbody.innerHTML = '';
  $emptyState.classList.remove('hidden');
  $table.classList.remove('has-rows');
  localStats = {
    total_packets: 0,
    total_bytes: 0,
    tcp_count: 0,
    udp_count: 0,
    icmp_count: 0,
    arp_count: 0,
    other_count: 0,
    dns_count: 0,
    http_count: 0,
    tls_count: 0,
    packets_per_second: 0,
    top_talkers: [],
  };
  rateWindow = [];
  updateStatsUI();
});

// Detail panel
$detailClose.addEventListener('click', closeDetailPanel);
$detailOverlay.addEventListener('click', closeDetailPanel);

// Keyboard: Escape closes detail panel
document.addEventListener('keydown', (e) => {
  if (e.key === 'Escape') closeDetailPanel();
});

// ============================================================
// Initialize
// ============================================================
connectWebSocket();

// Periodically update rate display
setInterval(() => {
  const now = Date.now();
  rateWindow = rateWindow.filter(t => now - t < 1000);
  $packetsRate.textContent = `${rateWindow.length}/s`;
}, 500);
