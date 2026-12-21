const APP_VERSION = 'v2.6.1-iOS';
const APP_RELEASE_DATE = '2026-12-12 23:55 PST';
const modification = "2026-12-12 23:55 PST Digital Xlyns, WA Inc. All rights Reserved (iOS / 2-Node Ring Edition)";
const express = require('express');
const dgram = require('dgram');
const http = require('http');
const https = require('https');
const { WebSocketServer } = require('ws');
const natUpnp = require('nat-upnp');

let natpmp;
try {
    natpmp = require('nat-pmp');
} catch (e) {
    console.warn('[NAT-PMP] Module optional, not loaded:', e.message);
}

const crypto = require('crypto');
const fs = require('fs');
const os = require('os');
const dns = require('dns');
const path = require('path');
const {
    exec,
    execSync
} = require('child_process');

const app = express();
app.use(express.json({ limit: '200mb' }));
app.use((req, res, next) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
    next();
});
app.use(express.static(__dirname));
const IS_WINDOWS = process.platform === 'win32';

app.use((req, res, next) => {
    res.setHeader('Access-Control-Allow-Origin', '*');
    res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
    res.setHeader('Access-Control-Allow-Headers', 'Content-Type');
    if (req.method === 'OPTIONS') {
        res.writeHead(204);
        res.end();
        return;
    }
    next();
});

const HTTP_PORT = Number(process.env.HTTP_PORT || 3000);
const UDP_PORT = Number(process.env.UDP_PORT || 3000);
const FPGA_LISTEN_PORT = process.env.FPGA_LISTEN_PORT !== undefined
    ? Number(process.env.FPGA_LISTEN_PORT)
    : 5000;
const rawRole = (
    process.env.AA_ROLE ||
    (process.argv.includes('--service-port') || process.argv.includes('--gateway')
        ? 'AA_SERVICE_PORT'
        : 'AA_LIGHTHOUSE')
).trim().toUpperCase();
const IS_LIGHTHOUSE = rawRole === 'AA_LIGHTHOUSE' || rawRole === 'LIGHTHOUSE';
const AA_ROLE = IS_LIGHTHOUSE ? 'AA_LIGHTHOUSE' : 'AA_SERVICE_PORT';
const IS_SERVICE_PORT = !IS_LIGHTHOUSE;
const HAS_EXPLICIT_PUBLIC_HOST = Boolean(process.env.GATEWAY_PUBLIC_HOST && process.env.GATEWAY_PUBLIC_HOST.trim());
const GATEWAY_PUBLIC_HOST = HAS_EXPLICIT_PUBLIC_HOST ? process.env.GATEWAY_PUBLIC_HOST.trim() : 'xlyns.ddns.net';
const LIGHTHOUSE_HOST = process.env.LIGHTHOUSE_HOST || 'xlyns.ddns.net';
const LIGHTHOUSE_PORT = Number(process.env.LIGHTHOUSE_PORT || 3000);
const LIGHTHOUSE_CADDY_PORT = Number(process.env.LIGHTHOUSE_CADDY_PORT || 9000);
const ENABLE_SERVANT_HELLO = process.env.ENABLE_SERVANT_HELLO === '1' || process.env.SERVANT_FPGA_SELF === '1';
// Strict Internet-only policy: do NOT spin up a local port 5000 software FPGA relay or allow private LAN/localhost shortcuts unless explicitly opted in
const ENABLE_LOCAL_FPGA_RELAY = process.env.ENABLE_LOCAL_FPGA_RELAY === '1'
    || (IS_LIGHTHOUSE && process.env.FORCE_LIGHTHOUSE_FPGA_RELAY === '1');
const ALLOW_LOCAL_FPGA_LAN = process.env.ALLOW_LOCAL_FPGA_LAN === '1';
const SESSION_GATEWAY_ID = 'gw-' + crypto.randomBytes(3).toString('hex');
const DEFAULT_MODEM_FPGA_ADDR = '';
const FPGA_HW_IP = '192.168.1.100';
const FPGA_HOST_IP = '192.168.1.10';
const FPGA_SUBNET_MASK = '255.255.255.0';
const FPGA_MAC_DASH = '02-00-00-00-00-01';
let fpgaArpConfigured = false;
let FPGA_IP = FPGA_HW_IP;
let FPGA_PORT = 5000;

let externalPublicIp = '';
let stunPublicIp = '';
let stunPublicPort = 0;
let REMOTE_FPGA_IP = '';
let REMOTE_FPGA_PORT = 5000;
const DEFAULT_PLATFORM_ALLOWED_DIR = IS_WINDOWS
    ? (fs.existsSync('C:\\AA') ? 'C:\\AA' : '')
    : (() => {
        const homeAa = path.join(os.homedir(), 'AA');
        try { fs.mkdirSync(homeAa, { recursive: true }); } catch (e) {}
        return homeAa;
    })();
let allowedDirectoryPath = String(process.env.AA_ALLOWED_DIR || '').trim() || DEFAULT_PLATFORM_ALLOWED_DIR;
let lastDirectoryPath = allowedDirectoryPath;
let lastUdpTxTime = 0;
let lastUdpRxTime = 0;

let clients = [];
const wsClients = new Set();
const nodeRegistry = new Map(); // Stores discovered FPGA nodes: nodeId -> { nodeId, publicIp, publicPort, lastSeen }

function pushEvent(payloadObj) {
    const data = JSON.stringify(payloadObj);
    clients.forEach(client => {
        try {
            client.write(`data: ${data}\n\n`);
        } catch (e) {}
    });
    wsClients.forEach(ws => {
        try {
            if (ws.readyState === 1) {
                ws.send(data);
            }
        } catch (e) {}
    });
}

function pushLog(
    operation,
    bytes,
    status,
    message
)
{
    pushEvent({
        ts: Date.now(),
        operation,
        bytes,
        status,
        message
    });
}

// ============================================================================
// Protocol & Reassembly Definitions
// ============================================================================
// FPGA (CODEME.txt) uses 9-bit wr_addr/frame_len and tx_fifo_mem[0:511] (max 511 bytes).
// Subtracting 46B Ethernet II + IPv4 + UDP + FCS leaves 465B max UDP payload.
// 460B UDP payload (450B data + 10B in-payload header) -> 506B Ethernet frame <= 511B.
const HEADER_SIZE = 10;
const UDP_PAYLOAD_SIZE = 460;
const DATA_SIZE = UDP_PAYLOAD_SIZE - HEADER_SIZE; // 450 bytes data + 10 bytes header
const MAGIC_LOOPBACK_DIR = 0xAA55; // Policy A: private loopback directory (forward-only across ring, no transit tap)
const MAGIC_RING_TAP = 0xAA56;     // Policy C: ring-tap search result, search file, or matched directory
const MAX_PACKET_COUNT = 0xFFFFFF; // 24-bit packet index/total (up to ~7.5 GB)
const RETRY_TIMEOUT_MS = 600;      // Base timeout supports intercontinental US <-> Europe (~300-450ms ring RTT)
const MAX_RETRY_TIMEOUT_MS = 3000;
const MAX_PACKET_RETRIES = 8;
const MAX_CONSECUTIVE_FAILURES = 5;

let ringRttEwmaMs = 0;
let fpgaSlowdownUntil = 0;
let fpgaTxPaceMs = 0;
let fpgaSlowdownCount = 0;

function getEffectiveRetryTimeoutMs() {
    const adaptive = ringRttEwmaMs > 0 ? Math.round(ringRttEwmaMs * 3) : RETRY_TIMEOUT_MS;
    const base = Math.max(RETRY_TIMEOUT_MS, Math.min(MAX_RETRY_TIMEOUT_MS, adaptive));
    return Date.now() < fpgaSlowdownUntil ? Math.min(MAX_RETRY_TIMEOUT_MS, base + 400) : base;
}

function getEffectiveTxPaceMs() {
    if (Date.now() < fpgaSlowdownUntil) {
        return Math.max(15, fpgaTxPaceMs || 25);
    }
    if (fpgaTxPaceMs > 0) fpgaTxPaceMs = 0;
    return 0;
}

const reassemblyMap = {};
const activeTransfers = new Map();
let nextTransferId = crypto.randomInt(0, 32);

// SWEEPER CONFIGURATION: Clean up stagnant transfers older than 30 seconds
const TRANSFER_TIMEOUT_MS = 30000;
setInterval(() => {
    const now = Date.now();
    for (const key in reassemblyMap) {
        if (now - reassemblyMap[key].lastSeen > TRANSFER_TIMEOUT_MS) {
            console.log(`Sweeper: Timing out stagnant transfer ID ${key}`);
            finalizeIncompleteTransfer(key);
        }
    }
}, 5000);

// ============================================================================
// Network & Target Resolution Diagnostics Helpers (Strict Internet-Only Policy)
// ============================================================================
function isIpv4Literal(host) {
    return /^(\d{1,3}\.){3}\d{1,3}$/.test(String(host || '').trim());
}

function isLocalhostHost(host) {
    const h = String(host || '').trim().toLowerCase();
    if (!h) return false;
    return h === 'localhost' || h === '::1' || h === '0.0.0.0' || h === '127.0.0.1' || h.startsWith('127.');
}

function isPrivateIpv4(ip) {
    if (!isIpv4Literal(ip)) return false;
    const p = String(ip).trim().split('.').map(Number);
    if (p.some(n => Number.isNaN(n) || n < 0 || n > 255)) return false;
    return p[0] === 0 || p[0] === 10 || p[0] === 127 ||
        (p[0] === 192 && p[1] === 168) ||
        (p[0] === 172 && p[1] >= 16 && p[1] <= 31) ||
        (p[0] === 169 && p[1] === 254);
}

function hasLocalFpgaInterface() {
    return ALLOW_LOCAL_FPGA_LAN && (getLocalPrimaryIps().includes(FPGA_HOST_IP) || fpgaArpConfigured);
}

function isLocalTargetHost(hostLower) {
    if (!hostLower) return false;
    if (isLocalhostHost(hostLower)) return true;
    const localNicIps = getLocalPrimaryIps().map(ip => ip.toLowerCase());
    return localNicIps.includes(hostLower);
}

function getLocalIpSet() {
    const ips = new Set(['127.0.0.1', 'localhost']);
    const ifaces = os.networkInterfaces();
    for (const entries of Object.values(ifaces)) {
        if (!entries) continue;
        for (const iface of entries) {
            if (iface.family === 'IPv4' && iface.address) {
                ips.add(iface.address.toLowerCase());
            }
        }
    }
    return ips;
}

// A3: Prevent Lighthouse from ever sending FPGA commands to localhost or to its own UDP :3000 listener
function isLighthouseSelfIp(hostOrIp, port = 5000) {
    if (!IS_LIGHTHOUSE || !hostOrIp) return false;
    const h = String(hostOrIp).trim().toLowerCase();
    if (!h) return false;
    if (isLocalhostHost(h)) return true;
    if (isPrivateIpv4(h) && !ALLOW_LOCAL_FPGA_LAN) return true;
    const p = Number(port || 5000);
    if (p === UDP_PORT) {
        if (getLocalIpSet().has(h)) return true;
        if (externalPublicIp && h === externalPublicIp.toLowerCase()) return true;
        if (stunPublicIp && h === stunPublicIp.toLowerCase()) return true;
    }
    return false;
}

function resolveFpgaTarget(rawHost, rawPort) {
    const canonicalImprint = parseAddressEntry(gatewayImprintConfig.imprintFpga, 5000);
    const directImprint = getImprintFpgaEntry() || canonicalImprint;
    let port = (rawPort && Number(rawPort) > 0)
        ? Number(rawPort)
        : (REMOTE_FPGA_IP ? REMOTE_FPGA_PORT : (directImprint ? directImprint.port : FPGA_PORT));
    const requestedHost = (rawHost && rawHost.trim() !== '')
        ? rawHost.trim()
        : (REMOTE_FPGA_IP || (directImprint ? directImprint.host : ''));

    // If a Symmetric-CGNAT live direct port was latched for our imprinted FPGA, route canonical-port requests to it
    if (canonicalImprint && directImprint &&
        directImprint.address !== canonicalImprint.address &&
        requestedHost === canonicalImprint.host &&
        (!rawPort || Number(rawPort) === 0 || port === canonicalImprint.port)) {
        port = directImprint.port;
    }

    if (!requestedHost) {
        return {
            requestedHost: '',
            effectiveIp: '',
            port,
            isSelfTarget: false,
            reroutedToFpga: false,
            blocked: true,
            error: 'No Imprinted FPGA public IP configured yet (waiting for Lighthouse).'
        };
    }

    const hostLower = requestedHost.toLowerCase();
    if (isLocalhostHost(hostLower)) {
        console.warn(`[INTERNET-ONLY] Blocked localhost FPGA target: ${requestedHost}:${port}`);
        return {
            requestedHost,
            effectiveIp: '',
            port,
            isSelfTarget: true,
            reroutedToFpga: false,
            blocked: true,
            error: `Blocked localhost target ${requestedHost}:${port} — all transfers must go over the Internet.`
        };
    }
    if (isPrivateIpv4(requestedHost) && !ALLOW_LOCAL_FPGA_LAN) {
        console.warn(`[INTERNET-ONLY] Blocked private LAN FPGA target: ${requestedHost}:${port}`);
        return {
            requestedHost,
            effectiveIp: '',
            port,
            isSelfTarget: isLocalTargetHost(hostLower),
            reroutedToFpga: false,
            blocked: true,
            error: `Blocked private LAN target ${requestedHost}:${port} — use the FPGA public Internet IP.`
        };
    }

    console.log(`[TARGET RESOLVE] Public Internet target ${requestedHost}:${port}`);
    return {
        requestedHost,
        effectiveIp: requestedHost,
        port,
        isSelfTarget: false,
        reroutedToFpga: false,
        blocked: false
    };
}

function runNetshSteps(steps, callback) {
    const logs = [];
    let idx = 0;

    function next() {
        if (idx >= steps.length) {
            callback(null, logs);
            return;
        }
        const step = steps[idx++];
        console.log(`[NETSH] Running: ${step.cmd}`);
        exec(step.cmd, { encoding: 'utf8', timeout: 5000 }, (err, stdout, stderr) => {
            const outStr = (stdout || '').trim();
            const errStr = (stderr || '').trim();
            const alreadyExists = !!(err && /object already exists/i.test(`${outStr} ${errStr} ${err.message || ''}`));
            logs.push({
                cmd: step.cmd,
                ok: !err || alreadyExists,
                ignoreError: !!step.ignoreError,
                stdout: outStr,
                stderr: errStr,
                error: (err && !alreadyExists) ? err.message : null
            });
            if (outStr) console.log(`[NETSH STDOUT] ${outStr}`);
            if (errStr) console.log(`[NETSH STDERR] ${errStr}`);
            if (alreadyExists) {
                console.log(`[NETSH INFO] Already exists, continuing: ${step.cmd}`);
            }
            if (err && !alreadyExists && !step.ignoreError) {
                console.error(`[NETSH ERROR] Step failed (${step.cmd}):`, err.message);
                callback(err, logs);
                return;
            }
            next();
        });
    }
    next();
}

function logNetworkDiagnostics(reason = 'DIAG') {
    console.log(`\n==================== [NETWORK DIAGNOSTICS: ${reason}] ====================`);
    const ifaces = os.networkInterfaces();
    for (const [name, entries] of Object.entries(ifaces)) {
        if (!entries) continue;
        for (const iface of entries) {
            if (iface.family === 'IPv4') {
                console.log(`[IFACE] ${name} | IP=${iface.address} | Mask=${iface.netmask} | MAC=${iface.mac} | Internal=${iface.internal}`);
            }
        }
    }
    if (IS_WINDOWS) {
        exec('route print 192.168.1.*', { encoding: 'utf8', timeout: 3000 }, (err, stdout) => {
            if (!err && stdout) {
                const lines = stdout.split(/\r?\n/).filter(l => /192\.168\.1\.|Network Destination|Active Routes|None/.test(l));
                console.log('[ROUTE 192.168.1.*]\n' + (lines.join('\n') || '  (no matching route entries)'));
            }
        });
        exec('netsh interface ipv4 show neighbors', { encoding: 'utf8', timeout: 3000 }, (err, stdout) => {
            if (!err && stdout) {
                const lines = stdout.split(/\r?\n/).filter(l => /Interface |192\.168\.1\.100|02-00-00-00-00-01/.test(l));
                console.log('[ARP NEIGHBORS]\n' + (lines.join('\n') || '  (no matching ARP entries)'));
            }
        });
    }
    console.log('=========================================================================\n');
}

// ============================================================================
// AA Lighthouse & 3-Stage Ring Punchthrough State & Helpers
// ============================================================================
function parseAddressEntry(raw, defaultPort = 5000) {
    if (raw === null || raw === undefined) return null;
    let s = String(raw).trim();
    if (!s) return null;
    s = s.replace(/^https?:\/\//i, '').replace(/^wss?:\/\//i, '').split('/')[0].trim();
    if (!s) return null;
    const lastColon = s.lastIndexOf(':');
    if (lastColon > 0 && /^\d+$/.test(s.slice(lastColon + 1))) {
        const host = s.slice(0, lastColon).trim();
        const port = Number(s.slice(lastColon + 1));
        if (!host || !port || port < 1 || port > 65535) return null;
        return { host, port, address: `${host}:${port}` };
    }
    return { host: s, port: defaultPort, address: `${s}:${defaultPort}` };
}

function parseAddressList(input, defaultPort = 5000) {
    const items = Array.isArray(input)
        ? input
        : String(input || '').split(/[\r\n,;]+/);
    const seen = new Set();
    const result = [];
    for (const item of items) {
        const parsed = parseAddressEntry(item, defaultPort);
        if (parsed && !seen.has(parsed.address.toLowerCase())) {
            seen.add(parsed.address.toLowerCase());
            result.push(parsed);
        }
    }
    return result;
}

const initialImprintRaw = IS_SERVICE_PORT
    ? (process.env.IMPRINT_FPGA !== undefined ? process.env.IMPRINT_FPGA : '')
    : '';
const initialImprintParsed = IS_SERVICE_PORT ? parseAddressEntry(initialImprintRaw, 5000) : null;
const initialConnectParsed = IS_SERVICE_PORT ? parseAddressEntry(process.env.CONNECT_FPGA || '', 5000) : null;

if (initialImprintParsed) {
    REMOTE_FPGA_IP = initialImprintParsed.host;
    REMOTE_FPGA_PORT = initialImprintParsed.port;
}

const gatewayImprintConfig = {
    lighthouseAddr: `${LIGHTHOUSE_HOST}:${LIGHTHOUSE_PORT}`,
    imprintFpga: initialImprintParsed ? initialImprintParsed.address : '',
    imprintDirectAddr: '', // Live CGNAT-translated IP:Port learned directly from imprinted FPGA replies
    connectFpga: initialConnectParsed ? initialConnectParsed.address : '',
    assignedRingPeer: '',
    upstreamFpga: '',
    upstreamFpgaAckTs: null,
    recommendedFpga: '',
    userDisconnected: false,
    connected: Boolean(initialImprintParsed),
    stage4Autonomous: false,
    observedPublicAddr: '',
    lastLighthouseAddr: '',
    lastStage1Ts: null,
    lastStage2Ts: null,
    lastStage3Ts: null,
    imprintFpgaAckTs: null,
    peerFpgaAckTs: null,
    peerFpgaRxTs: null,
    availableFpgas: []
};

const lighthouseConfig = {
    role: AA_ROLE,
    aaPortsList: IS_LIGHTHOUSE
        ? parseAddressList(
            process.env.AA_PORTS_LIST || '',
            3000
        )
        : [],
    servantFpgaList: IS_LIGHTHOUSE
        ? parseAddressList(
            process.env.SERVANT_FPGA_LIST || DEFAULT_MODEM_FPGA_ADDR,
            5000
        )
        : [],
    intervalSec: Number(process.env.PUNCH_INTERVAL_SEC || 15),
    scheduledTime: (process.env.PUNCH_TIME || 'NOW').trim(),
    autoStopOnStage4: process.env.AUTO_STOP_STAGE4 !== '0',
    stage4AllReady: false,
    active: false,
    nextPunchAt: null,
    lastStage1Ts: null,
    lastStage2Ts: null,
    lastStage3Ts: null,
    cycleCount: 0
};

const lighthouseTopology = new Map();
const onlineFpgas = new Map();
const servantFpgaStatus = new Map();
const ringSearchResults = new Map();
const localSearchFileMap = new Map(); // fileId -> { fullPath, display, size }
const receivedRingFiles = new Map();  // downloadId -> { fullPath, name, size, owner, searchId, reqId, mimeType, savedAt }
const pendingFileRequests = new Map();
const pendingPlainLoopbacks = new Map();     // sha256(payload) -> { count, expiresAt } for own plain-text loopback detection
const recentOwnTransferKeys = new Map();     // sha256(finalChunkPacket) -> { expiresAt, selfLoopTest } to absorb late echoes of completed transfers
const completedRingTransferKeys = new Map(); // reassemblyKey -> expiresAt so retried final chunks never double-save
const fragmentTxQueue = [];
const seenControlIds = new Map();
const servantState = {
    ringPeer: '',
    ringPrev: '',
    imprintGw: '',
    originPendingCnt: 0,
    originTimer: null,
    hwBridgePending: null
};
let lighthouseStartTimer = null;
let lighthouseIntervalTimer = null;
let fpgaRelayUdpBound = false;
let servantHelloTimer = null;
let hwBridgeUdp = null;

function rememberControlKey(key, ttlMs = 30000) {
    const now = Date.now();
    for (const [k, exp] of seenControlIds.entries()) {
        if (exp <= now) seenControlIds.delete(k);
    }
    if (seenControlIds.has(key)) return false;
    seenControlIds.set(key, now + ttlMs);
    return true;
}

function getLocalPrimaryIps() {
    const ips = [];
    const ifaces = os.networkInterfaces();
    for (const entries of Object.values(ifaces)) {
        if (!entries) continue;
        for (const iface of entries) {
            if (iface.family === 'IPv4' && !iface.internal && iface.address) {
                ips.push(iface.address);
            }
        }
    }
    return ips;
}

function getEffectiveGatewayEndpoint() {
    if (gatewayImprintConfig.observedPublicAddr) {
        const obs = parseAddressEntry(gatewayImprintConfig.observedPublicAddr, UDP_PORT);
        if (obs && !isLocalhostHost(obs.host) && (!isPrivateIpv4(obs.host) || ALLOW_LOCAL_FPGA_LAN)) {
            return obs.address;
        }
    }
    if (stunPublicIp && stunPublicPort && !isPrivateIpv4(stunPublicIp)) return `${stunPublicIp}:${stunPublicPort}`;
    if (externalPublicIp && !isPrivateIpv4(externalPublicIp)) return `${externalPublicIp}:${stunPublicPort || UDP_PORT}`;
    if (HAS_EXPLICIT_PUBLIC_HOST && !isLocalhostHost(GATEWAY_PUBLIC_HOST)) return `${GATEWAY_PUBLIC_HOST}:${UDP_PORT}`;
    return SESSION_GATEWAY_ID;
}

function syncGatewayImprint(imprintRaw, connectRaw, lighthouseRaw, opts = {}) {
    if (lighthouseRaw !== undefined) {
        const lhParsed = parseAddressEntry(lighthouseRaw, LIGHTHOUSE_PORT);
        if (lhParsed && !isLocalhostHost(lhParsed.host) && (!isPrivateIpv4(lhParsed.host) || ALLOW_LOCAL_FPGA_LAN)) {
            gatewayImprintConfig.lighthouseAddr = lhParsed.address;
        } else if (lhParsed) {
            console.warn(`[INTERNET-ONLY] Ignored local/private Lighthouse address: ${lhParsed.address}`);
            pushLog('Internet-Only', 0, 'Blocked', `Rejected non-public Lighthouse address ${lhParsed.address}`);
        }
    }
    let imprintParsed = parseAddressEntry(imprintRaw, 5000);
    if (imprintParsed && (isLocalhostHost(imprintParsed.host) || (isPrivateIpv4(imprintParsed.host) && !ALLOW_LOCAL_FPGA_LAN))) {
        console.warn(`[INTERNET-ONLY] Rejected local/private Imprint FPGA address: ${imprintParsed.address}`);
        pushLog('Internet-Only', 0, 'Blocked', `Rejected non-public FPGA target ${imprintParsed.address} (must use public Internet IP)`);
        imprintParsed = null;
    }
    let connectParsed = parseAddressEntry(connectRaw, 5000);
    if (connectParsed && (isLocalhostHost(connectParsed.host) || (isPrivateIpv4(connectParsed.host) && !ALLOW_LOCAL_FPGA_LAN))) {
        connectParsed = null;
    }
    const prevImprint = gatewayImprintConfig.imprintFpga;
    gatewayImprintConfig.imprintFpga = imprintParsed ? imprintParsed.address : '';
    if (connectRaw !== undefined) {
        gatewayImprintConfig.connectFpga = connectParsed ? connectParsed.address : '';
    }
    gatewayImprintConfig.connected = Boolean(imprintParsed);
    if (imprintParsed) {
        gatewayImprintConfig.userDisconnected = false;
    } else if (opts && opts.userDisconnected) {
        gatewayImprintConfig.userDisconnected = true;
    }
    if (!imprintParsed || imprintParsed.address !== prevImprint) {
        gatewayImprintConfig.imprintDirectAddr = '';
        gatewayImprintConfig.imprintFpgaAckTs = null;
        gatewayImprintConfig.stage4Autonomous = false;
    }
    if (imprintParsed) {
        REMOTE_FPGA_IP = imprintParsed.host;
        REMOTE_FPGA_PORT = imprintParsed.port;
    } else {
        REMOTE_FPGA_IP = '';
    }
    return { imprintParsed, connectParsed };
}

function getTopologySnapshot() {
    const gateways = IS_LIGHTHOUSE ? Array.from(lighthouseTopology.values()) : [];
    const servantFpgas = [];

    if (IS_LIGHTHOUSE) {
        for (const [addr, f] of onlineFpgas.entries()) {
            const st = servantFpgaStatus.get(addr) || {};
            servantFpgas.push({
                fpgaAddr: f.fpgaAddr,
                numericAddr: f.numericAddr || f.fpgaAddr,
                source: f.source || 'STAGE1_HELLO',
                role: f.role || st.role || 'RING_NODE',
                assignedGateway: f.assignedGateway || st.assignedGateway || '',
                peerFpga: f.ringPeer || st.peerFpga || '',
                ringPrev: f.ringPrev || '',
                ringIndex: f.ringIndex !== undefined ? f.ringIndex : null,
                ringSize: f.ringSize || 0,
                lastStage1Ts: f.lastSeen || null,
                lastCommandTs: f.stage2SentTs || st.lastCommandTs || null,
                lastReplyTs: f.lastReplyTs || st.lastReplyTs || null,
                lastReplyFrom: f.lastReplyFrom || st.lastReplyFrom || ''
            });
        }

        for (const entry of lighthouseConfig.servantFpgaList) {
            if (servantFpgas.some(f => f.fpgaAddr === entry.address)) continue;
            const st = servantFpgaStatus.get(entry.address) || {};
            servantFpgas.push({
                fpgaAddr: entry.address,
                numericAddr: entry.address,
                source: 'MASTER_LIST',
                role: st.role || 'CONFIGURED',
                assignedGateway: st.assignedGateway || '',
                peerFpga: st.peerFpga || '',
                ringPrev: '',
                ringIndex: null,
                ringSize: 0,
                lastStage1Ts: null,
                lastCommandTs: st.lastCommandTs || null,
                lastReplyTs: st.lastReplyTs || null,
                lastReplyFrom: st.lastReplyFrom || ''
            });
        }

        for (const [addr, st] of servantFpgaStatus.entries()) {
            if (!servantFpgas.some(f => f.fpgaAddr === addr || f.numericAddr === addr)) {
                servantFpgas.push({
                    fpgaAddr: addr,
                    numericAddr: addr,
                    source: 'STATUS',
                    role: st.role || 'ACTIVE',
                    assignedGateway: st.assignedGateway || '',
                    peerFpga: st.peerFpga || '',
                    ringPrev: '',
                    ringIndex: null,
                    ringSize: 0,
                    lastStage1Ts: null,
                    lastCommandTs: st.lastCommandTs || null,
                    lastReplyTs: st.lastReplyTs || null,
                    lastReplyFrom: st.lastReplyFrom || ''
                });
            }
        }
    }

    const ringLinks = [];
    if (IS_SERVICE_PORT && gatewayImprintConfig.connected && gatewayImprintConfig.imprintFpga) {
        ringLinks.push({
            gateway: getEffectiveGatewayEndpoint(),
            imprintFpga: gatewayImprintConfig.imprintFpga,
            connectFpga: gatewayImprintConfig.assignedRingPeer || gatewayImprintConfig.connectFpga || gatewayImprintConfig.imprintFpga,
            status: gatewayImprintConfig.stage4Autonomous
                ? 'STAGE4_AUTONOMOUS (LIGHTHOUSE NOT NEEDED)'
                : (gatewayImprintConfig.imprintFpgaAckTs ? 'STAGE3_VERIFIED' : 'STAGE3_PENDING')
        });
    }
    if (IS_LIGHTHOUSE) {
        for (const f of onlineFpgas.values()) {
            if (f.ringPeer) {
                ringLinks.push({
                    gateway: f.assignedGateway || '(unassigned)',
                    imprintFpga: f.numericAddr || f.fpgaAddr,
                    connectFpga: f.ringPeer,
                    status: f.ringSize === 1 ? 'RING_1NODE_SELF' : `RING_${f.ringSize || 0}NODE`
                });
            }
        }
    }

    const localIps = getLocalPrimaryIps();
    return {
        ts: Date.now(),
        version: APP_VERSION,
        releaseDate: APP_RELEASE_DATE,
        role: AA_ROLE,
        gateway: {
            host: HAS_EXPLICIT_PUBLIC_HOST ? GATEWAY_PUBLIC_HOST : (externalPublicIp || stunPublicIp || localIps[0] || ''),
            displayEndpoint: getEffectiveGatewayEndpoint(),
            httpPort: HTTP_PORT,
            udpPort: UDP_PORT,
            stunPublicIp: stunPublicIp || null,
            stunPublicPort: stunPublicPort || null,
            fpgaListenPort: fpgaRelayUdpBound ? FPGA_LISTEN_PORT : null,
            localIps,
            externalIp: externalPublicIp || stunPublicIp || null,
            observedPublicAddr: gatewayImprintConfig.observedPublicAddr || (stunPublicIp && stunPublicPort ? `${stunPublicIp}:${stunPublicPort}` : ''),
            natMode: activeNatMethod,
            connected: gatewayImprintConfig.connected,
            userDisconnected: Boolean(gatewayImprintConfig.userDisconnected),
            stage4Autonomous: Boolean(gatewayImprintConfig.stage4Autonomous),
            imprintFpga: gatewayImprintConfig.imprintFpga,
            recommendedFpga: gatewayImprintConfig.recommendedFpga || '',
            connectFpga: gatewayImprintConfig.assignedRingPeer || gatewayImprintConfig.connectFpga || gatewayImprintConfig.imprintFpga,
            assignedRingPeer: gatewayImprintConfig.assignedRingPeer || '',
            upstreamFpga: gatewayImprintConfig.upstreamFpga || '',
            upstreamFpgaAckTs: gatewayImprintConfig.upstreamFpgaAckTs || null,
            availableFpgas: gatewayImprintConfig.availableFpgas || [],
            lighthouseTarget: gatewayImprintConfig.lighthouseAddr || `${LIGHTHOUSE_HOST}:${LIGHTHOUSE_PORT}`,
            lastLighthouseAddr: gatewayImprintConfig.lastLighthouseAddr,
            lastStage1Ts: gatewayImprintConfig.lastStage1Ts,
            lastStage2Ts: gatewayImprintConfig.lastStage2Ts,
            lastStage3Ts: gatewayImprintConfig.lastStage3Ts,
            imprintFpgaAckTs: gatewayImprintConfig.imprintFpgaAckTs,
            peerFpgaAckTs: gatewayImprintConfig.peerFpgaAckTs,
            peerFpgaRxTs: gatewayImprintConfig.peerFpgaRxTs,
            allowedDirectory: allowedDirectoryPath,
            ringRttEwmaMs,
            fpgaTxPaceMs: getEffectiveTxPaceMs(),
            fpgaSlowdownCount
        },
        lighthouse: IS_LIGHTHOUSE
            ? {
                aaPortsList: lighthouseConfig.aaPortsList.map(x => x.address),
                servantFpgaList: lighthouseConfig.servantFpgaList.map(x => x.address),
                onlineFpgas: Array.from(onlineFpgas.values()),
                intervalSec: lighthouseConfig.intervalSec,
                scheduledTime: lighthouseConfig.scheduledTime,
                autoStopOnStage4: Boolean(lighthouseConfig.autoStopOnStage4),
                stage4AllReady: Boolean(lighthouseConfig.stage4AllReady),
                active: lighthouseConfig.active,
                nextPunchAt: lighthouseConfig.nextPunchAt,
                lastStage1Ts: lighthouseConfig.lastStage1Ts,
                lastStage2Ts: lighthouseConfig.lastStage2Ts,
                lastStage3Ts: lighthouseConfig.lastStage3Ts,
                cycleCount: lighthouseConfig.cycleCount
            }
            : null,
        gateways,
        servantFpgas,
        ringLinks,
        nodes: Array.from(nodeRegistry.values())
    };
}

function broadcastTopology() {
    const payload = JSON.stringify({
        type: 'gatewayTopology',
        ...getTopologySnapshot()
    });
    wsClients.forEach(ws => {
        try {
            if (ws.readyState === 1) {
                ws.send(payload);
            }
        } catch (e) {}
    });
}

function sendControlUdp(socketToUse, payloadObj, targetHost, targetPort, sourceTag, callback) {
    const sock = socketToUse || udp;
    const payload = Buffer.from(JSON.stringify(payloadObj), 'utf8');
    const hostStr = (targetHost || '').trim();
    const portNum = Number(targetPort);

    if (!hostStr || !portNum) {
        if (callback) callback(new Error('Missing control UDP target host or port'));
        return;
    }

    const hostLower = hostStr.toLowerCase();
    if (isLocalhostHost(hostLower)) {
        const err = new Error(`Blocked localhost UDP TX to ${hostStr}:${portNum} (Internet-only policy)`);
        console.warn(`[${sourceTag}] ${err.message}`);
        pushLog(sourceTag, 0, 'Blocked', err.message);
        if (callback) callback(err);
        return;
    }
    if (isPrivateIpv4(hostStr) && !ALLOW_LOCAL_FPGA_LAN) {
        const err = new Error(`Blocked private LAN UDP TX to ${hostStr}:${portNum} (Internet-only policy)`);
        console.warn(`[${sourceTag}] ${err.message}`);
        pushLog(sourceTag, 0, 'Blocked', err.message);
        if (callback) callback(err);
        return;
    }

    const sendDirect = (destIp) => {
        if (isLocalhostHost(destIp) || (isPrivateIpv4(destIp) && !ALLOW_LOCAL_FPGA_LAN)) {
            const err = new Error(`Blocked non-public resolved UDP TX to ${hostStr} (${destIp}:${portNum})`);
            console.warn(`[${sourceTag}] ${err.message}`);
            pushLog(sourceTag, 0, 'Blocked', err.message);
            if (callback) callback(err);
            return;
        }
        lastUdpTxTime = Date.now();
        sock.send(payload, portNum, destIp, (err) => {
            if (err) {
                console.error(`[${sourceTag}] UDP TX error -> ${destIp}:${portNum}:`, err.message);
                pushLog(sourceTag, payload.length, 'Error', `-> ${destIp}:${portNum} (${err.message})`);
            } else {
                console.log(`[${sourceTag}] UDP TX (${payload.length}B) -> ${destIp}:${portNum}`);
            }
            if (callback) callback(err || null, { effectiveIp: destIp, port: portNum });
        });
    };

    if (isIpv4Literal(hostStr)) {
        sendDirect(hostStr);
        return;
    }

    dns.lookup(hostStr, { family: 4 }, (err, resolvedIp) => {
        if (err || !resolvedIp) {
            const dnsErr = new Error(`DNS lookup failed for ${hostStr}: ${err ? err.message : 'no IPv4 record'}`);
            console.error(`[${sourceTag}] ${dnsErr.message}`);
            pushLog(sourceTag, 0, 'Error', dnsErr.message);
            if (callback) callback(dnsErr);
            return;
        }
        sendDirect(resolvedIp);
    });
}

function resolveEntryToNumeric(entry) {
    return new Promise((resolve) => {
        if (!entry || !entry.host) return resolve(null);
        if (isIpv4Literal(entry.host)) {
            resolve({
                host: entry.host,
                port: entry.port,
                numericIp: entry.host,
                numericAddr: `${entry.host}:${entry.port}`,
                originalAddr: entry.address
            });
            return;
        }
        dns.lookup(entry.host, { family: 4 }, (err, ip) => {
            const resolvedIp = (!err && ip) ? ip : entry.host;
            resolve({
                host: entry.host,
                port: entry.port,
                numericIp: resolvedIp,
                numericAddr: `${resolvedIp}:${entry.port}`,
                originalAddr: entry.address
            });
        });
    });
}

function isSameEndpoint(addrA, addrB) {
    const a = parseAddressEntry(addrA, 5000);
    const b = parseAddressEntry(addrB, 5000);
    if (!a || !b) return false;
    if (a.port !== b.port) return false;
    if (a.host.toLowerCase() === b.host.toLowerCase()) return true;
    const localSet = getLocalIpSet();
    return localSet.has(a.host.toLowerCase()) && localSet.has(b.host.toLowerCase());
}

function resetServantOriginTimer() {
    if (servantState.originTimer) {
        clearTimeout(servantState.originTimer);
        servantState.originTimer = null;
    }
    if (servantState.originPendingCnt > 0) {
        servantState.originTimer = setTimeout(() => {
            servantState.originPendingCnt = 0;
            servantState.originTimer = null;
        }, 2000);
    }
}

function bridgeThroughLocalHardwareFpga(payloadBuf, callback) {
    if (!hasLocalFpgaInterface()) {
        callback(payloadBuf, false);
        return;
    }
    if (!hwBridgeUdp) {
        hwBridgeUdp = dgram.createSocket('udp4');
        hwBridgeUdp.on('error', (err) => {
            console.warn('[HW-BRIDGE] Socket error:', err.message);
        });
        hwBridgeUdp.on('message', (msg) => {
            const pending = servantState.hwBridgePending;
            if (pending) {
                servantState.hwBridgePending = null;
                clearTimeout(pending.timer);
                pending.callback(msg, true);
            }
        });
    }

    if (servantState.hwBridgePending) {
        callback(payloadBuf, false);
        return;
    }

    const timer = setTimeout(() => {
        if (servantState.hwBridgePending && servantState.hwBridgePending.timer === timer) {
            const cb = servantState.hwBridgePending.callback;
            servantState.hwBridgePending = null;
            console.warn('[HW-BRIDGE] Hardware FPGA did not respond within 150ms; relaying payload directly.');
            cb(payloadBuf, false);
        }
    }, 150);

    servantState.hwBridgePending = { timer, callback };
    hwBridgeUdp.send(payloadBuf, FPGA_PORT, FPGA_HW_IP, (err) => {
        if (err && servantState.hwBridgePending && servantState.hwBridgePending.timer === timer) {
            clearTimeout(timer);
            const cb = servantState.hwBridgePending.callback;
            servantState.hwBridgePending = null;
            cb(payloadBuf, false);
        }
    });
}

const STUN_SERVERS = [
    { host: 'stun.l.google.com', port: 19302, label: 'stun.l.google.com' },
    { host: 'stun.cloudflare.com', port: 3478, label: 'stun.cloudflare.com' }
];

function probeStunPublicEndpoint() {
    if (!udp) return;
    const req = Buffer.alloc(20);
    req.writeUInt16BE(0x0001, 0); // Binding Request
    req.writeUInt16BE(0x0000, 2); // Message Length = 0
    req.writeUInt32BE(0x2112A442, 4); // Magic Cookie
    crypto.randomBytes(12).copy(req, 8); // 96-bit Transaction ID

    STUN_SERVERS.forEach(srv => {
        dns.lookup(srv.host, { family: 4 }, (err, ip) => {
            if (err || !ip || isPrivateIpv4(ip)) return;
            try {
                udp.send(req, srv.port, ip, () => {});
            } catch (e) {}
        });
    });
}

function handleStunResponse(msg) {
    if (!Buffer.isBuffer(msg) || msg.length < 20) return false;
    const msgType = msg.readUInt16BE(0);
    const msgLen = msg.readUInt16BE(2);
    const cookie = msg.readUInt32BE(4);
    if (cookie !== 0x2112A442 || msgType !== 0x0101) return false;

    let offset = 20;
    const end = Math.min(msg.length, 20 + msgLen);
    let mappedIp = '';
    let mappedPort = 0;

    while (offset + 4 <= end) {
        const attrType = msg.readUInt16BE(offset);
        const attrLen = msg.readUInt16BE(offset + 2);
        const valOffset = offset + 4;
        if (valOffset + attrLen > msg.length) break;

        if (attrType === 0x0020 && attrLen >= 8 && msg[valOffset + 1] === 0x01) {
            // XOR-MAPPED-ADDRESS (IPv4)
            mappedPort = msg.readUInt16BE(valOffset + 2) ^ 0x2112;
            const ipInt = (msg.readUInt32BE(valOffset + 4) ^ 0x2112A442) >>> 0;
            mappedIp = [
                (ipInt >>> 24) & 0xFF,
                (ipInt >>> 16) & 0xFF,
                (ipInt >>> 8) & 0xFF,
                ipInt & 0xFF
            ].join('.');
            break;
        } else if (attrType === 0x0001 && attrLen >= 8 && msg[valOffset + 1] === 0x01 && !mappedIp) {
            // MAPPED-ADDRESS (IPv4)
            mappedPort = msg.readUInt16BE(valOffset + 2);
            mappedIp = [
                msg[valOffset + 4],
                msg[valOffset + 5],
                msg[valOffset + 6],
                msg[valOffset + 7]
            ].join('.');
        }
        offset += 4 + Math.ceil(attrLen / 4) * 4;
    }

    if (mappedIp && mappedPort) {
        const prevAddr = `${stunPublicIp}:${stunPublicPort}`;
        const newAddr = `${mappedIp}:${mappedPort}`;
        stunPublicIp = mappedIp;
        stunPublicPort = mappedPort;
        externalPublicIp = mappedIp;
        if (IS_SERVICE_PORT) {
            gatewayImprintConfig.observedPublicAddr = newAddr;
        }
        if (prevAddr !== newAddr) {
            console.log(`[STUN] Discovered Public UDP Endpoint: ${newAddr}`);
            pushLog('STUN', msg.length, 'Discovered', `Public UDP Endpoint: ${newAddr}`);
            broadcastTopology();
        }
        return true;
    }
    return true;
}

function probeHttpsPublicIp() {
    const req = https.get('https://api.ipify.org?format=json', { timeout: 4000 }, (res) => {
        let raw = '';
        res.on('data', chunk => { raw += chunk; });
        res.on('end', () => {
            try {
                const parsed = JSON.parse(raw);
                if (parsed && isIpv4Literal(parsed.ip)) {
                    const ip = parsed.ip.trim();
                    if (!externalPublicIp) {
                        externalPublicIp = ip;
                        if (IS_SERVICE_PORT && !gatewayImprintConfig.observedPublicAddr) {
                            gatewayImprintConfig.observedPublicAddr = `${ip}:${stunPublicPort || UDP_PORT}`;
                        }
                        console.log('[HTTPS-IP] Discovered External Public IP:', ip);
                        pushLog('PublicIP', 0, 'Discovered', `External IP: ${ip}`);
                        broadcastTopology();
                    }
                }
            } catch (e) {}
        });
    });
    req.on('error', () => {});
    req.on('timeout', () => { try { req.destroy(); } catch (e) {} });
}

function getActiveLighthouseTarget() {
    const lhRaw = gatewayImprintConfig.lighthouseAddr || gatewayImprintConfig.lastLighthouseAddr || `${LIGHTHOUSE_HOST}:${LIGHTHOUSE_PORT}`;
    return parseAddressEntry(lhRaw, LIGHTHOUSE_PORT);
}

function applyLighthouseStage1AckPayload(parsed, senderAddr) {
    if (!IS_SERVICE_PORT || !parsed) return;
    if (senderAddr) {
        const sParsed = parseAddressEntry(senderAddr, LIGHTHOUSE_PORT);
        if (sParsed && !isLocalhostHost(sParsed.host) && (!isPrivateIpv4(sParsed.host) || ALLOW_LOCAL_FPGA_LAN)) {
            gatewayImprintConfig.lastLighthouseAddr = sParsed.address;
        }
    }
    gatewayImprintConfig.lastStage1Ts = Date.now();
    if (parsed.observedAddr) {
        const obsHost = parseAddressEntry(parsed.observedAddr, UDP_PORT);
        if (obsHost && isIpv4Literal(obsHost.host) && !isLocalhostHost(obsHost.host) && (!isPrivateIpv4(obsHost.host) || ALLOW_LOCAL_FPGA_LAN)) {
            gatewayImprintConfig.observedPublicAddr = obsHost.address;
            if (!externalPublicIp) externalPublicIp = obsHost.host;
            if (!stunPublicIp) stunPublicIp = obsHost.host;
            if (!stunPublicPort && obsHost.port) stunPublicPort = obsHost.port;
        }
    }
    if (Array.isArray(parsed.onlineFpgas)) {
        gatewayImprintConfig.availableFpgas = parsed.onlineFpgas.filter(f => {
            const p = parseAddressEntry(f && (f.numericAddr || f.fpgaAddr), 5000);
            return p && !isLocalhostHost(p.host) && (!isPrivateIpv4(p.host) || ALLOW_LOCAL_FPGA_LAN);
        });
        const selfAddr = getEffectiveGatewayEndpoint();
        const available = gatewayImprintConfig.availableFpgas;
        const preferred =
            available.find(f => f.online !== false && (!f.assignedGateway || f.assignedGateway === selfAddr)) ||
            available.find(f => f.online !== false) ||
            available.find(f => !f.assignedGateway || f.assignedGateway === selfAddr) ||
            available[0] ||
            null;
        gatewayImprintConfig.recommendedFpga = preferred ? (preferred.numericAddr || preferred.fpgaAddr || '') : '';
        if (!gatewayImprintConfig.assignedRingPeer && preferred && preferred.ringPeer) {
            gatewayImprintConfig.assignedRingPeer = preferred.ringPeer;
            if (!gatewayImprintConfig.connectFpga) {
                gatewayImprintConfig.connectFpga = preferred.ringPeer;
            }
        }
    }
    if (typeof parsed.assignedRingPeer === 'string') {
        gatewayImprintConfig.assignedRingPeer = parsed.assignedRingPeer;
        if (parsed.assignedRingPeer) {
            gatewayImprintConfig.connectFpga = parsed.assignedRingPeer;
        } else if (!gatewayImprintConfig.connected) {
            gatewayImprintConfig.connectFpga = '';
        }
    }
    if (typeof parsed.upstreamFpga === 'string') {
        const prevUpstream = gatewayImprintConfig.upstreamFpga || '';
        const upParsed = parseAddressEntry(parsed.upstreamFpga, 5000);
        if (upParsed && !isLocalhostHost(upParsed.host) && (!isPrivateIpv4(upParsed.host) || ALLOW_LOCAL_FPGA_LAN)) {
            const prevParsed = parseAddressEntry(prevUpstream, 5000);
            const recentlyConfirmedSameHost = prevParsed
                && prevParsed.host === upParsed.host
                && gatewayImprintConfig.upstreamFpgaAckTs
                && (Date.now() - gatewayImprintConfig.upstreamFpgaAckTs < 30000);
            if (!recentlyConfirmedSameHost) {
                gatewayImprintConfig.upstreamFpga = upParsed.address;
                if (upParsed.address !== prevUpstream) {
                    sendUpstreamFpgaPunch('STAGE1_ACK');
                }
            }
        } else if (!parsed.upstreamFpga) {
            gatewayImprintConfig.upstreamFpga = '';
        }
    }
    broadcastTopology();
}

function isLighthouseNoLongerNeeded() {
    if (!gatewayImprintConfig.stage4Autonomous) return false;
    // Do NOT silence Lighthouse keepalives until Lighthouse has actually responded at least once (lastStage1Ts)
    // AND, in a 2+ FPGA ring, until our upstream FPGA Stage 2 link (F_{k-1} -> G_k) has also been confirmed!
    if (!gatewayImprintConfig.lastStage1Ts) return false;
    const isMultiFpga = (gatewayImprintConfig.availableFpgas || []).length >= 2 || Boolean(gatewayImprintConfig.upstreamFpga);
    if (isMultiFpga && !gatewayImprintConfig.upstreamFpgaAckTs) return false;
    return true;
}

// C2: Automatically inform Lighthouse via HTTPS Caddy (:9000) & HTTP (:3000) of our STUN-discovered Public IP & UDP Port
function registerGatewayViaHttpCaddy(reason = 'AUTO') {
    if (!IS_SERVICE_PORT) return;
    if (isLighthouseNoLongerNeeded() && reason === 'KEEPALIVE') return;

    const lhTarget = getActiveLighthouseTarget();
    if (!lhTarget || isLocalhostHost(lhTarget.host) || (isPrivateIpv4(lhTarget.host) && !ALLOW_LOCAL_FPGA_LAN)) return;

    const imprintParsed = parseAddressEntry(gatewayImprintConfig.imprintFpga, 5000);
    const connectParsed = parseAddressEntry(gatewayImprintConfig.assignedRingPeer || gatewayImprintConfig.connectFpga, 5000);
    const publicIpOut = (stunPublicIp && !isPrivateIpv4(stunPublicIp))
        ? stunPublicIp
        : ((externalPublicIp && !isPrivateIpv4(externalPublicIp)) ? externalPublicIp : '');
    const bodyStr = JSON.stringify({
        type: 'AA_GATEWAY_CADDY_REGISTER',
        reason,
        publicIp: publicIpOut,
        publicUdpPort: stunPublicPort || UDP_PORT,
        observedPublicAddr: gatewayImprintConfig.observedPublicAddr || (publicIpOut ? `${publicIpOut}:${stunPublicPort || UDP_PORT}` : ''),
        gatewayHost: publicIpOut,
        gatewayHttpPort: HTTP_PORT,
        gatewayUdpPort: stunPublicPort || UDP_PORT,
        localIps: getLocalPrimaryIps(),
        action: imprintParsed ? 'CONNECT' : 'DISCONNECT',
        imprintFpga: imprintParsed ? imprintParsed.address : '',
        connectFpga: connectParsed ? connectParsed.address : '',
        stage4Autonomous: Boolean(gatewayImprintConfig.stage4Autonomous),
        ts: Date.now()
    });

    const tryPost = (proto, port, onFail) => {
        const mod = proto === 'https' ? https : http;
        const req = mod.request({
            hostname: lhTarget.host,
            port,
            path: '/lighthouse-register-gateway',
            method: 'POST',
            rejectUnauthorized: false,
            timeout: 3500,
            headers: {
                'Content-Type': 'application/json',
                'Content-Length': Buffer.byteLength(bodyStr)
            }
        }, (res) => {
            let respBody = '';
            res.on('data', chunk => { respBody += chunk; });
            res.on('end', () => {
                if (res.statusCode >= 200 && res.statusCode < 300) {
                    try {
                        const ack = JSON.parse(respBody);
                        applyLighthouseStage1AckPayload(ack, `${lhTarget.host}:${port}`);
                        if (reason !== 'KEEPALIVE') {
                            pushLog(
                                'Caddy-HTTPS',
                                Buffer.byteLength(bodyStr),
                                'Registered',
                                `Informed Lighthouse ${ proto }://${lhTarget.host}:${port} of ${ack.observedAddr || getEffectiveGatewayEndpoint()}`
                            );
                        }
                    } catch (e) {}
                } else if (onFail) {
                    onFail();
                }
            });
        });
        req.on('error', () => { if (onFail) onFail(); });
        req.on('timeout', () => {
            try { req.destroy(); } catch (e) {}
            if (onFail) onFail();
        });
        req.write(bodyStr);
        req.end();
    };

    // Try HTTPS Caddy (port 9000 or custom port) first, then fallback to HTTP Lighthouse port (3000)
    tryPost('https', LIGHTHOUSE_CADDY_PORT, () => {
        tryPost('http', lhTarget.port);
    });
}

function markGatewayStage4Autonomous(sourceTag, fpgaAddr) {
    if (!IS_SERVICE_PORT) return;
    const now = Date.now();
    const wasAutonomous = Boolean(gatewayImprintConfig.stage4Autonomous);
    gatewayImprintConfig.lastStage3Ts = now;
    gatewayImprintConfig.imprintFpgaAckTs = now;
    if (!gatewayImprintConfig.assignedRingPeer && gatewayImprintConfig.imprintFpga) {
        gatewayImprintConfig.assignedRingPeer = gatewayImprintConfig.imprintFpga;
        gatewayImprintConfig.connectFpga = gatewayImprintConfig.imprintFpga;
    }
    gatewayImprintConfig.stage4Autonomous = true;

    if (!wasAutonomous) {
        pushLog(
            'Stage4-Ready',
            0,
            'Safe in Port',
            `Imprinted FPGA ${fpgaAddr || gatewayImprintConfig.imprintFpga} locked (${sourceTag}) — Lighthouse can now be disconnected or switched off!`
        );
        // Send one final notification to Lighthouse so it knows this ship is safely in port
        const lhTarget = getActiveLighthouseTarget();
        if (lhTarget) {
            const donePkt = {
                type: 'AA_GATEWAY_STAGE4_READY',
                stage: 4,
                gatewayAddr: getEffectiveGatewayEndpoint(),
                imprintFpga: gatewayImprintConfig.imprintFpga,
                connectFpga: gatewayImprintConfig.assignedRingPeer || gatewayImprintConfig.connectFpga || gatewayImprintConfig.imprintFpga,
                ts: now
            };
            sendControlUdp(udp, donePkt, lhTarget.host, lhTarget.port, 'Stage4-Notify');
            registerGatewayViaHttpCaddy('STAGE4_READY');
        }
    }
    broadcastTopology();
}

function checkLighthouseStage4AutoStop() {
    if (!IS_LIGHTHOUSE) return;
    const activeConnectGws = Array.from(lighthouseTopology.values()).filter(g => g.action === 'CONNECT' && g.imprintFpga);
    if (activeConnectGws.length === 0) {
        lighthouseConfig.stage4AllReady = false;
        return;
    }
    // Require every configured/online FPGA in the ring to have a Stage-4-confirmed Gateway before auto-stopping
    const expectedFpgas = new Set();
    for (const entry of lighthouseConfig.servantFpgaList) {
        if (entry && entry.address) expectedFpgas.add(entry.address);
    }
    for (const [k, f] of onlineFpgas.entries()) {
        expectedFpgas.add((f && f.numericAddr) || k);
    }
    const confirmedFpgas = new Set(
        activeConnectGws
            .filter(g => g.status === 'STAGE4_AUTONOMOUS' || g.status === 'RING_CONFIRMED')
            .map(g => g.imprintFpga)
    );
    const allGwsConfirmed = activeConnectGws.every(g => g.status === 'STAGE4_AUTONOMOUS' || g.status === 'RING_CONFIRMED');
    const allFpgasCovered = expectedFpgas.size === 0 || Array.from(expectedFpgas).every(addr => confirmedFpgas.has(addr));
    const allConfirmed = allGwsConfirmed && allFpgasCovered;
    lighthouseConfig.stage4AllReady = allConfirmed;
    if (allConfirmed && lighthouseConfig.autoStopOnStage4 && lighthouseConfig.active) {
        stopLighthouseSchedule();
        pushLog(
            'Stage4-Complete',
            0,
            'Safe in Port',
            `All ${confirmedFpgas.size}/${Math.max(1, expectedFpgas.size)} FPGAs & Service Ports locked Stage 4 routes. Lighthouse schedule auto-stopped — Lighthouse can now be switched off.`
        );
    }
}

function sendDirectFpgaStage3Punch(reason = 'PUNCH') {
    if (!IS_SERVICE_PORT) return;
    const imprintParsed = getImprintFpgaEntry();
    if (!imprintParsed) return;
    const canonicalImprint = gatewayImprintConfig.imprintFpga || imprintParsed.address;
    const punchPkt = {
        type: 'AA_STAGE3_GW_PUNCH',
        stage: gatewayImprintConfig.stage4Autonomous ? 4 : 3,
        aaGateway: getEffectiveGatewayEndpoint(),
        imprintFpga: canonicalImprint,
        ts: Date.now()
    };
    sendControlUdp(udp, punchPkt, imprintParsed.host, imprintParsed.port, 'Stage3-Punch', (err) => {
        if (!err && reason !== 'STAGE4_KEEPALIVE' && reason !== 'STAGE3_RETRY') {
            pushLog('Stage3-Punch', JSON.stringify(punchPkt).length, 'Sent', `NAT Punch GW -> ${imprintParsed.address}`);
        }
    });
}

// Alternating FPGA-Gateway Ring (for unmodified AA_wrapper_stableAA_E.bit):
// Punch upstream FPGA with AA_STAGE2_FPGA_HELLO (silently absorbed by FPGA TX_5Gates.v:1387 while opening our NAT pinhole!)
function sendUpstreamFpgaPunch(reason = 'PUNCH') {
    if (!IS_SERVICE_PORT) return;
    const upParsed = parseAddressEntry(gatewayImprintConfig.upstreamFpga, 5000);
    if (!upParsed) return;
    if (isLocalhostHost(upParsed.host) || (isPrivateIpv4(upParsed.host) && !ALLOW_LOCAL_FPGA_LAN)) return;
    const imprintParsed = parseAddressEntry(gatewayImprintConfig.imprintFpga, 5000);
    if (imprintParsed && upParsed.address === imprintParsed.address) return;
    const punchPkt = {
        type: 'AA_STAGE2_FPGA_HELLO',
        stage: 2,
        fromGateway: getEffectiveGatewayEndpoint(),
        upstreamFpga: upParsed.address,
        port: UDP_PORT,
        ts: Date.now()
    };
    sendControlUdp(udp, punchPkt, upParsed.host, upParsed.port, 'Stage2-UpstreamPunch', (err) => {
        if (!err && reason !== 'STAGE4_KEEPALIVE' && reason !== 'KEEPALIVE') {
            pushLog('Stage2-Punch', JSON.stringify(punchPkt).length, 'Sent', `NAT Punch GW -> Upstream FPGA ${upParsed.address}`);
        }
    });
}

function hashPayloadHex(buf) {
    return crypto.createHash('sha256').update(buf).digest('hex').slice(0, 20);
}

function trackOutgoingPlainLoopback(buf) {
    if (!IS_SERVICE_PORT || !Buffer.isBuffer(buf) || buf.length === 0) return;
    if (buf[0] === 0x3F) return; // Never track '?' BRAM trigger as a relayed loopback
    const key = hashPayloadHex(buf);
    const now = Date.now();
    const cur = pendingPlainLoopbacks.get(key);
    pendingPlainLoopbacks.set(key, {
        count: ((cur && cur.expiresAt > now) ? cur.count : 0) + 1,
        expiresAt: now + 15000
    });
    if (pendingPlainLoopbacks.size > 256) {
        for (const [k, v] of pendingPlainLoopbacks.entries()) {
            if (v.expiresAt <= now) pendingPlainLoopbacks.delete(k);
        }
    }
}

function consumeOwnPlainLoopback(buf) {
    const key = hashPayloadHex(buf);
    const now = Date.now();
    const cur = pendingPlainLoopbacks.get(key);
    if (!cur || cur.expiresAt <= now || cur.count <= 0) {
        if (cur) pendingPlainLoopbacks.delete(key);
        return false;
    }
    if (cur.count <= 1) pendingPlainLoopbacks.delete(key);
    else cur.count--;
    return true;
}

function isFromImprintFpga(rinfo) {
    if (!IS_SERVICE_PORT || !rinfo) return false;
    const senderAddr = `${rinfo.address}:${rinfo.port}`;
    if (gatewayImprintConfig.imprintFpga && senderAddr === gatewayImprintConfig.imprintFpga) return true;
    if (gatewayImprintConfig.imprintDirectAddr && senderAddr === gatewayImprintConfig.imprintDirectAddr) return true;
    return false;
}

function latchImprintFpgaLivePort(rinfo, sourceTag) {
    if (!IS_SERVICE_PORT || !gatewayImprintConfig.connected || !rinfo || !rinfo.port || rinfo.port === UDP_PORT) return;
    const imp = parseAddressEntry(gatewayImprintConfig.imprintFpga, 5000);
    if (!imp || rinfo.address !== imp.host) return;
    if (rinfo.port !== imp.port) {
        const liveAddr = `${rinfo.address}:${rinfo.port}`;
        if (gatewayImprintConfig.imprintDirectAddr !== liveAddr) {
            gatewayImprintConfig.imprintDirectAddr = liveAddr;
            REMOTE_FPGA_IP = rinfo.address;
            REMOTE_FPGA_PORT = rinfo.port;
            pushLog('CGNAT-Port', 0, 'Latched', `Direct FPGA port ${imp.address} -> ${liveAddr} (${sourceTag})`);
        }
    } else if (gatewayImprintConfig.imprintDirectAddr) {
        gatewayImprintConfig.imprintDirectAddr = '';
        REMOTE_FPGA_IP = imp.host;
        REMOTE_FPGA_PORT = imp.port;
    }
}

function isFromUpstreamRingFpga(rinfo) {
    if (!IS_SERVICE_PORT || !rinfo) return false;
    const fpga = getImprintFpgaEntry();
    if (!fpga) return false;
    if (isFromImprintFpga(rinfo)) return false;
    const senderAddr = `${rinfo.address}:${rinfo.port}`;
    // Match 1: exact upstream FPGA IP:Port assigned by Lighthouse (supports CGNAT ports like :17550)
    const up = parseAddressEntry(gatewayImprintConfig.upstreamFpga, 5000);
    if (up) {
        if (senderAddr === up.address) return true;
        // Match 2: same host IP as upstream FPGA on a Symmetric-CGNAT shifted port (distinct from imprinted FPGA IP)
        if (rinfo.address === up.host && rinfo.address !== fpga.host && rinfo.port !== UDP_PORT) return true;
    }
    // Match 3: standard port 5000 from any other ring FPGA
    return rinfo.port === 5000;
}

function relayRawBufferToImprintFpga(buf, sourceTag, dedupKey, dedupTtlMs = 2000) {
    if (!IS_SERVICE_PORT || !Buffer.isBuffer(buf) || buf.length === 0) return false;
    const fpga = getImprintFpgaEntry();
    if (!fpga) return false;
    if (dedupKey && !rememberControlKey(dedupKey, dedupTtlMs)) return false;
    const sendNow = () => {
        if (isLocalhostHost(fpga.host) || (isPrivateIpv4(fpga.host) && !ALLOW_LOCAL_FPGA_LAN)) return;
        lastUdpTxTime = Date.now();
        udp.send(buf, fpga.port, fpga.host, (err) => {
            if (err) {
                pushLog(sourceTag, buf.length, 'Relay Error', `-> FPGA ${fpga.address} (${err.message})`);
            }
        });
    };
    if (isIpv4Literal(fpga.host)) {
        sendNow();
    } else {
        dns.lookup(fpga.host, { family: 4 }, (err, resolvedIp) => {
            if (err || !resolvedIp || isLocalhostHost(resolvedIp) || (isPrivateIpv4(resolvedIp) && !ALLOW_LOCAL_FPGA_LAN)) return;
            lastUdpTxTime = Date.now();
            udp.send(buf, fpga.port, resolvedIp, () => {});
        });
    }
    return true;
}

function buildGatewayStage1HelloPacket(typeOverride = 'AA_GATEWAY_STAGE1_HELLO', isKeepalive = false) {
    const imprintParsed = parseAddressEntry(gatewayImprintConfig.imprintFpga, 5000);
    const connectParsed = parseAddressEntry(gatewayImprintConfig.assignedRingPeer || gatewayImprintConfig.connectFpga, 5000);
    const publicIpOut = (stunPublicIp && !isPrivateIpv4(stunPublicIp))
        ? stunPublicIp
        : ((externalPublicIp && !isPrivateIpv4(externalPublicIp)) ? externalPublicIp : '');
    return {
        type: typeOverride,
        stage: 1,
        publicIp: publicIpOut,
        publicUdpPort: stunPublicPort || UDP_PORT,
        gatewayHost: HAS_EXPLICIT_PUBLIC_HOST ? GATEWAY_PUBLIC_HOST : publicIpOut,
        gatewayHttpPort: HTTP_PORT,
        gatewayUdpPort: stunPublicPort || UDP_PORT,
        observedPublicAddr: gatewayImprintConfig.observedPublicAddr || (publicIpOut ? `${publicIpOut}:${stunPublicPort || UDP_PORT}` : ''),
        localIps: getLocalPrimaryIps(),
        action: imprintParsed ? 'CONNECT' : 'DISCONNECT',
        imprintFpga: imprintParsed ? imprintParsed.address : '',
        connectFpga: connectParsed ? connectParsed.address : '',
        stage4Autonomous: Boolean(gatewayImprintConfig.stage4Autonomous),
        isKeepalive: Boolean(isKeepalive),
        ts: Date.now()
    };
}

function sendGatewayStage1Beacon(reason = 'BEACON') {
    // Once full Stage 4 ring is verified with Lighthouse (including upstream FPGA in 2+ FPGA rings), stop pinging Lighthouse
    if (isLighthouseNoLongerNeeded() && reason === 'KEEPALIVE') {
        return;
    }
    // Refresh STUN endpoint so our NAT-translated port is always accurate
    probeStunPublicEndpoint();
    registerGatewayViaHttpCaddy(reason);

    const lhTarget = getActiveLighthouseTarget();
    if (!lhTarget) return;

    const isKeepalive = reason === 'KEEPALIVE';
    const pkt = buildGatewayStage1HelloPacket('AA_GATEWAY_STAGE1_HELLO', isKeepalive);
    sendControlUdp(udp, pkt, lhTarget.host, lhTarget.port, 'Stage1-Beacon', (err) => {
        if (!err && !isKeepalive) {
            pushLog(
                'Stage1-Beacon',
                JSON.stringify(pkt).length,
                pkt.action,
                `Registered with Lighthouse ${lhTarget.address} (${reason}): self=${getEffectiveGatewayEndpoint()}, imprint=${pkt.imprintFpga || '(blank)'}`
            );
        }
    });
}

function sendFpgaStage1Hello(reason = 'HELLO', overrideTarget = null) {
    if (!fpgaRelayUdpBound || !fpgaRelayUdp || IS_LIGHTHOUSE) return;
    const lhTarget = overrideTarget || parseAddressEntry(`${LIGHTHOUSE_HOST}:${LIGHTHOUSE_PORT}`, LIGHTHOUSE_PORT);
    if (!lhTarget) return;
    const pkt = {
        type: 'AA_FPGA_STAGE1_HELLO',
        stage: 1,
        port: FPGA_LISTEN_PORT,
        hasHardwareFpga: hasLocalFpgaInterface(),
        ts: Date.now()
    };
    sendControlUdp(fpgaRelayUdp, pkt, lhTarget.host, lhTarget.port, 'Stage1-FPGA', (err) => {
        if (!err && reason !== 'KEEPALIVE') {
            pushLog('Stage1-FPGA', JSON.stringify(pkt).length, 'Registered', `Servant FPGA :${FPGA_LISTEN_PORT} -> Lighthouse ${lhTarget.address}`);
        }
    });
}

function executeGatewayStage3Imprint(reason = 'MANUAL') {
    const imprintParsed = parseAddressEntry(gatewayImprintConfig.imprintFpga, 5000);
    const lhTarget = getActiveLighthouseTarget();

    if (!imprintParsed) {
        gatewayImprintConfig.connected = false;
        gatewayImprintConfig.imprintFpgaAckTs = null;
        gatewayImprintConfig.stage4Autonomous = false;
        REMOTE_FPGA_IP = '';
        console.log(`[STAGE 3] Disconnected (${reason}): Imprint FPGA left blank.`);
        pushLog('Stage3', 0, 'Disconnected', 'Imprint FPGA left blank -> disconnected from FPGA');
        if (lhTarget && reason !== 'STAGE1_POLL') {
            const publicIpOut = (stunPublicIp && !isPrivateIpv4(stunPublicIp))
                ? stunPublicIp
                : ((externalPublicIp && !isPrivateIpv4(externalPublicIp)) ? externalPublicIp : '');
            const msg = {
                type: 'AA_GATEWAY_STAGE3_IMPRINT',
                stage: 3,
                action: 'DISCONNECT',
                imprintFpga: '',
                publicIp: publicIpOut,
                publicUdpPort: stunPublicPort || UDP_PORT,
                gatewayHost: HAS_EXPLICIT_PUBLIC_HOST ? GATEWAY_PUBLIC_HOST : publicIpOut,
                gatewayUdpPort: stunPublicPort || UDP_PORT,
                observedPublicAddr: gatewayImprintConfig.observedPublicAddr || (publicIpOut ? `${publicIpOut}:${stunPublicPort || UDP_PORT}` : ''),
                ts: Date.now()
            };
            sendControlUdp(udp, msg, lhTarget.host, lhTarget.port, 'Stage3-Disconnect');
            registerGatewayViaHttpCaddy('STAGE3_DISCONNECT');
        }
        broadcastTopology();
        return;
    }

    gatewayImprintConfig.connected = true;
    gatewayImprintConfig.lastStage3Ts = Date.now();
    REMOTE_FPGA_IP = imprintParsed.host;
    REMOTE_FPGA_PORT = imprintParsed.port;

    // 1) Direct outbound UDP NAT punch to target FPGA (opens return hole on Wi-Fi NAT & teaches FPGA our translated port)
    sendDirectFpgaStage3Punch(reason);

    // 2) Inform Lighthouse via both UDP and HTTPS Caddy whenever Imprint is applied
    if (lhTarget && reason !== 'STAGE1_POLL') {
        registerGatewayViaHttpCaddy('STAGE3_IMPRINT');
        const publicIpOut = (stunPublicIp && !isPrivateIpv4(stunPublicIp))
            ? stunPublicIp
            : ((externalPublicIp && !isPrivateIpv4(externalPublicIp)) ? externalPublicIp : '');
        const imprintReq = {
            type: 'AA_GATEWAY_STAGE3_IMPRINT',
            stage: 3,
            action: 'CONNECT',
            imprintFpga: imprintParsed.address,
            publicIp: publicIpOut,
            publicUdpPort: stunPublicPort || UDP_PORT,
            gatewayHost: HAS_EXPLICIT_PUBLIC_HOST ? GATEWAY_PUBLIC_HOST : publicIpOut,
            gatewayUdpPort: stunPublicPort || UDP_PORT,
            observedPublicAddr: gatewayImprintConfig.observedPublicAddr || (publicIpOut ? `${publicIpOut}:${stunPublicPort || UDP_PORT}` : ''),
            localIps: getLocalPrimaryIps(),
            ts: Date.now()
        };
        sendControlUdp(udp, imprintReq, lhTarget.host, lhTarget.port, 'Stage3-Req', (err) => {
            if (!err) {
                pushLog('Stage3-Req', JSON.stringify(imprintReq).length, 'Requested', `Asked Lighthouse ${lhTarget.address} to imprint ${imprintParsed.address}`);
            }
            broadcastTopology();
        });
    } else {
        broadcastTopology();
    }
}

async function orchestrateLighthouseRing(reason = 'AUTO') {
    if (!IS_LIGHTHOUSE) return [];
    const candidates = [];
    const seenNumeric = new Set();

    // Priority 1: Live FPGAs registered via Stage 1 (AA_FPGA_STAGE1_HELLO) or Stage 3 imprints
    for (const f of onlineFpgas.values()) {
        const entry = parseAddressEntry(f.numericAddr || f.fpgaAddr, 5000);
        if (!entry) continue;
        const resolved = await resolveEntryToNumeric(entry);
        if (!resolved) continue;
        // A3: Lighthouse must never include localhost/private/self-3000 in the Servant FPGA ring
        if (isLighthouseSelfIp(resolved.numericIp, resolved.port)) {
            console.warn(`[LIGHTHOUSE A3] Skipping disallowed IP ${resolved.numericAddr} in onlineFpgas`);
            onlineFpgas.delete(f.fpgaAddr);
            continue;
        }
        if (!seenNumeric.has(resolved.numericAddr)) {
            seenNumeric.add(resolved.numericAddr);
            candidates.push({ ...resolved, mapKey: f.fpgaAddr, existing: f });
        }
    }

    // Priority 2: Master Servant FPGA list fallback (C3 manual FPGA list)
    for (const entry of lighthouseConfig.servantFpgaList) {
        const resolved = await resolveEntryToNumeric(entry);
        if (!resolved) continue;
        if (isLighthouseSelfIp(resolved.numericIp, resolved.port)) {
            console.warn(`[LIGHTHOUSE A3] Skipping disallowed IP ${resolved.numericAddr} in Servant FPGA list`);
            pushLog('Lighthouse-A3', 0, 'Skipped IP', `Ignored ${resolved.numericAddr} (localhost/private/self listener)`);
            continue;
        }
        if (!seenNumeric.has(resolved.numericAddr)) {
            seenNumeric.add(resolved.numericAddr);
            candidates.push({ ...resolved, mapKey: entry.address, existing: onlineFpgas.get(resolved.numericAddr) || null });
        }
    }

    if (candidates.length === 0) {
        broadcastTopology();
        return [];
    }

    const hasNonPrivate = candidates.some(c => !c.numericIp.startsWith('192.168.1.'));
    const ring = hasNonPrivate
        ? candidates.filter(c => c.numericIp !== FPGA_HW_IP)
        : candidates;

    const ringSize = ring.length;
    lighthouseConfig.lastStage2Ts = Date.now();

    // Helper: find active public Internet Gateway imprinted to a given FPGA (strictly no localhost/private LAN)
    const findImprintedGatewayForFpga = (fpgaNumericAddr, fpgaMapKey) => {
        let best = null;
        for (const gw of lighthouseTopology.values()) {
            if (!gw || gw.action !== 'CONNECT' || !gw.imprintFpga) continue;
            if (gw.imprintFpga !== fpgaNumericAddr && gw.imprintFpga !== fpgaMapKey) continue;
            const gwParsed = parseAddressEntry(gw.gatewayAddr, gw.gatewayUdpPort || 3000);
            if (!gwParsed || isLocalhostHost(gwParsed.host)) continue;
            if (isPrivateIpv4(gwParsed.host) && !ALLOW_LOCAL_FPGA_LAN) continue;
            if (!best || (gw.lastStage1ReplyTs || 0) > (best.lastStage1ReplyTs || 0)) {
                best = { gw, parsed: gwParsed };
            }
        }
        return best;
    };

    // Reset upstreamFpga assignments before recomputing alternating ring links
    for (const gw of lighthouseTopology.values()) {
        gw.upstreamFpga = '';
    }

    for (let i = 0; i < ringSize; i++) {
        const cur = ring[i];
        const next = ring[(i + 1) % ringSize];
        const prev = ring[(i - 1 + ringSize) % ringSize];

        // Alternating FPGA-Gateway Ring for unmodified AA_wrapper_stableAA_E.bit:
        //  - 1-node ring: F0 -> F0:5000 (hardware Case 4 self-ring G0 -> F0 -> F0 -> G0)
        //  - Multi-node ring (N>=2): if next FPGA has an imprinted Gateway G_next, point cur FPGA's ringPeer
        //    to G_next's public IP:Port so traffic traverses G_cur -> F_cur -> G_next -> F_next -> ... over the Internet;
        //    if next FPGA is headless (no Gateway yet), point cur FPGA directly to next FPGA:5000!
        const nextGwMatch = (ringSize >= 2) ? findImprintedGatewayForFpga(next.numericAddr, next.mapKey) : null;
        const effectiveRingPeer = nextGwMatch ? nextGwMatch.parsed.address : next.numericAddr;
        if (nextGwMatch) {
            nextGwMatch.gw.upstreamFpga = cur.numericAddr;
        }

        const existing = onlineFpgas.get(cur.mapKey) || cur.existing || {};
        onlineFpgas.set(cur.mapKey, {
            ...existing,
            fpgaAddr: cur.mapKey,
            host: cur.host,
            port: cur.port,
            numericAddr: cur.numericAddr,
            source: existing.source || 'RING',
            role: ringSize === 1 ? 'SELF_RING_NODE' : 'RING_NODE',
            ringPeer: effectiveRingPeer,
            nextFpgaAddr: next.numericAddr,
            ringPrev: prev.numericAddr,
            ringIndex: i,
            ringSize,
            stage2SentTs: Date.now()
        });

        const st = servantFpgaStatus.get(cur.mapKey) || {};
        servantFpgaStatus.set(cur.mapKey, {
            ...st,
            role: ringSize === 1 ? 'SELF_RING_NODE' : 'RING_NODE',
            peerFpga: effectiveRingPeer,
            lastCommandTs: Date.now()
        });

        // Numeric-only "ringPeer" so unmodified AA_wrapper_stableAA_E.bit hardware FPGA parses IP:Port cleanly
        const stage2Pkt = {
            type: 'AA_LIGHTHOUSE_STAGE2',
            stage: 2,
            targetFpga: cur.numericAddr,
            ringPeer: effectiveRingPeer,
            ringPrev: prev.numericAddr,
            ringIndex: i,
            ringSize,
            ts: Date.now()
        };

        const isFpgaVerified = Boolean(existing && (existing.lastSeen || existing.source === 'STAGE1_HELLO'));
        sendControlUdp(udp, stage2Pkt, cur.numericIp, cur.port, 'Stage2-Ring', (err) => {
            if (!err) {
                const statusLabel = !isFpgaVerified
                    ? 'Probe Sent (Awaiting FPGA)'
                    : (ringSize === 1 ? '1-Node Self-Ring' : (nextGwMatch ? `Alt-Ring ${i + 1}/${ringSize}` : `Hop ${i + 1}/${ringSize}`));
                pushLog(
                    'Stage2-Ring',
                    JSON.stringify(stage2Pkt).length,
                    statusLabel,
                    `${cur.numericAddr} -> ringPeer ${effectiveRingPeer}${nextGwMatch ? ` (GW of ${next.numericAddr})` : ''} (${reason})`
                );
            }
        });
    }

    for (const gw of lighthouseTopology.values()) {
        if (gw.imprintFpga) {
            const match = ring.find(r => r.mapKey === gw.imprintFpga || r.numericAddr === gw.imprintFpga || r.originalAddr === gw.imprintFpga);
            if (match) {
                const fRec = onlineFpgas.get(match.mapKey);
                if (fRec) {
                    gw.connectFpga = fRec.ringPeer;
                }
            }
        }
    }
    // Notify ALL registered Gateways (including Gateways waiting for Lighthouse to populate their FPGA IP!)
    notifyAllGatewaysStage1Ack();

    broadcastTopology();
    return ring;
}

async function dispatchStage3ForGateway(senderAddr, imprintParsed) {
    if (!IS_LIGHTHOUSE || !imprintParsed) return;
    const resolvedFpga = await resolveEntryToNumeric(imprintParsed);
    if (!resolvedFpga) return;
    if (isLighthouseSelfIp(resolvedFpga.numericIp, resolvedFpga.port)) {
        pushLog('Lighthouse-A3', 0, 'Rejected IP', `Cannot imprint ${resolvedFpga.numericAddr} (localhost/private/self listener)`);
        return;
    }

    let fKey = null;
    for (const [k, f] of onlineFpgas.entries()) {
        if (k === imprintParsed.address || f.numericAddr === resolvedFpga.numericAddr) {
            fKey = k;
            break;
        }
    }
    if (!fKey) {
        fKey = resolvedFpga.numericAddr;
        onlineFpgas.set(fKey, {
            fpgaAddr: fKey,
            host: resolvedFpga.host,
            port: resolvedFpga.port,
            numericAddr: resolvedFpga.numericAddr,
            source: 'IMPRINT_REQ',
            role: 'RING_NODE',
            assignedGateway: senderAddr,
            lastSeen: Date.now()
        });
    }

    let fRec = onlineFpgas.get(fKey);
    const gwEntry = lighthouseTopology.get(senderAddr);
    if (gwEntry) {
        gwEntry.imprintFpga = resolvedFpga.numericAddr;
    }
    if (fRec) {
        fRec.assignedGateway = senderAddr;
        onlineFpgas.set(fKey, fRec);
    }

    // Always re-orchestrate Stage 2 when a Gateway imprints so the upstream FPGA's ringPeer
    // automatically switches from F_k:5000 -> G_k's public IP:Port (Alternating FPGA-Gateway Ring!)
    await orchestrateLighthouseRing('STAGE3_IMPRINT');
    fRec = onlineFpgas.get(fKey) || fRec;
    // Stagger Stage 3 by 200ms after Stage 2 so the hardware FPGA finishes Stage 2 cleanly first
    await new Promise(resolve => setTimeout(resolve, 200));

    if (gwEntry) {
        gwEntry.imprintFpga = resolvedFpga.numericAddr;
        gwEntry.connectFpga = (fRec && fRec.ringPeer) ? fRec.ringPeer : resolvedFpga.numericAddr;
        if (gwEntry.status !== 'STAGE4_AUTONOMOUS' && gwEntry.status !== 'RING_CONFIRMED') {
            gwEntry.status = 'STAGE3_DISPATCHED';
        }
    }

    lighthouseConfig.lastStage3Ts = Date.now();
    if (fRec) {
        fRec.assignedGateway = senderAddr;
        fRec.stage3SentTs = Date.now();
        onlineFpgas.set(fKey, fRec);
    }
    const st = servantFpgaStatus.get(fKey) || {};
    servantFpgaStatus.set(fKey, {
        ...st,
        role: 'IMPRINT_FPGA',
        assignedGateway: senderAddr,
        peerFpga: (fRec && fRec.ringPeer) ? fRec.ringPeer : resolvedFpga.numericAddr,
        lastCommandTs: Date.now()
    });

    // Numeric-only "replyTo" = observed IPv4:Port of the Service Port Gateway (including Starbucks NAT-translated UDP port)
    const stage3Imprint = {
        type: 'AA_LIGHTHOUSE_STAGE3',
        stage: 3,
        role: 'IMPRINT_FPGA',
        targetFpga: resolvedFpga.numericAddr,
        replyTo: senderAddr,
        replyToRole: 'AA_SERVICE_PORT',
        aaGateway: senderAddr,
        ts: Date.now()
    };

    sendControlUdp(udp, stage3Imprint, resolvedFpga.numericIp, resolvedFpga.port, 'Stage3-Imprint', (err) => {
        if (!err) {
            if (gwEntry) gwEntry.stage3SentToImprint = true;
            pushLog('Stage3', JSON.stringify(stage3Imprint).length, 'To Imprint FPGA', `${resolvedFpga.numericAddr} -> reply to AA ${senderAddr}`);
        }
        broadcastTopology();
    });
}

function handleStage2RingInstructionAtFpga(parsed, rinfo, receivingSocket) {
    const peerRaw = parsed.ringPeer !== undefined ? parsed.ringPeer : parsed.connectFpga;
    const dedupeKey = `S2:${parsed.ts}:${parsed.targetFpga || ''}:${peerRaw || ''}`;
    if (parsed.ts !== undefined && !rememberControlKey(dedupeKey)) return;

    const peerParsed = parseAddressEntry(peerRaw, 5000);
    const prevParsed = parseAddressEntry(parsed.ringPrev, 5000);
    const selfAddr = parsed.targetFpga || `${rinfo.address}:${rinfo.port}`;

    servantState.ringPeer = peerParsed ? peerParsed.address : '';
    servantState.ringPrev = prevParsed ? prevParsed.address : '';

    const st = servantFpgaStatus.get(selfAddr) || {};
    servantFpgaStatus.set(selfAddr, {
        ...st,
        role: parsed.ringSize === 1 ? 'SELF_RING_NODE' : 'RING_NODE',
        peerFpga: servantState.ringPeer,
        lastCommandTs: Date.now()
    });

    if (!peerParsed) {
        pushLog('Stage2-FPGA', 0, 'Cleared', `FPGA ${selfAddr} ringPeer cleared`);
        broadcastTopology();
        return;
    }

    const fwdSocket = (fpgaRelayUdpBound && receivingSocket === fpgaRelayUdp) ? fpgaRelayUdp : udp;
    const fwdPkt = {
        type: 'AA_STAGE2_FPGA_HELLO',
        stage: 2,
        fromFpga: selfAddr,
        ringPeer: peerParsed.address,
        port: FPGA_LISTEN_PORT || 5000,
        ts: Date.now()
    };

    sendControlUdp(fwdSocket, fwdPkt, peerParsed.host, peerParsed.port, 'Stage2-FPGA', (err) => {
        if (!err) {
            pushLog('Stage2-FPGA', JSON.stringify(fwdPkt).length, 'Ring Peer Link', `${selfAddr} -> ${peerParsed.address}`);
        }
        broadcastTopology();
    });
}

function handleStage3InstructionAtFpga(parsed, rinfo, receivingSocket) {
    const rawReplyTo = parsed.replyTo !== undefined ? parsed.replyTo : parsed.servicePort;
    const dedupeKey = `S3:${parsed.ts}:${parsed.role || ''}:${parsed.targetFpga || ''}:${rawReplyTo || ''}`;
    if (parsed.ts !== undefined && !rememberControlKey(dedupeKey)) return;

    const defaultReplyPort = (parsed.role === 'IMPRINT_FPGA' || (!parsed.role && parsed.servicePort)) ? 3000 : 5000;
    const replyTarget = parseAddressEntry(rawReplyTo, defaultReplyPort);
    const fpgaAddr = parsed.targetFpga || `${rinfo.address}:${rinfo.port}`;

    if (!replyTarget) {
        servantState.imprintGw = '';
        servantState.originPendingCnt = 0;
        if (servantState.originTimer) {
            clearTimeout(servantState.originTimer);
            servantState.originTimer = null;
        }
        pushLog('Stage3-FPGA', 0, 'Cleared', `FPGA ${fpgaAddr} imprint cleared`);
        broadcastTopology();
        return;
    }

    servantState.imprintGw = replyTarget.address;
    servantState.originPendingCnt = 0;
    if (servantState.originTimer) {
        clearTimeout(servantState.originTimer);
        servantState.originTimer = null;
    }

    const st = servantFpgaStatus.get(fpgaAddr) || {};
    servantFpgaStatus.set(fpgaAddr, {
        ...st,
        role: parsed.role || 'IMPRINT_FPGA',
        assignedGateway: replyTarget.address,
        peerFpga: servantState.ringPeer || st.peerFpga || '',
        lastCommandTs: Date.now()
    });

    const replySocket = (fpgaRelayUdpBound && receivingSocket === fpgaRelayUdp) ? fpgaRelayUdp : (receivingSocket || udp);
    const replyPkt = {
        type: 'AA_STAGE3_FPGA_REPLY',
        stage: 3,
        role: parsed.role || 'IMPRINT_FPGA',
        fromFpga: fpgaAddr,
        replyTo: replyTarget.address,
        replyToRole: parsed.replyToRole || 'AA_SERVICE_PORT',
        aaGateway: parsed.aaGateway || replyTarget.address,
        ts: Date.now()
    };

    sendControlUdp(replySocket, replyPkt, replyTarget.host, replyTarget.port, 'Stage3-FPGA', (err) => {
        if (!err) {
            pushLog(
                'Stage3-FPGA',
                JSON.stringify(replyPkt).length,
                'Replied',
                `${replyPkt.role} ${fpgaAddr} -> ${replyTarget.address} (${replyPkt.replyToRole})`
            );
        }
        broadcastTopology();
    });
}

const MAX_AUTO_SEARCH_FILES = 50;
const MAX_AUTO_SEARCH_BYTES = 2 * 1024 * 1024; // 2 MB cap for automatic file/directory return during Search

function getMimeTypeForFile(filename) {
    const ext = path.extname(String(filename || '')).toLowerCase();
    if (['.txt', '.md', '.json', '.js', '.v', '.sv', '.xml', '.csv', '.log', '.html', '.css'].includes(ext)) return 'text/plain; charset=utf-8';
    if (ext === '.bmp') return 'image/bmp';
    if (ext === '.png') return 'image/png';
    if (ext === '.jpg' || ext === '.jpeg') return 'image/jpeg';
    if (ext === '.gif') return 'image/gif';
    if (ext === '.svg') return 'image/svg+xml';
    if (ext === '.pdf') return 'application/pdf';
    return 'application/octet-stream';
}

function getImprintFpgaEntry() {
    const raw = gatewayImprintConfig.imprintDirectAddr || gatewayImprintConfig.imprintFpga;
    const parsed = parseAddressEntry(raw, 5000);
    if (!parsed) return null;
    if (isLocalhostHost(parsed.host)) return null;
    if (isPrivateIpv4(parsed.host) && !ALLOW_LOCAL_FPGA_LAN) return null;
    return parsed;
}

function sendRingJsonPayload(obj, sourceTag, meta, callback) {
    const fpga = getImprintFpgaEntry();
    if (!fpga) {
        const err = new Error('No public Imprinted FPGA configured — cannot send onto FPGA ring over the Internet.');
        pushLog(sourceTag, 0, 'Blocked', err.message);
        if (callback) callback(err);
        return false;
    }
    const buf = Buffer.from(JSON.stringify(obj), 'utf8');
    if (buf.length <= UDP_PAYLOAD_SIZE) {
        const paceMs = getEffectiveTxPaceMs();
        if (paceMs > 0) {
            setTimeout(() => sendControlUdp(udp, obj, fpga.host, fpga.port, sourceTag, callback), paceMs);
        } else {
            sendControlUdp(udp, obj, fpga.host, fpga.port, sourceTag, callback);
        }
        return 'direct';
    } else {
        queueFragmentedPayload(buf, fpga.host, fpga.port, sourceTag, { magic: MAGIC_RING_TAP, ...(meta || {}) }, callback);
        return 'chunked';
    }
}

function collectDirectorySummary(dirPath) {
    let fileCount = 0;
    let totalBytes = 0;
    const walkCount = (d) => {
        let entries = [];
        try { entries = fs.readdirSync(d, { withFileTypes: true }); } catch (e) { return; }
        for (const entry of entries) {
            if (fileCount >= 500) return;
            const full = path.join(d, entry.name);
            if (entry.isDirectory()) {
                const lower = entry.name.toLowerCase();
                if (lower === 'node_modules' || lower === '.git' || lower === 'ringfiles' || lower === 'ultra' || lower === 'received') continue;
                walkCount(full);
            } else if (entry.isFile()) {
                try {
                    const st = fs.statSync(full);
                    fileCount++;
                    totalBytes += st.size;
                } catch (e) {}
            }
        }
    };
    walkCount(dirPath);
    return { fileCount, totalBytes };
}

function setGatewayAllowedDirectory(rawDir) {
    const cleaned = String(rawDir || '').trim().replace(/^["']|["']$/g, '');
    allowedDirectoryPath = cleaned;
    if (cleaned) lastDirectoryPath = cleaned;
    return allowedDirectoryPath;
}

// Pick a visible, guaranteed-writable Ultra output directory (avoids hidden Electron AppData / read-only Program Files)
function getUltraBaseDir() {
    const allowed = String(allowedDirectoryPath || lastDirectoryPath || '').trim();
    if (allowed && fs.existsSync(allowed)) {
        try {
            const st = fs.statSync(allowed);
            const base = st.isDirectory() ? allowed : path.dirname(allowed);
            return path.join(base, 'Ultra');
        } catch (e) {}
    }
    const cwd = process.cwd();
    if (!/\\(program files|windows\\system32|appdata\\local\\programs)/i.test(cwd)) {
        return path.join(cwd, 'Ultra');
    }
    return path.join(os.homedir(), 'Desktop', 'Ultra');
}

function searchLocalGatewayFiles(query, dirOverride) {
    const q = String(query || '').trim().toLowerCase();
    const matches = [];
    if (!q) return matches;

    const myOwner = getEffectiveGatewayEndpoint();
    const visitedDirs = new Set();

    const rememberSearchEntry = (id, entryObj) => {
        localSearchFileMap.set(id, entryObj);
        if (localSearchFileMap.size > 500) {
            const oldestKey = localSearchFileMap.keys().next().value;
            localSearchFileMap.delete(oldestKey);
        }
    };

    const scanDir = (rootDir, label) => {
        if (!rootDir || !fs.existsSync(rootDir)) return;
        let canonical = rootDir;
        try { canonical = fs.realpathSync(rootDir).toLowerCase(); } catch (e) { canonical = path.resolve(rootDir).toLowerCase(); }
        if (visitedDirs.has(canonical)) return;
        visitedDirs.add(canonical);

        // If the search term matches the allowed directory's own folder name, return the whole directory as a single hit
        const rootBase = path.basename(rootDir);
        if (rootBase && q.length >= 2 && rootBase.toLowerCase() === q) {
            const summary = collectDirectorySummary(rootDir);
            if (summary.fileCount > 0) {
                const display = `${label}/ [DIR: ${summary.fileCount} file(s)]`;
                const dirId = crypto.createHash('sha256').update('DIR:' + rootDir).digest('hex').slice(0, 10);
                rememberSearchEntry(dirId, {
                    fullPath: rootDir,
                    isDirectory: true,
                    dirName: rootBase,
                    display,
                    size: summary.totalBytes,
                    fileCount: summary.fileCount
                });
                matches.push({
                    id: dirId,
                    kind: 'directory',
                    display,
                    size: summary.totalBytes,
                    fileCount: summary.fileCount,
                    owner: myOwner,
                    ownerSession: SESSION_GATEWAY_ID
                });
                return;
            }
        }

        const walk = (dir) => {
            let entries = [];
            try { entries = fs.readdirSync(dir, { withFileTypes: true }); } catch (e) { return; }
            for (const entry of entries) {
                if (matches.length >= 20) return;
                const full = path.join(dir, entry.name);
                if (entry.isDirectory()) {
                    const lowerName = entry.name.toLowerCase();
                    if (lowerName === 'node_modules' || lowerName === '.git' || lowerName === 'ringfiles' || lowerName === 'ultra' || lowerName === 'received') continue;
                    const relDir = path.relative(rootDir, full).replace(/\\/g, '/');
                    if (lowerName.includes(q) || relDir.toLowerCase().includes(q)) {
                        const summary = collectDirectorySummary(full);
                        if (summary.fileCount > 0) {
                            const display = `${label}/${relDir}/ [DIR: ${summary.fileCount} file(s)]`;
                            const dirId = crypto.createHash('sha256').update('DIR:' + full).digest('hex').slice(0, 10);
                            rememberSearchEntry(dirId, {
                                fullPath: full,
                                isDirectory: true,
                                dirName: entry.name,
                                display,
                                size: summary.totalBytes,
                                fileCount: summary.fileCount
                            });
                            matches.push({
                                id: dirId,
                                kind: 'directory',
                                display,
                                size: summary.totalBytes,
                                fileCount: summary.fileCount,
                                owner: myOwner,
                                ownerSession: SESSION_GATEWAY_ID
                            });
                            continue; // Whole directory matched — skip duplicating every child file separately
                        }
                    }
                    walk(full);
                } else {
                    const rel = path.relative(rootDir, full).replace(/\\/g, '/');
                    let st = null;
                    try { st = fs.statSync(full); } catch (e) { continue; }
                    let matched = rel.toLowerCase().includes(q);
                    if (!matched && st.size <= 131072) {
                        try {
                            const content = fs.readFileSync(full, 'utf8');
                            if (content.toLowerCase().includes(q)) matched = true;
                        } catch (e) {}
                    }
                    if (matched) {
                        const display = `${label}/${rel}`;
                        const fileId = crypto.createHash('sha256').update(full).digest('hex').slice(0, 10);
                        rememberSearchEntry(fileId, { fullPath: full, isDirectory: false, display, size: st.size });
                        matches.push({
                            id: fileId,
                            kind: 'file',
                            display,
                            size: st.size,
                            owner: myOwner,
                            ownerSession: SESSION_GATEWAY_ID
                        });
                    }
                }
            }
        };
        walk(rootDir);
    };

    const explicitOverride = String(dirOverride || '').trim();
    const explicitAllowed = String(allowedDirectoryPath || '').trim();
    if (explicitOverride && fs.existsSync(explicitOverride)) {
        scanDir(explicitOverride, path.basename(explicitOverride) || 'Dir');
    }
    if (explicitAllowed && fs.existsSync(explicitAllowed)) {
        scanDir(explicitAllowed, path.basename(explicitAllowed) || 'Allowed');
    } else if (!explicitOverride) {
        if (lastDirectoryPath && fs.existsSync(lastDirectoryPath)) {
            scanDir(lastDirectoryPath, path.basename(lastDirectoryPath) || 'Dir');
        } else if (fs.existsSync('C:\\AA')) {
            scanDir('C:\\AA', 'C:/AA');
        }
        scanDir(path.join(process.cwd(), 'Ultra'), 'Ultra');
        scanDir(path.join(process.cwd(), 'Received'), 'Received');
    }

    if (gatewayImprintConfig.imprintFpga) {
        const fpgaTag = `FPGA:${gatewayImprintConfig.imprintFpga}`;
        if (fpgaTag.toLowerCase().includes(q) || 'fpga'.includes(q)) {
            matches.push(fpgaTag);
        }
    }
    for (const node of nodeRegistry.values()) {
        if (node.nodeId.toLowerCase().includes(q) || `${node.publicIp}:${node.publicPort}`.includes(q)) {
            const tag = `Node:${node.nodeId}@${node.publicIp}:${node.publicPort}`;
            if (!matches.includes(tag)) matches.push(tag);
        }
    }
    return matches.slice(0, 20);
}

function packageLocalFilesForRing(fileHits, opts = {}) {
    const fpga = getImprintFpgaEntry();
    if (!fpga) return 0;

    const files = [];
    let totalRawBytes = 0;
    const autoCap = Boolean(opts.autoCap);

    const addOneFile = (fullPath, relPath, displayLabel) => {
        let st = null;
        try { st = fs.statSync(fullPath); } catch (e) { return; }
        if (!st.isFile()) return;
        if (autoCap) {
            if (files.length >= MAX_AUTO_SEARCH_FILES) return;
            if (totalRawBytes + st.size > MAX_AUTO_SEARCH_BYTES) return;
        }
        try {
            const rawBuf = fs.readFileSync(fullPath);
            totalRawBytes += rawBuf.length;
            files.push({
                path: relPath,
                display: displayLabel,
                size: rawBuf.length,
                content: rawBuf.toString('base64')
            });
        } catch (e) {}
    };

    const addWholeDirectory = (dirFullPath, rootFolderName, displayPrefix) => {
        const walkDir = (d) => {
            let entries = [];
            try { entries = fs.readdirSync(d, { withFileTypes: true }); } catch (e) { return; }
            for (const entry of entries) {
                if (autoCap && files.length >= MAX_AUTO_SEARCH_FILES) return;
                const full = path.join(d, entry.name);
                if (entry.isDirectory()) {
                    const lower = entry.name.toLowerCase();
                    if (lower === 'node_modules' || lower === '.git' || lower === 'ringfiles' || lower === 'ultra' || lower === 'received') continue;
                    walkDir(full);
                } else if (entry.isFile()) {
                    const rel = path.relative(dirFullPath, full).replace(/\\/g, '/');
                    const outRel = rootFolderName ? `${rootFolderName}/${rel}` : rel;
                    addOneFile(full, outRel, `${displayPrefix ? displayPrefix.replace(/\/?\s*\[DIR:.*\]$/, '') + '/' : ''}${rel}`);
                }
            }
        };
        walkDir(dirFullPath);
    };

    for (const hit of (fileHits || [])) {
        if (!hit || typeof hit !== 'object' || !hit.id) continue;
        const entry = localSearchFileMap.get(hit.id);
        if (!entry || !fs.existsSync(entry.fullPath)) continue;
        let st = null;
        try { st = fs.statSync(entry.fullPath); } catch (e) { continue; }
        if (entry.isDirectory || st.isDirectory()) {
            addWholeDirectory(entry.fullPath, entry.dirName || path.basename(entry.fullPath), entry.display || '');
        } else if (st.isFile()) {
            addOneFile(entry.fullPath, path.basename(entry.fullPath), entry.display || path.basename(entry.fullPath));
        }
    }

    if (files.length === 0) return 0;

    const packageObj = {
        type: 'ring_file',
        searchId: opts.searchId || '',
        reqId: opts.reqId || '',
        requestor: opts.requestor || '',
        requestorSession: opts.requestorSession || '',
        owner: getEffectiveGatewayEndpoint(),
        ownerSession: SESSION_GATEWAY_ID,
        query: opts.query || '',
        package: {
            type: 'directory',
            root: 'RingFiles',
            timestamp: Date.now(),
            files
        }
    };
    const payload = Buffer.from(JSON.stringify(packageObj), 'utf8');
    queueFragmentedPayload(
        payload,
        fpga.host,
        fpga.port,
        opts.sourceTag || 'RingFile-TX',
        { fileCount: files.length, requestor: opts.requestor || '', magic: MAGIC_RING_TAP, selfLoopTest: Boolean(opts.selfLoopTest) },
        (err, info) => {
            if (err) {
                pushLog('RingFile', 0, 'Error', err.message || String(err));
            } else {
                pushLog('RingFile', payload.length, 'Sending', `${files.length} file(s) (${info.totalPackets} 0xAA56 chunks) -> FPGA ${info.effectiveIp}:${info.port}`);
            }
        }
    );
    return files.length;
}

function emitSearchResults(searchId, query, fromLabel, matches) {
    const hitsText = Array.isArray(matches) && matches.length
        ? matches.map(x => (typeof x === 'object' ? x.display : x)).join(', ')
        : 'no local matches';
    pushLog('Search-Hit', 0, fromLabel, `"${query}": ${hitsText}`);
    pushEvent({
        type: 'ringSearchResult',
        searchId,
        query,
        from: fromLabel,
        matches: matches || []
    });
}

function handleRingSearchResultPayload(parsed, senderAddr, byteLen = 0) {
    if (!IS_SERVICE_PORT || !parsed || !parsed.searchId) return;
    const record = ringSearchResults.get(parsed.searchId);
    if (!record) return; // Not the originator of this search
    const fromNode = parsed.node || senderAddr;
    if (!rememberControlKey(`SEARCH_RES:${parsed.searchId}:${fromNode}`)) return;
    const matches = Array.isArray(parsed.matches) ? parsed.matches : [];
    record.results.push({ node: fromNode, matches });
    const hitsText = matches.length
        ? matches.map(x => (typeof x === 'object' ? x.display : x)).join(', ')
        : 'no local matches';
    pushLog('Search-Hit', byteLen, fromNode, `"${parsed.query || record.query}": ${hitsText}`);
    pushEvent({
        type: 'ringSearchResult',
        searchId: parsed.searchId,
        query: parsed.query || record.query,
        from: fromNode,
        matches
    });
}

function runRingSearch(query, opts = {}) {
    const q = String(query || '').trim();
    const includeFiles = Boolean(opts && opts.includeFiles);
    const directoryPath = (opts && opts.directoryPath) ? String(opts.directoryPath).trim() : '';
    const searchId = crypto.randomBytes(4).toString('hex');
    const originGateway = getEffectiveGatewayEndpoint();
    const fpga = getImprintFpgaEntry();

    if (!q) {
        return { ok: false, error: 'Search query is empty', searchId, query: q, localMatches: [], forwardedTo: null };
    }
    if (!fpga) {
        const errMsg = 'No public Imprinted FPGA configured — apply/imprint an FPGA first so search traverses the FPGA ring over the Internet.';
        pushLog('Search', 0, 'Blocked', errMsg);
        return { ok: false, error: errMsg, searchId, query: q, localMatches: [], forwardedTo: null };
    }

    const localMatches = searchLocalGatewayFiles(q, directoryPath);
    const record = {
        searchId,
        query: q,
        includeFiles,
        startedAt: Date.now(),
        localMatches,
        results: []
    };
    ringSearchResults.set(searchId, record);

    const pkt = {
        type: 'AA_RING_SEARCH',
        searchId,
        query: q,
        origin: originGateway,
        originSession: SESSION_GATEWAY_ID,
        includeFiles,
        ts: Date.now()
    };
    rememberControlKey(`SEARCH_ORIG:${searchId}`, 60000);
    sendControlUdp(udp, pkt, fpga.host, fpga.port, 'RingSearch', (err) => {
        if (!err) {
            pushLog('Search', JSON.stringify(pkt).length, 'Dispatched', `Token ${searchId} "${q}" (files=${includeFiles ? 'YES' : 'NO'}) -> FPGA ${fpga.address}`);
        }
    });

    return { ok: true, searchId, query: q, includeFiles, localMatches, forwardedTo: fpga.address };
}

function requestRingFile({ owner, ownerSession, fileId, display }) {
    const fpga = getImprintFpgaEntry();
    if (!fpga) {
        return { ok: false, error: 'No public Imprinted FPGA configured — file requests must traverse the FPGA ring over the Internet.' };
    }
    if (!fileId) {
        return { ok: false, error: 'Missing fileId' };
    }
    const reqId = crypto.randomBytes(4).toString('hex');
    const requestor = getEffectiveGatewayEndpoint();
    pendingFileRequests.set(reqId, { reqId, owner: owner || '', ownerSession: ownerSession || '', fileId, display: display || '', startedAt: Date.now() });

    const pkt = {
        type: 'AA_FILE_REQUEST',
        reqId,
        owner: owner || '',
        ownerSession: ownerSession || '',
        fileId,
        display: String(display || '').slice(0, 120),
        requestor,
        requestorSession: SESSION_GATEWAY_ID,
        ts: Date.now()
    };
    sendControlUdp(udp, pkt, fpga.host, fpga.port, 'RingFile-Req', (err) => {
        if (!err) {
            pushLog('RingFile-Req', JSON.stringify(pkt).length, 'Dispatched', `Requested "${display || fileId}" via FPGA ${fpga.address}`);
        }
    });
    return { ok: true, reqId, forwardedTo: fpga.address };
}

function buildLighthouseStage1AckPacket(gatewayAddr) {
    const gwEntry = lighthouseTopology.get(gatewayAddr);
    const seen = new Set();
    const fpgas = [];

    for (const f of onlineFpgas.values()) {
        const addr = f.numericAddr || f.fpgaAddr;
        const p = parseAddressEntry(addr, 5000);
        if (!p || isLighthouseSelfIp(p.host, p.port)) continue;
        if (seen.has(p.address)) continue;
        seen.add(p.address);
        fpgas.push({
            fpgaAddr: f.fpgaAddr,
            numericAddr: p.address,
            ringPeer: f.ringPeer || '',
            ringIndex: f.ringIndex !== undefined ? f.ringIndex : null,
            ringSize: f.ringSize || 0,
            role: f.role || 'RING_NODE',
            assignedGateway: f.assignedGateway || '',
            online: Boolean(f.lastSeen || f.lastReplyTs || f.source === 'STAGE1_HELLO' || f.source === 'STAGE2_ONLINE')
        });
    }

    for (const entry of (lighthouseConfig.servantFpgaList || [])) {
        if (!entry || !entry.address) continue;
        if (isLighthouseSelfIp(entry.host, entry.port)) continue;
        if (seen.has(entry.address)) continue;
        seen.add(entry.address);
        const st = servantFpgaStatus.get(entry.address) || {};
        fpgas.push({
            fpgaAddr: entry.address,
            numericAddr: entry.address,
            ringPeer: st.peerFpga || entry.address,
            ringIndex: null,
            ringSize: fpgas.length + 1,
            role: st.role || 'CONFIGURED',
            assignedGateway: st.assignedGateway || '',
            online: Boolean(st.lastReplyTs)
        });
    }

    const ringOrder = fpgas
        .filter(f => f.ringIndex !== undefined && f.ringIndex !== null)
        .sort((a, b) => (a.ringIndex || 0) - (b.ringIndex || 0))
        .map(f => f.numericAddr || f.fpgaAddr);

    let assignedRingPeer = gwEntry ? (gwEntry.connectFpga || '') : '';
    if (!assignedRingPeer && gwEntry && gwEntry.imprintFpga) {
        const match = fpgas.find(f => f.fpgaAddr === gwEntry.imprintFpga || f.numericAddr === gwEntry.imprintFpga);
        if (match && match.ringPeer) assignedRingPeer = match.ringPeer;
    }

    return {
        type: 'AA_LIGHTHOUSE_STAGE1_ACK',
        stage: 1,
        lighthouse: getEffectiveGatewayEndpoint(),
        observedAddr: gatewayAddr,
        assignedRingPeer,
        upstreamFpga: (gwEntry && gwEntry.upstreamFpga) ? gwEntry.upstreamFpga : '',
        onlineFpgas: fpgas,
        ringOrder,
        ts: Date.now()
    };
}

function sendLighthouseStage1AckToGateway(host, port, gatewayAddr) {
    if (!IS_LIGHTHOUSE) return;
    if (!host || isLocalhostHost(host) || (isPrivateIpv4(host) && !ALLOW_LOCAL_FPGA_LAN)) return;
    const ack = buildLighthouseStage1AckPacket(gatewayAddr);
    sendControlUdp(udp, ack, host, port, 'Stage1-Ack');
}

function notifyAllGatewaysStage1Ack() {
    if (!IS_LIGHTHOUSE) return;
    for (const gw of lighthouseTopology.values()) {
        const gwParsed = parseAddressEntry(gw.gatewayAddr, gw.gatewayUdpPort || 3000);
        if (gwParsed) {
            sendLighthouseStage1AckToGateway(gwParsed.host, gwParsed.port, gw.gatewayAddr);
        }
    }
}

function resolvePublicGatewayAddr(rinfo, parsed) {
    if (rinfo && isIpv4Literal(rinfo.address) && !isPrivateIpv4(rinfo.address)) {
        return { host: rinfo.address, port: rinfo.port, address: `${rinfo.address}:${rinfo.port}` };
    }
    const candidates = [
        parsed && parsed.observedPublicAddr,
        (parsed && parsed.publicIp) ? `${parsed.publicIp}:${parsed.publicUdpPort || parsed.gatewayUdpPort || (rinfo ? rinfo.port : 3000)}` : '',
        (parsed && parsed.gatewayHost) ? `${parsed.gatewayHost}:${parsed.gatewayUdpPort || (rinfo ? rinfo.port : 3000)}` : ''
    ];
    for (const c of candidates) {
        const p = parseAddressEntry(c, rinfo ? rinfo.port : 3000);
        if (p && isIpv4Literal(p.host) && !isPrivateIpv4(p.host)) {
            return p;
        }
    }
    if (ALLOW_LOCAL_FPGA_LAN && rinfo && isIpv4Literal(rinfo.address) && !isLocalhostHost(rinfo.address)) {
        return { host: rinfo.address, port: rinfo.port, address: `${rinfo.address}:${rinfo.port}` };
    }
    return null;
}

function handleControlMessage(msg, rinfo, receivingSocket, socketRole) {
    if (!Buffer.isBuffer(msg) || msg.length < 2 || msg[0] !== 0x7B) {
        return false;
    }
    let parsed;
    try {
        parsed = JSON.parse(msg.toString('utf8'));
    } catch (e) {
        return false;
    }
    const msgType = (parsed && (parsed.type || parsed.cmd)) || '';
    if (typeof msgType !== 'string' || !msgType.startsWith('AA_')) {
        return false;
    }

    const senderAddr = `${rinfo.address}:${rinfo.port}`;

    // Stage 1 Lighthouse poll received at either Servant FPGA (:5000) or Service Port Gateway (:3000)
    if (msgType === 'AA_LIGHTHOUSE_STAGE1') {
        if (socketRole === 'SERVANT_FPGA') {
            sendFpgaStage1Hello('POLL', parseAddressEntry(senderAddr, 3000));
            return true;
        }
        if (!IS_SERVICE_PORT) {
            return true;
        }
        gatewayImprintConfig.lastLighthouseAddr = senderAddr;
        gatewayImprintConfig.lastStage1Ts = Date.now();

        const reply = buildGatewayStage1HelloPacket('AA_GATEWAY_STAGE1_HELLO', false);
        sendControlUdp(udp, reply, rinfo.address, rinfo.port, 'Stage1-Reply', () => {
            pushLog(
                'Stage1',
                JSON.stringify(reply).length,
                reply.action,
                `Replied to Lighthouse ${senderAddr}: imprint=${reply.imprintFpga || '(blank)'}, ringPeer=${reply.connectFpga || '(none)'}`
            );
            if (gatewayImprintConfig.connected && gatewayImprintConfig.imprintFpga) {
                executeGatewayStage3Imprint('STAGE1_POLL');
            }
        });
        return true;
    }

    // Stage 1.1: Servant FPGA (or hardware FPGA) registers outbound with Lighthouse
    if (msgType === 'AA_FPGA_STAGE1_HELLO') {
        if (!IS_LIGHTHOUSE) {
            return true;
        }
        if (isLighthouseSelfIp(rinfo.address, rinfo.port)) {
            return true;
        }
        const now = Date.now();
        // CGNAT deduplication: evict unverified :5000 placeholder or stale (>20s) port on the exact same FPGA IP
        const evictedKeys = [];
        for (const [k, v] of onlineFpgas.entries()) {
            if (k === senderAddr || !v || v.host !== rinfo.address) continue;
            const stOld = servantFpgaStatus.get(k);
            const hasReply = Boolean(stOld && stOld.lastReplyTs);
            if (!hasReply || v.source !== 'STAGE1_HELLO' || (now - (v.lastSeen || 0) > 20000)) {
                evictedKeys.push(k);
            }
        }
        for (const e of lighthouseConfig.servantFpgaList) {
            if (e.host === rinfo.address && e.address !== senderAddr && !evictedKeys.includes(e.address)) {
                const stOld = servantFpgaStatus.get(e.address);
                if (!stOld || !stOld.lastReplyTs || (now - stOld.lastReplyTs > 20000)) {
                    evictedKeys.push(e.address);
                }
            }
        }
        if (evictedKeys.length > 0) {
            evictedKeys.forEach(ek => {
                onlineFpgas.delete(ek);
                servantFpgaStatus.delete(ek);
            });
            lighthouseConfig.servantFpgaList = lighthouseConfig.servantFpgaList.filter(e => !evictedKeys.includes(e.address));
        }

        const existing = onlineFpgas.get(senderAddr);
        const isNewOrUnassigned = !existing || !existing.ringPeer || evictedKeys.length > 0;
        onlineFpgas.set(senderAddr, {
            ...(existing || {}),
            fpgaAddr: senderAddr,
            host: rinfo.address,
            port: rinfo.port,
            numericAddr: senderAddr,
            source: 'STAGE1_HELLO',
            hasHardwareFpga: Boolean(parsed.hasHardwareFpga || parsed.mac),
            role: (existing && existing.role) || 'RING_NODE',
            ringPeer: (existing && existing.ringPeer) || '',
            ringPrev: (existing && existing.ringPrev) || '',
            ringIndex: existing ? existing.ringIndex : null,
            ringSize: existing ? (existing.ringSize || 0) : 0,
            lastSeen: now
        });
        if (!lighthouseConfig.servantFpgaList.some(x => x.address === senderAddr)) {
            const pEntry = parseAddressEntry(senderAddr, rinfo.port);
            if (pEntry) lighthouseConfig.servantFpgaList.push(pEntry);
        }
        const st = servantFpgaStatus.get(senderAddr) || {};
        servantFpgaStatus.set(senderAddr, {
            ...st,
            role: (existing && existing.role) || st.role || 'RING_NODE',
            lastReplyTs: now,
            lastReplyFrom: senderAddr
        });

        if (isNewOrUnassigned) {
            const evictedNote = evictedKeys.length ? ` (replaced stale ${evictedKeys.join(',')})` : '';
            pushLog('Stage1-FPGA', msg.length, 'Registered', `FPGA ${senderAddr} online${evictedNote}`);
            // Do NOT send AA_LIGHTHOUSE_STAGE1_ACK to hardware FPGAs: AA_wrapper_stableAA_E.bit matches
            // "AA_LIGHTHOUSE_STAGE1" prefix and echoes back bogus "AA_FPGA_STAGE1_HELLO_ACK" frames!
            orchestrateLighthouseRing('FPGA_HELLO').then(() => {
                broadcastTopology();
            });
        } else {
            notifyAllGatewaysStage1Ack();
            broadcastTopology();
        }
        return true;
    }

    // Stage 1.2: Service Port Gateway registers/heartbeats with Lighthouse
    if (msgType === 'AA_GATEWAY_STAGE1_REPLY' || msgType === 'AA_GATEWAY_STAGE1_HELLO') {
        if (!IS_LIGHTHOUSE) {
            return true;
        }
        const gwPublic = resolvePublicGatewayAddr(rinfo, parsed);
        if (!gwPublic) {
            pushLog('Stage1-RX', msg.length, 'Ignored Private', `Ignored non-public Gateway address ${senderAddr} (waiting for STUN public IP)`);
            return true;
        }
        const gwKeyAddr = gwPublic.address;
        const gwHostIp = gwPublic.host;
        const gwUdpPort = gwPublic.port;
        const imprintParsed = parseAddressEntry(parsed.imprintFpga, 5000);
        const action = parsed.action || (imprintParsed ? 'CONNECT' : 'DISCONNECT');

        // Ignore background keepalive DISCONNECT from an unconfigured second process on the same public IP
        if (parsed.isKeepalive && action === 'DISCONNECT') {
            for (const [gwKey, gwVal] of lighthouseTopology.entries()) {
                if (gwKey !== gwKeyAddr && gwVal.gatewayHost === gwHostIp && gwVal.action === 'CONNECT') {
                    return true;
                }
            }
        }

        // B2/H4: Replace stale UDP port entries for the SAME gateway (matching imprintFpga or blank) when NAT rotates ports,
        // while preserving distinct Gateways behind the same public IP imprinted to different FPGAs!
        const targetImprintAddr = imprintParsed ? imprintParsed.address : '';
        if (action === 'CONNECT' || !lighthouseTopology.has(gwKeyAddr)) {
            const removedKeys = new Set();
            for (const [gwKey, gwVal] of Array.from(lighthouseTopology.entries())) {
                if (gwKey !== gwKeyAddr && (gwVal.gatewayHost === gwHostIp || gwKey.startsWith(`${gwHostIp}:`))) {
                    const sameGateway = !targetImprintAddr || !gwVal.imprintFpga || gwVal.imprintFpga === targetImprintAddr;
                    if (sameGateway) {
                        lighthouseTopology.delete(gwKey);
                        removedKeys.add(gwKey);
                    }
                }
            }
            lighthouseConfig.aaPortsList = lighthouseConfig.aaPortsList.filter(x => !removedKeys.has(x.address));
            if (!lighthouseConfig.aaPortsList.some(x => x.address === gwKeyAddr)) {
                const pEntry = parseAddressEntry(gwKeyAddr, gwUdpPort);
                if (pEntry) lighthouseConfig.aaPortsList.push(pEntry);
            }
        }

        const existingGw = lighthouseTopology.get(gwKeyAddr);
        const prevImprint = existingGw ? existingGw.imprintFpga : '';
        const isStage4 = Boolean(parsed.stage4Autonomous) || (existingGw && (existingGw.status === 'STAGE4_AUTONOMOUS' || existingGw.status === 'RING_CONFIRMED'));

        const gwEntry = {
            ...(existingGw || {}),
            gatewayAddr: gwKeyAddr,
            gatewayHost: gwHostIp,
            gatewayHttpPort: parsed.gatewayHttpPort || null,
            gatewayUdpPort: gwUdpPort,
            localIps: Array.isArray(parsed.localIps) ? parsed.localIps : [],
            action,
            imprintFpga: imprintParsed ? imprintParsed.address : '',
            connectFpga: (existingGw && existingGw.connectFpga) || (imprintParsed ? imprintParsed.address : ''),
            lastStage1ReplyTs: Date.now(),
            stage3SentToImprint: existingGw ? Boolean(existingGw.stage3SentToImprint) : false,
            stage3SentToPeer: existingGw ? Boolean(existingGw.stage3SentToPeer) : false,
            status: imprintParsed ? (isStage4 ? 'STAGE4_AUTONOMOUS' : 'STAGE3_DISPATCHED') : 'REGISTERED'
        };
        lighthouseTopology.set(gwKeyAddr, gwEntry);

        if (!parsed.isKeepalive || !existingGw) {
            pushLog(
                'Stage1-RX',
                msg.length,
                action,
                `AA Port ${gwKeyAddr} -> imprint=${gwEntry.imprintFpga || '(blank)'}, peer=${gwEntry.connectFpga || '(none)'}`
            );
        }

        if (action === 'CONNECT' && imprintParsed && (!parsed.isKeepalive || !existingGw || prevImprint !== gwEntry.imprintFpga)) {
            dispatchStage3ForGateway(gwKeyAddr, imprintParsed).then(() => {
                sendLighthouseStage1AckToGateway(gwHostIp, gwUdpPort, gwKeyAddr);
                checkLighthouseStage4AutoStop();
            });
        } else {
            sendLighthouseStage1AckToGateway(gwHostIp, gwUdpPort, gwKeyAddr);
            checkLighthouseStage4AutoStop();
            broadcastTopology();
        }
        return true;
    }

    // Stage 4: Service Port notifies Lighthouse that Stage 4 route is locked and Lighthouse can be turned off
    if (msgType === 'AA_GATEWAY_STAGE4_READY') {
        if (!IS_LIGHTHOUSE) {
            return true;
        }
        const gwPublic = resolvePublicGatewayAddr(rinfo, parsed);
        if (!gwPublic) return true;
        const gwKeyAddr = gwPublic.address;
        const gwHostIp = gwPublic.host;
        const gwUdpPort = gwPublic.port;
        const keyAddr = lighthouseTopology.has(gwKeyAddr)
            ? gwKeyAddr
            : (parsed.gatewayAddr && lighthouseTopology.has(parsed.gatewayAddr) ? parsed.gatewayAddr : gwKeyAddr);
        const targetImprintAddr4 = parsed.imprintFpga || '';
        const removedKeys4 = new Set();
        for (const [gwKey, gwVal] of Array.from(lighthouseTopology.entries())) {
            if (gwKey !== keyAddr && (gwVal.gatewayHost === gwHostIp || gwKey.startsWith(`${gwHostIp}:`))) {
                const sameGateway = !targetImprintAddr4 || !gwVal.imprintFpga || gwVal.imprintFpga === targetImprintAddr4;
                if (sameGateway) {
                    lighthouseTopology.delete(gwKey);
                    removedKeys4.add(gwKey);
                }
            }
        }
        lighthouseConfig.aaPortsList = lighthouseConfig.aaPortsList.filter(x => !removedKeys4.has(x.address));
        if (!lighthouseConfig.aaPortsList.some(x => x.address === keyAddr)) {
            const pEntry = parseAddressEntry(keyAddr, gwUdpPort);
            if (pEntry) lighthouseConfig.aaPortsList.push(pEntry);
        }
        const existingGw = lighthouseTopology.get(keyAddr) || {};
        lighthouseTopology.set(keyAddr, {
            ...existingGw,
            gatewayAddr: keyAddr,
            gatewayHost: gwHostIp,
            gatewayUdpPort: gwUdpPort,
            action: 'CONNECT',
            imprintFpga: parsed.imprintFpga || existingGw.imprintFpga || '',
            connectFpga: parsed.connectFpga || existingGw.connectFpga || parsed.imprintFpga || '',
            lastStage1ReplyTs: Date.now(),
            status: 'STAGE4_AUTONOMOUS'
        });
        pushLog(
            'Stage4-Ready',
            msg.length,
            'Safe in Port',
            `AA Service Port ${keyAddr} confirmed Stage 4 direct route to FPGA ${parsed.imprintFpga || ''} — Lighthouse no longer needed`
        );
        checkLighthouseStage4AutoStop();
        broadcastTopology();
        return true;
    }

    // Stage 3: Service Port Gateway requests 1:1 Imprint (CONNECT or DISCONNECT) from Lighthouse
    if (msgType === 'AA_GATEWAY_STAGE3_IMPRINT') {
        if (!IS_LIGHTHOUSE) {
            return true;
        }
        const gwPublic = resolvePublicGatewayAddr(rinfo, parsed);
        if (!gwPublic) {
            pushLog('Stage3-RX', msg.length, 'Ignored Private', `Ignored Stage 3 from private address ${senderAddr} (no public STUN IP yet)`);
            return true;
        }
        const gwKeyAddr = gwPublic.address;
        const gwHostIp = gwPublic.host;
        const gwUdpPort = gwPublic.port;
        const imprintParsed = parseAddressEntry(parsed.imprintFpga, 5000);
        const action = parsed.action || (imprintParsed ? 'CONNECT' : 'DISCONNECT');

        if (action === 'CONNECT') {
            const targetImprintAddr3 = imprintParsed ? imprintParsed.address : '';
            const removedKeys3 = new Set();
            for (const [gwKey, gwVal] of Array.from(lighthouseTopology.entries())) {
                if (gwKey !== gwKeyAddr && (gwVal.gatewayHost === gwHostIp || gwKey.startsWith(`${gwHostIp}:`))) {
                    const sameGateway = !targetImprintAddr3 || !gwVal.imprintFpga || gwVal.imprintFpga === targetImprintAddr3;
                    if (sameGateway) {
                        lighthouseTopology.delete(gwKey);
                        removedKeys3.add(gwKey);
                    }
                }
            }
            lighthouseConfig.aaPortsList = lighthouseConfig.aaPortsList.filter(x => !removedKeys3.has(x.address));
            if (!lighthouseConfig.aaPortsList.some(x => x.address === gwKeyAddr)) {
                const pEntry = parseAddressEntry(gwKeyAddr, gwUdpPort);
                if (pEntry) lighthouseConfig.aaPortsList.push(pEntry);
            }
        }

        const existingGw = lighthouseTopology.get(gwKeyAddr);
        const prevImprint = existingGw ? existingGw.imprintFpga : '';

        if (action === 'DISCONNECT' || !imprintParsed) {
            if (prevImprint) {
                const oldParsed = parseAddressEntry(prevImprint, 5000);
                if (oldParsed) {
                    const clearPkt = {
                        type: 'AA_LIGHTHOUSE_STAGE3',
                        stage: 3,
                        role: 'IMPRINT_FPGA',
                        targetFpga: oldParsed.address,
                        replyTo: '',
                        aaGateway: gwKeyAddr,
                        ts: Date.now()
                    };
                    sendControlUdp(udp, clearPkt, oldParsed.host, oldParsed.port, 'Stage3-Clear');
                }
            }
            lighthouseTopology.set(gwKeyAddr, {
                ...(existingGw || {}),
                gatewayAddr: gwKeyAddr,
                gatewayHost: gwHostIp,
                gatewayUdpPort: gwUdpPort,
                action: 'DISCONNECT',
                imprintFpga: '',
                connectFpga: '',
                upstreamFpga: '',
                lastStage1ReplyTs: Date.now(),
                stage3SentToImprint: false,
                status: 'DISCONNECTED'
            });
            pushLog('Stage3-RX', msg.length, 'DISCONNECT', `AA Port ${gwKeyAddr} disconnected imprint ${prevImprint || '(none)'}`);
            // Re-orchestrate ring so upstream FPGA heals back to next FPGA:5000 when a Gateway disconnects
            orchestrateLighthouseRing('STAGE3_DISCONNECT').then(() => {
                sendLighthouseStage1AckToGateway(gwHostIp, gwUdpPort, gwKeyAddr);
                broadcastTopology();
            });
            return true;
        }

        const gwEntry = {
            ...(existingGw || {}),
            gatewayAddr: gwKeyAddr,
            gatewayHost: gwHostIp,
            gatewayUdpPort: gwUdpPort,
            localIps: Array.isArray(parsed.localIps) ? parsed.localIps : ((existingGw && existingGw.localIps) || []),
            action: 'CONNECT',
            imprintFpga: imprintParsed.address,
            connectFpga: (existingGw && existingGw.connectFpga) || imprintParsed.address,
            lastStage1ReplyTs: Date.now(),
            stage3SentToImprint: false,
            status: 'STAGE3_DISPATCHED'
        };
        lighthouseTopology.set(gwKeyAddr, gwEntry);
        pushLog('Stage3-RX', msg.length, 'CONNECT', `AA Port ${gwKeyAddr} -> imprint=${imprintParsed.address}`);
        dispatchStage3ForGateway(gwKeyAddr, imprintParsed).then(() => {
            sendLighthouseStage1AckToGateway(gwHostIp, gwUdpPort, gwKeyAddr);
        });
        return true;
    }

    // Stage 1 Ack received at Service Port Gateway (or Servant FPGA fallback)
    if (msgType === 'AA_LIGHTHOUSE_STAGE1_ACK') {
        if (receivingSocket === udp && IS_SERVICE_PORT) {
            applyLighthouseStage1AckPayload(parsed, senderAddr);
        }
        return true;
    }

    // Stage 2: Lighthouse assigns ringPeer to FPGA -> Servant FPGA updates ringPeer & sends AA_STAGE2_FPGA_HELLO
    if (msgType === 'AA_LIGHTHOUSE_STAGE2') {
        handleStage2RingInstructionAtFpga(parsed, rinfo, receivingSocket);
        return true;
    }

    // Stage 2: Legacy or FPGA->FPGA Ring Greeting (or Hardware FPGA Stage 2 Hello arriving at downstream Gateway)
    if (msgType === 'AA_STAGE2_FPGA_HELLO' || msgType === 'AA_STAGE2_FPGA_TO_FPGA') {
        const fpgaKey = parsed.fromFpga || parsed.targetFpga || senderAddr;
        const now = Date.now();
        const isPublicNonLhFpga = !isLocalhostHost(rinfo.address)
            && (!isPrivateIpv4(rinfo.address) || ALLOW_LOCAL_FPGA_LAN)
            && rinfo.port !== UDP_PORT
            && senderAddr !== gatewayImprintConfig.lastLighthouseAddr
            && senderAddr !== gatewayImprintConfig.lighthouseAddr;
        if (IS_SERVICE_PORT && gatewayImprintConfig.connected && !isFromImprintFpga(rinfo) && (isFromUpstreamRingFpga(rinfo) || isPublicNonLhFpga)) {
            const changed = gatewayImprintConfig.upstreamFpga !== senderAddr;
            gatewayImprintConfig.upstreamFpga = senderAddr;
            gatewayImprintConfig.upstreamFpgaAckTs = now;
            if (changed || rememberControlKey(`UP_PUNCH:${senderAddr}`, 20000)) {
                sendUpstreamFpgaPunch('UPSTREAM_HELLO_RX');
            }
        }
        [fpgaKey, senderAddr].filter(Boolean).forEach(k => {
            const st = servantFpgaStatus.get(k) || {};
            servantFpgaStatus.set(k, {
                ...st,
                lastReplyTs: now,
                lastReplyFrom: senderAddr
            });
            const ex = onlineFpgas.get(k);
            if (ex) {
                ex.lastSeen = now;
                ex.lastReplyTs = now;
                ex.lastReplyFrom = senderAddr;
                if (ex.source === 'RING') ex.source = 'STAGE2_ONLINE';
                onlineFpgas.set(k, ex);
            }
        });
        pushLog('Stage2-Ring', msg.length, 'Peer Hello RX', `${fpgaKey} -> ${parsed.ringPeer || parsed.toFpga || socketRole} (from ${senderAddr})`);
        broadcastTopology();
        return true;
    }

    if (msgType === 'AA_STAGE2_IMPRINT') {
        handleStage2RingInstructionAtFpga({
            ...parsed,
            ringPeer: parsed.connectFpga || parsed.ringPeer || ''
        }, rinfo, receivingSocket);
        return true;
    }

    // Stage 3/4: Service Port direct UDP NAT punch to FPGA (or Hardware FPGA's direct echo back to Service Port)
    if (msgType === 'AA_STAGE3_GW_PUNCH') {
        const canonicalImp = parseAddressEntry(gatewayImprintConfig.imprintFpga, 5000);
        const isSameHostImprint = Boolean(canonicalImp && rinfo.address === canonicalImp.host && rinfo.port !== UDP_PORT);
        if (IS_SERVICE_PORT && receivingSocket === udp && (isFromImprintFpga(rinfo) || isSameHostImprint || (!gatewayImprintConfig.upstreamFpga && rinfo.port === 5000))) {
            // Hardware FPGA (CODEME_FAILSAFE) echoed AA_STAGE3_GW_PUNCH back to Service Port -> Stage 4 confirmed!
            latchImprintFpgaLivePort(rinfo, 'HW_FPGA_PUNCH_ECHO');
            markGatewayStage4Autonomous('HW_FPGA_PUNCH_ECHO', senderAddr);
            return true;
        }
        // Received at Servant FPGA (:5000): learn Starbucks actual NAT-translated IP:Port & echo ack
        servantState.imprintGw = senderAddr;
        const ack = {
            type: 'AA_STAGE3_GW_PUNCH_ACK',
            stage: 4,
            fromFpga: getEffectiveGatewayEndpoint().replace(`:${UDP_PORT}`, `:${FPGA_LISTEN_PORT || 5000}`),
            aaGateway: senderAddr,
            ts: Date.now()
        };
        const sockToUse = receivingSocket || (fpgaRelayUdpBound ? fpgaRelayUdp : udp);
        sendControlUdp(sockToUse, ack, rinfo.address, rinfo.port, 'Stage3-PunchAck');
        return true;
    }

    if (msgType === 'AA_STAGE3_GW_PUNCH_ACK') {
        if (IS_SERVICE_PORT) {
            latchImprintFpgaLivePort(rinfo, 'DIRECT_PUNCH_ACK');
            markGatewayStage4Autonomous('DIRECT_PUNCH_ACK', senderAddr);
        }
        return true;
    }

    // Stage 3: Lighthouse tells FPGA which Service Port Gateway to imprint 1:1
    if (msgType === 'AA_LIGHTHOUSE_STAGE3') {
        handleStage3InstructionAtFpga(parsed, rinfo, receivingSocket);
        return true;
    }

    if (msgType === 'AA_STAGE3_FPGA_REPLY') {
        gatewayImprintConfig.lastStage3Ts = Date.now();
        if (parsed.replyToRole === 'AA_SERVICE_PORT' || !parsed.replyToRole) {
            latchImprintFpgaLivePort(rinfo, 'STAGE3_FPGA_REPLY');
            markGatewayStage4Autonomous('STAGE3_FPGA_REPLY', senderAddr);
        } else {
            gatewayImprintConfig.peerFpgaAckTs = Date.now();
        }
        const fpgaKey = parsed.fromFpga || senderAddr;
        const st = servantFpgaStatus.get(fpgaKey) || {};
        servantFpgaStatus.set(fpgaKey, {
            ...st,
            lastReplyTs: Date.now(),
            lastReplyFrom: senderAddr
        });
        if (onlineFpgas.has(fpgaKey)) {
            const f = onlineFpgas.get(fpgaKey);
            f.lastReplyTs = Date.now();
            f.lastReplyFrom = senderAddr;
        }
        if (parsed.aaGateway && lighthouseTopology.has(parsed.aaGateway)) {
            const gwEntry = lighthouseTopology.get(parsed.aaGateway);
            gwEntry.status = 'STAGE4_AUTONOMOUS';
        } else if (lighthouseTopology.has(senderAddr)) {
            const gwEntry = lighthouseTopology.get(senderAddr);
            gwEntry.status = 'STAGE4_AUTONOMOUS';
        }
        nodeRegistry.set(fpgaKey, {
            nodeId: fpgaKey,
            publicIp: rinfo.address,
            publicPort: rinfo.port,
            lastSeen: Date.now(),
            details: parsed
        });
        pushLog('Stage3-Ack', msg.length, 'Confirmed', `${parsed.role || 'IMPRINT_FPGA'} ${fpgaKey} replied to ${parsed.replyTo || senderAddr}`);
        checkLighthouseStage4AutoStop();
        broadcastTopology();
        return true;
    }

    // FPGA Hardware BRAM Queue >= 50% Full Backpressure Warning -> slow down Gateway TX
    if (msgType === 'AA_FPGA_SLOWDOWN') {
        if (!IS_SERVICE_PORT) {
            return true;
        }
        fpgaSlowdownCount++;
        const now = Date.now();
        fpgaTxPaceMs = (now < fpgaSlowdownUntil) ? Math.min(250, (fpgaTxPaceMs || 25) * 2) : 25;
        fpgaSlowdownUntil = now + 1500;
        pushLog('Backpressure', msg.length, 'SLOWDOWN', `FPGA ${senderAddr} BRAM queue >=50% full -> pacing Gateway TX by ${fpgaTxPaceMs}ms`);
        broadcastTopology();
        return true;
    }

    if (msgType === 'AA_RING_SEARCH') {
        if (!IS_SERVICE_PORT) {
            return true;
        }
        const searchId = String(parsed.searchId || '');
        if (!searchId) return true;

        // Case A: Token Owner Gateway receiving its own query token back after traversing the ring once!
        //  - Multi-FPGA Ring (2+ FPGAs): emit local hits in UI; remote Gateways stream their matched files via 0xAA56.
        //  - 1-FPGA Standalone Self-Ring (no other FPGAs/Gateways): if includeFiles=true, also loop matched local files
        //    through the FPGA via 0xAA56 and save to Ultra/RingFiles/<searchId>/ so solo FPGA search-file transfer works end-to-end!
        if (ringSearchResults.has(searchId) || (parsed.originSession && parsed.originSession === SESSION_GATEWAY_ID)) {
            if (rememberControlKey(`SEARCH_RING_RET:${searchId}`, 60000)) {
                const rec = ringSearchResults.get(searchId);
                const matches = (rec && Array.isArray(rec.localMatches)) ? rec.localMatches : searchLocalGatewayFiles(parsed.query);
                if (rec) rec.results.push({ node: `Local Gateway (Ring Complete via ${senderAddr})`, matches });
                emitSearchResults(searchId, parsed.query, `Local Gateway (Ring Complete via ${senderAddr})`, matches);

                const isSoloSelfRing = !gatewayImprintConfig.upstreamFpga && (gatewayImprintConfig.availableFpgas || []).length <= 1;
                const wantFiles = Boolean((rec && rec.includeFiles) || parsed.includeFiles);
                if (isSoloSelfRing && wantFiles) {
                    const fileHits = matches.filter(x => x && typeof x === 'object' && x.id);
                    if (fileHits.length > 0) {
                        packageLocalFilesForRing(fileHits, {
                            searchId,
                            requestor: parsed.origin || getEffectiveGatewayEndpoint(),
                            requestorSession: SESSION_GATEWAY_ID,
                            query: parsed.query,
                            autoCap: true,
                            selfLoopTest: true,
                            sourceTag: 'RingSearch-SelfLoopFiles'
                        });
                    }
                }
            }
            return true;
        }

        // Case B: Peer / Transit Gateway receiving a search query token from its upstream FPGA in the alternating ring
        if (!rememberControlKey(`SEARCH_HOP:${searchId}`, 60000)) {
            return true;
        }
        // Step 1: Relay the search query token onward through OUR imprinted FPGA so it visits every Gateway & returns to originator!
        const relayedSearch = isFromUpstreamRingFpga(rinfo)
            ? relayRawBufferToImprintFpga(msg, 'RingSearch-Relay', `SEARCH_RELAY:${searchId}`, 60000)
            : false;

        // Step 2: Search our local allowed directory; if there is a match, send result paths (+ files) into OUR imprinted FPGA!
        const matches = searchLocalGatewayFiles(parsed.query);
        if (matches.length === 0) {
            pushLog('Search', msg.length, 'Ring Hop (0 hits)', `Token ${searchId} "${parsed.query}"${relayedSearch ? ' (relayed onward)' : ''} — no match in allowed dir`);
            return true;
        }
        const myNode = getEffectiveGatewayEndpoint();
        const resp = {
            type: 'AA_RING_SEARCH_RESULT',
            searchId,
            query: parsed.query,
            origin: parsed.origin || '',
            originSession: parsed.originSession || '',
            node: myNode,
            ownerSession: SESSION_GATEWAY_ID,
            matches,
            ts: Date.now()
        };
        const dispatchSearchResponse = () => {
            // Strictly send results back THROUGH our imprinted FPGA onto the FPGA ring (never direct GW->GW!)
            const modeSent = sendRingJsonPayload(resp, 'RingSearch-Reply', { searchId, query: parsed.query, magic: MAGIC_RING_TAP });
            if (parsed.includeFiles) {
                const fileHits = matches.filter(x => x && typeof x === 'object' && x.id);
                if (fileHits.length > 0) {
                    const sendFilesNow = () => {
                        packageLocalFilesForRing(fileHits, {
                            searchId,
                            requestor: parsed.origin || '',
                            requestorSession: parsed.originSession || '',
                            query: parsed.query,
                            autoCap: true,
                            sourceTag: 'RingSearch-Files'
                        });
                    };
                    // Give a brief 25ms lead if metadata went as a single UDP frame so path arrives before file chunks
                    if (modeSent === 'direct') {
                        setTimeout(sendFilesNow, 25);
                    } else {
                        sendFilesNow();
                    }
                }
            }
        };
        // Stagger result injection by 25ms after relaying the search token so both packets don't hit our FPGA on the same millisecond
        if (relayedSearch) {
            setTimeout(dispatchSearchResponse, 25);
        } else {
            dispatchSearchResponse();
        }
        pushLog('Search', msg.length, 'Ring Match', `Token ${searchId} "${parsed.query}" -> ${matches.length} hit(s) dispatched to owner via FPGA`);
        return true;
    }

    if (msgType === 'AA_RING_SEARCH_RESULT') {
        if (!IS_SERVICE_PORT) {
            return true;
        }
        const searchId = String(parsed.searchId || '');
        const isOriginator = Boolean((searchId && ringSearchResults.has(searchId)) || (parsed.originSession && parsed.originSession === SESSION_GATEWAY_ID));
        const isOwnSent = Boolean(parsed.ownerSession && parsed.ownerSession === SESSION_GATEWAY_ID);
        if (isOriginator) {
            handleRingSearchResultPayload(parsed, senderAddr, msg.length);
            return true;
        }
        if (isOwnSent) {
            return true; // Absorbed: returned to sender without hitting an active originator
        }
        // 3rd transit Gateway in a 3+ node ring: relay result metadata onward through our imprinted FPGA to reach originator
        if (isFromUpstreamRingFpga(rinfo)) {
            relayRawBufferToImprintFpga(msg, 'RingSearchRes-Relay', `SRES_RELAY:${searchId}:${parsed.ownerSession || parsed.node || ''}`, 30000);
        }
        return true;
    }

    if (msgType === 'AA_FILE_REQUEST') {
        if (!IS_SERVICE_PORT) {
            return true;
        }
        const reqId = String(parsed.reqId || '');
        if (parsed.requestorSession && parsed.requestorSession === SESSION_GATEWAY_ID) {
            return true; // Completed full ring lap back to requester -> stop
        }
        if (reqId && !rememberControlKey(`FILEREQ:${reqId}`, 60000)) {
            return true;
        }
        // Relay file request onward through our imprinted FPGA so all Gateways see it
        const relayedReq = isFromUpstreamRingFpga(rinfo)
            ? relayRawBufferToImprintFpga(msg, 'RingFileReq-Relay', `FILEREQ_RELAY:${reqId}`, 60000)
            : false;
        const myEndpoint = getEffectiveGatewayEndpoint();
        const fileId = String(parsed.fileId || '');
        const ownerMatches = parsed.ownerSession
            ? (parsed.ownerSession === SESSION_GATEWAY_ID)
            : (!parsed.owner || parsed.owner === myEndpoint);
        if (ownerMatches && fileId && localSearchFileMap.has(fileId)) {
            const entry = localSearchFileMap.get(fileId);
            const sendMatchedFile = () => {
                packageLocalFilesForRing([{ id: fileId, display: entry.display }], {
                    reqId,
                    requestor: parsed.requestor || '',
                    requestorSession: parsed.requestorSession || '',
                    autoCap: false,
                    sourceTag: 'RingFile-Reply'
                });
            };
            if (relayedReq) setTimeout(sendMatchedFile, 25);
            else sendMatchedFile();
        }
        return true;
    }

    if (msgType === 'AA_RING_SHARE') {
        if (!IS_SERVICE_PORT) {
            return true;
        }
        if (parsed.originSession && parsed.originSession === SESSION_GATEWAY_ID) {
            return true; // Completed full ring lap back to sender -> stop
        }
        if (!rememberControlKey(`SHARE:${parsed.shareId}`)) {
            return true;
        }
        if (isFromUpstreamRingFpga(rinfo)) {
            relayRawBufferToImprintFpga(msg, 'RingShare-Relay', `SHARE_RELAY:${parsed.shareId}`, 60000);
        }
        pushLog('RingShare', msg.length, parsed.origin || senderAddr, parsed.text || '');
        pushEvent({
            type: 'fpgaRx',
            text: `[RING SHARE from ${parsed.origin || senderAddr}] ${parsed.text || ''}`,
            length: msg.length,
            ip: rinfo.address,
            port: rinfo.port
        });
        return true;
    }

    return false;
}

function runLighthouseStage1() {
    const gwTargets = lighthouseConfig.aaPortsList || [];
    lighthouseConfig.lastStage1Ts = Date.now();
    lighthouseConfig.cycleCount++;
    if (lighthouseConfig.cycleCount === 1) {
        purgeDisconnectedEthernetStaleRoutes();
    }
    if (lighthouseConfig.active && lighthouseConfig.intervalSec > 0) {
        lighthouseConfig.nextPunchAt = Date.now() + (lighthouseConfig.intervalSec * 1000);
    }

    const pkt = {
        type: 'AA_LIGHTHOUSE_STAGE1',
        stage: 1,
        cmd: 'PUNCHTHROUGH_POLL',
        lighthouse: getEffectiveGatewayEndpoint(),
        intervalSec: lighthouseConfig.intervalSec,
        scheduledTime: lighthouseConfig.scheduledTime,
        cycle: lighthouseConfig.cycleCount,
        ts: Date.now()
    };

    const polled = new Set();
    gwTargets.forEach(target => {
        polled.add(target.address);
        sendControlUdp(udp, pkt, target.host, target.port, 'Stage1-Poll', (err) => {
            if (!err) {
                pushLog('Stage1', JSON.stringify(pkt).length, 'Punch Sent', `AA Lighthouse -> GW ${target.address}`);
            }
        });
    });

    for (const f of onlineFpgas.values()) {
        const addrKey = f.numericAddr || f.fpgaAddr;
        if (!addrKey || polled.has(addrKey)) continue;
        const fHost = f.host || addrKey.split(':')[0];
        const fPort = f.port || 5000;
        if (isLighthouseSelfIp(fHost, fPort)) continue;
        polled.add(addrKey);
        sendControlUdp(udp, pkt, fHost, fPort, 'Stage1-Poll-FPGA');
    }

    (lighthouseConfig.servantFpgaList || []).forEach(target => {
        if (polled.has(target.address)) return;
        if (isLighthouseSelfIp(target.host, target.port)) return;
        polled.add(target.address);
        sendControlUdp(udp, pkt, target.host, target.port, 'Stage1-Poll-FPGA');
    });

    if (onlineFpgas.size > 0 || (lighthouseConfig.servantFpgaList && lighthouseConfig.servantFpgaList.length > 0)) {
        // Space Stage 2 ring orchestration by 250ms after Stage 1 poll so hardware FPGA finishes transmitting Stage 1 Hello first
        setTimeout(() => {
            orchestrateLighthouseRing('STAGE1_CYCLE');
        }, 250);
    } else if (!gwTargets || gwTargets.length === 0) {
        pushLog('Stage1', 0, 'Skipped', 'No AA Service Port Gateways or FPGAs registered yet');
        broadcastTopology();
    } else {
        broadcastTopology();
    }
}

function computeDelayToScheduledTimeMs(scheduledTime) {
    const raw = String(scheduledTime || '').trim();
    if (!raw || /^now$/i.test(raw) || /^immediate$/i.test(raw)) {
        return 0;
    }
    const timeMatch = raw.match(/^(\d{1,2}):(\d{2})(?::(\d{2}))?$/);
    if (timeMatch) {
        const hh = Number(timeMatch[1]);
        const mm = Number(timeMatch[2]);
        const ss = Number(timeMatch[3] || 0);
        if (hh >= 0 && hh <= 23 && mm >= 0 && mm <= 59 && ss >= 0 && ss <= 59) {
            const now = new Date();
            const target = new Date(now);
            target.setHours(hh, mm, ss, 0);
            if (target.getTime() <= now.getTime() - 1000) {
                target.setDate(target.getDate() + 1);
            }
            return Math.max(0, target.getTime() - now.getTime());
        }
    }
    const parsed = Date.parse(raw);
    if (!Number.isNaN(parsed)) {
        return Math.max(0, parsed - Date.now());
    }
    return 0;
}

function stopLighthouseSchedule() {
    if (lighthouseStartTimer) {
        clearTimeout(lighthouseStartTimer);
        lighthouseStartTimer = null;
    }
    if (lighthouseIntervalTimer) {
        clearInterval(lighthouseIntervalTimer);
        lighthouseIntervalTimer = null;
    }
    lighthouseConfig.active = false;
    lighthouseConfig.nextPunchAt = null;
    broadcastTopology();
}

function startLighthouseSchedule() {
    stopLighthouseSchedule();
    lighthouseConfig.active = true;
    const delayMs = computeDelayToScheduledTimeMs(lighthouseConfig.scheduledTime);
    lighthouseConfig.nextPunchAt = Date.now() + delayMs;

    pushLog(
        'Lighthouse',
        0,
        'Scheduled',
        `Interval=${lighthouseConfig.intervalSec}s, Time=${lighthouseConfig.scheduledTime || 'NOW'}, Gateways=${lighthouseConfig.aaPortsList.length}, ServantFPGAs=${lighthouseConfig.servantFpgaList.length}`
    );

    if (delayMs > 1000) {
        runLighthouseStage1();
    }

    lighthouseStartTimer = setTimeout(() => {
        lighthouseStartTimer = null;
        runLighthouseStage1();
        if (lighthouseConfig.intervalSec > 0) {
            lighthouseIntervalTimer = setInterval(runLighthouseStage1, lighthouseConfig.intervalSec * 1000);
        } else {
            lighthouseConfig.active = false;
            lighthouseConfig.nextPunchAt = null;
            broadcastTopology();
        }
    }, delayMs);

    broadcastTopology();
}

// ============================================================================
// UDP Socket Setup (Port 3000 / UDP_PORT & Optional Servant FPGA Port 5000)
// ============================================================================
const udp = dgram.createSocket('udp4');
udp.bind(UDP_PORT, '0.0.0.0', () => {
    const addr = udp.address();
    console.log(`Gateway UDP listening on ${addr.address}:${addr.port} for incoming FPGA & Lighthouse packets`);
});

udp.on('error', (err) => {
    console.error('[UDP SOCKET ERROR]', err);
    pushLog('UDP', 0, 'Error', err.message || String(err));
});

let fpgaRelayUdp = null;
if (ENABLE_LOCAL_FPGA_RELAY) {
    fpgaRelayUdp = dgram.createSocket('udp4');
    fpgaRelayUdp.on('error', (err) => {
        fpgaRelayUdpBound = false;
        console.warn(`[FPGA RELAY UDP :${FPGA_LISTEN_PORT}] Not bound (${err.code || err.message}); using primary UDP socket only.`);
    });
    fpgaRelayUdp.on('message', (msg, rinfo) => {
        if (handleControlMessage(msg, rinfo, fpgaRelayUdp, 'SERVANT_FPGA')) {
            return;
        }

        const senderAddr = `${rinfo.address}:${rinfo.port}`;
        const ringPeerParsed = parseAddressEntry(servantState.ringPeer, 5000);
        let imprintGwParsed = parseAddressEntry(servantState.imprintGw, 3000);
        // B2: Automatically track Starbucks NAT-translated UDP source port if sender IP matches imprinted Service Port
        const isFromRingPeer = Boolean(ringPeerParsed && senderAddr === ringPeerParsed.address);
        const isFromImprint = Boolean(
            imprintGwParsed &&
            (senderAddr === imprintGwParsed.address ||
             isSameEndpoint(senderAddr, imprintGwParsed.address) ||
             (rinfo.address === imprintGwParsed.host && !isFromRingPeer))
        );
        if (isFromImprint && imprintGwParsed && senderAddr !== imprintGwParsed.address) {
            servantState.imprintGw = senderAddr;
            imprintGwParsed = parseAddressEntry(senderAddr, rinfo.port);
        }

        let forwardTo = null;
        let routeTag = 'StandaloneEcho';

        // Case 1: Origin injection from imprinted Service Port -> enter FPGA Ring via ringPeer
        if (isFromImprint && ringPeerParsed) {
            servantState.originPendingCnt = Math.min(15, servantState.originPendingCnt + 1);
            resetServantOriginTimer();
            forwardTo = ringPeerParsed;
            routeTag = 'Imprint->RingPeer';
        // Case 2: Packet completed the full FPGA Ring and returned to its Origin Imprint FPGA -> return to Service Port
        } else if (!isFromImprint && imprintGwParsed && servantState.originPendingCnt > 0) {
            servantState.originPendingCnt = Math.max(0, servantState.originPendingCnt - 1);
            resetServantOriginTimer();
            forwardTo = imprintGwParsed;
            routeTag = 'RingReturn->ImprintGW';
        // Case 3: Transit hop (not origin, or no pending origin frame) -> forward along FPGA Ring
        } else if (!isFromImprint && ringPeerParsed) {
            forwardTo = ringPeerParsed;
            routeTag = 'RingTransit->Peer';
        // Case 4: Standalone fallback -> echo raw payload back to sender
        } else {
            forwardTo = { host: rinfo.address, port: rinfo.port, address: senderAddr };
            routeTag = 'StandaloneEcho';
        }

        const sendRawForward = (outBuf, destIp) => {
            fpgaRelayUdp.send(outBuf, forwardTo.port, destIp, (err) => {
                if (err) {
                    pushLog('FPGA-Ring', outBuf.length, 'Error', `${routeTag} -> ${destIp}:${forwardTo.port} (${err.message})`);
                } else {
                    const preview = outBuf.toString('utf8').replace(/[^\x20-\x7E]/g, '.').slice(0, 80);
                    pushLog('FPGA-Ring', outBuf.length, routeTag, `${senderAddr} -> ${destIp}:${forwardTo.port} (${preview})`);
                }
            });
        };

        bridgeThroughLocalHardwareFpga(msg, (outBuf, hwProcessed) => {
            if (hwProcessed) {
                routeTag += '+HW';
            }
            if (isIpv4Literal(forwardTo.host)) {
                sendRawForward(outBuf, forwardTo.host);
            } else {
                dns.lookup(forwardTo.host, { family: 4 }, (err, resolvedIp) => {
                    sendRawForward(outBuf, (!err && resolvedIp) ? resolvedIp : forwardTo.host);
                });
            }
        });
    });
    fpgaRelayUdp.bind(FPGA_LISTEN_PORT, '0.0.0.0', () => {
        fpgaRelayUdpBound = true;
        const addr = fpgaRelayUdp.address();
        console.log(`Servant FPGA Relay UDP listening on ${addr.address}:${addr.port}`);
        if (ENABLE_SERVANT_HELLO) {
            setTimeout(() => sendFpgaStage1Hello('STARTUP'), 250);
            servantHelloTimer = setInterval(() => sendFpgaStage1Hello('KEEPALIVE'), 15000);
        }
    });
}

// ============================================================================
// 4096-Bit x 1024-Deep FPGA BRAM Capture Reassembly ('?' Trigger Flush)
// ============================================================================
let bramCaptureState = null;

function finalizeBramCapture(senderIp, senderPort) {
    if (!bramCaptureState) return;
    const st = bramCaptureState;
    bramCaptureState = null;
    if (st.timer) clearTimeout(st.timer);

    const outDirs = [getUltraBaseDir()];
    const cwdUltra = path.join(process.cwd(), 'Ultra');
    if (!outDirs.includes(cwdUltra) && !/\\(program files|windows\\system32|appdata\\local\\programs)/i.test(process.cwd())) {
        outDirs.push(cwdUltra);
    }

    const lines = [
        `================================================================================`,
        `FPGA 4096-Bit (512-Byte) x 1024-Deep BRAM Capture Dump`,
        `Source FPGA: ${senderIp}:${senderPort} | Chunks Received: ${st.receivedChunks}/${st.totalChunks} (${st.buffer.length} bytes)`,
        `Captured Timestamp: ${new Date().toISOString()}`,
        `================================================================================`,
        ``
    ];

    for (let row = 0; row < 1024; row++) {
        const rowBuf = st.buffer.subarray(row * 512, (row + 1) * 512);
        let nonZero = false;
        for (let b = 0; b < 512; b++) {
            if (rowBuf[b] !== 0) { nonZero = true; break; }
        }
        if (!nonZero && row > 16 && row < 1020) continue;

        const dstMac = Array.from(rowBuf.subarray(0, 6)).map(x => x.toString(16).padStart(2, '0')).join(':');
        const srcMac = Array.from(rowBuf.subarray(6, 12)).map(x => x.toString(16).padStart(2, '0')).join(':');
        const ethType = ((rowBuf[12] << 8) | rowBuf[13]).toString(16).padStart(4, '0');
        const srcIp = `${rowBuf[26]}.${rowBuf[27]}.${rowBuf[28]}.${rowBuf[29]}`;
        const dstIp = `${rowBuf[30]}.${rowBuf[31]}.${rowBuf[32]}.${rowBuf[33]}`;
        const srcPort = (rowBuf[34] << 8) | rowBuf[35];
        const dstPort = (rowBuf[36] << 8) | rowBuf[37];
        const ipLen = (rowBuf[16] << 8) | rowBuf[17];
        const payEnd = Math.min(512, Math.max(42, 14 + ipLen));
        const asciiPay = rowBuf.subarray(42, Math.min(payEnd, 138)).toString('utf8').replace(/[^\x20-\x7E]/g, '.');
        const hopRole = (srcIp === dstIp)
            ? 'F -> F (SELF-RING)'
            : (dstPort === 5000 ? 'G -> F (INGRESS)' : 'F -> G (EGRESS)');

        lines.push(
            `[ROW ${String(row).padStart(4, '0')}] ${hopRole} | ${srcIp}:${srcPort} -> ${dstIp}:${dstPort} | Eth=${srcMac}->${dstMac} (0x${ethType}) | Len=${ipLen} | Payload="${asciiPay}"`
        );
    }

    let savedPath = '';
    for (const dir of outDirs) {
        try {
            fs.mkdirSync(dir, { recursive: true });
            const binFile = path.join(dir, 'BRAM_Capture_1024x512B.bin');
            const txtFile = path.join(dir, 'BRAM_Capture_1024x512B.txt');
            fs.writeFileSync(binFile, st.buffer);
            fs.writeFileSync(txtFile, lines.join('\n'), 'utf8');
            if (!savedPath) savedPath = txtFile;
        } catch (e) {}
    }

    pushLog('BRAM-Dump', st.buffer.length, 'Saved', `1024x512B (${st.receivedChunks}/${st.totalChunks} chunks) -> ${savedPath}`);
    const packet = JSON.stringify({
        type: 'fpgaRx',
        text: `[BRAM CAPTURE SAVED] 1024 x 512B (4096-bit) -> ${savedPath}`,
        length: st.buffer.length,
        ip: senderIp,
        port: senderPort
    });
    wsClients.forEach(ws => {
        try { if (ws.readyState === 1) ws.send(packet); } catch (e) {}
    });
}

function handleBramFlushPacket(msg, rinfo) {
    if (!Buffer.isBuffer(msg) || msg.length < 264) return false;
    if (msg[0] !== 0x42 || msg[1] !== 0x52 || msg[2] !== 0x41 || msg[3] !== 0x4D) return false; // "BRAM"

    const chunkIdx = msg.readUInt16BE(4);
    const totalChunks = msg.readUInt16BE(6) || 2048;
    if (chunkIdx >= totalChunks || totalChunks > 4096) return false;

    if (!bramCaptureState || chunkIdx === 0) {
        if (bramCaptureState && bramCaptureState.timer) clearTimeout(bramCaptureState.timer);
        bramCaptureState = {
            totalChunks,
            receivedChunks: 0,
            seen: new Uint8Array(totalChunks),
            buffer: Buffer.alloc(1024 * 512, 0),
            lastLogPct: 0,
            timer: null
        };
        pushLog('BRAM-Dump', 0, 'Receiving', `FPGA ${rinfo.address}:${rinfo.port} flushing 1024x512B (4096-bit) BRAM...`);
    }

    const offset = chunkIdx * 256;
    if (offset + 256 <= bramCaptureState.buffer.length) {
        msg.copy(bramCaptureState.buffer, offset, 8, 264);
    }
    if (!bramCaptureState.seen[chunkIdx]) {
        bramCaptureState.seen[chunkIdx] = 1;
        bramCaptureState.receivedChunks++;
    }

    const pct = Math.floor((bramCaptureState.receivedChunks * 100) / totalChunks);
    if (pct >= bramCaptureState.lastLogPct + 25 && pct < 100) {
        bramCaptureState.lastLogPct = pct;
        pushLog('BRAM-Dump', bramCaptureState.receivedChunks * 256, 'Progress', `BRAM Flush: ${bramCaptureState.receivedChunks}/${totalChunks} chunks (${pct}%)`);
    }

    if (bramCaptureState.timer) clearTimeout(bramCaptureState.timer);
    if (bramCaptureState.receivedChunks >= totalChunks || chunkIdx === totalChunks - 1) {
        finalizeBramCapture(rinfo.address, rinfo.port);
    } else {
        bramCaptureState.timer = setTimeout(() => {
            finalizeBramCapture(rinfo.address, rinfo.port);
        }, 600);
    }
    return true;
}

udp.on('message', (msg, rinfo) => {
    if (handleStunResponse(msg)) {
        return;
    }

    lastUdpRxTime = Date.now();
    const rtt = lastUdpTxTime ? `${lastUdpRxTime - lastUdpTxTime}ms` : 'unsolicited';

    if (handleBramFlushPacket(msg, rinfo)) {
        return;
    }

    if (handleControlMessage(msg, rinfo, udp, 'AA_GATEWAY')) {
        return;
    }

    if (IS_SERVICE_PORT && gatewayImprintConfig.connected) {
        const senderEndpoint = `${rinfo.address}:${rinfo.port}`;
        const canonicalImp = parseAddressEntry(gatewayImprintConfig.imprintFpga, 5000);
        const isSameHostImprint = Boolean(canonicalImp && rinfo.address === canonicalImp.host && rinfo.port !== UDP_PORT);
        if (isFromUpstreamRingFpga(rinfo)) {
            gatewayImprintConfig.upstreamFpgaAckTs = Date.now();
        } else if (isFromImprintFpga(rinfo) || isSameHostImprint || (!gatewayImprintConfig.upstreamFpga && rinfo.port === 5000)) {
            latchImprintFpgaLivePort(rinfo, 'FPGA_DATA_RX');
            markGatewayStage4Autonomous('FPGA_DATA_RX', senderEndpoint);
        }
    }

    const pkt = handleDirectoryPacket(msg);
    if (pkt) {
        const fromUpstream = isFromUpstreamRingFpga(rinfo);
        const echoInfo = onFragmentEchoed(pkt, msg);
        const isOwnEcho = Boolean(echoInfo && echoInfo.isOwnEcho);
        const allowSelfLoopReassemble = Boolean(echoInfo && echoInfo.selfLoopTest);

        // Policy C (0xAA56): Sender uses returning echo strictly as stop-and-wait ACK (except solo 1-FPGA selfLoopTest)!
        if (pkt.magic === MAGIC_RING_TAP && isOwnEcho && !allowSelfLoopReassemble) {
            return;
        }

        // Policy A (0xAA55): Private loopback directory belonging to ANOTHER Gateway in the alternating ring ->
        // relay raw UDP bytes onward through OUR imprinted FPGA immediately WITHOUT inspecting, reassembling, or saving!
        if (pkt.magic === MAGIC_LOOPBACK_DIR && !isOwnEcho && fromUpstream) {
            const relayKey = `CHUNK_RELAY:aa55:${pkt.transferId}:${pkt.packetNumber}:${pkt.totalPackets}`;
            relayRawBufferToImprintFpga(msg, 'LoopDir-Relay', relayKey, 100);
            return;
        }

        // Policy C (0xAA56): Search results & matched files from another Gateway ->
        // relay raw UDP chunk onward through OUR imprinted FPGA (completes ring so sender receives stop-and-wait ACK immediately!)
        // AND reassemble locally (files are only saved to disk if isForMe == true for the Query Originator!).
        if (pkt.magic === MAGIC_RING_TAP && !isOwnEcho && fromUpstream) {
            const relayKey = `CHUNK_RELAY:aa56:${pkt.transferId}:${pkt.packetNumber}:${pkt.totalPackets}`;
            relayRawBufferToImprintFpga(msg, 'RingFile-Relay', relayKey, 100);
        }

        const rKey = getReassemblyKey(pkt.magic, pkt.transferId, pkt.totalPackets);
        const completedExp = completedRingTransferKeys.get(rKey);
        if (completedExp && completedExp > Date.now()) {
            return; // Already reassembled & saved (late retry chunk relayed above for sender ACK)
        }

        const rebuilt = processDirectoryPacket(msg, pkt);
        if (rebuilt) {
            completedRingTransferKeys.set(rKey, Date.now() + 15000);
            if (completedRingTransferKeys.size > 128) {
                const now = Date.now();
                for (const [k, exp] of completedRingTransferKeys.entries()) {
                    if (exp <= now) completedRingTransferKeys.delete(k);
                }
            }
            try {
                const rx = JSON.parse(rebuilt.toString('utf8'));
                if (rx && rx.type === 'AA_RING_SEARCH_RESULT') {
                    handleRingSearchResultPayload(rx, `${rinfo.address}:${rinfo.port}`, rebuilt.length);
                    return;
                }
                if (rx && rx.type === 'ring_file') {
                    const myEndpoint = getEffectiveGatewayEndpoint();
                    const isForMe = (rx.searchId && ringSearchResults.has(rx.searchId))
                        || (rx.reqId && pendingFileRequests.has(rx.reqId))
                        || (rx.requestorSession && rx.requestorSession === SESSION_GATEWAY_ID)
                        || (!rx.requestorSession && rx.requestor && rx.requestor === myEndpoint);
                    if (!isForMe) {
                        console.log(`[RING-FILE] Ignored transit/echo transfer for ${rx.requestor || rx.requestorSession || 'other token owner'} (${rebuilt.length}B)`);
                        return;
                    }
                    const directoryObject = rx.package || rx;
                    const subTag = String(rx.searchId || rx.reqId || Date.now()).replace(/[^a-zA-Z0-9_-]/g, '');
                    const targetRoot = path.join(getUltraBaseDir(), 'RingFiles', subTag);
                    fs.mkdirSync(targetRoot, { recursive: true });
                    const savedFiles = [];
                    for (const file of (directoryObject.files || [])) {
                        const safeRel = path.normalize(file.path || 'file.bin').replace(/^(\.\.(\/|\\|$))+/, '');
                        const fullPath = path.join(targetRoot, safeRel);
                        if (!fullPath.startsWith(targetRoot + path.sep) && fullPath !== targetRoot) continue;
                        fs.mkdirSync(path.dirname(fullPath), { recursive: true });
                        const buf = Buffer.from(file.content || '', 'base64');
                        fs.writeFileSync(fullPath, buf);
                        const downloadId = crypto.randomBytes(6).toString('hex');
                        const mimeType = getMimeTypeForFile(safeRel);
                        let textPreview = '';
                        if (mimeType.startsWith('text/') && buf.length <= 4096) {
                            textPreview = buf.toString('utf8').slice(0, 500);
                        }
                        const rec = {
                            downloadId,
                            name: safeRel,
                            display: file.display || safeRel,
                            size: buf.length,
                            fullPath,
                            mimeType,
                            owner: rx.owner || `${rinfo.address}:${rinfo.port}`,
                            searchId: rx.searchId || '',
                            reqId: rx.reqId || '',
                            savedAt: Date.now()
                        };
                        receivedRingFiles.set(downloadId, rec);
                        if (receivedRingFiles.size > 200) {
                            const oldest = receivedRingFiles.keys().next().value;
                            receivedRingFiles.delete(oldest);
                        }
                        savedFiles.push({
                            downloadId,
                            name: rec.name,
                            display: rec.display,
                            size: rec.size,
                            mimeType: rec.mimeType,
                            textPreview
                        });
                    }
                    console.log(`[RING-FILE] Reassembled ${savedFiles.length} file(s) from ${rx.owner || rinfo.address} -> ${targetRoot}`);
                    pushLog('RingFile', rebuilt.length, 'Received', `${savedFiles.length} file(s) from ${rx.owner || rinfo.address} -> ${targetRoot}`);
                    pushEvent({
                        type: 'ringFileReceived',
                        searchId: rx.searchId || '',
                        reqId: rx.reqId || '',
                        owner: rx.owner || `${rinfo.address}:${rinfo.port}`,
                        from: `${rinfo.address}:${rinfo.port}`,
                        savedDir: targetRoot,
                        files: savedFiles
                    });
                    return;
                }
                // Policy A (0xAA55) private loopback directory: defense-in-depth session ownership check
                if (rx && rx.sessionId && rx.sessionId !== SESSION_GATEWAY_ID) {
                    console.log(`[DIRECTORY] Ignored Policy A loopback directory belonging to another session (${rx.sessionId})`);
                    return;
                }
                const directoryObject = rx.package || rx;
                const outDir = rebuildDirectory(path.dirname(getUltraBaseDir()), directoryObject);
                const fileCount = Array.isArray(directoryObject.files) ? directoryObject.files.length : 0;
                console.log(`[DIRECTORY] Reassembled ${fileCount} file(s) -> ${outDir} (${rebuilt.length} JSON bytes)`);
                pushLog('directory', rebuilt.length, 'Reassembled', `${fileCount} file(s) -> ${outDir}`);
                pushEvent({
                    type: 'fpgaRx',
                    text: `[DIRECTORY] Reassembled ${fileCount} file(s) (${rebuilt.length} bytes) -> ${outDir}`,
                    length: rebuilt.length,
                    ip: rinfo.address,
                    port: rinfo.port
                });
            } catch (ex) {
                console.error('[DIRECTORY] Reassembly/JSON parse error:', ex);
                pushLog('directory', rebuilt.length, 'Error', ex.message || String(ex));
            }
        }
        return;
    }

    // Alternating FPGA-Gateway Ring (Policy A plain-text / binary loopback & Policy B '?' isolation):
    // When a raw non-JSON, non-0xAA55/0xAA56 packet arrives from our upstream ring FPGA (F_{k-1}:5000):
    //  - Never relay '?' (0x3F) into our imprinted FPGA so BRAM debug flush stays strictly local to the queried FPGA.
    //  - If it matches our own pending outgoing loopback message -> display in UI and STOP.
    //  - Otherwise it belongs to another Gateway in the ring -> relay exact bytes straight into our imprinted FPGA!
    if (isFromUpstreamRingFpga(rinfo)) {
        if (msg.length >= 1 && msg[0] === 0x3F) {
            pushLog('BRAM-Guard', msg.length, 'Ignored Transit ?', `Stopped transit '?' from ${rinfo.address}:${rinfo.port} so local FPGA BRAM is not flushed`);
            return;
        }
        if (!consumeOwnPlainLoopback(msg)) {
            const plainHash = hashPayloadHex(msg);
            relayRawBufferToImprintFpga(msg, 'PlainLoop-Relay', `PLAIN_RELAY:${plainHash}`, 2000);
            pushLog('RingRelay', msg.length, 'Relayed', `Forwarded loopback packet from ${rinfo.address}:${rinfo.port} -> FPGA ${gatewayImprintConfig.imprintFpga}`);
            return;
        }
    }

    const text = msg.toString('utf8');
    const printable = /^[\x09\x0A\x0D\x20-\x7E]+$/.test(text);
    const display = printable ? text : msg.toString('hex');
    const hexPreview = msg.slice(0, 32).toString('hex').match(/.{1,2}/g)?.join(' ') || '';
    console.log(`[UDP RX @ ${new Date(lastUdpRxTime).toISOString()}] ${msg.length} bytes from ${rinfo ? (rinfo.address + ':' + rinfo.port) : 'unknown'} | rtt=${rtt}`);
    console.log(`[UDP RX DATA] ${display}`);
    console.log(`[UDP RX HEX(32)] ${hexPreview}`);
    pushLog('RX', msg.length, 'Received', display);

    // ------------------------------------------------------------------------
    // NAT Learning & Node Discovery (HELLO / Ticker packets)
    // ------------------------------------------------------------------------
    try {
        const trimmed = text.trim();
        let detectedNodeId = null;
        let nodeDetails = null;

        if (trimmed.startsWith('{') && trimmed.endsWith('}')) {
            const parsed = JSON.parse(trimmed);
            if (parsed.type === 'hello' || parsed.nodeId || parsed.node) {
                detectedNodeId = parsed.nodeId || parsed.node;
                nodeDetails = parsed;
            }
        } else if (trimmed.startsWith('HELLO') || /NodeID[=:]/i.test(trimmed)) {
            const m = trimmed.match(/NodeID[=:]\s*([^\s;]+)/i) || trimmed.match(/HELLO\s+([^\s;]+)/i);
            detectedNodeId = m ? m[1] : `Node_${rinfo.address}_${rinfo.port}`;
            nodeDetails = { raw: trimmed };
        }

        if (detectedNodeId) {
            const nodeEntry = {
                nodeId: detectedNodeId,
                publicIp: rinfo.address,
                publicPort: rinfo.port,
                lastSeen: Date.now(),
                details: nodeDetails
            };
            nodeRegistry.set(detectedNodeId, nodeEntry);
            console.log(`[Node Registry] Learned Node "${detectedNodeId}" at ${rinfo.address}:${rinfo.port}`);
            pushLog('Registry', msg.length, 'Node Online', `${detectedNodeId} @ ${rinfo.address}:${rinfo.port}`);
        }
    } catch (e) {}

    // Broadcast incoming FPGA packet to all connected browser WebSocket clients
    const packet = JSON.stringify({
        type: 'fpgaRx',
        text: display,
        length: msg.length,
        ip: rinfo.address,
        port: rinfo.port
    });

    wsClients.forEach(ws => {
        if (ws.readyState === 1) {
            ws.send(packet);
        }
    });
});

function checkWindowsFpgaRouteAndArp() {
    if (!IS_WINDOWS) return;
    exec('route print 192.168.1.* && netsh interface ipv4 show neighbors', { encoding: 'utf8', timeout: 3000 }, (e, out) => {
        if (!e && out) {
            const hasRoute = /192\.168\.1\.(100|0)/.test(out);
            const hasHostIp = getLocalIpSet().has(FPGA_HOST_IP);
            const hasArp = /192\.168\.1\.100\s+02-00-00-00-00-01/i.test(out);
            console.warn(`[UDP WATCHDOG DIAG] Host IP ${FPGA_HOST_IP} present: ${hasHostIp} | On-link route present: ${hasRoute} | Static ARP (${FPGA_MAC_DASH}) present: ${hasArp}`);
            if (!hasHostIp || !hasArp) {
                console.warn(`[UDP WATCHDOG FIX] Missing ${FPGA_HOST_IP}/24 or static ARP! Click "Setup Network" or run Node as Administrator so Src IP is ${FPGA_HOST_IP} and Dst MAC is ${FPGA_MAC_DASH}.`);
            }
        }
    });
}

function prepareFpgaTarget(rawHost, rawPort, callback) {
    const targetInfo = resolveFpgaTarget(rawHost, rawPort);
    if (targetInfo.blocked) {
        callback({ ...targetInfo, resolvedIp: '' });
        return;
    }

    function finishLookup() {
        if (isIpv4Literal(targetInfo.effectiveIp)) {
            callback({ ...targetInfo, resolvedIp: targetInfo.effectiveIp });
            return;
        }
        dns.lookup(targetInfo.effectiveIp, { family: 4 }, (dnsErr, resolvedIp) => {
            if (dnsErr || !resolvedIp) {
                const errMsg = `DNS lookup failed for ${targetInfo.effectiveIp}: ${dnsErr ? dnsErr.message : 'no IPv4 record'}`;
                console.warn(`[UDP TX DNS WARN] ${errMsg}`);
                callback({ ...targetInfo, resolvedIp: '', blocked: true, error: errMsg });
                return;
            }
            console.log(`[UDP TX DNS] ${targetInfo.effectiveIp} -> ${resolvedIp}`);
            if (isLocalhostHost(resolvedIp) || (isPrivateIpv4(resolvedIp) && !ALLOW_LOCAL_FPGA_LAN)) {
                const errMsg = `Blocked non-public resolved target ${targetInfo.effectiveIp} (${resolvedIp}) — all transfers must go over the Internet.`;
                console.warn(`[INTERNET-ONLY] ${errMsg}`);
                callback({ ...targetInfo, resolvedIp, blocked: true, error: errMsg });
                return;
            }
            callback({ ...targetInfo, effectiveIp: resolvedIp, resolvedIp });
        });
    }

    if (ALLOW_LOCAL_FPGA_LAN && IS_WINDOWS && targetInfo.effectiveIp === FPGA_HW_IP && (!getLocalIpSet().has(FPGA_HOST_IP) || !fpgaArpConfigured)) {
        console.log(`[UDP TX AUTO-SETUP] ${FPGA_HOST_IP} or static ARP ${FPGA_MAC_DASH} not yet active; auto-configuring FPGA network (preserving DHCP)...`);
        ensureFpgaNetworkConfigured(null, (setupErr, adapter) => {
            if (setupErr) {
                console.warn(`[UDP TX AUTO-SETUP WARN] Auto-setup failed on "${adapter}":`, setupErr.message);
            } else {
                console.log(`[UDP TX AUTO-SETUP OK] Configured ${FPGA_HOST_IP}/${FPGA_SUBNET_MASK} + static ARP ${FPGA_MAC_DASH} on "${adapter}".`);
            }
            finishLookup();
        });
        return;
    }

    finishLookup();
}

function sendUdpWithDiagnostics(payload, rawHost, rawPort, mode, sourceTag, callback) {
    const txStartedAt = Date.now();
    const tsIso = new Date(txStartedAt).toISOString();
    const asciiPreview = payload.toString('utf8').replace(/[^\x20-\x7E]/g, '.').slice(0, 64);
    const hexPreview = payload.slice(0, 32).toString('hex').match(/.{1,2}/g)?.join(' ') || '';

    console.log(`\n==================== [UDP TX START @ ${tsIso}] ====================`);
    console.log(`[UDP TX] Source: ${sourceTag} | Mode: ${mode} | Length: ${payload.length} bytes`);
    console.log(`[UDP TX] Requested Target: ${rawHost || '(default)'}:${rawPort || '(default)'}`);
    console.log(`[UDP TX] Preview ASCII(64): "${asciiPreview}"`);
    console.log(`[UDP TX] Preview HEX(32):   ${hexPreview}`);

    prepareFpgaTarget(rawHost, rawPort, (resolvedTarget) => {
        if (resolvedTarget.blocked) {
            const err = new Error(resolvedTarget.error || 'Blocked UDP target');
            console.warn(`[UDP TX BLOCKED] ${err.message}`);
            pushLog('Blocked', 0, 'Error', err.message);
            if (callback) callback(err, resolvedTarget);
            return;
        }

        lastUdpTxTime = Date.now();
        const txMarker = lastUdpTxTime;
        if (IS_SERVICE_PORT && (mode === 'text' || mode === 'random' || mode === 'pattern')) {
            trackOutgoingPlainLoopback(payload);
        }

        udp.send(payload, resolvedTarget.port, resolvedTarget.effectiveIp, (err) => {
            if (err) {
                console.error(`[UDP TX FAIL] ${resolvedTarget.effectiveIp}:${resolvedTarget.port} ->`, err);
                pushLog('Error', 0, 'Fail', err.toString());
                if (callback) callback(err, resolvedTarget);
                return;
            }

            let sockStr = '0.0.0.0:3000';
            try {
                const sa = udp.address();
                sockStr = `${sa.address}:${sa.port}`;
            } catch (e) {}

            console.log(`[UDP TX OK] Sent ${payload.length} bytes from ${sockStr} -> ${resolvedTarget.effectiveIp}:${resolvedTarget.port} (resolved: ${resolvedTarget.resolvedIp})`);

            setTimeout(() => {
                if (lastUdpRxTime < txMarker) {
                    console.warn(`[UDP WATCHDOG] No UDP reply received within 2000ms after TX to ${resolvedTarget.effectiveIp}:${resolvedTarget.port}.`);
                    if (ALLOW_LOCAL_FPGA_LAN && resolvedTarget.resolvedIp === FPGA_HW_IP) {
                        checkWindowsFpgaRouteAndArp();
                    }
                }
            }, 2000);

            if (callback) callback(null, resolvedTarget);
        });
    });
}

function findFpgaAdapter() {
    const ifNames = Object.keys(os.networkInterfaces());
    const ethFromOs = ifNames.filter(n => /ethernet/i.test(n));
    try {
        const output = execSync(
            'powershell "(Get-NetAdapter | Where-Object {$_.Status -eq \'Up\' -and $_.Name -like \'*Ethernet*\'} | Select-Object -ExpandProperty Name)"',
            { encoding: 'utf8', timeout: 4000 }
        );
        const upAdapters = output.split(/\r?\n/).map(s => s.trim()).filter(Boolean);
        const eth2 = upAdapters.find(n => /^ethernet\s*2$/i.test(n));
        if (eth2) return eth2;
        if (upAdapters.length > 0) return upAdapters[0];
    } catch (e) {}
    const osEth2 = ethFromOs.find(n => /^ethernet\s*2$/i.test(n));
    return osEth2 || ethFromOs[0] || 'Ethernet 2';
}

function normalizeAdapterName(rawAdapter) {
    const name = (rawAdapter || '').trim();
    if (!name || /detecting/i.test(name)) {
        return findFpgaAdapter();
    }
    const compact = name.replace(/\s+/g, '').toLowerCase();
    const ifKeys = Object.keys(os.networkInterfaces());
    const osMatch = ifKeys.find(k => k.replace(/\s+/g, '').toLowerCase() === compact);
    if (osMatch) return osMatch;

    if (IS_WINDOWS) {
        try {
            const output = execSync(
                'powershell "(Get-NetAdapter | Select-Object -ExpandProperty Name)"',
                { encoding: 'utf8', timeout: 4000 }
            );
            const allAdapters = output.split(/\r?\n/).map(s => s.trim()).filter(Boolean);
            const psMatch = allAdapters.find(k => k.replace(/\s+/g, '').toLowerCase() === compact);
            if (psMatch) return psMatch;
        } catch (e) {}
    }

    if (/^ethernet(\d+)$/i.test(name)) {
        return 'Ethernet ' + RegExp.$1;
    }
    return name;
}

function buildSetupNetworkSteps(adapter) {
    return [
        { cmd: `netsh interface ipv4 set interface "${adapter}" dhcpstaticipcoexistence=enabled store=active`, ignoreError: true },
        { cmd: `netsh interface ipv4 delete route 192.168.1.100/32 "${adapter}"`, ignoreError: true },
        { cmd: `netsh interface ipv4 delete route 192.168.1.0/24 "${adapter}"`, ignoreError: true },
        { cmd: `netsh interface ipv4 add address name="${adapter}" address=${FPGA_HOST_IP} mask=${FPGA_SUBNET_MASK} store=active`, ignoreError: false },
        { cmd: `netsh interface ipv4 delete neighbors "${adapter}" ${FPGA_HW_IP}`, ignoreError: true },
        { cmd: `netsh interface ipv4 add neighbors "${adapter}" ${FPGA_HW_IP} ${FPGA_MAC_DASH} store=active`, ignoreError: false },
        { cmd: `netsh advfirewall firewall delete rule name="AA_FPGA_UDP"`, ignoreError: true },
        { cmd: `netsh advfirewall firewall add rule name="AA_FPGA_UDP" dir=in action=allow protocol=UDP localport=3000,5000`, ignoreError: true }
    ];
}

function ensureFpgaNetworkConfigured(rawAdapter, callback) {
    let adapter;
    try {
        adapter = normalizeAdapterName(rawAdapter);
    } catch (err) {
        if (callback) callback(err, rawAdapter || '', []);
        return;
    }

    runNetshSteps(buildSetupNetworkSteps(adapter), (err, stepLogs) => {
        fpgaArpConfigured = !err;
        if (callback) callback(err, adapter, stepLogs);
    });
}

function purgeDisconnectedEthernetStaleRoutes() {
    if (!IS_WINDOWS) return;
    // If an Ethernet adapter was previously plugged into the Cable Modem and is now Disconnected,
    // Windows keeps its old public IP (AddressState=Deprecated) and /22-/23 route alive, which traps
    // UDP packets to the Cable Modem locally instead of routing them out over Wi-Fi!
    const psCmd = [
        '$disc = Get-NetAdapter | Where-Object { $_.Status -ne "Up" -and $_.Name -like "*Ethernet*" };',
        'foreach ($a in $disc) {',
        '  ipconfig /release "$($a.Name)" >$null 2>&1;',
        '  Get-NetIPAddress -InterfaceIndex $a.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue |',
        '    Where-Object { $_.IPAddress -notlike "169.254.*" } |',
        '    Remove-NetIPAddress -Confirm:$false -ErrorAction SilentlyContinue;',
        '  Get-NetRoute -InterfaceIndex $a.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue |',
        '    Where-Object { $_.DestinationPrefix -notlike "224.*" -and $_.DestinationPrefix -notlike "255.*" -and $_.DestinationPrefix -notlike "169.254.*" } |',
        '    Remove-NetRoute -Confirm:$false -ErrorAction SilentlyContinue;',
        '}'
    ].join(' ');
    exec(`powershell -NoProfile -Command "${psCmd.replace(/"/g, '\\"')}"`, { timeout: 6000 }, () => {});
}

function getDefaultGateway() {
    try {
        const out = execSync(
            'powershell -NoProfile -Command "$up = (Get-NetAdapter | Where-Object { $_.Status -eq \'Up\' }).ifIndex; (Get-NetRoute -DestinationPrefix \'0.0.0.0/0\' | Where-Object { $up -contains $_.ifIndex } | Sort-Object { $_.RouteMetric + $_.InterfaceMetric } | Select-Object -First 1).NextHop"',
            { encoding: 'utf8', timeout: 4000 }
        );
        return out.trim();
    } catch (e) {
        return null;
    }
}

// 10-byte in-payload fragment header (untouched by FPGA Ethernet/IP/UDP loopback):
// [0..2] 24-bit BE packetNumber (0..16,777,215)
// [3..5] 24-bit BE totalPackets (1..16,777,215)
// [6..7] 16-bit BE: upper 5 bits = transferId (0..31), lower 11 bits = dataLength (0..2047)
// [8..9] 16-bit BE magic: 0xAA55 = Policy A private loopback dir, 0xAA56 = Policy C ring-tap search/file
function buildDirectoryPacket(transferId, packetNumber, totalPackets, chunk, magic = MAGIC_LOOPBACK_DIR) {
    const header = Buffer.alloc(HEADER_SIZE);
    header.writeUIntBE(packetNumber, 0, 3);
    header.writeUIntBE(totalPackets, 3, 3);
    header.writeUInt16BE(((transferId & 0x1F) << 11) | (chunk.length & 0x07FF), 6);
    header.writeUInt16BE(magic & 0xFFFF, 8);
    return Buffer.concat([header, chunk]);
}

function handleDirectoryPacket(msg) {
    if (!Buffer.isBuffer(msg) || msg.length < HEADER_SIZE) return null;

    const magic = msg.readUInt16BE(8);
    if (magic !== MAGIC_LOOPBACK_DIR && magic !== MAGIC_RING_TAP) return null;

    const packetNumber = msg.readUIntBE(0, 3);
    const totalPackets = msg.readUIntBE(3, 3);
    const metaWord = msg.readUInt16BE(6);
    const transferId = (metaWord >>> 11) & 0x1F;
    const dataLength = metaWord & 0x07FF;

    if (totalPackets === 0 || packetNumber >= totalPackets) return null;
    if (HEADER_SIZE + dataLength > msg.length) return null;

    return {
        magic,
        transferId,
        packetNumber,
        totalPackets,
        dataLength,
        chunk: msg.subarray(HEADER_SIZE, HEADER_SIZE + dataLength)
    };
}

function getReassemblyKey(magic, transferId, totalPackets) {
    return `${(magic || MAGIC_LOOPBACK_DIR).toString(16)}_${transferId}_${totalPackets}`;
}

function processDirectoryPacket(msg, parsedPkt) {
    const pkt = parsedPkt || handleDirectoryPacket(msg);
    if (!pkt) return null;

    const key = getReassemblyKey(pkt.magic, pkt.transferId, pkt.totalPackets);
    const existing = reassemblyMap[key];

    if (!existing) {
        reassemblyMap[key] = {
            magic: pkt.magic,
            transferId: pkt.transferId,
            totalPackets: pkt.totalPackets,
            packets: new Array(pkt.totalPackets),
            received: 0,
            lastSeen: Date.now(),
            lastLoggedPct: 0
        };
    }

    const transfer = reassemblyMap[key];
    if (pkt.totalPackets !== transfer.totalPackets || pkt.packetNumber >= transfer.totalPackets) {
        return null;
    }
    transfer.lastSeen = Date.now();

    if (!transfer.packets[pkt.packetNumber]) {
        transfer.packets[pkt.packetNumber] = pkt.chunk;
        transfer.received++;
    }

    const pct = Math.floor((transfer.received * 100) / transfer.totalPackets);
    if (transfer.totalPackets <= 20 || transfer.received === transfer.totalPackets || pct >= transfer.lastLoggedPct + 10) {
        transfer.lastLoggedPct = pct;
        console.log(`Transfer ${key} : ${transfer.received}/${transfer.totalPackets} (${pct}%)`);
    }

    if (transfer.received !== transfer.totalPackets) return null;

    const assembledBuffer = Buffer.concat(transfer.packets);
    delete reassemblyMap[key];
    return assembledBuffer;
}

function hasReassemblyForTransferId(candidate) {
    const needle = `_${candidate}_`;
    return Object.keys(reassemblyMap).some(k => k.includes(needle));
}

function allocateTransferId() {
    for (let offset = 0; offset < 32; offset++) {
        const candidate = (nextTransferId + offset) & 0x1F;
        if (!activeTransfers.has(candidate) && !hasReassemblyForTransferId(candidate)) {
            nextTransferId = (candidate + 1) & 0x1F;
            return candidate;
        }
    }
    for (let offset = 0; offset < 32; offset++) {
        const candidate = (nextTransferId + offset) & 0x1F;
        if (!activeTransfers.has(candidate)) {
            nextTransferId = (candidate + 1) & 0x1F;
            return candidate;
        }
    }
    return null;
}

function sendCurrentFragment(state, immediate = false) {
    if (state.aborted || state.currentPacketIndex >= state.totalPackets) {
        return;
    }

    if (state.paceTimer) {
        clearTimeout(state.paceTimer);
        state.paceTimer = null;
    }

    const paceMs = immediate ? 0 : getEffectiveTxPaceMs();
    if (paceMs > 0) {
        state.paceTimer = setTimeout(() => {
            state.paceTimer = null;
            sendCurrentFragment(state, true);
        }, paceMs);
        return;
    }

    const idx = state.currentPacketIndex;
    const start = idx * DATA_SIZE;
    const end = Math.min(start + DATA_SIZE, state.payload.length);
    const chunk = state.payload.subarray(start, end);
    const packet = buildDirectoryPacket(state.transferId, idx, state.totalPackets, chunk, state.magic);

    if (state.timer) {
        clearTimeout(state.timer);
        state.timer = null;
    }

    const now = Date.now();
    lastUdpTxTime = now;
    state.packetSentAt = now;
    const timeoutMs = getEffectiveRetryTimeoutMs();
    udp.send(packet, state.targetPort, state.targetIp, (err) => {
        if (err) {
            console.error(`[TRANSFER ${state.transferId}] UDP send error on packet ${idx}/${state.totalPackets}:`, err);
            state.aborted = true;
            activeTransfers.delete(state.transferId);
            pushLog('directory', 0, 'Error', `Transfer ${state.transferId} send failed: ${err.message || err}`);
            pumpFragmentTxQueue();
            return;
        }
        if (state.aborted || state.currentPacketIndex !== idx) {
            return;
        }
        state.timer = setTimeout(() => handleFragmentTimeout(state, idx), timeoutMs);
    });
}

function handleFragmentTimeout(state, expectedIndex) {
    state.timer = null;
    if (state.aborted || state.currentPacketIndex !== expectedIndex) {
        return;
    }

    const timeoutMs = getEffectiveRetryTimeoutMs();
    if (state.retries < MAX_PACKET_RETRIES) {
        state.retries++;
        if (state.retries === 1 || state.retries === MAX_PACKET_RETRIES) {
            console.warn(`[TRANSFER ${state.transferId}] Timeout (${timeoutMs}ms) waiting for FPGA echo of packet ${expectedIndex + 1}/${state.totalPackets} (retry ${state.retries}/${MAX_PACKET_RETRIES})`);
        }
        sendCurrentFragment(state);
        return;
    }

    state.consecutiveFailures++;
    console.warn(`[TRANSFER ${state.transferId}] Packet ${expectedIndex + 1}/${state.totalPackets} unacknowledged after ${MAX_PACKET_RETRIES} retries`);
    pushLog('directory', 0, 'Warn', `Transfer ${state.transferId}: packet ${expectedIndex + 1}/${state.totalPackets} unacknowledged after ${MAX_PACKET_RETRIES} retries`);

    if (expectedIndex === 0 || state.consecutiveFailures >= MAX_CONSECUTIVE_FAILURES) {
        state.aborted = true;
        if (state.paceTimer) {
            clearTimeout(state.paceTimer);
            state.paceTimer = null;
        }
        activeTransfers.delete(state.transferId);
        delete reassemblyMap[getReassemblyKey(state.magic, state.transferId, state.totalPackets)];
        if (ALLOW_LOCAL_FPGA_LAN && state.resolvedIp === FPGA_HW_IP) {
            checkWindowsFpgaRouteAndArp();
        }
        const reason = `Transfer ${state.transferId} aborted: FPGA did not respond at packet ${expectedIndex + 1}/${state.totalPackets}`;
        console.error(`[TRANSFER ${state.transferId}] ${reason}`);
        pushLog('directory', 0, 'Error', reason);
        pumpFragmentTxQueue();
        return;
    }

    state.retries = 0;
    state.currentPacketIndex++;
    if (state.currentPacketIndex >= state.totalPackets) {
        activeTransfers.delete(state.transferId);
        pumpFragmentTxQueue();
    } else {
        sendCurrentFragment(state);
    }
}

function onFragmentEchoed(pkt, rawMsgBuf) {
    const now = Date.now();
    if (rawMsgBuf && Buffer.isBuffer(rawMsgBuf)) {
        const rawHash = hashPayloadHex(rawMsgBuf);
        const recent = recentOwnTransferKeys.get(rawHash);
        if (recent && recent.expiresAt > now) {
            return { isOwnEcho: true, selfLoopTest: Boolean(recent.selfLoopTest) }; // Late duplicate echo of our own recently completed chunk
        }
    }
    const state = activeTransfers.get(pkt.transferId);
    if (!state || state.aborted) return { isOwnEcho: false, selfLoopTest: false };
    if (pkt.magic !== state.magic || pkt.totalPackets !== state.totalPackets) {
        return { isOwnEcho: false, selfLoopTest: false };
    }
    // Verify exact chunk payload match so two Gateways sharing a 5-bit transferId never falsely match each other!
    const expectedStart = pkt.packetNumber * DATA_SIZE;
    const expectedEnd = Math.min(expectedStart + DATA_SIZE, state.payload.length);
    const expectedChunk = state.payload.subarray(expectedStart, expectedEnd);
    if (!pkt.chunk || !pkt.chunk.equals(expectedChunk)) {
        return { isOwnEcho: false, selfLoopTest: false };
    }
    const selfLoopTest = Boolean(state.meta && state.meta.selfLoopTest);
    // Duplicate echo of an earlier packet of our own active transfer
    if (pkt.packetNumber < state.currentPacketIndex) {
        return { isOwnEcho: true, selfLoopTest };
    }
    if (pkt.packetNumber !== state.currentPacketIndex) {
        return { isOwnEcho: false, selfLoopTest: false };
    }
    if (rawMsgBuf && Buffer.isBuffer(rawMsgBuf)) {
        recentOwnTransferKeys.set(hashPayloadHex(rawMsgBuf), { expiresAt: now + 15000, selfLoopTest });
        if (recentOwnTransferKeys.size > 256) {
            for (const [k, rec] of recentOwnTransferKeys.entries()) {
                if (rec.expiresAt <= now) recentOwnTransferKeys.delete(k);
            }
        }
    }

    if (state.timer) {
        clearTimeout(state.timer);
        state.timer = null;
    }
    if (state.paceTimer) {
        clearTimeout(state.paceTimer);
        state.paceTimer = null;
    }

    // Update adaptive intercontinental Ring RTT EWMA on clean (non-retried) echoes
    if (state.retries === 0 && state.packetSentAt) {
        const sampleMs = Math.max(1, Date.now() - state.packetSentAt);
        ringRttEwmaMs = ringRttEwmaMs > 0
            ? Math.round(ringRttEwmaMs * 0.7 + sampleMs * 0.3)
            : sampleMs;
    }

    state.retries = 0;
    state.consecutiveFailures = 0;
    state.currentPacketIndex++;

    const pct = Math.floor((state.currentPacketIndex * 100) / state.totalPackets);
    if (state.totalPackets >= 10 && pct >= state.lastProgressPct + 10 && state.currentPacketIndex < state.totalPackets) {
        state.lastProgressPct = pct;
        console.log(`[TRANSFER ${state.transferId}] TX progress: ${state.currentPacketIndex}/${state.totalPackets} (${pct}%)`);
        pushLog('directory', state.currentPacketIndex * DATA_SIZE, 'Progress', `Transfer ${state.transferId}: ${state.currentPacketIndex}/${state.totalPackets} (${pct}%)`);
    }

    if (state.currentPacketIndex >= state.totalPackets) {
        const elapsedMs = Date.now() - state.startedAt;
        activeTransfers.delete(state.transferId);
        console.log(`[TRANSFER ${state.transferId}] TX complete: ${state.totalPackets} packet(s), ${state.payload.length} bytes echoed in ${elapsedMs}ms (RTT~${ringRttEwmaMs}ms)`);
        pushLog('directory', state.payload.length, 'Sent', `Transfer ${state.transferId}: ${state.totalPackets} packets echoed in ${elapsedMs}ms (RTT~${ringRttEwmaMs}ms)`);
        pumpFragmentTxQueue();
    } else {
        sendCurrentFragment(state);
    }
    return { isOwnEcho: true, selfLoopTest };
}

function pumpFragmentTxQueue() {
    if (activeTransfers.size > 0 || fragmentTxQueue.length === 0) return;
    const job = fragmentTxQueue.shift();
    sendFragmentedPayload(job.payload, job.rawHost, job.rawPort, job.sourceTag, job.meta, job.onAcceptedCallback);
}

function queueFragmentedPayload(payload, rawHost, rawPort, sourceTag, meta, onAcceptedCallback) {
    if (activeTransfers.size > 0) {
        fragmentTxQueue.push({ payload, rawHost, rawPort, sourceTag, meta, onAcceptedCallback });
        return;
    }
    sendFragmentedPayload(payload, rawHost, rawPort, sourceTag, meta, onAcceptedCallback);
}

function sendFragmentedPayload(payload, rawHost, rawPort, sourceTag, meta, onAcceptedCallback) {
    const totalPackets = Math.max(1, Math.ceil(payload.length / DATA_SIZE));
    if (totalPackets > MAX_PACKET_COUNT) {
        const err = new Error(`Payload too large: ${payload.length} bytes requires ${totalPackets} packets (24-bit max is ${MAX_PACKET_COUNT})`);
        if (onAcceptedCallback) onAcceptedCallback(err);
        return;
    }

    const transferId = allocateTransferId();
    if (transferId === null) {
        const err = new Error('All 32 concurrent transfer IDs are busy; wait for an active transfer to complete.');
        if (onAcceptedCallback) onAcceptedCallback(err);
        return;
    }

    const magic = (meta && meta.magic) ? meta.magic : MAGIC_LOOPBACK_DIR;
    delete reassemblyMap[getReassemblyKey(magic, transferId, totalPackets)];

    const state = {
        transferId,
        magic,
        payload,
        totalPackets,
        currentPacketIndex: 0,
        retries: 0,
        consecutiveFailures: 0,
        targetIp: null,
        targetPort: null,
        resolvedIp: null,
        sourceTag,
        meta: meta || {},
        timer: null,
        paceTimer: null,
        packetSentAt: 0,
        lastProgressPct: 0,
        aborted: false,
        startedAt: Date.now()
    };
    activeTransfers.set(transferId, state);

    prepareFpgaTarget(rawHost, rawPort, (resolvedTarget) => {
        if (resolvedTarget.blocked) {
            state.aborted = true;
            activeTransfers.delete(transferId);
            const err = new Error(resolvedTarget.error || 'Blocked FPGA target');
            pushLog('Blocked', 0, 'Error', err.message);
            if (onAcceptedCallback) onAcceptedCallback(err);
            pumpFragmentTxQueue();
            return;
        }
        state.targetIp = resolvedTarget.effectiveIp;
        state.targetPort = resolvedTarget.port;
        state.resolvedIp = resolvedTarget.resolvedIp;

        console.log(`\n==================== [FRAGMENTED TX START] ====================`);
        console.log(`[TRANSFER ${transferId}] Source: ${sourceTag} | Magic: 0x${magic.toString(16).toUpperCase()} | Total: ${payload.length} bytes | Packets: ${totalPackets} (${DATA_SIZE}B data + ${HEADER_SIZE}B hdr = <=${UDP_PAYLOAD_SIZE}B UDP) -> ${state.targetIp}:${state.targetPort}`);
        pushLog('directory', payload.length, 'Sending', `Transfer ${transferId} (0x${magic.toString(16).toUpperCase()}): ${totalPackets} packet(s) -> ${state.targetIp}:${state.targetPort}`);

        if (onAcceptedCallback) {
            onAcceptedCallback(null, {
                ...resolvedTarget,
                transferId,
                magic,
                totalPackets,
                totalBytes: payload.length
            });
        }

        sendCurrentFragment(state);
    });
}

function assembleBufferWithMarkers(packetsArray) {
    const buffers = [];
    const missingMarker = Buffer.from('{MISSING PACKET}', 'utf8');

    for (let i = 0; i < packetsArray.length; i++) {
        if (packetsArray[i]) {
            buffers.push(packetsArray[i]);
        } else {
            buffers.push(missingMarker);
        }
    }
    return Buffer.concat(buffers);
}

function finalizeIncompleteTransfer(key) {
    const transfer = reassemblyMap[key];
    if (!transfer) return;
    const incompleteBuffer = assembleBufferWithMarkers(transfer.packets);
    const textOut = incompleteBuffer.toString('utf8');

    const targetDir = path.join(process.cwd(), 'Received');
    fs.mkdirSync(targetDir, { recursive: true });
    const dumpPath = path.join(targetDir, `corrupt_transfer_${key}.txt`);
    fs.writeFileSync(dumpPath, textOut, 'utf8');

    console.log(`Sweeper dumped missing-packet payload to: ${dumpPath}`);
    delete reassemblyMap[key];
}

function rebuildDirectory(basePath, directoryObject) {
    const rootPath = path.join(basePath, 'Ultra');
    fs.mkdirSync(rootPath, { recursive: true });

    for (const file of (directoryObject.files || [])) {
        const safeRel = path.normalize(file.path).replace(/^(\.\.(\/|\\|$))+/, '');
        const fullPath = path.join(rootPath, safeRel);
        if (!fullPath.startsWith(rootPath + path.sep) && fullPath !== rootPath) {
            continue;
        }
        fs.mkdirSync(path.dirname(fullPath), { recursive: true });
        fs.writeFileSync(fullPath, Buffer.from(file.content, 'base64'));
    }

    return rootPath;
}

const SKIP_SCAN_DIRS = new Set(['ultra', 'received', 'node_modules', '.git']);

function scanDirectory(rawPath) {
    const targetPath = (rawPath || '').trim().replace(/^["']|["']$/g, '');
    if (!targetPath) {
        throw new Error('Directory or file path is empty');
    }
    if (!fs.existsSync(targetPath)) {
        throw new Error(`Path not found: ${targetPath}`);
    }

    const rootStat = fs.statSync(targetPath);
    if (rootStat.isFile()) {
        const content = fs.readFileSync(targetPath).toString('base64');
        return {
            type: 'directory',
            root: path.basename(path.dirname(targetPath)),
            singleFile: true,
            timestamp: Date.now(),
            files: [{
                path: path.basename(targetPath),
                size: rootStat.size,
                content
            }]
        };
    }

    const files = [];

    function recurse(currentDir) {
        const entries = fs.readdirSync(currentDir, { withFileTypes: true });

        for (const entry of entries) {
            const fullPath = path.join(currentDir, entry.name);

            if (entry.isDirectory()) {
                if (SKIP_SCAN_DIRS.has(entry.name.toLowerCase())) {
                    continue;
                }
                recurse(fullPath);
            } else {
                try {
                    const fileStat = fs.statSync(fullPath);
                    const content = fs.readFileSync(fullPath).toString('base64');
                    files.push({
                        path: path.relative(targetPath, fullPath).replace(/\\/g, '/'),
                        size: fileStat.size,
                        content
                    });
                } catch (err) {
                    console.log('Skipping:', fullPath, err.message);
                }
            }
        }
    }

    recurse(targetPath);

    return {
        type: 'directory',
        root: path.basename(targetPath),
        timestamp: Date.now(),
        files
    };
}

// ============================================================================
// Multi-Tier NAT Discovery & Registration (UPnP -> NAT-PMP -> Traversal)
// ============================================================================
let activeNatMethod = 'NONE';
let natRefreshTimer = null;
let gatewayKeepaliveTimer = null;
let activeUpnpClient = null;
let activeNatPmpClient = null;

function tryUpnpMappings() {
    return new Promise((resolve) => {
        try {
            const client = natUpnp.createClient();
            activeUpnpClient = client;
            let finished = false;

            const timeout = setTimeout(() => {
                if (!finished) {
                    finished = true;
                    resolve(false);
                }
            }, 4000);

            client.externalIp((err, ip) => {
                if (!err && ip) {
                    externalPublicIp = ip;
                    console.log('[UPnP] External Public IP:', ip);
                    pushLog('UPnP', 0, 'Done', 'External IP: ' + ip);
                    broadcastTopology();
                }
            });

            const mappings = [
                { public: 9000, private: 9000, protocol: 'TCP', description: 'AA Gateway Caddy TLS (9000 TCP)', ttl: 3600 },
                { public: 3000, private: 3000, protocol: 'UDP', description: 'AA Gateway Node UDP (3000 UDP)', ttl: 3600 }
            ];
            if (ENABLE_LOCAL_FPGA_RELAY) {
                mappings.push({ public: 5000, private: 5000, protocol: 'UDP', description: 'AA Gateway Relay FPGA (5000 UDP)', ttl: 3600 });
            }

            let pending = mappings.length;
            let successCount = 0;

            mappings.forEach(m => {
                client.portMapping(m, (err) => {
                    const portDesc = `${m.protocol} ${m.public} -> ${typeof m.private === 'object' ? m.private.host + ':' + m.private.port : m.private}`;
                    if (!err) {
                        successCount++;
                        console.log(`[UPnP] Successfully mapped ${portDesc}`);
                        pushLog('UPnP', 0, 'Done', `Mapped ${portDesc}`);
                    } else {
                        // Fallback mapping for port 5000 directly to local machine if 3rd-party mapping is rejected
                        if (typeof m.private === 'object' && m.public === 5000) {
                            client.portMapping({
                                public: 5000,
                                private: 5000,
                                protocol: 'UDP',
                                description: 'AA Gateway Relay FPGA (5000 UDP)',
                                ttl: 3600
                            }, (retryErr) => {
                                if (!retryErr) {
                                    successCount++;
                                    console.log('[UPnP] Fallback UDP 5000 mapped to Gateway PC');
                                    pushLog('UPnP', 0, 'Done', 'Fallback mapped UDP 5000 to Gateway PC');
                                }
                            });
                        }
                    }

                    pending--;
                    if (pending <= 0 && !finished) {
                        clearTimeout(timeout);
                        finished = true;
                        resolve(successCount > 0);
                    }
                });
            });
        } catch (e) {
            resolve(false);
        }
    });
}

function tryNatPmpMappings() {
    return new Promise((resolve) => {
        if (!natpmp) return resolve(false);

        const gateway = getDefaultGateway();
        if (!gateway) return resolve(false);

        try {
            const client = natpmp.connect(gateway);
            activeNatPmpClient = client;
            let finished = false;

            const timeout = setTimeout(() => {
                if (!finished) {
                    finished = true;
                    try { client.close(); } catch (e) {}
                    resolve(false);
                }
            }, 3000);

            client.on('error', (err) => {
                console.warn('[NAT-PMP] Client error (falling back to traversal):', err && err.message ? err.message : err);
                if (!finished) {
                    finished = true;
                    clearTimeout(timeout);
                    try { client.close(); } catch (e) {}
                    resolve(false);
                }
            });

            client.externalIp((err, info) => {
                if (!err && info && info.ip) {
                    const extIp = info.ip.join('.');
                    externalPublicIp = extIp;
                    console.log('[NAT-PMP] External Public IP:', extIp);
                    pushLog('NAT-PMP', 0, 'Done', 'External IP: ' + extIp);
                    broadcastTopology();
                }
            });

            const mappings = [
                { type: 'tcp', private: 9000, public: 9000, ttl: 3600 },
                { type: 'udp', private: 3000, public: 3000, ttl: 3600 }
            ];
            if (ENABLE_LOCAL_FPGA_RELAY) {
                mappings.push({ type: 'udp', private: 5000, public: 5000, ttl: 3600 });
            }

            let pending = mappings.length;
            let successCount = 0;

            mappings.forEach(m => {
                client.portMapping(m, (err) => {
                    if (!err) {
                        successCount++;
                        console.log(`[NAT-PMP] Successfully mapped ${m.type.toUpperCase()} ${m.public}`);
                        pushLog('NAT-PMP', 0, 'Done', `Mapped ${m.type.toUpperCase()} ${m.public}`);
                    }
                    pending--;
                    if (pending <= 0 && !finished) {
                        clearTimeout(timeout);
                        finished = true;
                        resolve(successCount > 0);
                    }
                });
            });
        } catch (e) {
            resolve(false);
        }
    });
}

async function configureNatMappings() {
    console.log('[NAT] Probing router port mapping (UPnP -> NAT-PMP -> STUN/HTTPS Traversal)...');
    pushLog('NAT', 0, 'Info', 'Probing UPnP IGD & STUN public endpoint...');

    // Always probe STUN on the actual UDP socket (:3000) + HTTPS public IP fallback so Starbucks/Wi-Fi IPs appear immediately
    probeStunPublicEndpoint();
    probeHttpsPublicIp();

    // 1. Try UPnP IGD
    const upnpOk = await tryUpnpMappings();
    if (upnpOk) {
        activeNatMethod = 'UPnP';
        console.log('[NAT] Mode Selected: UPnP IGD');
        pushLog('NAT', 0, 'Done', 'Router configured via UPnP IGD');
        return 'UPnP';
    }

    // 2. Try NAT-PMP
    pushLog('NAT', 0, 'Info', 'UPnP unavailable, probing NAT-PMP...');
    const natPmpOk = await tryNatPmpMappings();
    if (natPmpOk) {
        activeNatMethod = 'NAT-PMP';
        console.log('[NAT] Mode Selected: NAT-PMP');
        pushLog('NAT', 0, 'Done', 'Router configured via NAT-PMP');
        return 'NAT-PMP';
    }

    // 3. Fallback to NAT Traversal Mode (STUN + HTTPS Caddy + UDP Hole Punching)
    activeNatMethod = 'TRAVERSAL';
    console.log('[NAT] Mode Selected: NAT Traversal (STUN UDP port discovery + HTTPS Caddy + Direct UDP hole punching)');
    pushLog('NAT', 0, 'Notice', 'Operating in NAT Traversal mode (STUN + HTTPS Caddy + Direct UDP hole punching)');
    return 'TRAVERSAL';
}

function cleanupNatMappings(callback) {
    stopLighthouseSchedule();
    if (natRefreshTimer) {
        clearInterval(natRefreshTimer);
        natRefreshTimer = null;
    }
    if (gatewayKeepaliveTimer) {
        clearInterval(gatewayKeepaliveTimer);
        gatewayKeepaliveTimer = null;
    }
    if (servantHelloTimer) {
        clearInterval(servantHelloTimer);
        servantHelloTimer = null;
    }
    if (servantState.originTimer) {
        clearTimeout(servantState.originTimer);
        servantState.originTimer = null;
    }
    if (hwBridgeUdp) {
        try { hwBridgeUdp.close(); } catch (e) {}
        hwBridgeUdp = null;
    }
    if (fpgaRelayUdp) {
        try { fpgaRelayUdp.close(); } catch (e) {}
    }

    if (activeUpnpClient) {
        console.log('[NAT] Cleaning up UPnP port mappings on exit...');
        const unmaps = [
            { public: 9000, protocol: 'TCP' },
            { public: 3000, protocol: 'UDP' }
        ];
        if (ENABLE_LOCAL_FPGA_RELAY) {
            unmaps.push({ public: 5000, protocol: 'UDP' });
        }
        unmaps.forEach(u => activeUpnpClient.portUnmapping(u, () => {}));
        setTimeout(() => {
            try { activeUpnpClient.close(); } catch (e) {}
            if (callback) callback();
        }, 1000);
        return;
    }

    if (activeNatPmpClient) {
        try { activeNatPmpClient.close(); } catch (e) {}
    }

    if (callback) callback();
}

process.on('SIGINT', () => cleanupNatMappings(() => process.exit(0)));
process.on('SIGTERM', () => cleanupNatMappings(() => process.exit(0)));

// ============================================================================
// Web Frontend Route (HTML - Role-Separated AA Lighthouse & Service Port UI)
// ============================================================================
function renderRoleHeaderHtml() {
    if (IS_LIGHTHOUSE) {
        return `
        <header class="header">
            <h1>AA LIGHTHOUSE</h1>
            <div class="meta-line">Version: <span class="badge">${APP_VERSION}</span> | Released: ${APP_RELEASE_DATE} | HTTP: ${HTTP_PORT} | UDP: ${UDP_PORT} | NAT Mode: <span id="natBadge" class="badge">PROBING</span></div>
            <div class="meta-line">Local IP(s): <span id="localIpBadge" class="badge">...</span> | Public IP: <span id="publicIpBadge" class="badge">...</span> | Date: <span id="currentDate"></span></div>
            <div class="meta-line">Lighthouse Schedule: <span id="schedBadge" class="badge">STOPPED</span> | Registered Gateways: <span id="gwCount">0</span> | Online FPGAs: <span id="fpgaCount">0</span> | Ring Links: <span id="ringCount">0</span> | Nodes: <span id="nodeCount">0</span></div>
            <div class="meta-line">Stage 1 Discovery, Stage 2 FPGA Ring Orchestration &amp; Stage 3 1:1 Imprint Controller</div>
        </header>`;
    }

    return `
        <header class="header">
            <h1>AA SERVICE PORT GATEWAY</h1>
            <div class="meta-line">Version: <span class="badge">${APP_VERSION}</span> | Released: ${APP_RELEASE_DATE} | HTTP: ${HTTP_PORT} | UDP: ${UDP_PORT} | FPGA Relay: <span id="fpgaRelayBadge" class="badge">CHECKING</span> | NAT Mode: <span id="natBadge" class="badge">PROBING</span></div>
            <div class="meta-line">Local IP(s): <span id="localIpBadge" class="badge">...</span> | Observed Public IP:Port: <span id="observedIpBadge" class="badge">PENDING</span> | External IP: <span id="publicIpBadge" class="badge">...</span> | Date: <span id="currentDate"></span></div>
            <div class="meta-line">Imprint Status: <span id="imprintBadge" class="badge">INIT</span> | Lighthouse: <span id="lighthouseTargetBadge" class="badge">${LIGHTHOUSE_HOST}:${LIGHTHOUSE_PORT}</span> | Nodes: <span id="nodeCount">0</span></div>
            <div class="meta-line">FPGA UDP Communication Service | FPGA Frame Payload Limit: 460 Bytes (auto-fragmented with 10B header)</div>
        </header>`;
}

function renderRolePanelsHtml() {
    if (IS_LIGHTHOUSE) {
        return `
        <div class="grid-panels">
            <fieldset id="lighthousePanel">
                <legend id="lighthouseLegend">AA Lighthouse Admin (Stage 1 Discovery, Stage 2 Ring &amp; Stage 3 Imprint)</legend>
                <form id="lighthouseForm" action="/lighthouse-config" method="POST" aria-labelledby="lighthouseLegend">
                    <div class="field">
                        <label for="aaPortsInput">Master List of All AA Service Port Gateways (Domains / IP:Port, one per line)</label>
                        <textarea id="aaPortsInput" name="aaPortsList" rows="3" autocorrect="off" autocapitalize="none" spellcheck="false"></textarea>
                    </div>
                    <div class="field">
                        <label for="servantFpgasInput">Master List of All Servant FPGA Ports (IP:Port, one per line — single Lighthouse per ring)</label>
                        <textarea id="servantFpgasInput" name="servantFpgaList" rows="3" autocorrect="off" autocapitalize="none" spellcheck="false"></textarea>
                    </div>
                    <div class="row">
                        <div class="field field-grow">
                            <label for="addFpgaInput">Register Single FPGA Public IP (Additive — does not overwrite other FPGAs)</label>
                            <input id="addFpgaInput" type="text" placeholder="e.g. 73.15.100.42:5000 or 84.162.55.19" autocorrect="off" autocapitalize="none" spellcheck="false">
                        </div>
                        <button type="button" id="addFpgaBtn">Register FPGA (+)</button>
                    </div>
                    <div class="row">
                        <div class="field">
                            <label for="punchIntervalInput">UDP Punch Interval (sec)</label>
                            <input class="short" id="punchIntervalInput" name="intervalSec" type="text" inputmode="numeric" value="15">
                        </div>
                        <div class="field">
                            <label for="punchTimeInput">Punch Time (NOW or HH:MM:SS)</label>
                            <input class="short" id="punchTimeInput" name="scheduledTime" type="text" value="NOW" autocorrect="off" autocapitalize="none" spellcheck="false">
                        </div>
                        <div class="field">
                            <label for="autoStopStage4Input">
                                <input id="autoStopStage4Input" name="autoStopOnStage4" type="checkbox" checked style="width:auto;margin-right:4px;">
                                Auto-Stop Schedule once Stage 4 achieved (Ships Safe in Port)
                            </label>
                        </div>
                    </div>
                    <div class="row">
                        <button type="submit">Save &amp; Start Schedule</button>
                        <button type="button" id="punchNowBtn">Send Punchthrough Now</button>
                        <button type="button" id="orchestrateRingBtn">Orchestrate Ring (Stage 2)</button>
                        <button type="button" id="stopScheduleBtn">Stop Schedule</button>
                        <button type="button" id="refreshTopoBtn">Refresh Topology</button>
                    </div>
                    <div id="lighthouseStatusLine" role="status" aria-live="polite" class="hint">Cycles: 0 | Next Punch: -</div>
                </form>
            </fieldset>
        </div>`;
    }

    return `
        <div class="grid-panels">
            <fieldset id="gatewayPanel">
                <legend id="gatewayLegend">AA Service Port Gateway (Stage 1 Lighthouse, Stage 3 Imprint &amp; Stage 2 Ring Peer)</legend>
                <form id="gatewayRingForm" action="/gateway-config" method="POST" aria-labelledby="gatewayLegend">
                    <div class="field">
                        <label for="lighthouseAddrInput">AA Lighthouse Address (IP:Port or Domain:Port)</label>
                        <input id="lighthouseAddrInput" name="lighthouseAddr" type="text" value="${LIGHTHOUSE_HOST}:${LIGHTHOUSE_PORT}" autocorrect="off" autocapitalize="none" spellcheck="false">
                    </div>
                    <div class="field">
                        <label for="imprintFpgaInput">Imprint FPGA Address (Stage 3 — leave blank to Disconnect)</label>
                        <input id="imprintFpgaInput" name="imprintFpga" list="onlineFpgasList" type="text" autocorrect="off" autocapitalize="none" spellcheck="false">
                        <datalist id="onlineFpgasList"></datalist>
                    </div>
                    <div class="field">
                        <label for="connectFpgaInput">Stage 2 Ring Peer FPGA (Assigned Automatically by Lighthouse)</label>
                        <input id="connectFpgaInput" name="connectFpga" type="text" class="readonly-input" readonly autocorrect="off" autocapitalize="none" spellcheck="false">
                    </div>
                    <div class="row">
                        <button type="submit">Apply Imprint (Stage 3)</button>
                        <button type="button" id="disconnectImprintBtn">Disconnect Imprint</button>
                        <button type="button" id="beaconNowBtn">Ping Lighthouse (Stage 1)</button>
                    </div>
                    <div id="gatewayStatusLine" role="status" aria-live="polite" class="hint">Imprint Status: Initializing...</div>
                </form>

                <search>
                    <form id="ringSearchForm" class="search-form" action="/ring-search" method="POST" aria-label="Search Connected FPGA Ring">
                        <div class="row">
                            <div class="field field-grow">
                                <label for="ringSearchInput">Search Connected FPGA Ring</label>
                                <input id="ringSearchInput" name="query" type="search" placeholder="filename, keyword, or node id" autocorrect="off" autocapitalize="none" spellcheck="false">
                            </div>
                            <label style="display:flex;align-items:center;gap:4px;margin-bottom:8px;">
                                <input id="ringSearchIncludeFiles" name="includeFiles" type="checkbox" checked style="width:auto;">
                                Return matching files
                            </label>
                            <button type="submit">Search Ring</button>
                        </div>
                        <div id="ringSearchResults" style="margin-top:6px;"></div>
                        <div id="ringReceivedFiles" style="margin-top:6px;"></div>
                    </form>
                </search>
            </fieldset>
        </div>

        <fieldset id="transferPanel" class="panel-spacer">
            <legend id="transferLegend">Allowed Directory, Direct FPGA Transfer &amp; Network Setup</legend>
            <div class="row">
                <div class="field field-grow">
                    <label for="directoryPath">Allowed Directory (Shared for Ring Search &amp; Loopback)</label>
                    <input id="directoryPath" name="directoryPath" value="${(allowedDirectoryPath || (IS_WINDOWS ? 'C:\\AA' : path.join(os.homedir(), 'AA'))).replace(/\\/g, '\\\\').replace(/"/g, '&quot;')}" autocorrect="off" autocapitalize="none" spellcheck="false">
                </div>
                <button type="button" id="setAllowedDirBtn">Set Allowed Dir</button>
            </div>
            <div class="row">
                <div class="field">
                    <label for="remoteIp">Remote FPGA Public IP</label>
                    <input class="short" id="remoteIp" name="remoteIp" value="" autocorrect="off" autocapitalize="none" spellcheck="false">
                </div>
                <div class="field">
                    <label for="remotePort">Remote FPGA UDP Port</label>
                    <input class="short" id="remotePort" name="remotePort" value="5000" inputmode="numeric">
                </div>
                ${IS_WINDOWS ? `<div class="field">
                    <label for="adapterName">Adapter</label>
                    <input class="short" id="adapterName" name="adapterName" value="Detecting..." autocorrect="off" autocapitalize="none" spellcheck="false">
                </div>` : ''}
            </div>
            <div class="field">
                <label for="textPayload">Text Payload</label>
                <textarea id="textPayload" name="textPayload" rows="3">ABCD</textarea>
            </div>
            <div class="row">
                <button type="button" id="remoteNodeBtn">Remote Node</button>
                ${IS_WINDOWS ? `<button type="button" id="detectAdapterBtn">Detect</button>
                <button type="button" id="setupNetworkBtn">Setup Network</button>
                <button type="button" id="releaseNetworkBtn">Release Network</button>` : ''}
                <button type="button" id="sendTextBtn">Send Text</button>
                <button type="button" id="sendRandomBtn">Send Random</button>
                <button type="button" id="sendDirBtn">Send Directory</button>
                <button type="button" id="refreshTopoBtn">Refresh Status</button>
            </div>
        </fieldset>`;
}

function renderRoleTopologyTableHtml() {
    if (IS_LIGHTHOUSE) {
        return `
<div tabindex="0" role="region" aria-labelledby="topologyCaption" class="table-wrapper table-wrapper-compact">
    <table>
        <caption id="topologyCaption">Live Lighthouse Topology &amp; Servant FPGAs</caption>
        <thead>
            <tr>
                <th>Gateway (AA Port) / FPGA Source</th>
                <th>Action / Role</th>
                <th>Imprinted FPGA / Node</th>
                <th>Ring Peer FPGA</th>
                <th>Stage 2 / Stage 3 Status</th>
                <th>Last Activity</th>
            </tr>
        </thead>
        <tbody id="topologyBody">
            <tr><td colspan="6">Loading topology...</td></tr>
        </tbody>
    </table>
</div>`;
    }

    return `
<div tabindex="0" role="region" aria-labelledby="topologyCaption" class="table-wrapper table-wrapper-compact">
    <table>
        <caption id="topologyCaption">Local Gateway &amp; Connected FPGA Ring</caption>
        <thead>
            <tr>
                <th>Endpoint</th>
                <th>Action</th>
                <th>Imprinted FPGA</th>
                <th>Ring Peer FPGA</th>
                <th>Link Status</th>
                <th>Last Activity</th>
            </tr>
        </thead>
        <tbody id="topologyBody">
            <tr><td colspan="6">Loading status...</td></tr>
        </tbody>
    </table>
</div>`;
}

function renderRoleScriptHtml() {
    if (IS_LIGHTHOUSE) {
        return `
let inputsInitialized = false;

function renderTopology(data) {
    if (!data || !data.gateway) return;
    document.getElementById("natBadge").textContent = data.gateway.natMode || "NONE";
    document.getElementById("localIpBadge").textContent = (data.gateway.localIps || []).join(", ") || "(none)";
    document.getElementById("publicIpBadge").textContent = data.gateway.externalIp || data.gateway.displayEndpoint || data.gateway.host || "-";
    document.getElementById("gwCount").textContent = (data.gateways || []).length;
    const allFpgas = data.servantFpgas || [];
    const verifiedFpgas = allFpgas.filter(f => Boolean(f.lastReplyTs || f.lastStage1Ts || f.lastReplyFrom));
    document.getElementById("fpgaCount").textContent = verifiedFpgas.length + " / " + allFpgas.length;
    document.getElementById("ringCount").textContent = (data.ringLinks || []).length;
    document.getElementById("nodeCount").textContent = (data.nodes || []).length;

    const schedBadge = document.getElementById("schedBadge");
    if (data.lighthouse && data.lighthouse.stage4AllReady && !data.lighthouse.active) {
        schedBadge.textContent = "STAGE 4 SAFE IN PORT (OK TO SWITCH OFF LIGHTHOUSE)";
        schedBadge.className = "badge badge-ok";
    } else if (data.lighthouse && data.lighthouse.active) {
        schedBadge.textContent = "ACTIVE (" + data.lighthouse.intervalSec + "s)";
        schedBadge.className = "badge badge-ok";
    } else {
        schedBadge.textContent = "STOPPED";
        schedBadge.className = "badge";
    }

    if (data.lighthouse) {
        const aaPortsEl = document.getElementById("aaPortsInput");
        const servantEl = document.getElementById("servantFpgasInput");
        const serverAaPortsStr = (data.lighthouse.aaPortsList || []).join("\\n");
        const serverServantStr = (data.lighthouse.servantFpgaList || []).join("\\n");
        if (!inputsInitialized) {
            inputsInitialized = true;
            if (aaPortsEl) aaPortsEl.value = serverAaPortsStr;
            if (servantEl) servantEl.value = serverServantStr;
            document.getElementById("punchIntervalInput").value = String(data.lighthouse.intervalSec ?? 15);
            document.getElementById("punchTimeInput").value = data.lighthouse.scheduledTime || "NOW";
            const autoStopEl = document.getElementById("autoStopStage4Input");
            if (autoStopEl) autoStopEl.checked = data.lighthouse.autoStopOnStage4 !== false;
        } else {
            // Live-sync AA Service Port List and Servant FPGA List on the Lighthouse form whenever nodes register/update
            if (aaPortsEl && document.activeElement !== aaPortsEl && serverAaPortsStr && aaPortsEl.value.trim() !== serverAaPortsStr.trim()) {
                aaPortsEl.value = serverAaPortsStr;
            }
            if (servantEl && document.activeElement !== servantEl && serverServantStr && servantEl.value.trim() !== serverServantStr.trim()) {
                servantEl.value = serverServantStr;
            }
        }
    }

    const nextPunch = (data.lighthouse && data.lighthouse.nextPunchAt)
        ? new Date(data.lighthouse.nextPunchAt).toLocaleTimeString()
        : "-";
    document.getElementById("lighthouseStatusLine").textContent =
        "Cycles: " + ((data.lighthouse && data.lighthouse.cycleCount) || 0) +
        " | Next Punch: " + nextPunch +
        " | Last Stage 1: " + (data.lighthouse && data.lighthouse.lastStage1Ts ? new Date(data.lighthouse.lastStage1Ts).toLocaleTimeString() : "-") +
        " | Last Stage 2: " + (data.lighthouse && data.lighthouse.lastStage2Ts ? new Date(data.lighthouse.lastStage2Ts).toLocaleTimeString() : "-") +
        " | Last Stage 3: " + (data.lighthouse && data.lighthouse.lastStage3Ts ? new Date(data.lighthouse.lastStage3Ts).toLocaleTimeString() : "-");

    const tbody = document.getElementById("topologyBody");
    tbody.textContent = "";
    const rows = [];

    (data.gateways || []).forEach(gw => {
        rows.push({
            gw: gw.gatewayAddr,
            action: gw.action || "-",
            imprint: gw.imprintFpga || "(disconnected)",
            peer: gw.connectFpga || "(none)",
            stage3: gw.status || "-",
            ts: gw.lastStage1ReplyTs ? new Date(gw.lastStage1ReplyTs).toLocaleTimeString() : "-"
        });
    });

    (data.servantFpgas || []).forEach(fpga => {
        const ringInfo = fpga.ringSize === 1 ? "SELF_RING (1-node)" : (fpga.ringSize > 1 ? ("RING (" + fpga.ringSize + "-node)") : (fpga.role || "SERVANT"));
        const isOnline = Boolean(fpga.lastReplyFrom || fpga.lastReplyTs || fpga.lastStage1Ts);
        rows.push({
            gw: "FPGA [" + (isOnline ? "ONLINE" : (fpga.source || "CONFIGURED")) + "] -> GW " + (fpga.assignedGateway || "unassigned"),
            action: ringInfo,
            imprint: fpga.numericAddr || fpga.fpgaAddr,
            peer: fpga.peerFpga || "(none)",
            stage3: isOnline
                ? ("ONLINE (Reply from " + (fpga.lastReplyFrom || fpga.numericAddr || fpga.fpgaAddr) + ")")
                : (fpga.lastCommandTs ? "WAITING_FPGA_REPLY (STAGE2_SENT)" : "IDLE"),
            ts: (fpga.lastReplyTs || fpga.lastStage1Ts || fpga.lastCommandTs) ? new Date(fpga.lastReplyTs || fpga.lastStage1Ts || fpga.lastCommandTs).toLocaleTimeString() : "-"
        });
    });

    if (rows.length === 0) {
        const emptyTr = document.createElement("tr");
        const emptyTd = document.createElement("td");
        emptyTd.colSpan = 6;
        emptyTd.textContent = "No AA Service Ports or Servant FPGAs registered yet.";
        emptyTr.appendChild(emptyTd);
        tbody.appendChild(emptyTr);
        return;
    }

    rows.forEach(r => {
        const tr = document.createElement("tr");
        appendCell(tr, "th", r.gw);
        appendCell(tr, "td", r.action);
        appendCell(tr, "td", r.imprint);
        appendCell(tr, "td", r.peer);
        appendCell(tr, "td", r.stage3);
        appendCell(tr, "td", r.ts);
        tbody.appendChild(tr);
    });
}

async function refreshTopology() {
    try {
        const r = await fetch("/topology");
        const data = await r.json();
        renderTopology(data);
    } catch (e) {}
}

document.getElementById("lighthouseForm").addEventListener("submit", async (e) => {
    e.preventDefault();
    const autoStopEl = document.getElementById("autoStopStage4Input");
    const r = await fetch("/lighthouse-config", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
            aaPortsList: document.getElementById("aaPortsInput").value,
            servantFpgaList: document.getElementById("servantFpgasInput").value,
            intervalSec: document.getElementById("punchIntervalInput").value,
            scheduledTime: document.getElementById("punchTimeInput").value,
            autoStopOnStage4: autoStopEl ? autoStopEl.checked : true,
            startSchedule: true
        })
    });
    renderTopology(await r.json());
});

document.getElementById("punchNowBtn").addEventListener("click", async () => {
    const autoStopEl = document.getElementById("autoStopStage4Input");
    const r = await fetch("/lighthouse-config", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
            aaPortsList: document.getElementById("aaPortsInput").value,
            servantFpgaList: document.getElementById("servantFpgasInput").value,
            intervalSec: document.getElementById("punchIntervalInput").value,
            scheduledTime: document.getElementById("punchTimeInput").value,
            autoStopOnStage4: autoStopEl ? autoStopEl.checked : true,
            triggerNow: true
        })
    });
    renderTopology(await r.json());
});

document.getElementById("orchestrateRingBtn").addEventListener("click", async () => {
    const r = await fetch("/lighthouse-ring", { method: "POST" });
    renderTopology(await r.json());
});

document.getElementById("addFpgaBtn").addEventListener("click", async () => {
    const inp = document.getElementById("addFpgaInput");
    const fpgaAddr = inp ? inp.value.trim() : "";
    if (!fpgaAddr) return;
    const r = await fetch("/lighthouse-register-fpga", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ fpgaAddr })
    });
    const d = await r.json();
    if (d && d.ok !== false) {
        if (inp) inp.value = "";
        renderTopology(d.topology || d);
    } else {
        alert((d && d.error) || "Failed to register FPGA");
    }
});

document.getElementById("stopScheduleBtn").addEventListener("click", async () => {
    const r = await fetch("/lighthouse-stop", { method: "POST" });
    renderTopology(await r.json());
});

document.getElementById("refreshTopoBtn").addEventListener("click", refreshTopology);

const evt = new EventSource("/events");
evt.onmessage = function(e) {
    const d = JSON.parse(e.data);
    if (d && d.operation) {
        addLog(d.ts || Date.now(), d.operation, d.bytes, d.status, d.message);
    }
};

window.addEventListener("load", () => {
    refreshTopology();
    setInterval(refreshTopology, 3000);
});`;
    }

    return `
let inputsInitialized = false;
let activeSearchId = "";

function fillRemoteFieldsFromAddr(addr) {
    const raw = String(addr || "").trim();
    if (!raw) return;
    const remoteIpEl = document.getElementById("remoteIp");
    const remotePortEl = document.getElementById("remotePort");
    const lastColon = raw.lastIndexOf(":");
    let h = raw;
    let p = "5000";
    if (lastColon > 0 && /^\\d+$/.test(raw.slice(lastColon + 1))) {
        h = raw.slice(0, lastColon).trim();
        p = raw.slice(lastColon + 1).trim();
    }
    if (remoteIpEl && document.activeElement !== remoteIpEl && h) remoteIpEl.value = h;
    if (remotePortEl && document.activeElement !== remotePortEl && p) remotePortEl.value = p;
}

function renderTopology(data) {
    if (!data || !data.gateway) return;
    document.getElementById("natBadge").textContent = data.gateway.natMode || "NONE";
    document.getElementById("fpgaRelayBadge").textContent = data.gateway.fpgaListenPort ? ("PORT " + data.gateway.fpgaListenPort) : "OFF";
    document.getElementById("localIpBadge").textContent = (data.gateway.localIps || []).join(", ") || "-";
    document.getElementById("observedIpBadge").textContent = data.gateway.observedPublicAddr || "PENDING (pinging Lighthouse)";
    document.getElementById("publicIpBadge").textContent = data.gateway.externalIp || "N/A";
    document.getElementById("nodeCount").textContent = (data.nodes || []).length;

    const imprintBadge = document.getElementById("imprintBadge");
    if (data.gateway.connected && data.gateway.imprintFpga) {
        if (data.gateway.stage4Autonomous || data.gateway.imprintFpgaAckTs) {
            imprintBadge.textContent = "STAGE4_AUTONOMOUS (LIGHTHOUSE CAN BE OFF)";
        } else {
            imprintBadge.textContent = "CONNECTED (PUNCHING)";
        }
        imprintBadge.className = "badge badge-ok";
    } else {
        imprintBadge.textContent = "DISCONNECTED";
        imprintBadge.className = "badge badge-off";
    }

    const lighthouseAddr = data.gateway.lighthouseTarget || data.gateway.lastLighthouseAddr || "-";
    document.getElementById("lighthouseTargetBadge").textContent = data.gateway.stage4Autonomous
        ? (lighthouseAddr + " (NOT NEEDED - STAGE 4 LOCKED)")
        : lighthouseAddr;

    const datalist = document.getElementById("onlineFpgasList");
    if (datalist) {
        datalist.textContent = "";
        (data.gateway.availableFpgas || []).forEach(f => {
            const opt = document.createElement("option");
            opt.value = f.numericAddr || f.fpgaAddr || "";
            opt.textContent = (f.numericAddr || f.fpgaAddr || "") + (f.ringPeer ? (" (RingPeer -> " + f.ringPeer + ")") : "");
            datalist.appendChild(opt);
        });
    }

    const lhInput = document.getElementById("lighthouseAddrInput");
    const imprintInput = document.getElementById("imprintFpgaInput");
    const dirInput = document.getElementById("directoryPath");
    const suggestedFpga = data.gateway.imprintFpga || (!data.gateway.userDisconnected ? (data.gateway.recommendedFpga || "") : "");

    if (!inputsInitialized) {
        inputsInitialized = true;
        if (lhInput) lhInput.value = lighthouseAddr === "-" ? "" : lighthouseAddr;
        if (imprintInput) imprintInput.value = suggestedFpga;
        if (dirInput && data.gateway.allowedDirectory) dirInput.value = data.gateway.allowedDirectory;
        if (suggestedFpga) fillRemoteFieldsFromAddr(suggestedFpga);
    } else {
        // Auto-populate Gateway form with FPGA IP from Lighthouse as soon as Lighthouse discovers it!
        if (imprintInput && document.activeElement !== imprintInput && !imprintInput.value.trim() && suggestedFpga) {
            imprintInput.value = suggestedFpga;
            fillRemoteFieldsFromAddr(suggestedFpga);
        } else if (data.gateway.imprintFpga && document.activeElement !== imprintInput && imprintInput.value.trim() !== data.gateway.imprintFpga) {
            imprintInput.value = data.gateway.imprintFpga;
            fillRemoteFieldsFromAddr(data.gateway.imprintFpga);
        }
    }
    const effectivePeer = data.gateway.assignedRingPeer || data.gateway.connectFpga || data.gateway.imprintFpga || "";
    document.getElementById("connectFpgaInput").value = effectivePeer;

    const paceNote = data.gateway.fpgaTxPaceMs ? (" | BRAM SLOWDOWN PACE: " + data.gateway.fpgaTxPaceMs + "ms") : "";
    const rttNote = data.gateway.ringRttEwmaMs ? (" | Ring RTT: ~" + data.gateway.ringRttEwmaMs + "ms") : "";
    document.getElementById("gatewayStatusLine").textContent =
        (data.gateway.connected
            ? (data.gateway.stage4Autonomous
                ? "STAGE 4 AUTONOMOUS -> Imprint: " + data.gateway.imprintFpga + " (Lighthouse can be switched off)"
                : "CONNECTED -> Imprint: " + data.gateway.imprintFpga)
            : (data.gateway.recommendedFpga
                ? "DISCONNECTED (Lighthouse FPGA available: " + data.gateway.recommendedFpga + " — click Apply Imprint)"
                : "DISCONNECTED (blank imprint)")) +
        " | Stage 2 Ring Peer: " + (effectivePeer || "(pending Lighthouse)") +
        " | Observed Self: " + (data.gateway.observedPublicAddr || "PENDING") +
        " | Allowed Dir: " + (data.gateway.allowedDirectory || "(default)") +
        rttNote + paceNote +
        " | Online FPGAs: " + ((data.gateway.availableFpgas || []).length);

    const tbody = document.getElementById("topologyBody");
    tbody.textContent = "";
    const rows = [{
        endpoint: (data.gateway.observedPublicAddr || data.gateway.displayEndpoint || (data.gateway.host + ":" + data.gateway.udpPort)) + " (self)",
        action: data.gateway.connected ? "CONNECT" : "DISCONNECT",
        imprint: data.gateway.imprintFpga || "(disconnected)",
        peer: effectivePeer || "(pending Stage 2)",
        status: data.gateway.stage4Autonomous
            ? "STAGE4_AUTONOMOUS (LIGHTHOUSE NOT NEEDED)"
            : (data.gateway.imprintFpgaAckTs ? "STAGE3_VERIFIED" : (data.gateway.connected ? "STAGE3_PENDING" : (data.gateway.observedPublicAddr ? "STAGE1_ONLINE" : "READY"))),
        ts: (data.gateway.imprintFpgaAckTs || data.gateway.lastStage3Ts || data.gateway.lastStage1Ts) ? new Date(data.gateway.imprintFpgaAckTs || data.gateway.lastStage3Ts || data.gateway.lastStage1Ts).toLocaleTimeString() : "-"
    }];

    (data.gateway.availableFpgas || []).forEach(f => {
        const addr = f.numericAddr || f.fpgaAddr || "";
        rows.push({
            endpoint: (f.online === false ? "Configured FPGA (" : "Online FPGA (") + (f.role || "RING_NODE") + ")",
            action: f.ringSize === 1 ? "1-NODE SELF RING" : (f.ringSize > 1 ? (f.ringSize + "-NODE RING") : (f.online === false ? "CONFIGURED" : "ONLINE")),
            imprint: addr,
            peer: f.ringPeer || "(pending)",
            status: f.assignedGateway ? ("IMPRINTED BY " + f.assignedGateway) : "AVAILABLE",
            ts: "-",
            selectableFpga: addr
        });
    });

    (data.nodes || []).forEach(n => {
        rows.push({
            endpoint: "Node: " + n.nodeId,
            action: "DISCOVERED",
            imprint: n.publicIp + ":" + n.publicPort,
            peer: effectivePeer || "(none)",
            status: "ONLINE",
            ts: n.lastSeen ? new Date(n.lastSeen).toLocaleTimeString() : "-"
        });
    });

    rows.forEach(r => {
        const tr = document.createElement("tr");
        appendCell(tr, "th", r.endpoint);
        appendCell(tr, "td", r.action);
        appendCell(tr, "td", r.imprint);
        appendCell(tr, "td", r.peer);
        appendCell(tr, "td", r.status);
        if (r.selectableFpga) {
            const td = document.createElement("td");
            const btn = document.createElement("button");
            btn.type = "button";
            btn.style.minWidth = "auto";
            btn.style.padding = "2px 6px";
            btn.textContent = "Imprint";
            btn.addEventListener("click", async () => {
                document.getElementById("imprintFpgaInput").value = r.selectableFpga;
                fillRemoteFieldsFromAddr(r.selectableFpga);
                const resp = await fetch("/gateway-config", {
                    method: "POST",
                    headers: { "Content-Type": "application/json" },
                    body: JSON.stringify({
                        lighthouseAddr: document.getElementById("lighthouseAddrInput").value,
                        imprintFpga: r.selectableFpga,
                        connectFpga: document.getElementById("connectFpgaInput").value
                    })
                });
                renderTopology(await resp.json());
            });
            td.appendChild(btn);
            tr.appendChild(td);
        } else {
            appendCell(tr, "td", r.ts);
        }
        tbody.appendChild(tr);
    });
}

async function refreshTopology() {
    try {
        const r = await fetch("/topology");
        const data = await r.json();
        renderTopology(data);
    } catch (e) {}
}

async function detectAdapter() {
    const el = document.getElementById("adapterName");
    if (!el) return;
    try {
        const r = await fetch("/adapter");
        if (r.ok) {
            el.value = await r.text();
        }
    } catch (e) {}
}

document.getElementById("gatewayRingForm").addEventListener("submit", async (e) => {
    e.preventDefault();
    const dirEl = document.getElementById("directoryPath");
    const r = await fetch("/gateway-config", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
            lighthouseAddr: document.getElementById("lighthouseAddrInput").value,
            imprintFpga: document.getElementById("imprintFpgaInput").value,
            connectFpga: document.getElementById("connectFpgaInput").value,
            allowedDirectory: dirEl ? dirEl.value.trim() : ""
        })
    });
    renderTopology(await r.json());
});

document.getElementById("disconnectImprintBtn").addEventListener("click", async () => {
    document.getElementById("imprintFpgaInput").value = "";
    const r = await fetch("/gateway-config", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
            lighthouseAddr: document.getElementById("lighthouseAddrInput").value,
            imprintFpga: "",
            connectFpga: "",
            userDisconnected: true
        })
    });
    renderTopology(await r.json());
});

document.getElementById("beaconNowBtn").addEventListener("click", async () => {
    const r = await fetch("/gateway-beacon", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
            lighthouseAddr: document.getElementById("lighthouseAddrInput").value
        })
    });
    renderTopology(await r.json());
});

function renderRingSearchResultEvent(d) {
    const box = document.getElementById("ringSearchResults");
    if (!box) return;
    if (d.searchId && d.searchId !== activeSearchId) {
        activeSearchId = d.searchId;
        box.textContent = "";
    }
    const header = document.createElement("div");
    header.style.fontWeight = "bold";
    header.style.marginTop = "4px";
    header.textContent = "Hits from " + (d.from || "Ring Node") + " (query: " + (d.query || "") + "):";
    box.appendChild(header);
    const list = Array.isArray(d.matches) ? d.matches : [];
    if (list.length === 0) {
        const empty = document.createElement("div");
        empty.className = "hint";
        empty.textContent = "  (no matches on this node)";
        box.appendChild(empty);
        return;
    }
    list.forEach(hit => {
        const row = document.createElement("div");
        row.style.margin = "2px 0";
        if (hit && typeof hit === "object" && hit.id) {
            const btn = document.createElement("button");
            btn.type = "button";
            btn.style.minWidth = "auto";
            btn.style.padding = "2px 6px";
            btn.textContent = (hit.kind === "directory" ? "Fetch DIR via FPGA: " : "Fetch via FPGA: ") + hit.display + (hit.size !== undefined ? (" (" + hit.size + " B)") : "");
            btn.addEventListener("click", async () => {
                btn.disabled = true;
                try {
                    await fetch("/ring-file-request", {
                        method: "POST",
                        headers: { "Content-Type": "application/json" },
                        body: JSON.stringify({ owner: hit.owner, ownerSession: hit.ownerSession || "", fileId: hit.id, display: hit.display })
                    });
                } finally {
                    setTimeout(() => { btn.disabled = false; }, 1500);
                }
            });
            row.appendChild(btn);
        } else {
            const span = document.createElement("span");
            span.textContent = "Tag: " + String(hit);
            row.appendChild(span);
        }
        box.appendChild(row);
    });
}

function renderRingFileReceivedEvent(d) {
    const box = document.getElementById("ringReceivedFiles");
    if (!box) return;
    const files = Array.isArray(d.files) ? d.files : [];
    if (files.length === 0) return;
    const hdr = document.createElement("div");
    hdr.style.fontWeight = "bold";
    hdr.style.marginTop = "4px";
    hdr.textContent = "Files returned over FPGA Ring from " + (d.owner || d.from || "Node") + ":";
    box.appendChild(hdr);
    files.forEach(f => {
        const row = document.createElement("div");
        row.style.margin = "2px 0";
        const link = document.createElement("a");
        link.href = "/ring-file-download/" + encodeURIComponent(f.downloadId);
        link.download = f.name || "file";
        link.textContent = "Download " + (f.display || f.name) + " (" + f.size + " B)";
        row.appendChild(link);
        if (f.textPreview) {
            const pre = document.createElement("pre");
            pre.style.margin = "2px 0 4px 8px";
            pre.style.padding = "4px";
            pre.style.background = "#f7f7f7";
            pre.style.border = "1px solid #ccc";
            pre.style.whiteSpace = "pre-wrap";
            pre.textContent = f.textPreview;
            row.appendChild(pre);
        }
        box.appendChild(row);
    });
}

document.getElementById("ringSearchForm").addEventListener("submit", async (e) => {
    e.preventDefault();
    const query = document.getElementById("ringSearchInput").value.trim();
    if (!query) return;
    const includeFilesEl = document.getElementById("ringSearchIncludeFiles");
    const includeFiles = includeFilesEl ? includeFilesEl.checked : false;
    const dirEl = document.getElementById("directoryPath");
    const directoryPath = dirEl ? dirEl.value.trim() : "";
    const resultsBox = document.getElementById("ringSearchResults");
    const filesBox = document.getElementById("ringReceivedFiles");
    if (resultsBox) resultsBox.textContent = "Searching FPGA Ring...";
    if (filesBox) filesBox.textContent = "";
    const r = await fetch("/ring-search", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ query, includeFiles, directoryPath })
    });
    const d = await r.json();
    if (d && d.searchId) activeSearchId = d.searchId;
    if (resultsBox) {
        if (d && !d.ok) {
            resultsBox.textContent = "Error: " + (d.error || "Search failed");
        } else if (resultsBox.textContent === "Searching FPGA Ring...") {
            resultsBox.textContent = "Query dispatched to FPGA Ring (" + (d.forwardedTo || "local") + ") — waiting for results...";
        }
    }
});

document.getElementById("remoteNodeBtn").addEventListener("click", async () => {
    const ip = document.getElementById("remoteIp").value.trim();
    const port = document.getElementById("remotePort").value.trim();
    const portNum = parseInt(port, 10) || 5000;
    document.getElementById("imprintFpgaInput").value = ip ? (ip + ":" + portNum) : "";
    await fetch("/remote-node", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ ip, port: portNum })
    });
    refreshTopology();
});

const detectAdapterBtnEl = document.getElementById("detectAdapterBtn");
if (detectAdapterBtnEl) detectAdapterBtnEl.addEventListener("click", detectAdapter);

const setupNetworkBtnEl = document.getElementById("setupNetworkBtn");
if (setupNetworkBtnEl) setupNetworkBtnEl.addEventListener("click", async () => {
    const adapterEl = document.getElementById("adapterName");
    const adapter = adapterEl ? adapterEl.value : "";
    const r = await fetch("/setup-network", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ adapter })
    });
    alert(await r.text());
});

const releaseNetworkBtnEl = document.getElementById("releaseNetworkBtn");
if (releaseNetworkBtnEl) releaseNetworkBtnEl.addEventListener("click", async () => {
    const adapterEl = document.getElementById("adapterName");
    const adapter = adapterEl ? adapterEl.value : "";
    const r = await fetch("/release-network", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ adapter })
    });
    alert(await r.text());
});

async function postFpga(obj) {
    let fpgaHost = (document.getElementById("remoteIp").value || "").trim();
    let fpgaPort = parseInt(document.getElementById("remotePort").value, 10) || 0;
    if (!fpgaHost) {
        const imprintVal = (document.getElementById("imprintFpgaInput").value || "").trim();
        if (imprintVal) {
            const lastColon = imprintVal.lastIndexOf(":");
            if (lastColon > 0 && /^\\d+$/.test(imprintVal.slice(lastColon + 1))) {
                fpgaHost = imprintVal.slice(0, lastColon).trim();
                fpgaPort = parseInt(imprintVal.slice(lastColon + 1), 10) || fpgaPort || 5000;
            } else {
                fpgaHost = imprintVal;
            }
        }
    }
    const bodyObj = { ...obj };
    if (fpgaHost) bodyObj.fpgaHost = fpgaHost;
    if (fpgaPort > 0) bodyObj.fpgaPort = fpgaPort;

    await fetch("/fpga", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(bodyObj)
    });
}

document.getElementById("sendTextBtn").addEventListener("click", () => {
    postFpga({ mode: "text", text: document.getElementById("textPayload").value });
});
document.getElementById("sendRandomBtn").addEventListener("click", () => {
    postFpga({ mode: "random" });
});
document.getElementById("sendDirBtn").addEventListener("click", () => {
    postFpga({ mode: "directory", directoryPath: document.getElementById("directoryPath").value });
});
document.getElementById("setAllowedDirBtn").addEventListener("click", async () => {
    const dir = (document.getElementById("directoryPath").value || "").trim();
    const r = await fetch("/allowed-directory", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ directoryPath: dir })
    });
    const d = await r.json();
    addLog(Date.now(), "AllowedDir", "-", d.exists ? "Saved" : "Saved (not found)", d.allowedDirectory || "(cleared)");
    refreshTopology();
});
document.getElementById("refreshTopoBtn").addEventListener("click", refreshTopology);

const evt = new EventSource("/events");
evt.onmessage = function(e) {
    const d = JSON.parse(e.data);
    if (!d) return;
    if (d.type === "ringSearchResult") {
        renderRingSearchResultEvent(d);
        return;
    }
    if (d.type === "ringFileReceived") {
        renderRingFileReceivedEvent(d);
        return;
    }
    if (d.operation) {
        addLog(d.ts || Date.now(), d.operation, d.bytes, d.status, d.message);
    }
};

window.addEventListener("load", () => {
    detectAdapter();
    refreshTopology();
    setInterval(refreshTopology, 3000);
});`;
}

app.get('/', (req, res) => {
    const pageTitle = IS_LIGHTHOUSE ? 'AA Lighthouse' : 'AA Service Port Gateway';
    const logCaption = IS_LIGHTHOUSE
        ? 'Lighthouse Event &amp; UDP Punchthrough Log'
        : 'Service Port &amp; FPGA Transfer Log';
    const startupMessage = IS_LIGHTHOUSE ? 'AA Lighthouse Ready' : 'AA Service Port Ready';

    res.send(`<!DOCTYPE html>
<html lang="en">
<head>
<link rel="icon" type="image/png" href="/favicon-96x96.png?aa=1">
<link rel="shortcut icon" href="/favicon.ico?aa=1">
<link rel="apple-touch-icon" href="/apple-touch-icon.png">
<link rel="manifest" href="/site.webmanifest">
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0, viewport-fit=cover">
<meta name="apple-mobile-web-app-capable" content="yes">
<title>${pageTitle}</title>
<style>
:root { --target-size: 28px; }
@media (pointer: coarse) { :root { --target-size: 44px; } }
html { scroll-padding-bottom: calc(2rem + env(safe-area-inset-bottom, 0px)); }
body { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 11px; margin: 0; padding: max(10px, env(safe-area-inset-top, 10px)) max(10px, env(safe-area-inset-right, 10px)) max(16px, env(safe-area-inset-bottom, 16px)) max(10px, env(safe-area-inset-left, 10px)); line-height: 1.4; overflow-wrap: break-word; }
* { box-sizing: border-box; }
img { max-inline-size: 100%; block-size: auto; }
:where(a, code) { overflow-wrap: anywhere; }
:where(button, input:not([type="checkbox"], [type="radio"]), textarea) { min-block-size: var(--target-size); }
.container { display: flex; flex-wrap: wrap; gap: 20px; align-items: flex-start; }
.logo { width: 160px; height: auto; border: 1px solid #888; }
.controls { flex: 1; min-width: 0; width: 100%; }
.grid-panels { display: grid; grid-template-columns: repeat(auto-fit, minmax(min(100%, 340px), 1fr)); gap: 12px; margin-top: 10px; }
fieldset { border: 1px solid #888; padding: 10px; margin: 0; min-inline-size: 0; }
legend { font-weight: bold; padding: 0 6px; }
.panel-spacer { margin-top: 12px; }
.search-form { margin-top: 8px; }
.field { display: flex; flex-direction: column; align-items: flex-start; gap: 3px; margin-bottom: 8px; }
.field-grow { flex: 1; min-width: 200px; }
.row { display: flex; flex-wrap: wrap; gap: 8px; align-items: flex-end; margin-bottom: 8px; }
input, textarea { width: 100%; max-width: 520px; font: inherit; font-size: max(1rem, 1em); padding: 5px; border: 1px solid #767676; }
input.short { width: 180px; }
.readonly-input { background: #f4f4f4; color: #333; }
input:focus-visible, textarea:focus-visible, button:focus-visible { outline: 2px solid #0b57d0; outline-offset: 2px; }
button { min-width: 120px; padding: 5px 10px; cursor: pointer; }
.header { font-weight: bold; }
.header h1 { font-size: 14px; margin: 0 0 4px 0; }
.meta-line { margin-bottom: 2px; }
.badge { display: inline-block; padding: 2px 6px; font-weight: bold; background: #eee; border: 1px solid #999; border-radius: 3px; }
.badge-ok { background: #dff5e1; border-color: #2e7d32; color: #1b5e20; }
.badge-off { background: #fdecea; border-color: #c62828; color: #8e0000; }
.table-wrapper { overflow: auto; max-width: 100%; max-height: 360px; margin-top: 10px; border: 1px solid #888; container-type: inline-size; }
.table-wrapper-compact { max-height: 220px; }
table { width: 100%; border-collapse: separate; border-spacing: 0; }
table caption { text-align: left; font-weight: bold; padding: 4px; }
thead th { position: sticky; top: 0; z-index: 1; background: #dddddd; }
th, td { border-right: 1px solid #bbb; border-bottom: 1px solid #bbb; padding: 4px 6px; text-align: left; white-space: nowrap; }
tbody th { position: sticky; left: 0; background: #fff; font-weight: normal; }
@container (width < 560px) {
    table, thead, tbody, tr, th, td { display: block; }
    thead { display: none; }
    tr { margin-bottom: 10px; border: 1px solid #aaa; }
    td { white-space: normal; }
}
.hint { color: #555; font-size: 10px; }
</style>
</head>
<body>
<main>
<div class="container">
    <img class="logo" src="/14ca538b.jpg" alt="AA">
    <div class="controls">
        ${renderRoleHeaderHtml()}
        ${renderRolePanelsHtml()}
    </div>
</div>

${renderRoleTopologyTableHtml()}

<div tabindex="0" role="region" aria-labelledby="logCaption" class="table-wrapper">
    <table>
        <caption id="logCaption">${logCaption}</caption>
        <thead>
            <tr>
                <th>Time</th>
                <th>Operation</th>
                <th>Bytes</th>
                <th>Status</th>
                <th>Message</th>
            </tr>
        </thead>
        <tbody id="logBody">
            <tr>
                <th>-</th>
                <td>Startup</td>
                <td>-</td>
                <td>Ready</td>
                <td>${startupMessage}</td>
            </tr>
        </tbody>
    </table>
</div>
</main>

<script>
document.getElementById("currentDate").textContent = new Date().toLocaleDateString();

function appendCell(tr, tag, text) {
    const el = document.createElement(tag);
    el.textContent = text === undefined || text === null ? "" : String(text);
    tr.appendChild(el);
}

function addLog(timestamp, operation, bytes, status, message) {
    const dt = new Date(timestamp);
    const ts = dt.toLocaleTimeString() + "." + String(dt.getMilliseconds()).padStart(3, "0");
    const body = document.getElementById("logBody");
    const tr = document.createElement("tr");
    appendCell(tr, "th", ts);
    appendCell(tr, "td", operation);
    appendCell(tr, "td", bytes);
    appendCell(tr, "td", status);
    appendCell(tr, "td", message);
    body.appendChild(tr);
    while (body.rows.length > 250) {
        body.deleteRow(0);
    }
    tr.scrollIntoView(false);
}

${renderRoleScriptHtml()}
</script>
</body>
</html>
`);
});

// ============================================================================
// REST API Endpoints
// ============================================================================
function requireLighthouse(req, res, next) {
    if (!IS_LIGHTHOUSE) {
        res.status(403).json({ error: 'Endpoint only available in AA_LIGHTHOUSE mode', role: AA_ROLE });
        return;
    }
    next();
}

function requireServicePort(req, res, next) {
    if (!IS_SERVICE_PORT) {
        res.status(403).json({ error: 'Endpoint only available in AA_SERVICE_PORT mode', role: AA_ROLE });
        return;
    }
    next();
}

app.get('/topology', (req, res) => {
    res.json(getTopologySnapshot());
});

app.post('/lighthouse-config', requireLighthouse, (req, res) => {
    const body = req.body || {};
    if (body.aaPortsList !== undefined) {
        const parsedPorts = parseAddressList(body.aaPortsList, 3000);
        if (parsedPorts.length > 0) {
            lighthouseConfig.aaPortsList = parsedPorts;
        } else {
            // Preserve actively registered Gateways from lighthouseTopology if the form field was empty
            const activeGws = [];
            for (const gw of lighthouseTopology.values()) {
                if (gw.gatewayAddr && gw.action !== 'DISCONNECT') {
                    const p = parseAddressEntry(gw.gatewayAddr, gw.gatewayUdpPort || 3000);
                    if (p && !activeGws.some(x => x.address === p.address)) activeGws.push(p);
                }
            }
            lighthouseConfig.aaPortsList = activeGws;
        }
    }
    if (body.servantFpgaList !== undefined) {
        lighthouseConfig.servantFpgaList = parseAddressList(body.servantFpgaList, 5000);
    }
    if (body.autoStopOnStage4 !== undefined) {
        lighthouseConfig.autoStopOnStage4 = Boolean(body.autoStopOnStage4);
    }
    if (body.scheduleSpec !== undefined && String(body.scheduleSpec).trim()) {
        const spec = String(body.scheduleSpec).trim();
        const parts = spec.split('@').map(s => s.trim());
        const secMatch = parts[0].match(/(\d+)/);
        if (secMatch) lighthouseConfig.intervalSec = Number(secMatch[1]);
        if (parts[1]) lighthouseConfig.scheduledTime = parts[1];
    }
    if (body.intervalSec !== undefined && body.intervalSec !== '') {
        lighthouseConfig.intervalSec = Math.max(0, Number(body.intervalSec) || 0);
    }
    if (body.scheduledTime !== undefined) {
        lighthouseConfig.scheduledTime = String(body.scheduledTime || 'NOW').trim() || 'NOW';
    }

    if (body.startSchedule) {
        startLighthouseSchedule();
    } else if (body.stopSchedule) {
        stopLighthouseSchedule();
    }

    if (body.triggerNow) {
        runLighthouseStage1();
    } else {
        notifyAllGatewaysStage1Ack();
        broadcastTopology();
    }

    res.json(getTopologySnapshot());
});

// C2: HTTPS Caddy (:9000) & HTTP (:3000) automatic Service Port IP:Port registration endpoint on Lighthouse
app.post('/lighthouse-register-gateway', requireLighthouse, async (req, res) => {
    const body = req.body || {};
    const xff = String(req.headers['x-forwarded-for'] || '').split(',')[0].trim();
    const sockIp = String((req.socket && req.socket.remoteAddress) || '').replace(/^::ffff:/, '').trim();
    const bodyIp = isIpv4Literal(body.publicIp) ? body.publicIp.trim() : (isIpv4Literal(body.gatewayHost) ? body.gatewayHost.trim() : '');
    const obsParsed = parseAddressEntry(body.observedPublicAddr, Number(body.publicUdpPort || body.gatewayUdpPort || 3000) || 3000);

    // Strictly prefer a public Internet IPv4 (never private LAN 192.168.x.x or 127.0.0.1!)
    let clientIp = '';
    if (isIpv4Literal(xff) && !isPrivateIpv4(xff)) {
        clientIp = xff;
    } else if (bodyIp && !isPrivateIpv4(bodyIp)) {
        clientIp = bodyIp;
    } else if (obsParsed && isIpv4Literal(obsParsed.host) && !isPrivateIpv4(obsParsed.host)) {
        clientIp = obsParsed.host;
    } else if (isIpv4Literal(sockIp) && !isPrivateIpv4(sockIp)) {
        clientIp = sockIp;
    } else if (ALLOW_LOCAL_FPGA_LAN && isIpv4Literal(sockIp) && !isLocalhostHost(sockIp)) {
        clientIp = sockIp;
    }

    const clientPort = Number(body.publicUdpPort || body.gatewayUdpPort || (obsParsed && obsParsed.port) || 3000) || 3000;
    if (!clientIp) {
        // Return available FPGAs even before Gateway's STUN completes, without polluting topology with 127.0.0.1/private LAN!
        res.json(buildLighthouseStage1AckPacket(''));
        return;
    }
    const senderAddr = `${clientIp}:${clientPort}`;
    const imprintParsed = parseAddressEntry(body.imprintFpga, 5000);
    const action = body.action || (imprintParsed ? 'CONNECT' : 'DISCONNECT');

    // B2/H4: Replace stale UDP port entries for the SAME gateway (matching imprintFpga or blank) when NAT rotates ports,
    // while preserving distinct Gateways behind the same public IP imprinted to different FPGAs!
    const targetImprintAddrHttp = imprintParsed ? imprintParsed.address : '';
    if (action === 'CONNECT' || !lighthouseTopology.has(senderAddr)) {
        const removedKeysHttp = new Set();
        for (const [gwKey, gwVal] of Array.from(lighthouseTopology.entries())) {
            if (gwKey !== senderAddr && (gwVal.gatewayHost === clientIp || gwKey.startsWith(`${clientIp}:`))) {
                const sameGateway = !targetImprintAddrHttp || !gwVal.imprintFpga || gwVal.imprintFpga === targetImprintAddrHttp;
                if (sameGateway) {
                    lighthouseTopology.delete(gwKey);
                    removedKeysHttp.add(gwKey);
                }
            }
        }
        lighthouseConfig.aaPortsList = lighthouseConfig.aaPortsList.filter(x => !removedKeysHttp.has(x.address));
        if (!lighthouseConfig.aaPortsList.some(x => x.address === senderAddr)) {
            const pEntry = parseAddressEntry(senderAddr, clientPort);
            if (pEntry) lighthouseConfig.aaPortsList.push(pEntry);
        }
    }

    const existingGw = lighthouseTopology.get(senderAddr);
    const isStage4 = Boolean(body.stage4Autonomous) || (existingGw && (existingGw.status === 'STAGE4_AUTONOMOUS' || existingGw.status === 'RING_CONFIRMED'));

    const gwEntry = {
        ...(existingGw || {}),
        gatewayAddr: senderAddr,
        gatewayHost: clientIp,
        gatewayHttpPort: body.gatewayHttpPort || 3000,
        gatewayUdpPort: clientPort,
        localIps: Array.isArray(body.localIps) ? body.localIps : [],
        action,
        imprintFpga: imprintParsed ? imprintParsed.address : '',
        connectFpga: (existingGw && existingGw.connectFpga) || (imprintParsed ? imprintParsed.address : ''),
        lastStage1ReplyTs: Date.now(),
        stage3SentToImprint: existingGw ? Boolean(existingGw.stage3SentToImprint) : false,
        status: imprintParsed ? (isStage4 ? 'STAGE4_AUTONOMOUS' : 'STAGE3_DISPATCHED') : (action === 'DISCONNECT' ? 'DISCONNECTED' : 'REGISTERED')
    };
    lighthouseTopology.set(senderAddr, gwEntry);

    pushLog(
        'Caddy-HTTPS-RX',
        0,
        action,
        `AA Service Port ${senderAddr} registered via HTTP/HTTPS Caddy -> imprint=${gwEntry.imprintFpga || '(blank)'}`
    );

    if (action === 'CONNECT' && imprintParsed) {
        await dispatchStage3ForGateway(senderAddr, imprintParsed);
    }

    sendLighthouseStage1AckToGateway(clientIp, clientPort, senderAddr);
    checkLighthouseStage4AutoStop();
    broadcastTopology();
    res.json(buildLighthouseStage1AckPacket(senderAddr));
});

app.post('/lighthouse-punch', requireLighthouse, (req, res) => {
    runLighthouseStage1();
    res.json(getTopologySnapshot());
});

app.post('/lighthouse-stop', requireLighthouse, (req, res) => {
    stopLighthouseSchedule();
    res.json(getTopologySnapshot());
});

app.post('/lighthouse-ring', requireLighthouse, async (req, res) => {
    await orchestrateLighthouseRing('HTTP_MANUAL');
    res.json(getTopologySnapshot());
});

// Additive FPGA registration on the single Lighthouse so multiple operators can register their FPGAs without overwriting each other
app.post('/lighthouse-register-fpga', requireLighthouse, async (req, res) => {
    const raw = String((req.body && (req.body.fpgaAddr || req.body.fpga || req.body.ip)) || '').trim();
    const parsed = parseAddressEntry(raw, 5000);
    if (!parsed) {
        res.status(400).json({ ok: false, error: 'Invalid FPGA address (expected public IP or IP:Port)' });
        return;
    }
    if (isLocalhostHost(parsed.host) || (isPrivateIpv4(parsed.host) && !ALLOW_LOCAL_FPGA_LAN)) {
        res.status(400).json({ ok: false, error: `Rejected non-public FPGA IP ${parsed.address} (Internet-only policy)` });
        return;
    }
    const existed = lighthouseConfig.servantFpgaList.some(x => x.address === parsed.address);
    if (!existed) {
        lighthouseConfig.servantFpgaList.push(parsed);
    }
    if (!onlineFpgas.has(parsed.address)) {
        onlineFpgas.set(parsed.address, {
            fpgaAddr: parsed.address,
            host: parsed.host,
            port: parsed.port,
            numericAddr: isIpv4Literal(parsed.host) ? parsed.address : parsed.address,
            source: 'REGISTERED',
            role: 'RING_NODE',
            lastSeen: Date.now()
        });
    }
    pushLog('Lighthouse-AddFPGA', 0, existed ? 'Updated' : 'Registered', `Servant FPGA ${parsed.address} (total=${lighthouseConfig.servantFpgaList.length})`);
    if (!lighthouseConfig.active) {
        startLighthouseSchedule();
    } else {
        runLighthouseStage1();
    }
    await orchestrateLighthouseRing('ADD_FPGA');
    res.json({ ok: true, fpgaAddr: parsed.address, existed, topology: getTopologySnapshot() });
});

app.post('/gateway-config', requireServicePort, (req, res) => {
    const body = req.body || {};
    if (body.allowedDirectory !== undefined) {
        setGatewayAllowedDirectory(body.allowedDirectory);
        pushLog('AllowedDir', 0, 'Configured', allowedDirectoryPath || '(cleared)');
    }
    const explicitDisconnect = Boolean(body.userDisconnected) || (!String(body.imprintFpga || '').trim() && gatewayImprintConfig.connected);
    syncGatewayImprint(body.imprintFpga, body.connectFpga, body.lighthouseAddr, { userDisconnected: explicitDisconnect });
    executeGatewayStage3Imprint('HTTP_GATEWAY_CONFIG');
    res.json(getTopologySnapshot());
});

app.post('/allowed-directory', requireServicePort, (req, res) => {
    const body = req.body || {};
    const dir = setGatewayAllowedDirectory(body.directoryPath !== undefined ? body.directoryPath : body.allowedDirectory);
    const exists = Boolean(dir && fs.existsSync(dir));
    pushLog('AllowedDir', 0, exists ? 'Saved' : 'Missing', dir || '(cleared)');
    broadcastTopology();
    res.json({ ok: true, allowedDirectory: dir, exists });
});

app.post('/gateway-beacon', requireServicePort, (req, res) => {
    const body = req.body || {};
    gatewayImprintConfig.userDisconnected = false;
    if (body.lighthouseAddr) {
        syncGatewayImprint(gatewayImprintConfig.imprintFpga, gatewayImprintConfig.connectFpga, body.lighthouseAddr);
    }
    sendGatewayStage1Beacon('MANUAL_PING');
    res.json(getTopologySnapshot());
});

app.post('/ring-search', requireServicePort, (req, res) => {
    const body = req.body || {};
    const result = runRingSearch(body.query || '', {
        includeFiles: Boolean(body.includeFiles),
        directoryPath: body.directoryPath || ''
    });
    res.json(result);
});

app.post('/ring-file-request', requireServicePort, (req, res) => {
    const body = req.body || {};
    const result = requestRingFile({
        owner: body.owner || body.node || '',
        ownerSession: body.ownerSession || '',
        fileId: body.fileId || '',
        display: body.display || ''
    });
    res.status(result.ok ? 200 : 400).json(result);
});

app.get('/ring-file-download/:id', requireServicePort, (req, res) => {
    const rec = receivedRingFiles.get(String(req.params.id || ''));
    if (!rec || !rec.fullPath || !fs.existsSync(rec.fullPath)) {
        res.status(404).send('File not found or expired');
        return;
    }
    res.setHeader('Content-Type', rec.mimeType || 'application/octet-stream');
    res.setHeader('Content-Disposition', `attachment; filename="${path.basename(rec.name).replace(/"/g, '')}"`);
    res.sendFile(rec.fullPath);
});

app.post('/ring-share', requireServicePort, (req, res) => {
    const text = (req.body && req.body.text) || '';
    const shareId = crypto.randomBytes(6).toString('hex');
    const origin = getEffectiveGatewayEndpoint();
    rememberControlKey(`SHARE:${shareId}`);
    const nextParsed = getImprintFpgaEntry();
    if (nextParsed) {
        const pkt = { type: 'AA_RING_SHARE', shareId, origin, originSession: SESSION_GATEWAY_ID, text: String(text).slice(0, 300), hops: 0, maxHops: 12, ts: Date.now() };
        sendControlUdp(udp, pkt, nextParsed.host, nextParsed.port, 'RingShare');
    }
    res.json({ ok: Boolean(nextParsed), shareId, forwardedTo: nextParsed ? nextParsed.address : null });
});

app.get('/nodes', (req, res) => {
    const nodes = Array.from(nodeRegistry.values());
    res.json({
        gatewayMode: activeNatMethod,
        count: nodes.length,
        nodes,
        connectedMachines: getTopologySnapshot().gateway
    });
});

app.get('/ws', (req, res) => {
    res.status(426).send('HTTP 426 Upgrade Required: WebSocket server is active. Please connect using wss:// or ws://');
});

app.post('/remote-node', requireServicePort, (req, res) => {
    const ip = (req.body && req.body.ip ? String(req.body.ip) : '').trim();
    const port = parseInt(req.body && req.body.port, 10) || 5000;
    if (ip) {
        syncGatewayImprint(`${ip}:${port}`, gatewayImprintConfig.connectFpga);
        pushLog('Remote', '-', 'Configured', `${REMOTE_FPGA_IP}:${REMOTE_FPGA_PORT}`);
    } else {
        syncGatewayImprint('', gatewayImprintConfig.connectFpga);
        pushLog('Remote', '-', 'Disconnected', 'Remote FPGA cleared');
    }
    executeGatewayStage3Imprint('HTTP_REMOTE_NODE');
    res.send(`Remote FPGA: ${REMOTE_FPGA_IP ? `${REMOTE_FPGA_IP}:${REMOTE_FPGA_PORT}` : 'DISCONNECTED'}`);
});

app.get('/adapter', requireServicePort, (req, res) => {
    if (!IS_WINDOWS) {
        res.status(400).send('Windows only feature');
        return;
    }
    try {
        res.send(findFpgaAdapter());
    } catch (err) {
        res.send('');
    }
});

app.post('/setup-network', requireServicePort, (req, res) => {
    if (!IS_WINDOWS) {
        res.status(400).send('Windows only feature');
        return;
    }

    ensureFpgaNetworkConfigured(req.body.adapter, (err, adapter, stepLogs) => {
        const summary = stepLogs.map(s => `${s.ok ? 'OK' : (s.ignoreError ? 'SKIP' : 'FAIL')}: ${s.cmd}${s.stderr ? ' | ' + s.stderr : ''}`).join('\n');
        console.log('[SETUP-NETWORK SUMMARY]\n' + summary);

        if (err) {
            res.status(500).send(
                'Setup failed (run as Administrator if access is denied)\n\n' +
                `Adapter: ${adapter}\n\n` +
                summary + '\n\nERROR:\n' + err.toString()
            );
            return;
        }

        // Verify resulting IP, route & neighbor table in console
        exec(`netsh interface ipv4 show addresses "${adapter}" && route print 192.168.1.* && netsh interface ipv4 show neighbors "${adapter}"`, { encoding: 'utf8', timeout: 4000 }, (vErr, vOut) => {
            console.log('[SETUP-NETWORK VERIFY]\n' + (vOut || (vErr ? vErr.message : '')));
        });

        pushLog('Setup', '-', 'Done', `FPGA Network Configured (${FPGA_HOST_IP}/24 + Static ARP, DHCP Coexistence)`);
        res.send(
            'FPGA Network Configured (DHCP Coexistence Enabled)\n\n' +
            `Adapter: ${adapter}\n` +
            `Host Coexistence IP: ${FPGA_HOST_IP} / ${FPGA_SUBNET_MASK}\n` +
            `FPGA Static ARP: ${FPGA_HW_IP} -> ${FPGA_MAC_DASH}\n` +
            'Firewall Rule: AA_FPGA_UDP (UDP 3000,5000)'
        );
    });
});

app.post('/release-network', requireServicePort, (req, res) => {
    if (!IS_WINDOWS) {
        res.status(400).send('Windows only feature');
        return;
    }
    let adapter;
    try {
        adapter = normalizeAdapterName(req.body.adapter);
    } catch (err) {
        res.status(500).send('Failed to locate active network adapter.\n\n' + err.toString());
        return;
    }

    fpgaArpConfigured = false;
    const steps = [
        { cmd: `netsh interface ipv4 delete route 192.168.1.100/32 "${adapter}"`, ignoreError: true },
        { cmd: `netsh interface ipv4 delete route 192.168.1.0/24 "${adapter}"`, ignoreError: true },
        { cmd: `netsh interface ipv4 delete neighbors "${adapter}" 192.168.1.100`, ignoreError: true },
        { cmd: `netsh interface ipv4 delete address name="${adapter}" addr=192.168.1.10`, ignoreError: true }
    ];

    runNetshSteps(steps, (err, stepLogs) => {
        const summary = stepLogs.map(s => `${s.ok ? 'OK' : 'SKIP'}: ${s.cmd}${s.stderr ? ' | ' + s.stderr : ''}`).join('\n');
        console.log('[RELEASE-NETWORK SUMMARY]\n' + summary);

        pushLog('Release', '-', 'Done', '192.168.1.10, Routes & Neighbor Removed (DHCP Preserved)');
        res.send(
            'Network Released (DHCP Preserved)\n\n' +
            `Adapter: ${adapter}\n` +
            'Removed 192.168.1.10, routes 192.168.1.100/32 & 192.168.1.0/24\n' +
            'Removed neighbor entry 192.168.1.100'
        );
    });
});

app.post('/fpga', requireServicePort, (req, res) => {
    let payload;
    try {
        if (req.body.mode === 'directory') {
            const targetDir = String(req.body.directoryPath || allowedDirectoryPath || lastDirectoryPath || '').trim();
            if (targetDir) setGatewayAllowedDirectory(targetDir);
            const packageObj = scanDirectory(targetDir);
            packageObj.sessionId = SESSION_GATEWAY_ID;
            packageObj.requestor = getEffectiveGatewayEndpoint();
            const json = JSON.stringify(packageObj);
            payload = Buffer.from(json, 'utf8');

            queueFragmentedPayload(
                payload,
                req.body.fpgaHost,
                req.body.fpgaPort,
                'HTTP POST /fpga (directory)',
                {
                    directoryPath: targetDir,
                    fileCount: packageObj.files.length,
                    magic: MAGIC_LOOPBACK_DIR
                },
                (err, info) => {
                    if (err) {
                        res.status(500).send(err.toString());
                        return;
                    }
                    res.send(
                        `Directory Transfer Started\n` +
                        `Transfer ID: ${info.transferId}\n` +
                        `Files: ${packageObj.files.length}\n` +
                        `Packets: ${info.totalPackets} (max ${DATA_SIZE}B data + ${HEADER_SIZE}B hdr = ${UDP_PAYLOAD_SIZE}B UDP)\n` +
                        `Bytes: ${payload.length}\n` +
                        `Target: ${info.effectiveIp}:${info.port}`
                    );
                }
            );
            return;
        } else if (req.body.mode === 'text') {
            payload = Buffer.from(req.body.text || '', 'utf8');
        } else if (req.body.mode === 'random') {
            payload = crypto.randomBytes(256);
        } else {
            payload = Buffer.alloc(256, 0x41);
        }
    } catch (ex) {
        res.status(500).send('ERROR: ' + ex.toString());
        return;
    }

    sendUdpWithDiagnostics(payload, req.body.fpgaHost, req.body.fpgaPort, req.body.mode, 'HTTP POST /fpga', (err, targetInfo) => {
        if (err) {
            res.status(500).send(err.toString());
            return;
        }
        pushLog(req.body.mode, payload.length, 'Sent', `UDP -> ${targetInfo.effectiveIp}:${targetInfo.port}`);
        res.send(`Payload Sent\n\nMode: ${req.body.mode}\nBytes: ${payload.length}\nTarget: ${targetInfo.effectiveIp}:${targetInfo.port}\n`);
    });
});

app.get('/events', (req, res) => {
    res.setHeader('Content-Type', 'text/event-stream');
    res.setHeader('Cache-Control', 'no-cache');
    res.setHeader('Connection', 'keep-alive');
    clients.push(res);
    req.on('close', () => {
        clients = clients.filter(c => c !== res);
    });
});

app.get('/ws-test', (req, res) => {
    res.setHeader('Content-Type', 'text/html');
    res.send('<h2>ws test ok</h2><p>Caddy to Node.js proxy is working!</p><p>Imprinted FPGA: ' + (gatewayImprintConfig.imprintFpga || 'pending Lighthouse') + '</p>');
});

// ============================================================================
// Server Listener & WebSocket Server
// ============================================================================
const httpServer = app.listen(HTTP_PORT, '0.0.0.0', () => {
    console.log(`Server (${AA_ROLE}) listening on http://localhost:${HTTP_PORT}`);
    purgeDisconnectedEthernetStaleRoutes();
    logNetworkDiagnostics('STARTUP');
    // Start NAT Discovery & Registration probing on startup
    configureNatMappings().then(mode => {
        console.log(`[NAT] Active mode determined: ${mode}`);
        broadcastTopology();
    });
    // Auto-refresh leases every 30 minutes
    natRefreshTimer = setInterval(() => {
        configureNatMappings();
    }, 30 * 60 * 1000);
    // Discover Observed Public IP:Port via STUN/HTTPS + register with Lighthouse until Stage 4 autonomous route is locked
    if (IS_SERVICE_PORT) {
        setTimeout(() => {
            probeStunPublicEndpoint();
            probeHttpsPublicIp();
            sendGatewayStage1Beacon('STARTUP');
        }, 500);
        gatewayKeepaliveTimer = setInterval(() => {
            if (isLighthouseNoLongerNeeded()) {
                // Full Stage 4 Autonomous (including upstream FPGA in 2+ FPGA rings): Lighthouse can be off
                sendDirectFpgaStage3Punch('STAGE4_KEEPALIVE');
                sendUpstreamFpgaPunch('STAGE4_KEEPALIVE');
            } else if (gatewayImprintConfig.connected && gatewayImprintConfig.imprintFpga) {
                // Keep pinging Lighthouse so NAT pinhole stays open until Lighthouse confirms 1-node ring or peer joins & locks upstream FPGA!
                sendGatewayStage1Beacon('KEEPALIVE');
                sendDirectFpgaStage3Punch('STAGE3_RETRY');
                sendUpstreamFpgaPunch('KEEPALIVE');
            } else {
                // Waiting for Lighthouse to discover & populate FPGA IP on Gateway form
                sendGatewayStage1Beacon('KEEPALIVE');
            }
        }, 12000);
    }
});

console.log('WebSocket endpoint active');

const wss = new WebSocketServer({
    server: httpServer
});

wss.on('error', console.error);

wss.on('headers', (headers, req) => {
    console.log('WS UPGRADE', req.url, req.socket.remoteAddress);
});

wss.on('connection', (ws, req) => {
    wsClients.add(ws);
    const clientIp = (req.socket && req.socket.remoteAddress) || 'remote';
    console.log('WebSocket connected:', clientIp);
    pushLog('Connect', '-', 'Done', 'WebSocket connected (' + clientIp + ')');

    try {
        ws.send(JSON.stringify({ type: 'gatewayTopology', ...getTopologySnapshot() }));
    } catch (e) {}

    ws.on('message', (data) => {
        try {
            const msg = JSON.parse(data.toString());
            console.log('WebSocket received:', msg);

            if (msg.mode === 'getTopology') {
                ws.send(JSON.stringify({ type: 'gatewayTopology', ...getTopologySnapshot() }));
                return;
            }

            if (!IS_SERVICE_PORT) {
                ws.send(JSON.stringify({
                    type: 'error',
                    message: 'Action only available in AA_SERVICE_PORT mode',
                    role: AA_ROLE
                }));
                return;
            }

            if (msg.mode === 'setGatewayConfig') {
                if (msg.allowedDirectory !== undefined) {
                    setGatewayAllowedDirectory(msg.allowedDirectory);
                    pushLog('AllowedDir', 0, 'Configured', allowedDirectoryPath || '(cleared)');
                }
                const explicitDisconnect = Boolean(msg.userDisconnected) || (!String(msg.imprintFpga || '').trim() && gatewayImprintConfig.connected);
                syncGatewayImprint(msg.imprintFpga, msg.connectFpga, msg.lighthouseAddr, { userDisconnected: explicitDisconnect });
                executeGatewayStage3Imprint('WS_GATEWAY_CONFIG');
                return;
            }

            if (msg.mode === 'setAllowedDirectory') {
                const dir = setGatewayAllowedDirectory(msg.directoryPath !== undefined ? msg.directoryPath : msg.allowedDirectory);
                const exists = Boolean(dir && fs.existsSync(dir));
                pushLog('AllowedDir', 0, exists ? 'Saved' : 'Missing', dir || '(cleared)');
                broadcastTopology();
                ws.send(JSON.stringify({ type: 'allowedDirectoryAck', ok: true, allowedDirectory: dir, exists }));
                return;
            }

            if (msg.mode === 'pingLighthouse') {
                gatewayImprintConfig.userDisconnected = false;
                if (msg.lighthouseAddr) {
                    syncGatewayImprint(gatewayImprintConfig.imprintFpga, gatewayImprintConfig.connectFpga, msg.lighthouseAddr);
                }
                sendGatewayStage1Beacon('WS_PING');
                return;
            }

            if (msg.mode === 'ringSearch') {
                const resSearch = runRingSearch(msg.query, {
                    includeFiles: Boolean(msg.includeFiles),
                    directoryPath: msg.directoryPath || ''
                });
                ws.send(JSON.stringify({ type: 'ringSearchAck', ...resSearch }));
                return;
            }

            if (msg.mode === 'ringFileRequest') {
                const resReq = requestRingFile({
                    owner: msg.owner || msg.node || '',
                    ownerSession: msg.ownerSession || '',
                    fileId: msg.fileId || '',
                    display: msg.display || ''
                });
                ws.send(JSON.stringify({ type: 'ringFileRequestAck', ...resReq }));
                return;
            }

            if (msg.mode === 'ringShare') {
                const shareId = crypto.randomBytes(6).toString('hex');
                rememberControlKey(`SHARE:${shareId}`);
                const nextParsed = getImprintFpgaEntry();
                if (nextParsed) {
                    const pkt = {
                        type: 'AA_RING_SHARE',
                        shareId,
                        origin: getEffectiveGatewayEndpoint(),
                        originSession: SESSION_GATEWAY_ID,
                        text: String(msg.text || '').slice(0, 300),
                        hops: 0,
                        maxHops: 12,
                        ts: Date.now()
                    };
                    sendControlUdp(udp, pkt, nextParsed.host, nextParsed.port, 'RingShare');
                }
                return;
            }

            let payload;
            if (msg.mode === 'directory') {
                const targetDir = String(msg.directoryPath || allowedDirectoryPath || lastDirectoryPath || '').trim();
                if (targetDir) setGatewayAllowedDirectory(targetDir);
                const packageObj = scanDirectory(targetDir);
                packageObj.sessionId = SESSION_GATEWAY_ID;
                packageObj.requestor = getEffectiveGatewayEndpoint();
                payload = Buffer.from(JSON.stringify(packageObj), 'utf8');

                queueFragmentedPayload(
                    payload,
                    msg.fpgaHost,
                    msg.fpgaPort,
                    'WS /ws (directory)',
                    {
                        directoryPath: targetDir,
                        fileCount: packageObj.files.length,
                        magic: MAGIC_LOOPBACK_DIR
                    },
                    (err) => {
                        if (err) {
                            pushLog('Error', 0, 'Fail', err.toString());
                        }
                    }
                );
                return;
            } else if (msg.mode === 'text') {
                payload = Buffer.from(msg.text || '', 'utf8');
            } else if (msg.mode === 'random') {
                payload = crypto.randomBytes(256);
            } else {
                payload = Buffer.from(msg.text || '', 'utf8');
            }

            sendUdpWithDiagnostics(payload, msg.fpgaHost, msg.fpgaPort, msg.mode || 'text', 'WS /ws', (err, targetInfo) => {
                if (!err) {
                    pushLog(msg.mode || 'text', payload.length, 'Sent', `UDP -> ${targetInfo.effectiveIp}:${targetInfo.port}`);
                }
            });
        } catch (err) {
            console.error('WebSocket message error:', err);
        }
    });

    ws.on('close', () => {
        wsClients.delete(ws);
        console.log('WebSocket disconnected');
        pushLog('Connect', '-', 'Closed', 'WebSocket disconnected');
    });

    ws.on('error', (err) => {
        console.error('WebSocket error:', err);
    });
});
