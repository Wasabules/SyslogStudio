/**
 * The demo's world: one small network, one evening.
 *
 * Written rather than recorded, and written to be READ. A screenshot of random
 * bytes proves the grid renders; it does not show anyone what the product is
 * for. So this is a night where a VPN concentrator starts failing, a switch
 * port flaps, someone brute-forces SSH against a jump host, and a backup runs
 * long — the kinds of things an operator opens a syslog viewer to find.
 *
 * Everything is derived from a fixed instant and a fixed sequence, so two runs
 * produce identical pixels. A clock-dependent fixture makes every screenshot a
 * diff.
 */

// The evening this all happens.
//
// Fixed for the screenshots: the images have to be reproducible, and a
// clock-relative timestamp would redraw every field that shows one, making
// every run a diff.
//
// The demo has the opposite need. A visitor arriving at a log viewer whose
// newest line is six months old reads it as broken, so there the same story is
// told as the hour that has just passed. The offsets are identical either way —
// only where the story is anchored changes.
const FIXED_EVENING = new Date('2026-03-17T21:42:10.000Z');

export const NOW = (typeof window !== 'undefined' && window.__SYSLOGSTUDIO_DEMO__)
  ? new Date()
  : FIXED_EVENING;

export const SEVERITY = {
  EMERGENCY: 0, ALERT: 1, CRITICAL: 2, ERROR: 3,
  WARNING: 4, NOTICE: 5, INFO: 6, DEBUG: 7,
};

const SEVERITY_LABELS = {
  0: 'Emergency', 1: 'Alert', 2: 'Critical', 3: 'Error',
  4: 'Warning', 5: 'Notice', 6: 'Info', 7: 'Debug',
};

const FACILITY_LABELS = {
  0: 'kernel', 1: 'user', 2: 'mail', 3: 'daemon', 4: 'auth', 5: 'syslog',
  6: 'lpr', 7: 'news', 8: 'uucp', 9: 'cron', 10: 'authpriv', 11: 'ftp',
  16: 'local0', 17: 'local1', 18: 'local2', 19: 'local3',
  20: 'local4', 21: 'local5', 22: 'local6', 23: 'local7',
};

/** The devices. A plausible small site, not a list of hostnames. */
export const HOSTS = [
  { host: 'fw-edge-01', ip: '10.10.0.1', role: 'perimeter firewall' },
  { host: 'sw-core-01', ip: '10.10.0.2', role: 'core switch' },
  { host: 'sw-access-03', ip: '10.10.0.23', role: 'access switch' },
  { host: 'vpn-gw-01', ip: '10.10.0.7', role: 'VPN concentrator' },
  { host: 'jump-01', ip: '10.10.1.15', role: 'bastion' },
  { host: 'app-prod-02', ip: '10.10.2.32', role: 'application server' },
  { host: 'db-prod-01', ip: '10.10.2.10', role: 'database' },
  { host: 'backup-01', ip: '10.10.3.4', role: 'backup server' },
];

/**
 * The evening, as a script.
 *
 * `at` is seconds before NOW, so the story reads in order here and arrives
 * newest-first in the viewer, which is how it is actually read.
 */
const SCRIPT = [
  // --- the quiet background any real feed has -----------------------------
  { at: 3600, host: 'sw-core-01', app: 'snmpd', sev: 6, fac: 3, msg: 'Connection from UDP: [10.10.9.5]:57221->[10.10.0.2]:161' },
  { at: 3540, host: 'app-prod-02', app: 'nginx', sev: 6, fac: 16, msg: '10.10.9.41 - - "GET /api/v2/health HTTP/1.1" 200 21 "-" "kube-probe/1.29"' },
  { at: 3480, host: 'db-prod-01', app: 'postgres', sev: 6, fac: 16, pid: '1284', msg: 'checkpoint complete: wrote 1842 buffers (1.4%); sync files=27, longest=0.019 s' },
  { at: 3420, host: 'jump-01', app: 'sshd', sev: 6, fac: 4, pid: '2291', msg: 'Accepted publickey for lmartin from 10.10.9.18 port 51422 ssh2: ED25519 SHA256:1sT0…' },
  { at: 3360, host: 'fw-edge-01', app: 'pf', sev: 5, fac: 16, msg: 'block in on igb0: 198.51.100.77.54021 > 10.10.0.1.23: Flags [S]' },

  // --- a port starts flapping --------------------------------------------
  { at: 3000, host: 'sw-access-03', app: 'mgmtd', sev: 4, fac: 23, msg: 'Interface GigabitEthernet1/0/14 changed state to down' },
  { at: 2988, host: 'sw-access-03', app: 'mgmtd', sev: 5, fac: 23, msg: 'Interface GigabitEthernet1/0/14 changed state to up' },
  { at: 2880, host: 'sw-access-03', app: 'mgmtd', sev: 4, fac: 23, msg: 'Interface GigabitEthernet1/0/14 changed state to down' },
  { at: 2868, host: 'sw-access-03', app: 'mgmtd', sev: 5, fac: 23, msg: 'Interface GigabitEthernet1/0/14 changed state to up' },
  { at: 2760, host: 'sw-access-03', app: 'mgmtd', sev: 3, fac: 23, msg: 'Port GigabitEthernet1/0/14 error-disabled: link-flap detected (7 transitions in 120 s)' },
  { at: 2745, host: 'sw-core-01', app: 'stpd', sev: 4, fac: 23, msg: 'Topology change received on VLAN 40 from port 1/0/2' },

  // --- someone knocking on SSH -------------------------------------------
  { at: 2400, host: 'jump-01', app: 'sshd', sev: 4, fac: 4, pid: '3310', msg: 'Failed password for invalid user admin from 203.0.113.44 port 40122 ssh2' },
  { at: 2394, host: 'jump-01', app: 'sshd', sev: 4, fac: 4, pid: '3311', msg: 'Failed password for invalid user oracle from 203.0.113.44 port 40188 ssh2' },
  { at: 2388, host: 'jump-01', app: 'sshd', sev: 4, fac: 4, pid: '3312', msg: 'Failed password for invalid user postgres from 203.0.113.44 port 40244 ssh2' },
  { at: 2382, host: 'jump-01', app: 'sshd', sev: 4, fac: 4, pid: '3313', msg: 'Failed password for root from 203.0.113.44 port 40301 ssh2' },
  { at: 2376, host: 'jump-01', app: 'sshd', sev: 4, fac: 4, pid: '3314', msg: 'Failed password for root from 203.0.113.44 port 40355 ssh2' },
  { at: 2370, host: 'jump-01', app: 'fail2ban', sev: 5, fac: 4, msg: 'NOTICE [sshd] Ban 203.0.113.44' },
  { at: 2364, host: 'fw-edge-01', app: 'pf', sev: 5, fac: 16, msg: 'block in on igb0: 203.0.113.44.40412 > 10.10.1.15.22: Flags [S]' },

  // --- the backup runs long ----------------------------------------------
  { at: 2100, host: 'backup-01', app: 'bacula-fd', sev: 6, fac: 16, msg: 'Start Backup JobId 4471, Job=Nightly.2026-03-17_20.00.00_14' },
  { at: 1800, host: 'backup-01', app: 'bacula-fd', sev: 4, fac: 16, msg: 'JobId 4471 running 30 min, 41% complete — slower than the 7-day average' },
  { at: 1500, host: 'db-prod-01', app: 'postgres', sev: 4, fac: 16, pid: '1284', msg: 'checkpoints are occurring too frequently (18 seconds apart)' },

  // --- the VPN concentrator degrades -------------------------------------
  { at: 1200, host: 'vpn-gw-01', app: 'ipsec', sev: 4, fac: 16, msg: 'IKE_SA rekeying failed for peer 198.51.100.12, retrying in 30 s' },
  { at: 1140, host: 'vpn-gw-01', app: 'ipsec', sev: 3, fac: 16, msg: 'IKE_SA rekeying failed for peer 198.51.100.12, retrying in 60 s' },
  { at: 1080, host: 'vpn-gw-01', app: 'ipsec', sev: 3, fac: 16, msg: 'tunnel to 198.51.100.12 torn down after 3 failed rekeys' },
  { at: 1020, host: 'vpn-gw-01', app: 'kernel', sev: 3, fac: 0, msg: 'crypto engine queue full, dropping 214 packets' },
  { at: 960, host: 'vpn-gw-01', app: 'kernel', sev: 2, fac: 0, msg: 'crypto engine reset: hardware acceleration disabled, falling back to software' },
  { at: 900, host: 'vpn-gw-01', app: 'ipsec', sev: 2, fac: 16, msg: 'CPU saturated: 41 tunnels renegotiating in software' },
  { at: 840, host: 'fw-edge-01', app: 'pf', sev: 4, fac: 16, msg: 'state table 78% full (78432/100000)' },

  // --- it gets worse ------------------------------------------------------
  { at: 600, host: 'vpn-gw-01', app: 'kernel', sev: 1, fac: 0, msg: 'Out of memory: Killed process 8821 (charon) total-vm:2841088kB' },
  { at: 588, host: 'vpn-gw-01', app: 'systemd', sev: 3, fac: 3, msg: 'strongswan.service: Main process exited, code=killed, status=9/KILL' },
  { at: 576, host: 'vpn-gw-01', app: 'systemd', sev: 5, fac: 3, msg: 'strongswan.service: Scheduled restart job, restart counter is at 1' },
  { at: 540, host: 'app-prod-02', app: 'nginx', sev: 3, fac: 16, msg: 'upstream timed out (110: Connection timed out) while reading response header from upstream' },
  { at: 528, host: 'app-prod-02', app: 'nginx', sev: 3, fac: 16, msg: '10.10.9.41 - - "POST /api/v2/orders HTTP/1.1" 504 167 "-" "checkout-svc/2.3"' },
  { at: 480, host: 'db-prod-01', app: 'postgres', sev: 4, fac: 16, pid: '1284', msg: 'FATAL: sorry, too many clients already' },

  // --- and then recovers --------------------------------------------------
  { at: 360, host: 'vpn-gw-01', app: 'ipsec', sev: 5, fac: 16, msg: 'charon started, 41 connections loaded' },
  { at: 300, host: 'vpn-gw-01', app: 'ipsec', sev: 6, fac: 16, msg: 'IKE_SA established with peer 198.51.100.12' },
  { at: 240, host: 'app-prod-02', app: 'nginx', sev: 6, fac: 16, msg: '10.10.9.41 - - "POST /api/v2/orders HTTP/1.1" 201 512 "-" "checkout-svc/2.3"' },
  { at: 180, host: 'sw-access-03', app: 'mgmtd', sev: 5, fac: 23, msg: 'Port GigabitEthernet1/0/14 recovered from error-disabled state' },
  { at: 120, host: 'backup-01', app: 'bacula-fd', sev: 6, fac: 16, msg: 'End Backup JobId 4471, Elapsed time=1:47:12, Files=284,119, Bytes=411,204,883,001' },
  { at: 60, host: 'db-prod-01', app: 'postgres', sev: 6, fac: 16, pid: '1284', msg: 'checkpoint complete: wrote 904 buffers (0.7%); sync files=14, longest=0.008 s' },
  { at: 20, host: 'jump-01', app: 'sshd', sev: 6, fac: 4, pid: '4102', msg: 'Accepted publickey for gkovacs from 10.10.9.22 port 52880 ssh2: ED25519 SHA256:9kQx…' },
];

const hostIP = (name) => (HOSTS.find((h) => h.host === name) || {}).ip || '10.10.0.99';

const pad = (n, w) => String(n).padStart(w, '0');

function rfc5424(msg) {
  const t = msg.timestamp.replace('Z', '.000Z');
  return `<${msg.facility * 8 + msg.severity}>1 ${t} ${msg.hostname} ${msg.appName} ` +
    `${msg.procID || '-'} - - ${msg.message}`;
}

/**
 * The messages, newest last — which is the order the application's own ring
 * buffer holds them in, so the demo feeds the store exactly what the backend
 * would.
 */
export const MESSAGES = SCRIPT
  .slice()
  .sort((a, b) => b.at - a.at)
  .map((e, i) => {
    const when = new Date(NOW.getTime() - e.at * 1000);
    const m = {
      id: `demo-${pad(i + 1, 4)}`,
      timestamp: when.toISOString().replace('.000Z', 'Z'),
      receivedAt: when.toISOString().replace('.000Z', 'Z'),
      severity: e.sev,
      severityLabel: SEVERITY_LABELS[e.sev],
      facility: e.fac,
      facilityLabel: FACILITY_LABELS[e.fac] || `local${e.fac - 16}`,
      hostname: e.host,
      appName: e.app,
      procID: e.pid || '',
      msgID: '',
      message: e.msg,
      sourceIP: hostIP(e.host),
      protocol: e.host === 'fw-edge-01' || e.host === 'vpn-gw-01' ? 'TCP' : 'UDP',
      structuredData: '',
      version: 1,
    };
    m.rawMessage = rfc5424(m);
    return m;
  });

/**
 * Message counts by severity LABEL, which is the shape ServerStats uses —
 * counted from the messages rather than asserted, so the dashboard can never
 * disagree with the list underneath it.
 */
export function messagesByLevel(messages = MESSAGES) {
  const counts = {};
  for (const m of messages) counts[m.severityLabel] = (counts[m.severityLabel] || 0) + 1;
  return counts;
}

/** Top sources, in the {hostname, count} shape the dashboard expects. */
export function topSources(messages = MESSAGES) {
  const byHost = new Map();
  for (const m of messages) byHost.set(m.hostname, (byHost.get(m.hostname) || 0) + 1);
  return [...byHost.entries()]
    .map(([hostname, count]) => ({ hostname, count }))
    .sort((a, b) => b.count - a.count || a.hostname.localeCompare(b.hostname))
    .slice(0, 8);
}

export const STATS = {
  totalMessages: MESSAGES.length,
  messagesByLevel: messagesByLevel(),
  topSources: topSources(),
  messagesPerSec: 7.4,
  bufferUsed: MESSAGES.length,
  bufferMax: 10000,
};

export const SERVER_CONFIG = {
  udpEnabled: true,
  tcpEnabled: true,
  tlsEnabled: false,
  udpPort: 514,
  tcpPort: 601,
  tlsPort: 6514,
  bindAddress: '',
  allowedSources: [],
  maxBuffer: 10000,
  certFile: '',
  keyFile: '',
  useSelfSigned: true,
  certOptions: {},
  mutualTLS: false,
  caFile: '',
  maxConnsPerIP: 128,
};

export const SERVER_STATUS = {
  running: true,
  udpRunning: true,
  tcpRunning: true,
  tlsRunning: false,
  config: SERVER_CONFIG,
};

export const ALERT_RULES = [
  {
    id: 'rule-ssh-bruteforce', name: 'SSH brute force', enabled: true,
    pattern: 'Failed password', useRegex: false,
    minSeverity: SEVERITY.WARNING, hostname: '', appName: 'sshd', cooldown: 60,
  },
  {
    id: 'rule-critical', name: 'Critical and above', enabled: true,
    pattern: '', useRegex: false,
    minSeverity: SEVERITY.CRITICAL, hostname: '', appName: '', cooldown: 30,
  },
  {
    id: 'rule-linkflap', name: 'Port flapping', enabled: true,
    pattern: 'link-flap|error-disabled', useRegex: true,
    minSeverity: SEVERITY.ERROR, hostname: 'sw-access-03', appName: '', cooldown: 300,
  },
  {
    id: 'rule-oom', name: 'Out of memory', enabled: false,
    pattern: 'Out of memory', useRegex: false,
    minSeverity: SEVERITY.ALERT, hostname: '', appName: '', cooldown: 0,
  },
];

const alertAt = (secondsAgo) =>
  new Date(NOW.getTime() - secondsAgo * 1000).toISOString().replace('.000Z', 'Z');

// Oldest first, as the engine keeps it: the page shows the latest on top.
export const ALERT_HISTORY = [
  {
    id: 'ev-4', ruleId: 'rule-linkflap', ruleName: 'Port flapping',
    message: 'Port GigabitEthernet1/0/14 error-disabled: link-flap detected (7 transitions in 120 s)',
    severity: 'Error', hostname: 'sw-access-03', timestamp: alertAt(2760),
  },
  {
    id: 'ev-3', ruleId: 'rule-ssh-bruteforce', ruleName: 'SSH brute force',
    message: 'Failed password for root from 203.0.113.44 port 40301 ssh2',
    severity: 'Warning', hostname: 'jump-01', timestamp: alertAt(2382),
  },
  {
    id: 'ev-2', ruleId: 'rule-critical', ruleName: 'Critical and above',
    message: 'crypto engine reset: hardware acceleration disabled, falling back to software',
    severity: 'Critical', hostname: 'vpn-gw-01', timestamp: alertAt(960),
  },
  {
    id: 'ev-1', ruleId: 'rule-critical', ruleName: 'Critical and above',
    message: 'Out of memory: Killed process 8821 (charon) total-vm:2841088kB',
    severity: 'Alert', hostname: 'vpn-gw-01', timestamp: alertAt(600),
  },
];

export const NOTIFY_SINKS = [
  {
    id: 'sink-siem',
    name: 'SIEM collector',
    kind: 'syslog',
    enabled: true,
    redact: false,
    hasSecret: false,
    maxRate: 0,
    syslog: {
      address: '10.10.4.20:6514', protocol: 'tls', facility: 16,
      hostname: '', appName: '', timeout: 0,
      preserveOrigin: true, preserveFacility: false,
      caFile: '/etc/ssl/siem-ca.pem', clientCertFile: '/etc/ssl/syslogstudio.pem',
      clientKeyFile: '/etc/ssl/syslogstudio.key', insecureSkipVerify: false,
    },
    webhook: { url: '', method: 'POST', headers: {}, timeout: 0, payloadMode: 'envelope' },
    email: { host: '', port: 587, username: '', from: '', to: [], encryption: 'starttls', format: 'text', timeout: 0 },
    template: { subject: '', body: '' },
  },
  {
    id: 'sink-chat',
    name: 'Ops channel',
    kind: 'webhook',
    enabled: true,
    redact: false,
    hasSecret: true,
    maxRate: 0,
    syslog: { address: '', protocol: 'udp', facility: 16, hostname: '', appName: '', timeout: 0, preserveOrigin: true, preserveFacility: false, caFile: '', clientCertFile: '', clientKeyFile: '', insecureSkipVerify: false },
    webhook: { url: 'https://chat.example.net/hooks/network-ops', method: 'POST', headers: {}, timeout: 0, payloadMode: 'envelope' },
    email: { host: '', port: 587, username: '', from: '', to: [], encryption: 'starttls', format: 'text', timeout: 0 },
    template: { subject: '', body: '' },
  },
  {
    id: 'sink-oncall',
    name: 'On-call e-mail',
    kind: 'email',
    enabled: true,
    redact: false,
    hasSecret: true,
    maxRate: 0,
    syslog: { address: '', protocol: 'udp', facility: 16, hostname: '', appName: '', timeout: 0, preserveOrigin: true, preserveFacility: false, caFile: '', clientCertFile: '', clientKeyFile: '', insecureSkipVerify: false },
    webhook: { url: '', method: 'POST', headers: {}, timeout: 0, payloadMode: 'envelope' },
    email: {
      host: 'smtp.example.net', port: 587, username: 'syslogstudio@example.net',
      from: 'syslogstudio@example.net', to: ['oncall@example.net'],
      encryption: 'starttls', format: 'text', timeout: 0,
    },
    template: { subject: '', body: '' },
  },
];

export const NOTIFY_ROUTES = [
  {
    id: 'route-siem',
    name: 'Everything to the SIEM',
    enabled: true,
    priority: 10,
    sinkIds: ['sink-siem'],
    stop: false,
    match: { facilities: [], hostnames: [], appNames: [], sources: [], pattern: '', useRegex: false },
  },
  {
    id: 'route-critical',
    name: 'Critical to the on-call',
    enabled: true,
    priority: 20,
    sinkIds: ['sink-oncall', 'sink-chat'],
    stop: false,
    match: { maxSeverity: SEVERITY.CRITICAL, facilities: [], hostnames: [], appNames: [], sources: [], pattern: '', useRegex: false },
  },
  {
    id: 'route-security',
    name: 'Authentication failures',
    enabled: true,
    priority: 30,
    sinkIds: ['sink-chat'],
    stop: false,
    match: { facilities: [], hostnames: [], appNames: ['sshd'], sources: [], pattern: 'Failed password', useRegex: false },
  },
];

const deliveredAt = (secondsAgo) => new Date(NOW.getTime() - secondsAgo * 1000).toISOString();

export const NOTIFY_LOG = [
  { time: deliveredAt(2760), sinkId: 'sink-siem', sinkName: 'SIEM collector', target: 'syslog tls://10.10.4.20:6514', ok: true, attempts: 1, subject: '[Error] sw-access-03 mgmtd' },
  { time: deliveredAt(2382), sinkId: 'sink-chat', sinkName: 'Ops channel', target: 'webhook https://chat.example.net/hooks/network-ops', ok: true, attempts: 1, subject: '[Warning] jump-01 sshd' },
  { time: deliveredAt(960), sinkId: 'sink-oncall', sinkName: 'On-call e-mail', target: 'email smtp.example.net:587 -> oncall@example.net', ok: true, attempts: 1, subject: '[Critical] vpn-gw-01 kernel' },
  { time: deliveredAt(603), sinkId: 'sink-oncall', sinkName: 'On-call e-mail', target: 'email smtp.example.net:587 -> oncall@example.net', ok: false, attempts: 2, error: 'dial tcp 10.10.4.11:587: i/o timeout', subject: '[Alert] vpn-gw-01 kernel' },
  { time: deliveredAt(600), sinkId: 'sink-oncall', sinkName: 'On-call e-mail', target: 'email smtp.example.net:587 -> oncall@example.net', ok: true, attempts: 3, subject: '[Alert] vpn-gw-01 kernel' },
  { time: deliveredAt(600), sinkId: 'sink-chat', sinkName: 'Ops channel', target: 'webhook https://chat.example.net/hooks/network-ops', ok: true, attempts: 1, subject: '[Alert] vpn-gw-01 kernel' },
];

export const NOTIFY_STATS = {
  matched: 47, delivered: 51, failed: 1, dropped: 0, looped: 0, blocked: 0, tripped: [], queued: 0,
};

export const STORAGE_CONFIG = {
  enabled: true,
  path: 'C:\\Users\\operator\\AppData\\Roaming\\SyslogStudio\\logs.db',
  retentionDays: 30,
  // Values the settings offer, or the selects show blank.
  maxMessages: 10000000,
  maxSizeMB: 5120,
  encryptionEnabled: false,
};

export const STORAGE_STATS = {
  messageCount: 1284409,
  databaseSizeMB: 463.8,
  oldestTimestamp: new Date(NOW.getTime() - 29 * 86400 * 1000).toISOString(),
  droppedWrites: 0,
  usedMB: 441.2,
  spaceReturns: true,
  compacting: false,
  // A pass of the continuous cleanup a few minutes ago.
  lastCleanup: {
    at: new Date(NOW.getTime() - 3 * 60 * 1000).toISOString(),
    deleted: 4210, freedMB: 2.6, tookMs: 840,
  },
  // 1.28 million messages over 29 days, 30 days kept.
  forecast: {
    messagesPerDay: 44290, bytesPerMessage: 360, growthMBPerDay: 15.2,
    steadyMB: 471, boundBy: 'age', steadyInDays: 1.9, fileMB: 471,
    diskFreeMB: 182400, diskFullInDays: 0,
  },
};

export const SIMULATOR_CONFIG = {
  mode: 'continuous',
  format: 'rfc5424',
  profile: 'normal',
  rate: 25,
  durationSeconds: 0,
  destinations: [
    { id: 'sim-1', name: 'This collector', host: '127.0.0.1', port: 514, protocol: 'udp', enabled: true },
    { id: 'sim-2', name: 'Lab collector', host: '10.10.4.20', port: 514, protocol: 'tcp', enabled: false },
  ],
};

export const SIMULATOR_STATUS = {
  running: false, mode: 'continuous', sent: 0, failed: 0,
  ratePerSec: 0, elapsedMs: 0, destinations: [],
};

export const NETWORK_INTERFACES = [
  { name: 'Ethernet', ip: '10.10.9.22' },
  { name: 'Wi-Fi', ip: '192.168.1.44' },
  { name: 'Loopback', ip: '127.0.0.1' },
];

export const CERT_INFO = {
  subject: 'CN=syslog.example.net, O=Example Networks',
  issuer: 'CN=Example Networks Internal CA',
  notBefore: new Date(NOW.getTime() - 60 * 86400 * 1000).toISOString(),
  notAfter: new Date(NOW.getTime() + 305 * 86400 * 1000).toISOString(),
  serialNumber: '4A:1F:88:C2:07:3D:91:E0',
  fingerprint: 'SHA256:2F:8C:11:AB:44:9D:0E:63:7A:B5:C9:12:E4:60:8D:31',
  algorithm: 'ECDSA P-256',
  dnsNames: ['syslog.example.net', 'syslog'],
  ipAddresses: ['10.10.9.22'],
  isCA: false,
};

/**
 * A log file being imported (#46).
 *
 * Shaped like the pair someone actually has on disk: an appliance's captured
 * syslog, where the priority is read and nothing is guessed, and a service's own
 * plain log, where the timestamp and the level are inferred from the text. The
 * preview in the interface exists to show that difference, so a fixture without
 * both shapes in it would demonstrate nothing.
 */
export const IMPORT_FILE = 'nightly-archive.log';

const IMPORT_SCRIPT = [
  { pri: true, sev: SEVERITY.ERROR, host: 'vpn-gw-01', app: 'ipsec', msg: 'IKE_SA rekey failed with 198.51.100.7' },
  { pri: true, sev: SEVERITY.INFO, host: 'web-1', app: 'sshd', msg: 'Accepted publickey for deploy from 203.0.113.9' },
  { pri: true, sev: SEVERITY.ALERT, host: 'store-1', app: 'raid', msg: 'array degraded: disk 3 offline' },
  { sev: SEVERITY.INFO, msg: 'INFO   worker pool started with 16 threads' },
  { sev: SEVERITY.DEBUG, msg: 'DEBUG  cache warm: 4821 entries in 38ms' },
  { sev: SEVERITY.WARNING, msg: 'WARN   queue depth 812 above soft limit 500' },
  { sev: SEVERITY.ERROR, msg: 'ERROR  connection refused to postgres://db-2:5432' },
  { sev: SEVERITY.ERROR, msg: 'ERROR  retry 1/5 failed: connection refused' },
  { sev: SEVERITY.INFO, msg: 'INFO   reconnected to db-2, backlog draining' },
  { sev: SEVERITY.CRITICAL, msg: 'FATAL  replication slot lost, stopping to avoid divergence' },
  { sev: SEVERITY.NOTICE, msg: 'NOTICE configuration reloaded from /etc/collector.yml' },
  { sev: SEVERITY.WARNING, msg: 'WARN   certificate for relay.example.net expires in 12 days' },
  { sev: SEVERITY.DEBUG, msg: 'TRACE  flush 500 rows in 11ms' },
  // A line that says nothing keeps the parser's fallback rather than being
  // invented into something, and the preview should show that too.
  { sev: SEVERITY.NOTICE, msg: 'this line says nothing at all', silent: true },
];

export const IMPORT_MESSAGES = IMPORT_SCRIPT.map((e, i) => {
  const when = new Date(FIXED_EVENING.getTime() + i * 47 * 1000);
  const stamp = when.toISOString().replace('.000Z', 'Z');
  return {
    id: `import-${pad(i + 1, 4)}`,
    timestamp: stamp,
    receivedAt: stamp,
    severity: e.sev,
    severityLabel: SEVERITY_LABELS[e.sev],
    facility: e.pri ? 16 : 1,
    facilityLabel: e.pri ? 'local0' : 'user',
    hostname: e.host || IMPORT_FILE,
    appName: e.app || '',
    procID: '',
    msgID: '',
    message: e.msg,
    // An imported line is visibly not received traffic: the source is the file
    // it came out of, so it can be told apart and filtered out.
    sourceIP: IMPORT_FILE,
    protocol: 'file',
    structuredData: '',
    rawMessage: e.msg,
  };
});

export const IMPORT_PREVIEW = {
  result: {
    file: IMPORT_FILE,
    linesRead: IMPORT_SCRIPT.length,
    imported: IMPORT_SCRIPT.length,
    blank: 0,
    truncated: 0,
    syslog: IMPORT_SCRIPT.filter((e) => e.pri).length,
    timeDetected: IMPORT_SCRIPT.filter((e) => !e.pri && !e.silent).length,
    levelDetected: IMPORT_SCRIPT.filter((e) => !e.pri && !e.silent).length,
    // The line that is recognised as nothing, and no continuation lines: the
    // fixture has no stack trace in it.
    unmatched: IMPORT_SCRIPT.filter((e) => e.silent).length,
    joined: 0,
    // Three lines carry a priority and eleven do not: no single shape holds
    // the file, which is exactly what "mixed" is for.
    byShape: {
      syslog: IMPORT_SCRIPT.filter((e) => e.pri).length,
      plain: IMPORT_SCRIPT.filter((e) => !e.pri && !e.silent).length,
      none: IMPORT_SCRIPT.filter((e) => e.silent).length,
    },
    detected: 'mixed',
    detectedMode: '',
    stopped: false,
    bySeverity: IMPORT_SCRIPT.reduce((acc, e) => {
      const label = SEVERITY_LABELS[e.sev];
      acc[label] = (acc[label] || 0) + 1;
      return acc;
    }, {}),
  },
  messages: IMPORT_MESSAGES,
};

// Running in the background (#68). By default no service is installed, so the
// banner it brings stays out of every other picture; the background scene
// installs one through its own bindings.
export const BACKGROUND_SETTINGS = {
  launchAtLogin: true,
  launchAtLoginSupported: true,
  registeredElsewhere: '',
  autoStartListeners: true,
  launchedInBackground: false,
  trayAvailable: true,
};

export const SYSTEM_SERVICE = {
  supported: true,
  platform: 'windows',
  installed: false,
  state: '',
  canInstall: true,
  cannotInstallReason: '',
  executableMatches: false,
  executable: '',
  account: '',
  dataDir: 'C:\\ProgramData\\SyslogStudio',
  host: null,
};

/** Which engine the window drives: by default its own, with no service. */
export const SERVICE_LINK = { mode: 'local', installed: false, state: '' };

/** Driving the running service: what the background scene shows. */
export const SERVICE_LINK_DRIVING = {
  mode: 'service', installed: true, state: 'running', serviceVersion: 'v1.11.0', sealed: true,
};

/** The same, installed and receiving: what the background scene shows. */
export const SYSTEM_SERVICE_RUNNING = {
  supported: true,
  platform: 'windows',
  installed: true,
  state: 'running',
  canInstall: true,
  cannotInstallReason: '',
  executableMatches: true,
  executable: 'C:\\Program Files\\SyslogStudio\\SyslogStudio.exe',
  account: 'NT SERVICE\\SyslogStudio',
  dataDir: 'C:\\ProgramData\\SyslogStudio',
  host: {
    state: 'running',
    version: 'v1.11.0',
    pid: 4120,
    dataDir: 'C:\\ProgramData\\SyslogStudio',
    startedAt: new Date(NOW.getTime() - 3 * 86400_000).toISOString(),
    updatedAt: new Date(NOW.getTime() - 12_000).toISOString(),
    listeners: [
      { protocol: 'udp', port: 514, running: true },
      { protocol: 'tcp', port: 601, running: true },
      { protocol: 'tls', port: 6514, running: true },
    ],
    messages: 1843206,
    windows: 1,
    listenOnStart: true,
    // Sealing for an encrypted database: a few batches waiting to be
    // collected by the window.
    inbox: { sealed: true, keyId: '5c9a64d2ab53cf85', batches: 3, bytes: 2_516_582, quota: 1 << 30, dropped: 0 },
  },
};

// --- backups -----------------------------------------------------------------

/** 03:00 on the night `daysAgo` before the evening, local time. */
// The night at three, daysAgo nights before the last one. Counted in calendar
// days, not 24-hour steps: across a change of clock, two steps landed on the
// same night in the hour before midnight, and the demo listed one backup
// twice — under one key, which broke the whole list.
function backupNight(daysAgo) {
  const d = new Date(NOW);
  // Before three, last night's has not run yet: the latest is the night before.
  if (d.getHours() < 3) d.setDate(d.getDate() - 1);
  d.setDate(d.getDate() - daysAgo);
  d.setHours(3, 0, 0, 0);
  return d;
}

function backupName(d, safety = false) {
  const p = (n) => String(n).padStart(2, '0');
  return `syslogstudio-${d.getFullYear()}${p(d.getMonth() + 1)}${p(d.getDate())}-${p(d.getHours())}${p(d.getMinutes())}00${safety ? '-before-restore' : ''}.ssbackup`;
}

export const BACKUP_DIR = 'E:\\Backups\\SyslogStudio';

/** Every night at three, to a second disk and to the office NAS over SFTP. */
export const BACKUP_DESTINATIONS = [
  { id: 'dest-disk', name: 'Second disk', kind: 'folder', enabled: true, keep: 7, path: BACKUP_DIR, hasSecret: false },
  {
    id: 'dest-nas', name: 'Office NAS', kind: 'sftp', enabled: true, keep: 30, path: 'backups/syslogstudio',
    host: 'nas.example.lan', port: 22, user: 'syslog-backup', auth: 'key',
    hostKey: 'SHA256:q4Fv3ue0lVJ8bQmUuJ2rZ0QeG8VwYb5w2a3Hc7xT1Ns', hasSecret: true,
  },
];

export const BACKUP_CONFIG = {
  enabled: true,
  schedule: { every: 'daily', at: '03:00' },
  destinations: BACKUP_DESTINATIONS,
};

/** The database is not encrypted in the fixtures, its backups are: by the recovery key. */
export const RECOVERY_KEY = {
  set: true,
  id: '3f9a1c2e7b4d8a60',
  created: new Date(NOW.getTime() - 41 * 86400_000).toISOString(),
};

function backupsAt(dest, nights) {
  return nights.map((daysAgo, i) => {
    const d = backupNight(daysAgo);
    const name = backupName(d);
    return {
      name, destination: dest.id, destinationName: dest.name,
      path: dest.kind === 'folder' ? `${dest.path}\\${name}` : undefined,
      sizeMB: 302.4 - i * 9.7, created: d.toISOString(), lock: 'key', keyId: RECOVERY_KEY.id, app: 'v1.8.0',
    };
  });
}

export const BACKUP_FILES = [
  ...backupsAt(BACKUP_DESTINATIONS[0], [0, 1, 2, 3]),
  ...backupsAt(BACKUP_DESTINATIONS[1], [0, 1, 2]),
];

export const BACKUP_LISTING = { files: BACKUP_FILES, problems: [] };

/**
 * Source rules: a FortiGate that says its level in a field, and a camera that
 * sends no hostname. Read the way the engine reads them, as far as a page can
 * pretend to (bridge/App.js, TrySourceRule).
 */
/**
 * The devices heard from since the engine started, as GetSourceDevices says
 * them: one its rule reads, a switch that bends the RFCs with no rule yet, a
 * relay, and plain ones.
 */
const ago = (s) => new Date(NOW.getTime() - s * 1000).toISOString();
export const SOURCE_DEVICES = [
  { address: '10.10.0.1', mac: '00:09:0f:3a:12:7c', vendor: 'Fortinet, Inc.', onLink: true, hostname: 'FGT60F', hostnames: ['FGT60F'], appName: '', protocol: 'UDP', firstSeen: ago(86400), lastSeen: ago(2), messages: 182340, perMinute: 214, nonStandard: 182340, noPriority: 0, noHostname: 0, ruled: 182340, readBy: 'Edge firewall', lastRaw: '<189>date=2026-10-27 time=09:14:02 devname="FGT60F" level="warning" msg="Admin login failed"' },
  { address: '10.10.0.23', mac: '00:00:0c:9f:f0:17', vendor: 'Cisco Systems, Inc', onLink: true, hostname: '', hostnames: [], appName: '%LINK-3-UPDOWN', protocol: 'UDP', firstSeen: ago(86400), lastSeen: ago(6), messages: 4821, perMinute: 12, nonStandard: 4821, noPriority: 0, noHostname: 4821, ruled: 0, lastRaw: '<187>123: *Oct 27 09:14:02.123: %LINK-3-UPDOWN: Interface Gi0/1, changed state to down' },
  { address: '10.10.0.2', mac: '00:00:0c:41:7a:02', vendor: 'Cisco Systems, Inc', onLink: true, hostname: 'sw-core-01', hostnames: ['sw-core-01'], appName: 'stp', protocol: 'UDP', firstSeen: ago(86400), lastSeen: ago(9), messages: 9120, perMinute: 7, nonStandard: 0, noPriority: 0, noHostname: 0, ruled: 0, lastRaw: '<190>Oct 27 09:14:00 sw-core-01 stp: topology change on vlan 20' },
  { address: '10.10.7.21', mac: '04:03:12:6e:58:a1', vendor: 'Hangzhou Hikvision Digital Technology Co.,Ltd.', onLink: true, alsoAt: ['10.10.7.35'], hostname: '10.10.7.21', hostnames: ['10.10.7.21'], appName: 'camera', protocol: 'UDP', firstSeen: ago(7200), lastSeen: ago(31), messages: 640, perMinute: 2, nonStandard: 640, noPriority: 640, noHostname: 0, ruled: 640, readBy: 'Lobby cameras', lastRaw: '2026-10-27 09:13:31 ERROR motion detection failed on channel 2' },
  { address: '10.10.1.15', onLink: false, hostname: 'app-prod-02', hostnames: ['app-prod-02', 'jump-01', 'db-prod-01', 'backup-01'], appName: 'sshd', protocol: 'TCP', firstSeen: ago(86400), lastSeen: ago(44), messages: 25310, perMinute: 31, nonStandard: 0, noPriority: 0, noHostname: 0, ruled: 0, lastRaw: '<38>Oct 27 09:13:18 app-prod-02 sshd[4410]: Accepted publickey for deploy' },
  { address: '10.10.3.40', mac: '00:80:77:b2:19:4e', vendor: 'Brother industries, LTD.', onLink: true, previousMacs: ['00:1b:a9:07:33:c0'], hostname: 'printsrv', hostnames: ['printsrv'], appName: 'spooler', protocol: 'UDP', firstSeen: ago(5400), lastSeen: ago(380), messages: 58, perMinute: 0, nonStandard: 0, noPriority: 0, noHostname: 0, ruled: 0, lastRaw: '<13>Oct 27 09:07:42 printsrv spooler: Impression termin\uFFFDe' },
];

/** The templates that come with SyslogStudio (sources.Templates), and one saved. */
export const SOURCE_TEMPLATES = [
  { id: 'no-hostname', rule: { format: { mode: 'auto' }, noHostname: true } },
  { id: 'camera', rule: { format: { mode: 'auto' }, noHostname: true, levelFrom: 'message' } },
  { id: 'level-in-text', rule: { format: { mode: 'auto' }, levelFrom: 'message' } },
  { id: 'json', rule: { format: { mode: 'json' } } },
  { id: 'windows-1252', rule: { format: { mode: 'auto' }, encoding: 'windows-1252' } },
  { id: 'bad-clock', rule: { format: { mode: 'auto' }, arrivalTime: true } },
  { id: 'own-format', rule: { format: { mode: 'custom', pattern: '^(?P<time>\\S+ \\S+) (?P<level>\\w+) (?P<msg>.*)$' } } },
  {
    id: 'mine-lobby', name: 'Lobby cameras (NVR export)',
    rule: { format: { mode: 'custom', pattern: '^(?P<time>\\S+ \\S+) \\[(?P<level>\\w+)\\] (?P<msg>.*)$' }, noHostname: true },
  },
];

export const SOURCE_RULES = [
  {
    id: 'source-forti', name: 'Edge firewall', enabled: true,
    match: { sources: ['10.10.0.1'] },
    format: { mode: 'logfmt', joinContinuations: false, skipUnmatched: false, timezone: 'Europe/Paris' },
    levelFrom: '',
  },
  {
    id: 'source-cams', name: 'Lobby cameras', enabled: true,
    match: { sources: ['10.10.7.0/24'] },
    format: { mode: 'auto', joinContinuations: false, skipUnmatched: false },
    hostnameFromSource: true, appName: 'camera', levelFrom: 'message',
  },
  {
    id: 'source-legacy', name: 'Old print server', enabled: false,
    match: { sources: ['10.10.3.40'] },
    format: { mode: 'auto', joinContinuations: false, skipUnmatched: false },
    encoding: 'windows-1252', arrivalTime: true,
  },
];

export const BACKUP_STATUS = {
  running: false,
  percent: 0,
  next: backupNight(-1).toISOString(),
  lock: 'key',
  destinations: [
    {
      id: 'dest-disk', name: 'Second disk', lastAt: new Date(backupNight(0).getTime() + 18_400).toISOString(),
      lastFile: BACKUP_FILES[0].name, lastSizeMB: BACKUP_FILES[0].sizeMB, lastTookMs: 18_400,
    },
    {
      id: 'dest-nas', name: 'Office NAS', lastAt: new Date(backupNight(0).getTime() + 41_200).toISOString(),
      lastFile: BACKUP_FILES[0].name, lastSizeMB: BACKUP_FILES[0].sizeMB, lastTookMs: 41_200,
    },
  ],
};
