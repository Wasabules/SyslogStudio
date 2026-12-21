// The stand-ins anonymous mode shows, and what they replace; the mode itself is
// in anonymize.ts. Apart from it so that they can be tested: a store reads its
// preference as it loads, which needs the application.
//
// The native window has its own copy, in Go (internal/native/anonymize), so
// that a line reads the same in both: change the two together. Both are held to
// its testdata/cases.json and to tests/own-host.json.

// One map per category, so the same host keeps the same stand-in whether it
// came from the hostname column or from inside a message body.
const hostMap = new Map<string, string>();
const ipv4Map = new Map<string, string>();
const ipv6Map = new Map<string, string>();
const userMap = new Map<string, string>();
const domainMap = new Map<string, string>();
const macMap = new Map<string, string>();
const emailMap = new Map<string, string>();

function assign(map: Map<string, string>, key: string, make: (n: number) => string): string {
    const existing = map.get(key);
    if (existing !== undefined) return existing;
    const value = make(map.size + 1);
    map.set(key, value);
    return value;
}

const pad2 = (n: number) => String(n).padStart(2, '0');

// RFC 5737 reserves three ranges for documentation, precisely so an example can
// carry an address that is unmistakably not a real host. Cycling through them
// keeps stand-ins distinguishable well past the first 254 addresses.
const DOC_RANGES = ['192.0.2', '198.51.100', '203.0.113'];

function fakeIPv4(n: number): string {
    const range = DOC_RANGES[Math.floor((n - 1) / 254) % DOC_RANGES.length];
    return `${range}.${((n - 1) % 254) + 1}`;
}

// RFC 3849 reserves 2001:db8::/32 for documentation, the IPv6 counterpart.
const fakeIPv6 = (n: number) => `2001:db8::${n.toString(16)}`;

const fakeHost = (n: number) => `host-${pad2(n)}`;
const fakeUser = (n: number) => `user-${pad2(n)}`;
const fakeDomain = (n: number) => `example-${pad2(n)}.invalid`;
const fakeEmail = (n: number) => `user-${pad2(n)}@example.invalid`;
// 02:00:00:.. is a locally administered range, so the stand-in cannot collide
// with a real vendor's OUI.
const fakeMAC = (n: number) =>
    `02:00:00:${pad2(Math.floor(n / 65536) % 256)}:${pad2(Math.floor(n / 256) % 256)}:${pad2(n % 256)}`;

// Loopback and the unspecified address identify nobody, and rewriting them is
// actively misleading: a screenshot showing 192.0.2.7 where 127.0.0.1 was tells
// the reader the traffic came from elsewhere.
const KEEP_IPS = new Set(['127.0.0.1', '::1', '0.0.0.0', '::', 'localhost']);

const MAC = '(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}';
const IPV4 = '(?:\\d{1,3}\\.){3}\\d{1,3}';
const EMAIL = '[\\w.%+-]+@[\\w.-]+\\.[a-zA-Z]{2,}';
// A colon-separated hex run. This shape also covers "12:34:56" and a MAC
// address, so isIPv6 decides which it really is.
const IPV6 = '(?:[0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}';
const DOMAIN = '(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\\.)+[a-zA-Z]{2,}';

const RE = {
    // One alternation covering every value kind, so the text is walked ONCE.
    // Order is precedence: the first branch that matches at a position wins.
    // MAC before IPv6 (both are colon-separated hex); email before domain (an
    // address contains one).
    values: new RegExp([MAC, IPV4, EMAIL, IPV6, DOMAIN].join('|'), 'g'),

    // Non-global, for classifying a match inside the callback. Global regexes
    // carry lastIndex between calls and would give wrong answers here.
    isMac: new RegExp(`^${MAC}$`),
    isIPv4: new RegExp(`^${IPV4}$`),

    // Usernames as they appear in real log lines: quoted, or after a word that
    // introduces one. Guessing more widely would start renaming ordinary words
    // in message text.
    quotedUser: /\b(user|username|account|login|for user|as user)\s+['"]([^'"]{1,64})['"]/gi,
    bareUser: /\b(?:for user|user|logged in as|authenticated as)\s+([A-Za-z_][\w.@-]{1,63})\b/gi,
    // sshd's own wording, which carries the account name with no "user" in
    // front of it — the most common identifying string in a real syslog stream,
    // and the one a screenshot most needs gone.
    sshUser: /\b((?:Failed|Accepted|Invalid)\s+(?:password|publickey|user)\s+for\s+)(?:invalid user\s+)?([A-Za-z_][\w.@-]{1,63})\b/gi,
};

// isIPv6 tells a real address from a timestamp or a MAC, both of which the
// loose pattern also matches. An address either uses the "::" elision or spells
// out all eight groups; "12:34:56" does neither.
function isIPv6(s: string): boolean {
    if (KEEP_IPS.has(s)) return false;
    if (s.includes('::')) return true;
    return s.split(':').length === 8;
}

function redactIPv4(ip: string): string {
    if (KEEP_IPS.has(ip)) return ip;
    // Four octets in range, or it is a version string rather than an address.
    const parts = ip.split('.');
    if (parts.length !== 4 || parts.some(p => Number(p) > 255)) return ip;
    return assign(ipv4Map, ip, fakeIPv4);
}

/** Replaces an IP address with a stable documentation-range stand-in. */
export function redactIP(ip: string, on: boolean): string {
    if (!on || !ip) return ip;
    if (KEEP_IPS.has(ip)) return ip;
    if (RE.isIPv4.test(ip)) return redactIPv4(ip);
    if (ip.includes(':')) return assign(ipv6Map, ip, fakeIPv6);
    return assign(hostMap, ip, fakeHost);
}

/** Replaces a MAC address with a stable stand-in, as it is in message text. */
export function redactMAC(mac: string, on: boolean): string {
    if (!on || !mac) return mac;
    return assign(macMap, mac.toLowerCase(), fakeMAC);
}

/** Replaces a hostname with a stable stand-in, keeping loopback recognisable. */
export function redactHost(host: string, on: boolean): string {
    if (!on || !host) return host;
    if (KEEP_IPS.has(host)) return host;
    // A hostname field often carries an address instead; route it through the
    // same map so one value gets one stand-in wherever it appears.
    if (RE.isIPv4.test(host)) return redactIPv4(host);
    if (host.includes(':') && /[0-9a-fA-F]/.test(host)) return assign(ipv6Map, host, fakeIPv6);
    return assign(hostMap, host, fakeHost);
}

// One pattern per hostname met, since every line on screen asks for its own.
const ownHost = new Map<string, RegExp | null>();

// The pattern finding a message's own hostname in its text, or null when it has
// nothing the values below would miss: an address is recognised by its shape.
//
// Not a piece of a longer name, which is another machine's; and not the domain
// of an e-mail address, which is replaced whole, its user included. No
// lookbehind: the WebKit of a macOS before 13.3 refuses the pattern.
function ownHostPattern(host: string): RegExp | null {
    let re = ownHost.get(host);
    if (re === undefined) {
        re = null;
        if (!KEEP_IPS.has(host) && !RE.isIPv4.test(host) && !host.includes(':') && /[\p{L}\p{N}_]/u.test(host)) {
            const before = /^[\w.-]+\.[a-zA-Z]{2,}$/.test(host) ? '@' : '';
            const name = host
                .replace(/[.*+?^${}()|[\]\\/]/g, '\\$&')
                .replace(/[a-z]/gi, c => `[${c.toLowerCase()}${c.toUpperCase()}]`);
            re = new RegExp(`(^|[^\\p{L}\\p{N}_.${before}-])${name}(?![\\p{L}\\p{N}_-]|\\.[\\p{L}\\p{N}_])`, 'gu');
        }
        ownHost.set(host, re);
    }
    return re;
}

/**
 * Rewrites identifying values inside free text — message bodies, raw lines,
 * structured data.
 *
 * `host` is the hostname of the message the text belongs to. A raw line carries
 * it in its header, and a name with no dot in it looks like any other word:
 * only the message can say that it is one.
 */
export function redactText(text: string, on: boolean, host: string): string {
    if (!on || !text) return text;

    const own = host ? ownHostPattern(host) : null;
    if (own) text = text.replace(own, (_m, before) => before + redactHost(host, true));

    // Values are matched in ONE pass through a single alternation, not by
    // running each rule over the previous rule's output. Sequential passes let
    // a rule rewrite what an earlier one produced: the MAC rule emits
    // 02:00:00:00:00:01, the IPv6 rule then matches that and turns it into
    // 2001:db8::1, and the MAC disappears as a category — the screenshot now
    // says something false about what was on the wire.
    let out = text.replace(RE.values, (m) => {
        if (RE.isMac.test(m)) return assign(macMap, m.toLowerCase(), fakeMAC);
        if (RE.isIPv4.test(m)) return redactIPv4(m);
        if (m.includes('@')) return assign(emailMap, m.toLowerCase(), fakeEmail);
        if (m.includes(':')) return isIPv6(m) ? assign(ipv6Map, m, fakeIPv6) : m;
        if (KEEP_IPS.has(m) || m.endsWith('.invalid')) return m;
        return assign(domainMap, m.toLowerCase(), fakeDomain);
    });

    // Usernames run afterwards, which is safe because no stand-in produced
    // above can satisfy these patterns: each requires a keyword such as "user"
    // or "Failed password for" immediately before the name.
    out = out.replace(RE.sshUser, (_m, lead, name) => lead + assign(userMap, name, fakeUser));
    out = out.replace(RE.quotedUser, (_m, kw, name) => `${kw} '${assign(userMap, name, fakeUser)}'`);
    out = out.replace(RE.bareUser, (m, name) => m.replace(name, assign(userMap, name, fakeUser)));

    return out;
}

/**
 * Clears the stand-in mapping, so the next values assigned start fresh.
 *
 * Offered because the mapping is itself a small leak across shares: publishing
 * two screenshots from one session lets a reader line up host-03 in both.
 */
export function resetAnonymousMapping() {
    for (const m of [hostMap, ipv4Map, ipv6Map, userMap, domainMap, macMap, emailMap]) {
        m.clear();
    }
    ownHost.clear();
}
