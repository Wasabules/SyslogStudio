import type { Writable } from 'svelte/store';

/**
 * How someone likes the interface, kept by Go (internal/app/preferences.go)
 * rather than in this webview's localStorage.
 *
 * The window SyslogStudio is to draw without a webview (design/native-ui.md)
 * has no localStorage to read, and both must find the same choices while both
 * exist.
 *
 * Everything is read once, before the interface is loaded (main.ts), and from
 * memory after that, synchronously, which is how the stores always read
 * localStorage. What Go does not have yet is taken from localStorage: that is
 * the migration. Every write goes to both: Go, which is the truth, and
 * localStorage, so that an older version installed again finds what was last
 * chosen.
 *
 * Until loadPreferences has run, and for the whole session if Go cannot be
 * read, this is localStorage and nothing else.
 */

/** Held to Go's list by tests/persist.test.ts. */
export const KEYS = [
    'theme', 'locale', 'timezone', 'columns', 'columns-hidden', 'column-order',
    'detail-width', 'saved-filters', 'anonymous', 'notifications',
] as const;

export type PreferenceKey = typeof KEYS[number];

export interface PreferenceBridge {
    load: () => Promise<Record<string, string> | null>;
    save: (key: string, value: string) => Promise<unknown>;
}

/** The name a preference has always had in localStorage. */
const localName = (key: PreferenceKey) => `syslogstudio-${key}`;

let kept: Map<PreferenceKey, string> | null = null;
let bridge: PreferenceBridge | null = null;

// Writes on their way to Go. One at a time and the latest of each key only:
// dragging a column's edge changes its width far more often than a file needs
// writing, and two calls in flight could land in either order.
const pending = new Map<PreferenceKey, string>();
let draining: Promise<void> | null = null;

function readLocal(key: PreferenceKey): string | null {
    try {
        return globalThis.localStorage?.getItem(localName(key)) ?? null;
    } catch {
        return null; // Private browsing: nothing to read.
    }
}

function writeLocal(key: PreferenceKey, value: string) {
    try {
        globalThis.localStorage?.setItem(localName(key), value);
    } catch { /* Full, or refused. Go has it. */ }
}

/**
 * Reads every preference from Go. Resolves false when it could not, which
 * leaves this session on localStorage, as every earlier version was, and
 * writes nothing to a place that could not be read.
 */
export async function loadPreferences(from: PreferenceBridge): Promise<boolean> {
    let held: Record<string, string>;
    try {
        held = (await from.load()) ?? {};
    } catch (e) {
        console.warn('The preferences could not be read; using this window\'s own:', e);
        return false;
    }
    bridge = from;
    kept = new Map();
    for (const key of KEYS) {
        const value = held[key];
        if (typeof value === 'string') {
            kept.set(key, value);
            continue;
        }
        const mine = readLocal(key);
        if (mine !== null) {
            kept.set(key, mine);
            schedule(key, mine);
        }
    }
    return true;
}

export function getPreference(key: PreferenceKey): string | null {
    return kept ? kept.get(key) ?? null : readLocal(key);
}

export function setPreference(key: PreferenceKey, value: string) {
    if (getPreference(key) === value) return;
    if (kept) {
        kept.set(key, value);
        schedule(key, value);
    }
    writeLocal(key, value);
}

/**
 * Keeps a store's value as it changes.
 *
 * Not the value it starts with, which subscribing reports first: that is
 * either what was just read or a default nobody chose. Written down, a default
 * would pass for a choice, and would win over the real one still waiting in
 * another profile's localStorage.
 */
export function keep<T>(store: Writable<T>, key: PreferenceKey, toText: (value: T) => string) {
    let started = false;
    store.subscribe(value => {
        if (started) setPreference(key, toText(value));
    });
    started = true;
}

/** Resolves once every write made so far has reached Go: a reload cuts off the rest. */
export async function flushPreferences(): Promise<void> {
    while (draining) await draining;
}

function schedule(key: PreferenceKey, value: string) {
    pending.set(key, value);
    kick();
}

function kick() {
    if (draining) return;
    draining = drain().finally(() => {
        draining = null;
        // A write made between the end of the loop and this line found it
        // still draining, and would otherwise wait for the next one.
        if (pending.size) kick();
    });
}

async function drain() {
    for (let next = pending.entries().next(); !next.done; next = pending.entries().next()) {
        const [key, value] = next.value;
        pending.delete(key);
        try {
            await bridge?.save(key, value);
        } catch (e) {
            console.warn(`The preference ${key} was not kept:`, e);
        }
    }
}
