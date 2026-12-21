// The preferences are Go's, read once and written through. What must hold:
// nothing a person chose is lost on the way over, and Go's word wins after.

import { test, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

class FakeStorage {
    items = new Map<string, string>();
    getItem(k: string) { return this.items.get(k) ?? null; }
    setItem(k: string, v: string) { this.items.set(k, String(v)); }
}

let local: FakeStorage;
beforeEach(() => {
    local = new FakeStorage();
    Object.defineProperty(globalThis, 'localStorage', { value: local, configurable: true });
});

// The module keeps its state, as a page does: a fresh copy is a fresh start.
let copy = 0;
const start = (): Promise<typeof import('../src/lib/persist.ts')> => import(`../src/lib/persist.ts?${copy++}`);

function fakeGo(held: Record<string, string> = {}) {
    const saves: [string, string][] = [];
    return {
        held, saves,
        load: async () => ({ ...held }),
        save: async (key: string, value: string) => { saves.push([key, value]); held[key] = value; },
    };
}

function fakeStore<T>(value: T) {
    const subs: ((v: T) => void)[] = [];
    return {
        subscribe(f: (v: T) => void) { subs.push(f); f(value); return () => {}; },
        set(v: T) { value = v; subs.forEach(f => f(v)); },
        update(f: (v: T) => T) { this.set(f(value)); },
    };
}

test('the keys are the ones Go keeps', async () => {
    const { KEYS } = await start();
    const go = readFileSync(new URL('../../internal/app/preferences.go', import.meta.url), 'utf8');
    const list = go.match(/preferenceKeys = \[\]string\{([^}]*)\}/)![1];
    assert.deepEqual([...list.matchAll(/"([^"]+)"/g)].map(m => m[1]), [...KEYS]);
});

test('what localStorage held is handed over once, and Go wins after', async () => {
    local.setItem('syslogstudio-theme', 'light');
    local.setItem('syslogstudio-locale', 'fr');
    local.setItem('syslogstudio-unrelated', 'x');
    const go = fakeGo({ locale: 'de' });

    const first = await start();
    assert.equal(await first.loadPreferences(go), true);
    assert.equal(first.getPreference('theme'), 'light');
    assert.equal(first.getPreference('locale'), 'de');
    assert.equal(first.getPreference('columns'), null);
    await first.flushPreferences();
    assert.deepEqual(go.saves, [['theme', 'light']]);

    const second = await start();
    await second.loadPreferences(go);
    await second.flushPreferences();
    assert.equal(go.saves.length, 1);
});

test('a change goes to Go and to localStorage, and only a change', async () => {
    const go = fakeGo({ theme: 'dark' });
    const p = await start();
    await p.loadPreferences(go);
    p.setPreference('theme', 'dark');
    p.setPreference('theme', 'light');
    assert.equal(p.getPreference('theme'), 'light');
    await p.flushPreferences();
    assert.deepEqual(go.saves, [['theme', 'light']]);
    assert.equal(local.getItem('syslogstudio-theme'), 'light');
});

test('writes reach Go one at a time, the last value of each key', async () => {
    let inFlight = 0;
    const saves: [string, string][] = [];
    const p = await start();
    await p.loadPreferences({
        load: async () => ({}),
        save: async (key, value) => {
            assert.equal(++inFlight, 1);
            await new Promise(r => setTimeout(r, 2));
            inFlight--;
            saves.push([key, value]);
        },
    });
    for (let i = 0; i < 50; i++) p.setPreference('columns', String(i));
    p.setPreference('theme', 'light');
    await p.flushPreferences();
    assert.deepEqual(saves, [['columns', '0'], ['columns', '49'], ['theme', 'light']]);

    // One made the moment the last ends is not left waiting for another.
    p.setPreference('theme', 'dark');
    await p.flushPreferences();
    assert.deepEqual(saves.at(-1), ['theme', 'dark']);
});

test('one write refused does not hold back the others', async () => {
    const saves: string[] = [];
    const p = await start();
    await p.loadPreferences({
        load: async () => null,
        save: async (key) => { if (key === 'theme') throw new Error('disk full'); saves.push(key); },
    });
    p.setPreference('theme', 'light');
    p.setPreference('locale', 'fr');
    await p.flushPreferences();
    assert.deepEqual(saves, ['locale']);
});

test('without Go the window runs on localStorage alone', async () => {
    local.setItem('syslogstudio-theme', 'light');
    const p = await start();
    let saved = 0;
    const ok = await p.loadPreferences({ load: () => Promise.reject(new Error('no')), save: async () => { saved++; } });
    assert.equal(ok, false);
    assert.equal(p.getPreference('theme'), 'light');
    p.setPreference('theme', 'dark');
    await p.flushPreferences();
    assert.equal(local.getItem('syslogstudio-theme'), 'dark');
    assert.equal(saved, 0);
});

test('a default nobody chose is not written down', async () => {
    const go = fakeGo();
    const p = await start();
    await p.loadPreferences(go);
    const store = fakeStore({ width: 1 });
    p.keep(store, 'columns', JSON.stringify);
    await p.flushPreferences();
    assert.deepEqual(go.saves, []);
    store.set({ width: 2 });
    await p.flushPreferences();
    assert.deepEqual(go.saves, [['columns', '{"width":2}']]);
});
