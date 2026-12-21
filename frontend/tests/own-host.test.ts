import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';
import { redactText, resetAnonymousMapping } from '../src/lib/redact.ts';

const cases = JSON.parse(readFileSync(new URL('./own-host.json', import.meta.url), 'utf8'));

test('a message\'s own hostname is replaced in its text', () => {
    for (const { host, text, want } of cases) {
        resetAnonymousMapping();
        assert.equal(redactText(text, true, host), want, `${host} in ${text}`);
        assert.equal(redactText(text, false, host), text);
    }
});

// The copy button of the detail once wrote the line as it was received, under a
// line that showed stand-ins.
test('nothing copies a received line past anonymous mode', () => {
    const dir = new URL('../src/components/', import.meta.url);
    for (const file of readdirSync(dir).filter(f => f.startsWith('Log'))) {
        const source = readFileSync(new URL(file, dir), 'utf8');
        assert.doesNotMatch(source, /writeText\([^)]*\.(rawMessage|message)\)/, file);
    }
});
