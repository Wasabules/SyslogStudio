// The native window writes the same stand-ins in Go: both are held to the same
// cases, put to one mapping in order, since a stand-in's number is the order it
// was given in.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { redactHost, redactIP, redactMAC, redactText, resetAnonymousMapping } from '../src/lib/redact.ts';

const cases: { kind: string; in: string; out: string }[] =
    JSON.parse(readFileSync(new URL('../../internal/native/anonymize/testdata/cases.json', import.meta.url), 'utf8'));

const of: Record<string, (s: string, on: boolean) => string> =
    { ip: redactIP, mac: redactMAC, host: redactHost, text: (s, on) => redactText(s, on, '') };

test('the stand-ins are the native window\'s', () => {
    resetAnonymousMapping();
    for (const c of cases) assert.equal(of[c.kind](c.in, true), c.out, `${c.kind} ${c.in}`);
});

test('off, nothing is replaced', () => {
    for (const c of cases) assert.equal(of[c.kind](c.in, false), c.in);
});
