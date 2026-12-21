import { writable } from 'svelte/store';
import { getPreference, keep } from './persist';

export { redactIP, redactMAC, redactHost, redactText, resetAnonymousMapping } from './redact';

// Anonymous mode makes a screenshot shareable: it replaces identifying values
// with stable stand-ins, everywhere a log is displayed.
//
// Pseudonymisation rather than blanking. Replacing everything with "[redacted]"
// destroys exactly what makes a screenshot worth sharing — you could no longer
// see that three different hosts were involved, or that the same address
// appears twice. Each distinct value instead gets its own stand-in, kept stable
// for the session, so the shape of the incident survives while the identifying
// part does not.
//
// Display only. Nothing here touches what was received, stored or exported —
// the setting says so, because a redaction that silently rewrote the database
// would be far worse than no redaction at all.

export const anonymous = writable<boolean>(getPreference('anonymous') === 'true');

keep(anonymous, 'anonymous', String);

export function toggleAnonymous() {
    anonymous.update(v => !v);
}
