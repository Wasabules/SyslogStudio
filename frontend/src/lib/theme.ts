import { writable } from 'svelte/store';
import { getPreference, keep } from './persist';

export type Theme = 'dark' | 'light';

function getInitialTheme(): Theme {
    const stored = getPreference('theme');
    if (stored === 'light' || stored === 'dark') return stored;
    return 'dark';
}

export const theme = writable<Theme>(getInitialTheme());

keep(theme, 'theme', value => value);
theme.subscribe(value => {
    document.documentElement.setAttribute('data-theme', value);
});

export function toggleTheme() {
    theme.update(t => t === 'dark' ? 'light' : 'dark');
}
