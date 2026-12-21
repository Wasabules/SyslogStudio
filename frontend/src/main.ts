import './style.css';
import { mount } from 'svelte';
import { getPreferences, savePreference } from './lib/api';
import { loadPreferences } from './lib/persist';

// The application is imported only once the preferences are here, not merely
// mounted then: the theme, the language and the other stores read theirs when
// their modules are evaluated, which a static import would do before this line.
async function start() {
    await loadPreferences({ load: getPreferences, save: savePreference });
    await import('./lib/i18n');
    const [{ waitLocale }, { default: App }] = await Promise.all([
        import('svelte-i18n'),
        import('./App.svelte'),
    ]);
    await waitLocale();
    // Svelte 5 refuses `new App({ target })` (component_api_invalid_new): a
    // component is no longer a class. mount() is the replacement.
    mount(App, {
        target: document.getElementById('app')!,
    });
}

void start();
