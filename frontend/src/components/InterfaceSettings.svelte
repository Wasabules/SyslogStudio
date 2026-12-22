<script lang="ts">
    /**
     * Which window SyslogStudio opens: the one it draws itself, or this one,
     * kept for whoever meets a problem in the other until it is fixed.
     */
    import { onMount } from 'svelte';
    import { _ } from 'svelte-i18n';
    import { getInterface, setInterface, restartInterface, openUrl } from '../lib/api';
    import type { InterfaceChoice } from '../lib/api';
    import { toastError } from '../lib/toast';

    let choice: InterfaceChoice | null = null;
    let leaving = false;

    const message = (e: any) => e?.message || String(e);

    async function load() {
        try { choice = await getInterface(); } catch { /* the section stays away */ }
    }
    onMount(load);

    async function choose(e: Event) {
        try {
            await setInterface((e.currentTarget as HTMLSelectElement).value as InterfaceChoice['window']);
        } catch (err: any) {
            toastError(message(err));
        }
        await load();
    }

    async function restart() {
        leaving = true;
        try {
            await restartInterface();
        } catch (err: any) {
            leaving = false;
            toastError($_('interface.restartFailed', { values: { error: message(err) } }));
        }
    }
</script>

{#if choice}
    <div class="setting">
        <div class="row">
            <label for="settings-window">{$_('interface.title')}</label>
            <select id="settings-window" value={choice.window} on:change={choose}>
                <option value="native">{$_('interface.native')}</option>
                <option value="webview">{$_('interface.classic')}</option>
            </select>
        </div>
        <span class="hint under">
            {choice.window === 'webview' ? $_('interface.classicHint') : $_('interface.nativeHint')}
        </span>
        {#if choice.window !== choice.running}
            <div class="row under">
                <span class="hint">{$_('interface.nextStart')}</span>
                <button class="action" disabled={leaving} on:click={restart}>{$_('interface.restart')}</button>
            </div>
        {/if}
        <div class="row under">
            <span class="hint">{$_('interface.reportHint')}</span>
            <button class="action" on:click={() => choice && openUrl(choice.report)}>{$_('interface.report')}</button>
        </div>
    </div>
{/if}

<style>
    /* The fields of Settings.svelte, whose styles stop at its own markup. */
    .setting { display: flex; flex-direction: column; gap: 4px; }
    .row { display: flex; align-items: center; gap: 12px; }
    .under { padding-left: 172px; }
    label { width: 160px; flex-shrink: 0; color: var(--text-secondary); font-size: 12px; }
    select {
        flex: 1;
        background: var(--bg-primary);
        color: var(--text-primary);
        border: 1px solid var(--border-color);
        border-radius: 4px;
        padding: 5px 8px;
        font-size: 12px;
    }
    .hint { color: var(--text-muted); font-size: 10px; font-style: italic; }
    .row .hint { flex: 1; }
    .action {
        flex: none;
        background: var(--bg-tertiary);
        color: var(--text-primary);
        border: 1px solid var(--border-color);
        border-radius: 4px;
        padding: 4px 10px;
        font-size: 12px;
        cursor: pointer;
    }
    .action:hover:not(:disabled) { background: var(--bg-hover); }
    .action:disabled { opacity: 0.5; cursor: default; }
</style>
