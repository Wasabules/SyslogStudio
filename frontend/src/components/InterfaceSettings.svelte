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
        <span class="hint">
            {choice.window === 'webview' ? $_('interface.classicHint') : $_('interface.nativeHint')}
        </span>
        {#if choice.window !== choice.running}
            <div class="row">
                <span class="hint">{$_('interface.nextStart')}</span>
                <button class="action" disabled={leaving} on:click={restart}>{$_('interface.restart')}</button>
            </div>
        {/if}
        <div class="row">
            <span class="hint">{$_('interface.reportHint')}</span>
            <button class="action" on:click={() => choice && openUrl(choice.report)}>{$_('interface.report')}</button>
        </div>
    </div>
{/if}

<style>
    .setting { display: flex; flex-direction: column; gap: 6px; }
    .row { display: flex; align-items: center; justify-content: space-between; gap: 12px; }
    label { color: var(--text-secondary); font-size: 13px; }
    select {
        background: var(--bg-tertiary);
        color: var(--text-primary);
        border: 1px solid var(--border-color);
        border-radius: 4px;
        padding: 6px 10px;
        font-size: 13px;
    }
    .hint { color: var(--text-muted); font-size: 11px; line-height: 1.4; }
    .action {
        flex: none;
        background: var(--bg-tertiary);
        color: var(--text-primary);
        border: 1px solid var(--border-color);
        border-radius: 4px;
        padding: 5px 12px;
        font-size: 12px;
        cursor: pointer;
    }
    .action:hover:not(:disabled) { background: var(--bg-hover); }
    .action:disabled { opacity: 0.5; cursor: default; }
</style>
