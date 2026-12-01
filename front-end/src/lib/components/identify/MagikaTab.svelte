<script lang="ts">
	import { identifyFailure } from '#lib/identify/errors.ts';
	import { toasts } from '#lib/stores/toasts.svelte.ts';
	import type { IdentifyStock, IdentifyUserConfig } from '#lib/api/types.ts';
	import type { IdentifyDraftState } from '#lib/identify/draft.svelte.ts';
	import {
		cardClass,
		dangerButton,
		inputClass,
		primaryButton,
		secondaryButton
	} from '#lib/identify/styles.ts';

	interface Props {
		draft: IdentifyDraftState;
		config: IdentifyUserConfig;
		configEtag: string | null;
		stock: IdentifyStock;
		onsaved: () => Promise<void>;
	}

	let { draft, config, configEtag, stock, onsaved }: Props = $props();

	let errors = $state<Record<string, string[]>>({});
	let busy = $state(false);
	let newLabel = $state('');
	let newType = $state('');

	const labels = $derived((draft.config ?? config).magika_labels);

	function setLabel(oldLabel: string | null, label: string, type: string) {
		const target = draft.editConfig(config).magika_labels;
		if (oldLabel !== null && oldLabel !== label) delete target[oldLabel];
		target[label] = type;
	}

	function removeLabel(label: string) {
		delete draft.editConfig(config).magika_labels[label];
	}

	async function save() {
		if (!draft.config || busy) return;
		busy = true;
		errors = {};
		try {
			const generation = await draft.saveConfig(configEtag);
			toasts.push({ kind: 'success', message: `identify.toml saved (generation ${generation}).` });
			await onsaved();
		} catch (err) {
			errors = identifyFailure(err, 'Save failed.') ?? {};
		} finally {
			busy = false;
		}
	}
</script>

<div class="space-y-6">
	<div class="flex items-start justify-between gap-3">
		<p class="text-sm text-[var(--color-text-secondary)]">
			Magika runs on files at least 200 bytes long that libmagic, the mapping table, the refiners
			and YARA left as <span class="font-mono">unknown</span> or
			<span class="font-mono">text/plain</span>. Its label is looked up in your labels, then the
			stock labels; other labels of the code, document, archive, executable, audio, video and font
			groups become <span class="font-mono">group/label</span> (images:
			<span class="font-mono">image/label</span>). Generic text and random-data labels never decide.
		</p>
		<button class={primaryButton} onclick={save} disabled={!draft.config || busy}
			>Save identify.toml</button
		>
	</div>

	{#if Object.keys(errors).length > 0}
		<div class="space-y-1 rounded-xl border border-red-400/40 bg-red-400/10 p-3">
			{#each Object.entries(errors) as [source, messages] (source)}
				{#each messages as message, i (i)}
					<div class="font-mono text-xs text-red-200">{source}: {message}</div>
				{/each}
			{/each}
		</div>
	{/if}

	<div class="grid grid-cols-1 gap-6 lg:grid-cols-2">
		<div class="{cardClass} space-y-3">
			<h2 class="text-sm font-semibold text-[var(--color-text-primary)]">Your labels</h2>
			{#each Object.entries(labels) as [label, type] (label)}
				<div class="grid grid-cols-[1fr_1fr_auto] gap-2">
					<input
						class={inputClass}
						value={label}
						onchange={(e) => setLabel(label, e.currentTarget.value, type)}
					/>
					<input
						class={inputClass}
						list="identify-types"
						value={type}
						oninput={(e) => setLabel(null, label, e.currentTarget.value)}
					/>
					<button class={dangerButton} onclick={() => removeLabel(label)}>✕</button>
				</div>
			{/each}
			<div class="grid grid-cols-[1fr_1fr_auto] gap-2">
				<input class={inputClass} placeholder="kotlin" bind:value={newLabel} />
				<input
					class={inputClass}
					placeholder="code/kotlin"
					list="identify-types"
					bind:value={newType}
				/>
				<button
					class={secondaryButton}
					disabled={!newLabel.trim() || !newType.trim()}
					onclick={() => {
						setLabel(null, newLabel.trim(), newType.trim());
						newLabel = '';
						newType = '';
					}}>Add</button
				>
			</div>
		</div>

		<div class="{cardClass} space-y-3">
			<h2 class="text-sm font-semibold text-[var(--color-text-primary)]">Stock labels</h2>
			<div class="max-h-[28rem] overflow-auto text-xs">
				{#each Object.entries(stock.magika_labels) as [label, type] (label)}
					<div class="grid grid-cols-2 gap-2 border-b border-[var(--color-border)] py-1">
						<span class="font-mono text-[var(--color-text-primary)]">{label}</span>
						<span class="font-mono text-[var(--color-text-secondary)]">{type}</span>
					</div>
				{/each}
			</div>
		</div>
	</div>
</div>
