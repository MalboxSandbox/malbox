<script lang="ts">
	import { identifyFailure } from '#lib/identify/errors.ts';
	import { toasts } from '#lib/stores/toasts.svelte.ts';
	import type { IdentifyMappingRow, IdentifyStock, IdentifyUserConfig } from '#lib/api/types.ts';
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
	let stockFilter = $state('');

	const view = $derived(draft.config ?? config);
	const stockRows = $derived.by(() => {
		const q = stockFilter.trim().toLowerCase();
		const rows = stock.mappings.map((row, i) => ({ row, index: i + 1 }));
		if (!q) return rows;
		return rows.filter(({ row }) =>
			[row.type, row.mime ?? '', row.description ?? '', (row.extension ?? []).join(',')]
				.join(' ')
				.toLowerCase()
				.includes(q)
		);
	});

	function edit(): IdentifyUserConfig {
		return draft.editConfig(config);
	}

	function setField(i: number, field: 'type' | 'mime' | 'description', value: string) {
		const row = edit().mapping[i];
		if (field === 'type') row.type = value;
		else row[field] = value === '' ? null : value;
	}

	function setExtensions(i: number, value: string) {
		edit().mapping[i].extension = value
			.split(',')
			.map((e) => e.trim().toLowerCase().replace(/^\./, ''))
			.filter((e) => e.length > 0);
	}

	function move(i: number, by: number) {
		const rows = edit().mapping;
		const j = i + by;
		if (j < 0 || j >= rows.length) return;
		[rows[i], rows[j]] = [rows[j], rows[i]];
	}

	function removeRow(i: number) {
		edit().mapping.splice(i, 1);
	}

	function addRow(
		row: IdentifyMappingRow = { type: '', mime: null, description: null, extension: [] }
	) {
		edit().mapping.unshift({ ...row, extension: [...(row.extension ?? [])] });
	}

	function setEntry(map: 'untrusted_mimes', oldKey: string | null, key: string, value: string) {
		const target = edit()[map];
		if (oldKey !== null && oldKey !== key) delete target[oldKey];
		target[key] = value;
	}

	function removeEntry(map: 'untrusted_mimes' | 'types', key: string) {
		delete edit()[map][key];
	}

	function renameType(oldKey: string, key: string) {
		const types = edit().types;
		if (oldKey === key) return;
		types[key] = types[oldKey];
		delete types[oldKey];
	}

	function setTypeField(key: string, field: 'extension' | 'description', value: string) {
		edit().types[key][field] = value === '' ? null : value;
	}

	let newMime = $state('');
	let newMimeType = $state('');
	let newType = $state('');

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
	<div class="flex items-center justify-between gap-3">
		<p class="text-sm text-[var(--color-text-secondary)]">
			Rows are tried top to bottom, user rows before stock rows; the first row whose conditions all
			hold assigns its type. <span class="font-mono">mime</span> and
			<span class="font-mono">description</span> are case-insensitive regexes;
			<span class="font-mono">{'{mime_subtype}'}</span> in a type is replaced by the MIME subtype.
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

	<div class="{cardClass} space-y-3">
		<div class="flex items-center justify-between">
			<h2 class="text-sm font-semibold text-[var(--color-text-primary)]">User rows</h2>
			<button class={secondaryButton} onclick={() => addRow()}>Add row</button>
		</div>
		{#if view.mapping.length === 0}
			<p class="text-xs text-[var(--color-text-secondary)]">
				No user rows. Add one, or override a stock row below.
			</p>
		{/if}
		{#each view.mapping as row, i (i)}
			<div class="grid grid-cols-1 items-center gap-2 md:grid-cols-[1.2fr_1fr_1.4fr_0.8fr_auto]">
				<input
					class={inputClass}
					placeholder="type"
					list="identify-types"
					value={row.type}
					oninput={(e) => setField(i, 'type', e.currentTarget.value)}
				/>
				<input
					class={inputClass}
					placeholder="mime regex"
					value={row.mime ?? ''}
					oninput={(e) => setField(i, 'mime', e.currentTarget.value)}
				/>
				<input
					class={inputClass}
					placeholder="description regex"
					value={row.description ?? ''}
					oninput={(e) => setField(i, 'description', e.currentTarget.value)}
				/>
				<input
					class={inputClass}
					placeholder="extensions: exe, dll"
					value={(row.extension ?? []).join(', ')}
					onchange={(e) => setExtensions(i, e.currentTarget.value)}
				/>
				<div class="flex gap-1">
					<button class={secondaryButton} onclick={() => move(i, -1)} disabled={i === 0}>↑</button>
					<button
						class={secondaryButton}
						onclick={() => move(i, 1)}
						disabled={i === view.mapping.length - 1}>↓</button
					>
					<button class={dangerButton} onclick={() => removeRow(i)}>✕</button>
				</div>
			</div>
		{/each}
	</div>

	<div class="grid grid-cols-1 gap-6 lg:grid-cols-2">
		<div class="{cardClass} space-y-3">
			<h2 class="text-sm font-semibold text-[var(--color-text-primary)]">Untrusted MIME types</h2>
			<p class="text-xs text-[var(--color-text-secondary)]">
				Last resort for files still unknown or text/plain: libmagic's MIME type, then Magika's.
				Stock entries:
				{Object.entries(stock.untrusted_mimes)
					.map(([m, t]) => `${m} → ${t}`)
					.join(', ')}.
			</p>
			{#each Object.entries(view.untrusted_mimes) as [mime, type] (mime)}
				<div class="grid grid-cols-[1fr_1fr_auto] gap-2">
					<input
						class={inputClass}
						value={mime}
						onchange={(e) => setEntry('untrusted_mimes', mime, e.currentTarget.value, type)}
					/>
					<input
						class={inputClass}
						list="identify-types"
						value={type}
						oninput={(e) => setEntry('untrusted_mimes', null, mime, e.currentTarget.value)}
					/>
					<button class={dangerButton} onclick={() => removeEntry('untrusted_mimes', mime)}
						>✕</button
					>
				</div>
			{/each}
			<div class="grid grid-cols-[1fr_1fr_auto] gap-2">
				<input class={inputClass} placeholder="text/x-foo" bind:value={newMime} />
				<input
					class={inputClass}
					placeholder="code/foo"
					list="identify-types"
					bind:value={newMimeType}
				/>
				<button
					class={secondaryButton}
					disabled={!newMime.trim() || !newMimeType.trim()}
					onclick={() => {
						setEntry('untrusted_mimes', null, newMime.trim(), newMimeType.trim());
						newMime = '';
						newMimeType = '';
					}}>Add</button
				>
			</div>
		</div>

		<div class="{cardClass} space-y-3">
			<h2 class="text-sm font-semibold text-[var(--color-text-primary)]">Types</h2>
			<p class="text-xs text-[var(--color-text-secondary)]">
				Canonical extension (with the dot) used to name samples in guests, and a description.
			</p>
			{#each Object.entries(view.types) as [type, cfg] (type)}
				<div class="grid grid-cols-[1.2fr_0.6fr_1fr_auto] gap-2">
					<input
						class={inputClass}
						list="identify-types"
						value={type}
						onchange={(e) => renameType(type, e.currentTarget.value)}
					/>
					<input
						class={inputClass}
						placeholder=".ext"
						value={cfg.extension ?? ''}
						oninput={(e) => setTypeField(type, 'extension', e.currentTarget.value)}
					/>
					<input
						class={inputClass}
						placeholder="description"
						value={cfg.description ?? ''}
						oninput={(e) => setTypeField(type, 'description', e.currentTarget.value)}
					/>
					<button class={dangerButton} onclick={() => removeEntry('types', type)}>✕</button>
				</div>
			{/each}
			<div class="grid grid-cols-[1fr_auto] gap-2">
				<input
					class={inputClass}
					placeholder="archive/foo"
					list="identify-types"
					bind:value={newType}
				/>
				<button
					class={secondaryButton}
					disabled={!newType.trim() || newType.trim() in view.types}
					onclick={() => {
						edit().types[newType.trim()] = { extension: null, description: null };
						newType = '';
					}}>Add</button
				>
			</div>
		</div>
	</div>

	<div class="{cardClass} space-y-3">
		<div class="flex items-center justify-between gap-3">
			<h2 class="text-sm font-semibold text-[var(--color-text-primary)]">
				Stock rows ({stock.mappings.length})
			</h2>
			<input class="{inputClass} max-w-xs" placeholder="Filter" bind:value={stockFilter} />
		</div>
		<div class="max-h-[32rem] overflow-auto rounded-lg border border-[var(--color-border)] text-xs">
			<div
				class="sticky top-0 grid grid-cols-[50px_1.2fr_1fr_1.4fr_0.6fr_80px] gap-3 border-b border-[var(--color-border)] bg-[var(--color-bg-tertiary)] px-3 py-2 font-medium text-[var(--color-text-secondary)]"
			>
				<div>#</div>
				<div>Type</div>
				<div>MIME</div>
				<div>Description</div>
				<div>Ext</div>
				<div></div>
			</div>
			{#each stockRows as { row, index } (index)}
				<div
					class="grid grid-cols-[50px_1.2fr_1fr_1.4fr_0.6fr_80px] items-center gap-3 border-b border-[var(--color-border)] px-3 py-1.5 last:border-b-0"
				>
					<div class="text-[var(--color-text-secondary)]">{index}</div>
					<div class="truncate font-mono text-[var(--color-text-primary)]" title={row.type}>
						{row.type}
					</div>
					<div class="truncate font-mono text-[var(--color-text-secondary)]" title={row.mime}>
						{row.mime ?? ''}
					</div>
					<div
						class="truncate font-mono text-[var(--color-text-secondary)]"
						title={row.description}
					>
						{row.description ?? ''}
					</div>
					<div class="truncate text-[var(--color-text-secondary)]">
						{(row.extension ?? []).join(', ')}
					</div>
					<div>
						<button class={secondaryButton} onclick={() => addRow(row)}>Override</button>
					</div>
				</div>
			{/each}
		</div>
	</div>
</div>
