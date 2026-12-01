<script lang="ts">
	import type { IdentifyStatus } from '#lib/api/types.ts';
	import { cardClass } from '#lib/identify/styles.ts';

	interface Props {
		status: IdentifyStatus;
	}

	let { status }: Props = $props();

	const stages: { name: string; description: string }[] = [
		{ name: 'libmagic', description: 'System libmagic database: MIME type and description.' },
		{
			name: 'custom magic',
			description: 'Stock and user magic rules; a "custom: <type>" match decides the type.'
		},
		{
			name: 'mapping',
			description: 'Ordered MIME/description/extension rows, user rows first; first match wins.'
		},
		{
			name: 'refiners',
			description: 'PE header, ZIP members, OLE CLSID and encryption, PDF markers, JSON/CSV, URI.'
		},
		{
			name: 'yara',
			description:
				'Rules with a type meta; without applies_to they only replace unknown or text/plain.'
		},
		{ name: 'magika', description: 'Content model for files still unknown or text/plain.' },
		{
			name: 'untrusted mime',
			description: 'Fallback types for libmagic and Magika MIME types.'
		}
	];

	const counts = $derived([
		[
			'Mapping rows (user / stock)',
			`${status.counts.user_mapping_rows} / ${status.counts.stock_mapping_rows}`
		],
		[
			'YARA rules (user / stock)',
			`${status.counts.user_yara_rules} / ${status.counts.stock_yara_rules}`
		],
		['Disabled stock rules', String(status.counts.disabled_stock_rules)],
		['User magic files', String(status.counts.user_magic_files)],
		['User Magika labels', String(status.counts.user_magika_labels)]
	]);
</script>

<div class="space-y-6">
	{#if status.last_error}
		<div class="rounded-xl border border-red-400/40 bg-red-400/10 p-4 text-sm text-red-300">
			<div class="font-medium">
				The sources on disk failed to load; the previous ones stay active.
			</div>
			<pre class="mt-2 whitespace-pre-wrap break-all font-mono text-xs">{status.last_error}</pre>
		</div>
	{/if}

	<div class="grid grid-cols-1 gap-4 md:grid-cols-3">
		<div class={cardClass}>
			<div class="text-xs text-[var(--color-text-secondary)]">Generation</div>
			<div class="mt-1 text-2xl font-semibold text-[var(--color-text-primary)]">
				{status.generation}
			</div>
			<div class="mt-1 text-xs text-[var(--color-text-secondary)]">
				loaded {new Date(status.loaded_at_unix * 1000).toLocaleString()}
			</div>
		</div>
		<div class={cardClass}>
			<div class="text-xs text-[var(--color-text-secondary)]">Magika</div>
			{#if status.magika.available}
				<div class="mt-1 text-2xl font-semibold text-emerald-400">available</div>
				<div class="mt-1 text-xs text-[var(--color-text-secondary)]">
					model {status.magika.model}
				</div>
			{:else}
				<div class="mt-1 text-2xl font-semibold text-amber-400">unavailable</div>
				<div class="mt-1 break-all text-xs text-[var(--color-text-secondary)]">
					{status.magika.error}
				</div>
			{/if}
		</div>
		<div class={cardClass}>
			<dl class="space-y-1 text-xs">
				{#each counts as [label, value] (label)}
					<div class="flex justify-between gap-2">
						<dt class="text-[var(--color-text-secondary)]">{label}</dt>
						<dd class="text-[var(--color-text-primary)]">{value}</dd>
					</div>
				{/each}
			</dl>
		</div>
	</div>

	<div class={cardClass}>
		<h2 class="mb-3 text-sm font-semibold text-[var(--color-text-primary)]">Pipeline</h2>
		<ol class="space-y-2 text-sm">
			{#each stages as stage, i (stage.name)}
				<li class="grid grid-cols-[24px_130px_1fr] gap-2">
					<span class="text-[var(--color-text-secondary)]">{i + 1}.</span>
					<span class="font-medium text-[var(--color-text-primary)]">{stage.name}</span>
					<span class="text-[var(--color-text-secondary)]">{stage.description}</span>
				</li>
			{/each}
		</ol>
	</div>
</div>
