<script lang="ts">
	import { testIdentify } from '#lib/api/identify.ts';
	import type { Identification } from '#lib/api/types.ts';
	import type { IdentifyDraftState } from '#lib/identify/draft.svelte.ts';
	import { identifyFailure } from '#lib/identify/errors.ts';
	import { cardClass, inputClass, primaryButton, secondaryButton } from '#lib/identify/styles.ts';
	import TraceView from './TraceView.svelte';

	interface Props {
		draft: IdentifyDraftState;
	}

	let { draft }: Props = $props();

	let file = $state<File | null>(null);
	let sha256 = $state('');
	let name = $state('');
	let includeDraft = $state(true);
	let dragOver = $state(false);
	let busy = $state(false);
	let errors = $state<Record<string, string[]>>({});
	let result = $state<{ saved: Identification; draft: Identification | null } | null>(null);
	let fileInput: HTMLInputElement | undefined = $state();

	const ready = $derived(file !== null || /^[0-9a-fA-F]{64}$/.test(sha256.trim()));

	function onFileChosen(f: File | null) {
		file = f;
		if (f) sha256 = '';
	}

	function onDrop(e: DragEvent) {
		e.preventDefault();
		dragOver = false;
		onFileChosen(e.dataTransfer?.files?.[0] ?? null);
	}

	async function run() {
		if (!ready || busy) return;
		busy = true;
		errors = {};
		try {
			result = await testIdentify(fetch, {
				file: file ?? undefined,
				sha256: file ? undefined : sha256.trim(),
				name: name.trim() || undefined,
				draft: includeDraft && draft.dirty ? draft.toDraft() : undefined
			});
		} catch (err) {
			errors = identifyFailure(err, 'Test failed.') ?? {};
		} finally {
			busy = false;
		}
	}
</script>

<div class="space-y-6">
	<div class="{cardClass} space-y-4">
		<div
			class="flex min-h-[10rem] flex-col items-center justify-center rounded-xl border-2 border-dashed p-8 text-center transition-colors {dragOver
				? 'border-[var(--color-accent)] bg-[var(--color-accent)]/5'
				: 'border-[var(--color-border)]'}"
			ondragover={(e) => {
				e.preventDefault();
				dragOver = true;
			}}
			ondragleave={() => (dragOver = false)}
			ondrop={onDrop}
			role="region"
		>
			<input
				type="file"
				class="hidden"
				bind:this={fileInput}
				onchange={(e) => onFileChosen((e.currentTarget as HTMLInputElement).files?.[0] ?? null)}
			/>
			{#if file}
				<div class="font-mono text-sm text-[var(--color-text-primary)]">{file.name}</div>
				<div class="mt-1 text-xs text-[var(--color-text-secondary)]">{file.size} bytes</div>
				<button class="{secondaryButton} mt-3" onclick={() => onFileChosen(null)}>Clear</button>
			{:else}
				<p class="text-sm text-[var(--color-text-secondary)]">Drop a file here or</p>
				<button class="{secondaryButton} mt-2" onclick={() => fileInput?.click()}
					>Choose file</button
				>
			{/if}
		</div>

		<div class="grid grid-cols-1 gap-3 md:grid-cols-2">
			<div>
				<label for="identify-test-sha" class="mb-1 block text-xs text-[var(--color-text-secondary)]"
					>…or a stored sample's SHA-256</label
				>
				<input
					id="identify-test-sha"
					class={inputClass}
					bind:value={sha256}
					disabled={file !== null}
					placeholder="64 hex characters"
				/>
			</div>
			<div>
				<label
					for="identify-test-name"
					class="mb-1 block text-xs text-[var(--color-text-secondary)]"
					>File name (optional; contributes the extension)</label
				>
				<input id="identify-test-name" class={inputClass} bind:value={name} />
			</div>
		</div>

		<div class="flex flex-wrap items-center justify-between gap-3">
			<label class="flex items-center gap-2 text-sm text-[var(--color-text-secondary)]">
				<input type="checkbox" bind:checked={includeDraft} disabled={!draft.dirty} />
				Include unsaved changes
			</label>
			<button class={primaryButton} onclick={run} disabled={!ready || busy}>
				{busy ? 'Identifying…' : 'Identify'}
			</button>
		</div>

		{#if Object.keys(errors).length > 0}
			<div class="space-y-1 rounded-xl border border-red-400/40 bg-red-400/10 p-3">
				{#each Object.entries(errors) as [source, messages] (source)}
					{#each messages as message, i (i)}
						<pre
							class="whitespace-pre-wrap break-all font-mono text-xs text-red-200">{source}: {message}</pre>
					{/each}
				{/each}
			</div>
		{/if}
	</div>

	{#if result}
		<div class="grid grid-cols-1 gap-4 {result.draft ? 'lg:grid-cols-2' : ''}">
			<TraceView title="Saved sources" result={result.saved} />
			{#if result.draft}
				<TraceView title="With unsaved changes" result={result.draft} />
			{/if}
		</div>
	{/if}
</div>
