<script lang="ts">
	import CodeViewer from '#lib/components/CodeViewer.svelte';
	import type { ArtifactView } from '#lib/artifacts/view.ts';
	import { previewKind, previewLanguage } from '../artifact';

	/** A file's content shown in place: images as images, text and code as text. */
	interface Props {
		file: ArtifactView;
	}
	let { file }: Props = $props();

	// Enough to read what the file is; the full file is a download away.
	const MAX_BYTES = 256 * 1024;
	const MAX_LINES = 200;

	const kind = $derived(file.url ? previewKind(file.path, file.format) : 'none');
	let text = $state<string | null>(null);
	let truncated = $state(false);
	let failed = $state(false);

	$effect(() => {
		const url = file.url;
		const k = kind;
		text = null;
		truncated = false;
		failed = false;
		if (!url || (k !== 'text' && k !== 'json' && k !== 'code')) return;
		const controller = new AbortController();
		fetch(url, { signal: controller.signal })
			.then((r) => (r.ok ? r.text() : Promise.reject(new Error(String(r.status)))))
			.then((body) => {
				let shown = body.length > MAX_BYTES ? body.slice(0, MAX_BYTES) : body;
				const lines = shown.split('\n');
				if (lines.length > MAX_LINES) shown = lines.slice(0, MAX_LINES).join('\n');
				truncated = shown.length < body.length;
				if (k === 'json' && !truncated) {
					try {
						shown = JSON.stringify(JSON.parse(shown), null, 2);
					} catch {
						// Not valid JSON after all: show it as it is.
					}
				}
				text = shown;
			})
			.catch((e) => {
				if (e?.name !== 'AbortError') failed = true;
			});
		return () => controller.abort();
	});

	const emptyText = $derived(
		file.relation === 'memdump'
			? 'Memory dumps have no preview. Download it to inspect in a debugger.'
			: file.analyze
				? 'This file has no preview. Open its report for the full analysis.'
				: 'This kind of file has no preview.'
	);
</script>

{#if kind === 'image' && file.url}
	<img
		src={file.url}
		alt={file.name}
		class="max-h-[420px] w-full rounded-lg bg-[var(--color-bg-secondary)] object-contain"
	/>
{:else if kind === 'pdf' && file.url}
	<iframe src={file.url} title={file.name} class="h-[420px] w-full rounded-lg bg-white"></iframe>
{:else if (kind === 'text' || kind === 'json' || kind === 'code') && text !== null}
	<div class="flex flex-col gap-1.5">
		{#if kind === 'text'}
			<pre
				class="max-h-[420px] overflow-auto rounded-lg bg-[var(--color-bg-secondary)] p-3 font-mono text-xs leading-5 text-[var(--color-text-primary)]">{text}</pre>
		{:else}
			<CodeViewer code={text} language={kind === 'json' ? 'json' : previewLanguage(file.path)} />
		{/if}
		{#if truncated}
			<span class="text-xs text-[var(--color-text-secondary)]">Showing the start of the file.</span>
		{/if}
	</div>
{:else if (kind === 'text' || kind === 'json' || kind === 'code') && !failed}
	<p class="text-[13px] text-[var(--color-text-secondary)]">Loading preview…</p>
{:else}
	<div
		class="flex items-center justify-center rounded-lg border border-dashed border-[var(--color-border)] p-5 text-center text-xs text-[var(--color-text-secondary)]"
	>
		{failed ? 'The preview could not be loaded.' : emptyText}
	</div>
{/if}
