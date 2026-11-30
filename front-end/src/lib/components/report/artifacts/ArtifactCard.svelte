<script lang="ts">
	import Icon from '#lib/components/ui/Icon.svelte';
	import { icons } from '#lib/icons/index.ts';
	import { formatBytes } from '#lib/api/format.ts';
	import { contextmenu } from '#lib/actions/contextmenu.ts';
	import ArtifactPreview from '../ArtifactPreview.svelte';
	import ArtifactTile from './ArtifactTile.svelte';
	import { artifactMenu, canDownload, canPreview } from './actions';
	import { toPreviewLink, type ArtifactView } from '#lib/artifacts/view.ts';
	import type { ArtifactLink } from '#lib/api/types.ts';

	interface Props {
		/** Null when the plugin referred to a file it never wrote. */
		artifact: ArtifactView | null;
		/** The name the plugin used, shown when the file is missing. */
		name: string;
		/** `image` draws the picture; `file` draws a tile with preview and download. */
		variant: 'image' | 'file';
		/** Image caption, or the file card's title. */
		label?: string;
	}
	let { artifact, name, variant, label }: Props = $props();

	let previewTarget = $state<ArtifactLink | null>(null);
	const openPreview = (a: ArtifactView) => (previewTarget = toPreviewLink(a));
	const btn =
		'inline-flex flex-1 items-center justify-center gap-1.5 rounded-lg bg-[var(--color-bg-card)] px-3 py-2 text-xs text-[var(--color-text-primary)] transition-colors hover:bg-[var(--color-tab-active)]';
</script>

{#if !artifact}
	<div
		class="flex max-w-sm items-center gap-3 rounded-xl border border-dashed border-[var(--color-border)] p-3.5"
	>
		<span
			class="flex size-10 shrink-0 items-center justify-center rounded-lg bg-[var(--color-bg-tertiary)] text-[var(--color-text-secondary)]/60"
		>
			<svg
				viewBox="0 0 24 24"
				fill="none"
				stroke="currentColor"
				stroke-width="1.5"
				stroke-linecap="round"
				stroke-linejoin="round"
				class="size-[18px]"
				aria-hidden="true"
			>
				<path d="M14 3H7a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V8z" />
				<path d="M9 13h6" />
			</svg>
		</span>
		<span class="flex min-w-0 flex-col gap-0.5">
			<span class="truncate text-[13px] font-medium text-[var(--color-text-secondary)]"
				>{label ?? name}</span
			>
			<span class="text-[11px] text-[var(--color-text-secondary)]">
				Not produced: the plugin referred to <span class="font-mono">{name}</span> but never wrote it.
			</span>
		</span>
	</div>
{:else if variant === 'image' && artifact.url}
	<figure
		class="overflow-hidden rounded-xl bg-[var(--color-bg-tertiary)]"
		use:contextmenu={artifactMenu(artifact, { onpreview: openPreview })}
	>
		<img src={artifact.url} alt={label ?? artifact.name} class="block max-w-full" />
		<figcaption class="flex flex-col gap-1 px-3 py-2.5">
			{#if label}
				<span class="text-[13px] text-[var(--color-text-primary)]">{label}</span>
			{/if}
			<span
				class="flex items-center justify-between gap-2 text-[11px] text-[var(--color-text-secondary)]"
			>
				<span class="truncate" title={artifact.path}
					>{artifact.name} · {formatBytes(artifact.sizeBytes)}</span
				>
				<a
					href={artifact.url}
					download={artifact.name}
					aria-label="Download {artifact.name}"
					class="flex shrink-0 hover:text-[var(--color-accent-hover)]"
				>
					<Icon path={icons.download} class="size-3.5" />
				</a>
			</span>
		</figcaption>
	</figure>
{:else}
	<div
		class="flex max-w-sm flex-col gap-3 rounded-xl bg-[var(--color-bg-tertiary)] p-3.5"
		use:contextmenu={artifactMenu(artifact, { onpreview: openPreview })}
	>
		<div class="flex items-center gap-2.5">
			<ArtifactTile tag={artifact.tag} group={artifact.group} size="lg" />
			<span class="flex min-w-0 flex-col gap-0.5">
				<span class="truncate text-[13px] font-medium text-[var(--color-text-primary)]"
					>{label ?? artifact.name}</span
				>
				<span class="truncate text-[11px] text-[var(--color-text-secondary)]" title={artifact.path}
					>{artifact.name} · {formatBytes(artifact.sizeBytes)}</span
				>
			</span>
		</div>
		{#if canPreview(artifact) || canDownload(artifact)}
			<div class="flex gap-1.5">
				{#if canPreview(artifact)}
					<button type="button" class={btn} onclick={() => openPreview(artifact)}>
						<Icon path={icons.preview} class="size-3.5 text-[var(--color-accent)]" />
						Preview
					</button>
				{/if}
				{#if canDownload(artifact)}
					<a href={artifact.url} download={artifact.name} class={btn}>
						<Icon path={icons.download} class="size-3.5 text-[var(--color-accent)]" />
						Download
					</a>
				{/if}
			</div>
		{/if}
	</div>
{/if}

<ArtifactPreview artifact={previewTarget} onclose={() => (previewTarget = null)} />
