<script lang="ts">
	import { untrack, type Snippet } from 'svelte';
	import IncompleteBadge from '#lib/components/ui/IncompleteBadge.svelte';
	import SourceChip from './SourceChip.svelte';
	import { headingClass, headingTag, setHeadingLevel } from '#lib/components/ui/heading.ts';

	/**
	 * One section of a report tab: a heading row (title, a short meta line, the
	 * producing plugin, actions) over its content. `id` is the element id
	 * without the `section-` prefix the sidebar scrolls to. A `collapsible`
	 * section can fold its content away, keeping the heading and anchor.
	 * `level` is the heading level where the section sits (size follows
	 * depth, see ui/heading.ts): 3 right under a report view's h2, 4 for a
	 * plugin's section under a topic, 2 under a page's h1.
	 */
	interface Props {
		id: string;
		title: string;
		meta?: string | null;
		source?: string | null;
		/** What the section's data is missing; null when nothing is. */
		incomplete?: string | null;
		collapsible?: boolean;
		/** Starts collapsed; only for a `collapsible` section. */
		collapsed?: boolean;
		/** Heading level of the title (h2 to h6); the content below inherits it. */
		level?: number;
		actions?: Snippet;
		children: Snippet;
	}
	let {
		id,
		title,
		meta = null,
		source = null,
		incomplete = null,
		collapsible = false,
		collapsed = false,
		level = 3,
		actions,
		children
	}: Props = $props();

	let open = $state(untrack(() => !collapsed));
	const shown = $derived(!collapsible || open);
	const tag = $derived(headingTag(level));
	const headingCls = $derived(headingClass(level));
	// Headings inside the content (report blocks) sit one level below this one.
	setHeadingLevel(untrack(() => level));
</script>

<section
	id="section-{id}"
	class="flex scroll-mt-6 flex-col {level <= 2 ? 'gap-3' : level === 3 ? 'gap-2.5' : 'gap-2'}"
>
	<div class="flex flex-wrap items-baseline gap-x-2.5 gap-y-1">
		{#if collapsible}
			<svelte:element this={tag} class={headingCls}>
				<button
					type="button"
					class="-ml-1 inline-flex items-center gap-1.5 rounded px-1 text-left transition-colors hover:bg-[var(--color-bg-tertiary)]"
					aria-expanded={open}
					aria-controls="section-{id}-content"
					title={open ? 'Collapse section' : 'Expand section'}
					onclick={() => (open = !open)}
				>
					<svg
						xmlns="http://www.w3.org/2000/svg"
						viewBox="0 0 20 20"
						fill="currentColor"
						class="size-4 shrink-0 text-[var(--color-text-secondary)] transition-transform duration-100 {open
							? 'rotate-90'
							: ''}"
						aria-hidden="true"
					>
						<path
							fill-rule="evenodd"
							d="M7.21 14.77a.75.75 0 0 1 .02-1.06L11.168 10 7.23 6.29a.75.75 0 1 1 1.04-1.08l4.5 4.25a.75.75 0 0 1 0 1.08l-4.5 4.25a.75.75 0 0 1-1.06-.02Z"
							clip-rule="evenodd"
						/>
					</svg>
					{title}
				</button>
			</svelte:element>
		{:else}
			<svelte:element this={tag} class={headingCls}>{title}</svelte:element>
		{/if}
		{#if meta}
			<span class="text-[13px] text-[var(--color-text-secondary)]">{meta}</span>
		{/if}
		{#if incomplete}
			<span class="self-center"><IncompleteBadge reason={incomplete} /></span>
		{/if}
		{#if source || actions}
			<span class="ml-auto flex items-center gap-3 self-center">
				{#if source}<SourceChip {source} />{/if}
				{@render actions?.()}
			</span>
		{/if}
	</div>
	{#if shown}
		<div id="section-{id}-content" class="contents">
			{@render children()}
		</div>
	{/if}
</section>
