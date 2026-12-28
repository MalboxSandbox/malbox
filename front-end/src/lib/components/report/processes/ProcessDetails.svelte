<script lang="ts">
	import { goto } from '$app/navigation';
	import { formatBytes } from '#lib/api/format.ts';
	import type { ArtifactLink } from '#lib/api/types.ts';
	import type { MenuItem } from '#lib/components/context-menu/types.ts';
	import {
		formatTime,
		type ProcessEdge,
		type ProcessFact,
		type ProcessNode
	} from '#lib/report/processes.ts';
	import { detectIndicator, relatedSamplesHref } from '#lib/search/query.ts';
	import { contextMenuStore } from '#lib/stores/contextMenu.svelte.ts';
	import VerdictPill from '../VerdictPill.svelte';
	import { getHeadingLevel, headingClass, headingTag } from '#lib/components/ui/heading.ts';
	import type { ProcessExplorer } from './explorer.svelte.ts';
	import { processFiles } from './files.ts';
	import { UI_ICONS } from './icons.ts';
	import FindingTile from './FindingTile.svelte';
	import ProcessShape from './ProcessShape.svelte';
	import StrokeIcon from './StrokeIcon.svelte';

	/**
	 * Everything known about the selected process or destination: what it is,
	 * its files and actions, then foldable sections by topic. A section only
	 * shows when the plugin reported something for it.
	 */
	interface Props {
		explorer: ProcessExplorer;
		node: ProcessNode;
		artifacts: ArtifactLink[];
	}
	let { explorer, node, artifacts }: Props = $props();

	const net = $derived(node.kind === 'net');
	const peers = $derived(explorer.peers(node.id));
	const stack = $derived(peers.length > 1);
	const files = $derived(processFiles(node, artifacts));

	function toggle(title: string) {
		if (!explorer.folded.delete(title)) explorer.folded.add(title);
	}

	const kind = $derived(
		stack
			? `${peers.length} identical processes`
			: net
				? 'Network destination'
				: node.pid
					? `PID ${node.pid}`
					: 'Process'
	);

	/** When it ran and as whom, as far as that is known. */
	const summary = $derived.by(() => {
		if (net) {
			return [node.protocol, node.time === null ? '' : `First contacted ${formatTime(node.time)}`]
				.filter(Boolean)
				.join(' · ');
		}
		if (stack) {
			const times = peers
				.map((id) => explorer.relations.byId.get(id)!.time)
				.filter((t) => t !== null);
			if (!times.length) return '';
			const [from, to] = [Math.min(...times), Math.max(...times)].map(formatTime);
			return from === to ? `Started ${from}` : `Started between ${from} and ${to}`;
		}
		const start = node.time === null ? '' : formatTime(node.time);
		const running = node.ended === 'running';
		const when = node.outside
			? `Not started by the sample${running ? ', still running' : ''}`
			: typeof node.ended === 'number' && start
				? `Ran ${start} to ${formatTime(node.ended)}`
				: start
					? `Started ${start}${running ? ', still running' : ''}`
					: running
						? 'Still running at the end'
						: '';
		return [
			when,
			[node.user, node.integrity && `${node.integrity} integrity`].filter(Boolean).join(', ')
		]
			.filter(Boolean)
			.join(' · ');
	});

	const details = $derived.by<ProcessFact[]>(() => {
		const out: ProcessFact[] = [];
		if (net) {
			const at = node.name.match(/^(.*?)(?::(\d+))?$/)!;
			out.push({ label: 'Address', value: at[1] });
			if (at[2]) out.push({ label: 'Port', value: at[2] });
			if (node.protocol) out.push({ label: 'Protocol', value: node.protocol });
		}
		if (node.path) out.push({ label: 'Path', value: node.path });
		if (node.sha256) out.push({ label: 'SHA-256', value: node.sha256 });
		return [...out, ...node.facts];
	});
	const factSections = $derived([
		...(details.length ? [{ title: net ? 'Connection' : 'Details', facts: details }] : []),
		// What one process of a stack used says nothing about the others.
		...(stack ? [] : node.factGroups)
	]);

	interface Relative {
		key: string;
		node: Pick<ProcessNode, 'kind' | 'outside' | 'severity' | 'name' | 'pid'>;
		id: string | null;
		text: string;
	}
	const relatives = $derived.by(() => {
		const { byId } = explorer.relations;
		const at = (e: ProcessEdge) => (e.time === null ? '' : formatTime(e.time));
		const row = (e: ProcessEdge, id: string): Relative => ({
			key: `${e.from}>${e.to}:${e.action ?? ''}`,
			node: byId.get(id)!,
			id,
			// One member's time would say nothing about a stack.
			text: [e.action ? e.verb : '', stack || explorer.peers(id).length > 1 ? '' : at(e)]
				.filter(Boolean)
				.join(' · ')
		});
		const edges = explorer.graph.edges.toSorted((a, b) => (a.time ?? 0) - (b.time ?? 0));
		const incoming = edges.filter((e) => e.to === node.id);
		const outgoing = edges.filter((e) => e.from === node.id);
		const startedBy = incoming.filter((e) => !e.action).map((e) => row(e, e.from));
		if (node.parent && !startedBy.length) {
			startedBy.push({
				key: 'parent',
				node: { kind: 'sys', outside: true, severity: null, ...node.parent },
				id: null,
				text: ''
			});
		}
		return [
			{ title: 'Started by', rows: startedBy },
			{ title: 'Acted on by', rows: incoming.filter((e) => e.action).map((e) => row(e, e.from)) },
			{ title: 'Acted on', rows: outgoing.filter((e) => e.action).map((e) => row(e, e.to)) },
			{
				title: 'Started',
				// A stack is one row.
				rows: outgoing
					.filter((e) => !e.action && !explorer.shown.folded.has(e.to))
					.map((e) => row(e, e.to))
			}
		].filter((g) => g.rows.length > 0);
	});
	const pidText = (r: Relative) => {
		const n = r.id === null ? 1 : explorer.peers(r.id).length;
		return n > 1 ? `×${n}` : (r.node.pid ?? '');
	};

	/** What a search for the same thing in other submissions looks for. */
	const pivot = $derived.by(() => {
		if (node.sha256) return { kind: 'hash.sha256', value: node.sha256 };
		if (!net) return { kind: 'host.process_name', value: node.name };
		return detectIndicator(node.name.replace(/:\d+$/, ''));
	});

	const menu = $derived.by<MenuItem[]>(() => {
		const items: MenuItem[] = [];
		const copy = (id: string, label: string, value: string | null) => {
			if (value === null) return;
			items.push({
				kind: 'action',
				id,
				label,
				icon: 'copy',
				handler: () => void navigator.clipboard.writeText(value)
			});
		};
		if (net) {
			copy('copy-address', 'Copy the address', node.name);
			copy('copy-url', 'Copy the URL', node.command);
		} else {
			copy('copy-command', 'Copy the command line', node.command);
			copy('copy-path', 'Copy the path', node.path);
			copy('copy-sha256', 'Copy the SHA-256', node.sha256);
			if (!node.command && !node.path) copy('copy-name', 'Copy the name', node.name);
		}
		const { binary } = files;
		if (binary) {
			items.push({
				kind: 'action',
				id: 'download-binary',
				label: 'Download the binary',
				icon: 'download',
				handler: () => download(binary)
			});
		}
		if (pivot) {
			const href = relatedSamplesHref(pivot.kind, pivot.value);
			items.push({
				kind: 'action',
				id: 'find',
				label: 'Find in other submissions',
				icon: 'lookup',
				handler: () => void goto(href)
			});
		}
		return items;
	});
	function download(file: ArtifactLink) {
		const a = document.createElement('a');
		a.href = file.url;
		a.download = file.result_name;
		a.click();
	}
	function openMenu(e: MouseEvent) {
		const at = (e.currentTarget as HTMLElement).getBoundingClientRect();
		contextMenuStore.openMenu(
			{ x: at.left, y: at.bottom + 6 },
			{ type: 'generic', value: node.name },
			menu
		);
	}

	const BUTTON =
		'inline-flex h-7 shrink-0 items-center gap-1.5 rounded-md bg-[var(--color-bg-card)] px-2.5 text-xs font-medium text-[var(--color-text-primary)] transition-colors hover:bg-[var(--color-border)]';
	// The panel's title sits one level below the section holding the processes.
	const level = getHeadingLevel(3) + 1;
	const ROW = '-mx-1.5 flex min-h-8 items-center gap-2 rounded-md px-1.5 py-1';
	const QUIET = 'text-xs text-[var(--color-text-secondary)]';
</script>

{#snippet section(title: string, count: number | null, body: import('svelte').Snippet)}
	{@const open = !explorer.folded.has(title)}
	<section class="flex flex-col gap-0.5">
		<svelte:element this={headingTag(level + 1)}>
			<button
				type="button"
				aria-expanded={open}
				onclick={() => toggle(title)}
				class="group -mx-1.5 flex h-6 w-[calc(100%+12px)] items-center gap-1.5 rounded-md px-1.5 text-left text-xs text-[var(--color-text-secondary)] transition-colors hover:text-[var(--color-text-primary)]"
			>
				{title}
				{#if !open && count !== null}<span class="tabular-nums opacity-70">{count}</span>{/if}
				<StrokeIcon
					path={UI_ICONS.chevron}
					class="ml-auto transition group-hover:opacity-100 group-focus-visible:opacity-100 {open
						? 'opacity-0'
						: '-rotate-90'}"
				/>
			</button>
		</svelte:element>
		{#if open}<div class="flex flex-col gap-0.5">{@render body()}</div>{/if}
	</section>
{/snippet}

{#snippet fileButton(file: ArtifactLink, label: string)}
	<a href={file.url} download={file.result_name} title="Download {file.result_name}" class={BUTTON}>
		<StrokeIcon path={UI_ICONS.download} />{label}
		<span class="font-normal tabular-nums text-[var(--color-text-secondary)]"
			>{formatBytes(file.size_bytes)}</span
		>
	</a>
{/snippet}

<div
	class="flex min-w-0 flex-col gap-5 text-[13px] leading-[18px] text-[var(--color-text-primary)]"
>
	<div class="flex flex-col gap-3">
		<div class="flex items-center gap-3">
			<ProcessShape {node} size="large" stacked={stack} />
			<div class="flex min-w-0 flex-1 flex-col gap-0.5" class:pl-1.5={stack}>
				<svelte:element
					this={headingTag(level)}
					class="{headingClass(level)} truncate"
					title={node.name}>{node.name}</svelte:element
				>
				<span class="flex min-h-5 items-center gap-2">
					{#if node.verdict}<VerdictPill classification={node.verdict} />{/if}
					<span class="tabular-nums {QUIET}">{kind}</span>
				</span>
			</div>
		</div>
		{#if summary}<span class={QUIET}>{summary}</span>{/if}
		{#if node.command}
			<code
				class="block max-h-36 overflow-y-auto rounded-lg bg-[var(--color-bg-secondary)] px-2.5 py-2 font-mono text-xs leading-[18px] [overflow-wrap:anywhere] [scrollbar-width:thin]"
				>{node.command}</code
			>
		{/if}
		<div class="flex flex-wrap items-center gap-1.5">
			{#if files.dump && !stack}{@render fileButton(files.dump, 'Memory dump')}{/if}
			{#if files.capture}{@render fileButton(files.capture, 'Packet capture')}{/if}
			<button
				type="button"
				class="{BUTTON} w-7 justify-center !px-0"
				title="More actions"
				aria-label="More actions"
				aria-haspopup="menu"
				onclick={openMenu}><StrokeIcon path={UI_ICONS.more} /></button
			>
		</div>
	</div>

	{#if node.findings.length > 0}
		{#snippet findings()}
			{#each node.findings as f, i (i)}
				<div class={ROW}>
					<FindingTile kind={f.kind} severity={f.severity} />
					<span class="min-w-0 flex-1">
						{f.label}
						{#if f.target}
							<span class="block truncate {QUIET}" title={f.target}>{f.target}</span>
						{/if}
					</span>
					{#if f.technique}
						<a
							href="https://attack.mitre.org/techniques/{f.technique.replace('.', '/')}/"
							target="_blank"
							rel="noopener"
							title="Open {f.technique} on MITRE ATT&CK"
							class="shrink-0 transition-colors hover:text-[var(--color-text-primary)] {QUIET}"
							>{f.technique}</a
						>
					{/if}
				</div>
			{/each}
		{/snippet}
		{@render section('Behaviour', node.findings.length, findings)}
	{/if}

	{#each factSections as s (s.title)}
		{#snippet facts()}
			{#each s.facts as f, i (i)}
				<div class="flex items-baseline gap-3 py-[5px]">
					<span class="w-28 shrink-0 text-[var(--color-text-secondary)]">{f.label}</span>
					<span class="min-w-0 flex-1 tabular-nums [overflow-wrap:anywhere]">{f.value}</span>
				</div>
			{/each}
		{/snippet}
		{@render section(s.title, null, facts)}
	{/each}

	{#if files.written.length > 0 && !stack}
		{#snippet written()}
			{#each files.written as f (f.path)}
				<div class={ROW}>
					<span
						class="inline-flex size-5 shrink-0 items-center justify-center rounded-md bg-[var(--color-bg-card)] text-[var(--color-text-secondary)]"
						><StrokeIcon path={UI_ICONS.file} width={1.75} /></span
					>
					<span class="min-w-0 flex-1 truncate" title={f.path}>{f.name}</span>
					{#if f.link}
						<span class="shrink-0 tabular-nums {QUIET}">{formatBytes(f.link.size_bytes)}</span>
						<a
							href={f.link.url}
							download={f.name}
							title="Download {f.name}"
							aria-label="Download {f.name}"
							class="-mr-1 inline-flex size-6 shrink-0 items-center justify-center rounded-md text-[var(--color-text-secondary)] transition-colors hover:bg-[var(--color-bg-card)] hover:text-[var(--color-text-primary)]"
							><StrokeIcon path={UI_ICONS.download} /></a
						>
					{/if}
				</div>
			{/each}
		{/snippet}
		{@render section('Files written', files.written.length, written)}
	{/if}

	{#each relatives as g (g.title)}
		{#snippet rows()}
			{#each g.rows as r (r.key)}
				<svelte:element
					this={r.id === null ? 'div' : 'button'}
					type={r.id === null ? undefined : 'button'}
					role={r.id === null ? undefined : 'button'}
					class="{ROW} text-left {r.id === null
						? ''
						: 'transition-colors hover:bg-[var(--color-bg-tertiary)]'}"
					onclick={() => r.id !== null && explorer.select(r.id)}
				>
					<ProcessShape node={r.node} size="small" />
					<span class="flex min-w-0 flex-1 items-baseline gap-1.5">
						<span class="truncate font-medium">{r.node.name}</span>
						<span class="shrink-0 tabular-nums {QUIET}">{pidText(r)}</span>
					</span>
					<span class="shrink-0 tabular-nums {QUIET}">{r.text}</span>
				</svelte:element>
			{/each}
		{/snippet}
		{@render section(g.title, g.rows.length, rows)}
	{/each}
</div>
