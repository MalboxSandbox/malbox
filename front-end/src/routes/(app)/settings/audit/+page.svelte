<script lang="ts">
	import { listAudit } from '#lib/api/auth.ts';
	import { isApiError } from '#lib/api/errors.ts';
	import { toasts } from '#lib/stores/toasts.svelte.ts';
	import type { AuditEvent, AuditPage } from '#lib/api/types.ts';
	import type { PageData } from './$types';

	let { data }: { data: PageData } = $props();

	// Pages loaded after the first one; they belong to the `first` page they
	// continue, so a new filter (a new `first`) starts over.
	let more = $state.raw<{ of: AuditPage; items: AuditEvent[]; next: number | null } | null>(null);
	const tail = $derived(more?.of === data.first ? more : null);
	const items = $derived(tail ? [...data.first.items, ...tail.items] : data.first.items);
	const nextBefore = $derived(tail ? tail.next : data.first.next_before);
	let loading = $state(false);

	async function loadMore() {
		if (loading || nextBefore === null) return;
		loading = true;
		const of = data.first;
		try {
			const page = await listAudit(fetch, {
				before: nextBefore,
				action: data.action,
				actor: data.actor
			});
			more = { of, items: [...(tail?.items ?? []), ...page.items], next: page.next_before };
		} catch (err) {
			const msg = isApiError(err) ? err.message : 'Loading the audit log failed.';
			toasts.push({ kind: 'error', message: msg });
		} finally {
			loading = false;
		}
	}

	const formatTime = (iso: string) => new Date(iso).toLocaleString();
	const formatDetail = (detail: Record<string, unknown>) =>
		Object.keys(detail).length === 0 ? '' : JSON.stringify(detail);

	const INPUT =
		'rounded-lg bg-[var(--color-bg-tertiary)] px-4 py-2 text-sm text-[var(--color-text-primary)] placeholder:text-[var(--color-text-secondary)] focus:outline-none focus:ring-2 focus:ring-[var(--color-accent)]/30';
	const GRID = 'grid grid-cols-[170px_130px_90px_190px_150px_1fr] gap-4';
</script>

<div class="mx-auto max-w-7xl space-y-6">
	<div class="flex items-center gap-3 text-sm text-[var(--color-text-secondary)]">
		<a href="/settings" class="hover:text-[var(--color-text-primary)]">Settings</a>
		<span>/</span>
		<span class="text-[var(--color-text-primary)]">Audit log</span>
	</div>

	<h1 class="text-3xl font-semibold text-[var(--color-text-primary)]">Audit log</h1>

	<div class="space-y-6 rounded-2xl bg-[var(--color-bg-secondary)] p-6">
		<form method="GET" class="flex flex-wrap items-center gap-3">
			<input
				type="text"
				name="action"
				value={data.action}
				aria-label="Action prefix"
				placeholder="Action prefix, e.g. user."
				class={INPUT}
			/>
			<input
				type="text"
				name="actor"
				value={data.actor}
				aria-label="Actor"
				placeholder="Actor (username)"
				class={INPUT}
			/>
			<button
				type="submit"
				class="rounded-lg bg-[var(--color-accent)] px-4 py-2 text-sm font-medium text-white transition-colors hover:bg-[var(--color-accent-hover)]"
			>
				Filter
			</button>
		</form>

		{#if items.length === 0}
			<p class="py-12 text-center text-sm text-[var(--color-text-secondary)]">No audit events.</p>
		{:else}
			<div class="overflow-hidden rounded-lg border border-[var(--color-border)]">
				<div
					class="{GRID} border-b border-[var(--color-border)] bg-[var(--color-bg-tertiary)] px-4 py-2 text-xs font-medium text-[var(--color-text-secondary)]"
				>
					<div>Time</div>
					<div>Actor</div>
					<div>Credential</div>
					<div>Action</div>
					<div>Target</div>
					<div>Detail</div>
				</div>
				{#each items as event (event.id)}
					{@const detail = formatDetail(event.detail)}
					<div
						class="{GRID} items-center border-b border-[var(--color-border)] px-4 py-3 text-sm last:border-b-0"
					>
						<div class="text-[var(--color-text-secondary)]">{formatTime(event.occurred_on)}</div>
						<div class="truncate text-[var(--color-text-primary)]">{event.actor ?? '—'}</div>
						<div class="text-[var(--color-text-secondary)]">{event.credential}</div>
						<code class="truncate text-[var(--color-text-primary)]">{event.action}</code>
						<div class="truncate text-[var(--color-text-secondary)]" title={event.target ?? ''}>
							{event.target ?? ''}
						</div>
						<code class="truncate text-xs text-[var(--color-text-secondary)]" title={detail}
							>{detail}</code
						>
					</div>
				{/each}
			</div>

			{#if nextBefore !== null}
				<div class="text-center">
					<button
						type="button"
						disabled={loading}
						onclick={loadMore}
						class="rounded-lg bg-[var(--color-bg-tertiary)] px-6 py-2 text-sm text-[var(--color-text-primary)] transition-colors hover:bg-[var(--color-bg-card)] disabled:opacity-50"
					>
						{loading ? 'Loading...' : 'Load more'}
					</button>
				</div>
			{/if}
		{/if}
	</div>
</div>
