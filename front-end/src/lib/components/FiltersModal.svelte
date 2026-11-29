<script lang="ts">
	import PlatformLabel from '#lib/components/ui/PlatformLabel.svelte';
	import { taskStatusLabel } from '#lib/api/format.ts';
	import type { Platform, TaskStatus } from '#lib/api/types.ts';
	import { TASK_STATUSES, type SubmissionFilters } from '#lib/submissions/filters.ts';

	interface Props {
		isOpen: boolean;
		/** Currently applied filters; the form starts from these each time it opens. */
		filters: SubmissionFilters;
		/** Platforms offered as choices. */
		platforms: Platform[];
		/** Owner suggestions for the free-text owner field. */
		owners: string[];
		/** Tag suggestions for the free-text tag field. */
		tags: string[];
		onClose: () => void;
		onApply: (filters: SubmissionFilters) => void;
	}

	let { isOpen, filters, platforms, owners, tags, onClose, onApply }: Props = $props();

	const empty: SubmissionFilters = {
		statuses: [],
		platform: null,
		owner: '',
		tag: '',
		from: '',
		to: ''
	};

	let draft = $state<SubmissionFilters>({ ...empty });

	$effect(() => {
		if (isOpen) draft = { ...filters, statuses: [...filters.statuses] };
	});

	function toggleStatus(status: TaskStatus) {
		draft.statuses = draft.statuses.includes(status)
			? draft.statuses.filter((s) => s !== status)
			: TASK_STATUSES.filter((s) => s === status || draft.statuses.includes(s));
	}

	function handleConfirm() {
		onApply($state.snapshot(draft));
		onClose();
	}

	const chip = (active: boolean) =>
		`px-4 py-2.5 rounded-lg text-sm font-medium transition-colors ${
			active
				? 'bg-[var(--color-tab-active)] text-[var(--color-text-primary)]'
				: 'bg-[var(--color-bg-tertiary)] text-[var(--color-text-secondary)] hover:text-[var(--color-text-primary)]'
		}`;

	const field =
		'w-full px-4 py-3 bg-[var(--color-bg-tertiary)] border border-[var(--color-border)] rounded-lg text-[var(--color-text-primary)] text-sm placeholder:text-[var(--color-text-secondary)] focus:outline-none focus:border-[var(--color-accent)] transition-colors';
</script>

{#if isOpen}
	<!-- Backdrop -->
	<div
		class="fixed inset-0 bg-black/50 z-40"
		onclick={onClose}
		onkeydown={(e) => {
			if (e.key === 'Enter' || e.key === ' ') onClose();
		}}
		role="button"
		tabindex="-1"
	></div>

	<!-- Modal -->
	<div class="fixed top-24 right-8 z-50 w-full max-w-md">
		<div class="bg-[var(--color-bg-card)] rounded-xl shadow-2xl p-6 space-y-6">
			<!-- Status -->
			<div class="space-y-3">
				<div class="flex items-center justify-between">
					<h3 class="text-[var(--color-text-primary)] text-base font-medium">Status</h3>
					<button
						onclick={() => (draft = { ...empty })}
						class="text-sm text-[var(--color-text-secondary)] transition-colors hover:text-[var(--color-text-primary)]"
					>
						Reset all
					</button>
				</div>
				<div class="grid grid-cols-3 gap-3">
					{#each TASK_STATUSES as status (status)}
						<button
							onclick={() => toggleStatus(status)}
							class={chip(draft.statuses.includes(status))}
						>
							{taskStatusLabel(status)}
						</button>
					{/each}
				</div>
			</div>

			<!-- Platform -->
			{#if platforms.length > 0}
				<div class="space-y-3">
					<h3 class="text-[var(--color-text-primary)] text-base font-medium">Platform</h3>
					<div class="grid grid-cols-3 gap-3">
						{#each platforms as platform (platform)}
							<button
								onclick={() => (draft.platform = draft.platform === platform ? null : platform)}
								class="{chip(draft.platform === platform)} flex justify-center"
							>
								<PlatformLabel {platform} />
							</button>
						{/each}
					</div>
				</div>
			{/if}

			<!-- Owner -->
			<div class="space-y-3">
				<h3 class="text-[var(--color-text-primary)] text-base font-medium">Owner</h3>
				<input
					type="text"
					list="filter-owners"
					placeholder="Any owner"
					bind:value={draft.owner}
					class={field}
				/>
				<datalist id="filter-owners">
					{#each owners as owner (owner)}
						<option value={owner}></option>
					{/each}
				</datalist>
			</div>

			<!-- Tag -->
			<div class="space-y-3">
				<h3 class="text-[var(--color-text-primary)] text-base font-medium">Tag</h3>
				<input
					type="text"
					list="filter-tags"
					placeholder="Any tag"
					bind:value={draft.tag}
					class={field}
				/>
				<datalist id="filter-tags">
					{#each tags as tag (tag)}
						<option value={tag}></option>
					{/each}
				</datalist>
			</div>

			<!-- Date range -->
			<div class="space-y-3">
				<h3 class="text-[var(--color-text-primary)] text-base font-medium">Submitted</h3>
				<div class="grid grid-cols-2 gap-3">
					<label class="space-y-1.5">
						<span class="text-xs text-[var(--color-text-secondary)]">From</span>
						<input type="date" bind:value={draft.from} max={draft.to || undefined} class={field} />
					</label>
					<label class="space-y-1.5">
						<span class="text-xs text-[var(--color-text-secondary)]">To</span>
						<input type="date" bind:value={draft.to} min={draft.from || undefined} class={field} />
					</label>
				</div>
			</div>

			<!-- Actions -->
			<div class="flex items-center gap-3 pt-4">
				<button
					onclick={onClose}
					class="flex-1 px-6 py-3 bg-[var(--color-bg-tertiary)] hover:bg-[var(--color-bg-secondary)] text-[var(--color-text-primary)] text-sm font-medium rounded-lg transition-colors"
				>
					Cancel
				</button>
				<button
					onclick={handleConfirm}
					class="flex-1 px-6 py-3 bg-[var(--color-accent)] hover:bg-[var(--color-accent-hover)] text-[var(--color-text-primary)] text-sm font-medium rounded-lg transition-colors"
				>
					Apply
				</button>
			</div>
		</div>
	</div>
{/if}
