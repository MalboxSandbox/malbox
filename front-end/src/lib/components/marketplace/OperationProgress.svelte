<script lang="ts">
	import { onMount } from 'svelte';
	import { getOperation } from '#lib/api/marketplace.ts';
	import { watchOperation, type OperationOutcome } from '#lib/api/operations.ts';
	import { formatBytes } from '#lib/api/format.ts';
	import type {
		PluginOperation,
		PluginOperationEvent,
		PluginOperationStatus
	} from '#lib/api/types.ts';

	interface Props {
		operation: PluginOperation;
		/** Called once when the operation ends; `outcome` carries its version or error. */
		ondone: (status: PluginOperationStatus, outcome: OperationOutcome) => void;
	}

	let { operation, ondone }: Props = $props();

	/** Build output lines kept. */
	const MAX_LOG_LINES = 200;

	interface Step {
		step: string;
		state: 'running' | 'done' | 'failed';
		detail: string;
	}
	interface Progress {
		done: number;
		/** `null` when unknown. */
		total: number | null;
		label: string;
		bytes: boolean;
	}

	let steps = $state<Step[]>([]);
	let progress = $state<Progress | null>(null);
	let log = $state<string[]>([]);
	let outcome = $state<OperationOutcome | null>(null);
	/** Status read from `GET …/operations/{id}` after the stream failed. */
	let fallbackStatus = $state<PluginOperationStatus | null>(null);

	const status = $derived<PluginOperationStatus>(
		outcome?.status ?? fallbackStatus ?? (steps.length > 0 ? 'running' : operation.status)
	);
	const percent = $derived(
		progress && progress.total ? Math.min(100, (progress.done / progress.total) * 100) : null
	);

	function reset() {
		steps = [];
		progress = null;
		log = [];
	}

	function apply(e: PluginOperationEvent) {
		switch (e.type) {
			case 'step_started':
				progress = null;
				steps.push({ step: e.step, state: 'running', detail: '' });
				break;
			case 'step_completed':
			case 'step_failed': {
				const state = e.type === 'step_completed' ? 'done' : 'failed';
				const detail = e.type === 'step_completed' ? e.detail : e.error;
				const running = steps.findLast((s) => s.step === e.step && s.state === 'running');
				if (running) {
					running.state = state;
					running.detail = detail;
				} else {
					steps.push({ step: e.step, state, detail });
				}
				progress = null;
				break;
			}
			case 'build_progress':
				progress = { done: e.done, total: e.total || null, label: e.label, bytes: false };
				break;
			case 'download_progress':
				progress = { done: e.done, total: e.total, label: e.label, bytes: true };
				break;
			case 'build_output':
				log.push(e.line);
				if (log.length > MAX_LOG_LINES) log.splice(0, log.length - MAX_LOG_LINES);
				break;
			case 'finished':
				progress = null;
				finish({ status: e.status, version: e.version, error: e.error });
				break;
		}
	}

	function finish(result: OperationOutcome) {
		if (outcome) return;
		outcome = result;
		ondone(result.status, result);
	}

	/** The stream failed before `finished`: read the operation once instead. */
	async function fallBack() {
		try {
			const op = await getOperation(fetch, operation.id);
			if (outcome) return;
			reset();
			for (const e of op.events) apply(e);
			if (outcome) return;
			fallbackStatus = op.status;
			if (op.status === 'succeeded' || op.status === 'failed') {
				finish({ status: op.status, version: op.version, error: op.error });
			}
		} catch {
			fallbackStatus = 'failed';
		}
	}

	onMount(() => {
		let fellBack = false;
		return watchOperation(operation.id, apply, (url) => {
			const source = new EventSource(url);
			source.addEventListener('error', () => {
				if (outcome || fellBack) return;
				fellBack = true;
				void fallBack();
			});
			return source;
		});
	});

	const STATUS_LABEL: Record<PluginOperationStatus, string> = {
		queued: 'Queued',
		running: 'Running',
		succeeded: 'Succeeded',
		failed: 'Failed'
	};
	const STATUS_CLASS: Record<PluginOperationStatus, string> = {
		queued: 'bg-[var(--color-bg-tertiary)] text-[var(--color-text-secondary)]',
		running: 'bg-[#516CF9]/20 text-[#7B8FFF]',
		succeeded: 'bg-emerald-400/20 text-emerald-300',
		failed: 'bg-red-400/20 text-red-300'
	};

	function amount(p: Progress, n: number): string {
		return p.bytes ? formatBytes(n) : String(n);
	}
</script>

<div
	class="space-y-4 rounded-xl border border-[var(--color-border)] bg-[var(--color-bg-secondary)] p-5"
>
	<div class="flex items-center justify-between gap-3">
		<h3 class="text-sm font-semibold text-[var(--color-text-primary)]">
			<span class="capitalize">{operation.kind}</span>
			{operation.plugin}
		</h3>
		<span class="rounded px-2.5 py-0.5 text-xs font-medium {STATUS_CLASS[status]}">
			{STATUS_LABEL[status]}
		</span>
	</div>

	{#if steps.length > 0}
		<ol class="space-y-2 text-sm">
			{#each steps as s, i (i)}
				<li class="flex items-start gap-2">
					<span
						class="mt-0.5 w-4 shrink-0 text-center {s.state === 'done'
							? 'text-emerald-400'
							: s.state === 'failed'
								? 'text-red-400'
								: 'text-[var(--color-text-secondary)] animate-pulse'}"
						aria-hidden="true"
					>
						{s.state === 'done' ? '✓' : s.state === 'failed' ? '✕' : '•'}
					</span>
					<div class="min-w-0">
						<span class="text-[var(--color-text-primary)]">{s.step}</span>
						{#if s.detail}
							<span
								class="block break-words text-xs {s.state === 'failed'
									? 'text-red-400'
									: 'text-[var(--color-text-secondary)]'}">{s.detail}</span
							>
						{/if}
					</div>
				</li>
			{/each}
		</ol>
	{/if}

	{#if progress}
		<div class="space-y-1">
			<div class="flex justify-between text-xs text-[var(--color-text-secondary)]">
				<span>{progress.label}</span>
				<span>
					{amount(progress, progress.done)}{progress.total !== null
						? ` / ${amount(progress, progress.total)}`
						: ''}
				</span>
			</div>
			<div class="h-1.5 overflow-hidden rounded bg-[var(--color-bg-tertiary)]">
				<div
					class="h-full bg-[var(--color-accent)] transition-all {percent === null
						? 'w-1/3 animate-pulse'
						: ''}"
					style:width={percent === null ? undefined : `${percent}%`}
				></div>
			</div>
		</div>
	{/if}

	{#if log.length > 0}
		<details class="text-xs">
			<summary class="cursor-pointer text-[var(--color-text-secondary)]">
				Build output ({log.length} line{log.length === 1 ? '' : 's'})
			</summary>
			<pre
				class="mt-2 max-h-64 overflow-auto rounded-lg bg-[var(--color-bg-tertiary)] p-3 text-[var(--color-text-secondary)]">{log.join(
					'\n'
				)}</pre>
		</details>
	{/if}

	{#if outcome}
		<p class="text-sm {outcome.status === 'succeeded' ? 'text-emerald-400' : 'text-red-400'}">
			{#if outcome.status === 'succeeded'}
				Finished{outcome.version ? `: ${outcome.version}` : ''}.
			{:else}
				{outcome.error ?? 'Failed.'}
			{/if}
		</p>
	{/if}
</div>
