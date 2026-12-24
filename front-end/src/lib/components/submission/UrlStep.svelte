<script lang="ts">
	import { fly } from 'svelte/transition';
	import { cubicOut } from 'svelte/easing';
	import { goto, invalidate } from '$app/navigation';
	import { SlidersHorizontalIcon } from '@lucide/svelte';
	import { isApiError } from '#lib/api/errors.ts';
	import { looksLikeHash, resolveHashToSample } from '#lib/api/submission.ts';
	import { createTaskFromUrl } from '#lib/api/tasks.ts';
	import { toasts } from '#lib/stores/toasts.svelte.ts';
	import {
		defaultConfig,
		toSubmissionFields,
		type SubmissionConfig
	} from '#lib/submission/config.ts';
	import { submissionError } from '#lib/submission/errors.ts';
	import ChangeChips from './ChangeChips.svelte';
	import OptionsDialog from './OptionsDialog.svelte';

	interface Props {
		config: SubmissionConfig;
	}

	let { config = $bindable() }: Props = $props();

	let input = $state('');
	let submitting = $state(false);
	let lookingUp = $state(false);
	let notFound = $state(false);
	let optionsOpen = $state(false);

	const busy = $derived(submitting || lookingUp);

	async function submit() {
		const value = input.trim();
		if (!value || busy) return;

		// A hash is a lookup, not a submission: resolve it and jump straight to the
		// sample page if we have it on file.
		if (looksLikeHash(value)) {
			lookingUp = true;
			notFound = false;
			try {
				const outcome = await resolveHashToSample(fetch, value);
				if (outcome.status === 'found') goto(outcome.href);
				else if (outcome.status === 'not_found') notFound = true;
				else toasts.push({ kind: 'error', message: outcome.message });
			} finally {
				lookingUp = false;
			}
			return;
		}

		submitting = true;
		try {
			const { task_id, sha256 } = await createTaskFromUrl(fetch, {
				url: value,
				...toSubmissionFields(config)
			});
			toasts.push({ kind: 'success', message: `Task #${task_id} submitted.` });
			await invalidate('malbox:tasks');
			input = '';
			config = defaultConfig();
			await goto(`/samples/${sha256}?run=${task_id}`);
		} catch (err) {
			const missing = isApiError(err) && (err.status === 404 || err.status === 501);
			toasts.push({
				kind: 'error',
				message: missing
					? 'URL submission is not yet implemented on the back-end.'
					: submissionError(err, 'Submission failed.')
			});
		} finally {
			submitting = false;
		}
	}
</script>

<div class="flex flex-wrap gap-3">
	<input
		type="text"
		aria-label="URL or file hash"
		bind:value={input}
		oninput={() => (notFound = false)}
		onkeydown={(e) => {
			if (e.key === 'Enter') submit();
		}}
		placeholder="https://mywebsite.com or a file hash"
		class="h-12 min-w-0 flex-[1_1_16rem] rounded-lg border border-[var(--color-border)] bg-[var(--color-bg-tertiary)] px-4 text-[var(--color-text-primary)] placeholder:text-[var(--color-text-secondary)] focus:border-[var(--color-accent)] focus:ring-1 focus:ring-[var(--color-accent)] focus:outline-none"
	/>
	<button
		type="button"
		onclick={() => (optionsOpen = true)}
		class="inline-flex h-12 items-center gap-2 rounded-lg border border-[var(--color-border)] bg-[var(--color-bg-card)] px-4 text-sm font-medium text-[var(--color-text-primary)] transition-colors hover:border-[var(--color-text-secondary)]"
	>
		<SlidersHorizontalIcon class="size-4" />
		Options
	</button>
	<button
		type="button"
		disabled={busy || !input.trim()}
		onclick={submit}
		class="inline-flex h-12 items-center rounded-lg bg-[var(--color-accent)] px-6 text-sm font-medium text-white transition-colors hover:bg-[var(--color-accent-hover)] disabled:opacity-50"
	>
		{lookingUp ? 'Looking up…' : submitting ? 'Submitting…' : 'Submit'}
	</button>
</div>

<div class="mt-4 flex empty:hidden">
	<ChangeChips {config} onchange={(c) => (config = c)} onmore={() => (optionsOpen = true)} />
</div>

{#if notFound}
	<div
		class="mt-4 rounded-xl border border-[var(--color-border)] bg-[var(--color-bg-tertiary)] p-4 text-sm text-[var(--color-text-secondary)]"
		transition:fly={{ y: 10, duration: 200, easing: cubicOut }}
	>
		No matching sample found in the database for this hash.
	</div>
{/if}

<OptionsDialog
	open={optionsOpen}
	{config}
	submitLabel="Submit"
	disabled={busy || !input.trim()}
	onchange={(c) => (config = c)}
	onsubmit={submit}
	onclose={() => (optionsOpen = false)}
/>
