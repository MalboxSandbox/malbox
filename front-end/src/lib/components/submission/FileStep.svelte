<script lang="ts">
	import { goto, invalidate } from '$app/navigation';
	import {
		ClockIcon,
		EyeIcon,
		HistoryIcon,
		MonitorIcon,
		SlidersHorizontalIcon,
		XIcon
	} from '@lucide/svelte';
	import { formatBytes, splitDateTime } from '#lib/api/format.ts';
	import { createTaskFromFile, rescanSample } from '#lib/api/tasks.ts';
	import VerdictBadge from '#lib/components/report/VerdictBadge.svelte';
	import { toasts } from '#lib/stores/toasts.svelte.ts';
	import {
		defaultConfig,
		toSubmissionFields,
		type SubmissionConfig
	} from '#lib/submission/config.ts';
	import { submissionError } from '#lib/submission/errors.ts';
	import type { FileKind } from '#lib/submission/fileKind.ts';
	import { findKnown, readKind, type KnownSample } from '#lib/submission/inspect.ts';
	import { OPTIONS } from '#lib/submission/options.ts';
	import ChangeChips from './ChangeChips.svelte';
	import OptionsDialog from './OptionsDialog.svelte';

	interface Props {
		file: File | null;
		config: SubmissionConfig;
	}

	let { file = $bindable(), config = $bindable() }: Props = $props();

	let fileInput: HTMLInputElement | undefined = $state();
	let dragOver = $state(false);
	let submitting = $state(false);
	let optionsOpen = $state(false);

	let kind = $state<FileKind | null>(null);
	let known = $state<KnownSample | null>(null);
	/** Settles once `known` is right for `file`. */
	let lookup: Promise<unknown> = Promise.resolve();

	$effect(() => {
		const chosen = file;
		kind = null;
		known = null;
		if (!chosen) return;
		readKind(chosen).then(
			(k) => {
				if (file === chosen) kind = k;
			},
			() => {}
		);
		lookup = findKnown(fetch, chosen).then((k) => {
			if (file === chosen) known = k;
		});
	});

	function choose(chosen: File | null | undefined) {
		if (chosen && !submitting) file = chosen;
	}

	function clear() {
		file = null;
		config = defaultConfig();
		if (fileInput) fileInput.value = '';
	}

	function handleDrop(e: DragEvent) {
		e.preventDefault();
		dragOver = false;
		choose(e.dataTransfer?.files?.[0]);
	}

	const runs = $derived(config.detonate !== 'never');
	const optionText = (id: string) => OPTIONS.find((o) => o.id === id)?.text(config) ?? '';
	const plan = $derived([
		{ icon: MonitorIcon, text: runs ? (config.target?.label ?? 'Automatic') : 'Static only' },
		...(runs && config.target ? [{ icon: ClockIcon, text: optionText('timeout') }] : []),
		{
			icon: EyeIcon,
			text: config.visibility ? optionText('visibility') : 'Default visibility'
		}
	]);
	/** Options the plan line already says. */
	const PLANNED = ['detonate', 'target', 'timeout', 'visibility'];

	function setPassword(value: string) {
		const others = config.passwords.slice(1);
		config = { ...config, passwords: value ? [value, ...others] : others };
	}

	async function submit() {
		if (!file || submitting) return;
		submitting = true;
		const chosen = file;
		// Pressed on a known file, this asks for another run; before the lookup
		// is back it does not yet, so a known file is shown first.
		const again = known;
		try {
			if (!again) {
				await lookup;
				if (known) return;
			}
			const fields = toSubmissionFields(config);
			const { task_id, sha256 } = again
				? await rescanSample(fetch, again.id, { target_filename: chosen.name, ...fields })
				: await createTaskFromFile(fetch, { file: chosen, ...fields });
			toasts.push({ kind: 'success', message: `Task #${task_id} submitted.` });
			await invalidate('malbox:tasks');
			clear();
			await goto(`/samples/${sha256}?run=${task_id}`);
		} catch (err) {
			toasts.push({ kind: 'error', message: submissionError(err, 'Upload failed.') });
		} finally {
			submitting = false;
		}
	}

	const SECONDARY =
		'inline-flex h-10 items-center justify-center gap-2 rounded-lg border border-[var(--color-border)] bg-[var(--color-bg-card)] px-4 text-sm font-medium text-[var(--color-text-primary)] transition-colors hover:border-[var(--color-text-secondary)] disabled:opacity-50 max-md:h-11';
	const PRIMARY =
		'inline-flex h-10 items-center justify-center gap-2 rounded-lg bg-[var(--color-accent)] px-6 text-sm font-medium text-white transition-colors hover:bg-[var(--color-accent-hover)] disabled:opacity-50 max-md:h-11';
</script>

<div
	class="flex min-h-80 flex-col items-center justify-center rounded-xl border-2 border-dashed px-6 py-7 text-center transition-colors {dragOver
		? 'border-[var(--color-accent)] bg-[var(--color-accent)]/5'
		: 'border-[var(--color-border)]'}"
	ondragover={(e) => {
		e.preventDefault();
		dragOver = true;
	}}
	ondragleave={() => (dragOver = false)}
	ondrop={handleDrop}
	role="region"
	aria-label="File to analyse"
>
	<input
		type="file"
		class="hidden"
		bind:this={fileInput}
		onchange={(e) => choose(e.currentTarget.files?.[0])}
	/>
	{#if !file}
		<svg class="mb-4" width="38" height="47" viewBox="0 0 38 47" fill="none" aria-hidden="true">
			<path
				d="M0 6C0 2.68629 2.68629 0 6 0H17L30 13V33C30 36.3137 27.3137 39 24 39H6C2.68629 39 0 36.3137 0 33V6Z"
				fill="#F4F4FF"
			/>
			<path d="M17 0L30 13H23C19.6863 13 17 10.3137 17 7V0Z" fill="#8A8F94" />
			<rect x="15" y="24" width="23" height="23" rx="11.5" fill="#516CF9" />
			<path
				d="M26.7041 30.0921C26.77 30.1187 26.8318 30.1588 26.8853 30.2122L29.609 32.9359C29.8217 33.1486 29.8217 33.4935 29.609 33.7063C29.3963 33.919 29.0513 33.919 28.8386 33.7063L27.0448 31.9125V37.1343C27.0448 37.4351 26.801 37.679 26.5001 37.679C26.1993 37.679 25.9554 37.4351 25.9554 37.1343V31.9125L24.1616 33.7063C23.9489 33.919 23.604 33.919 23.3912 33.7063C23.1785 33.4935 23.1785 33.1486 23.3912 32.9359L26.1129 30.2142C26.1195 30.2076 26.1262 30.2012 26.133 30.1949C26.2299 30.1066 26.3587 30.0527 26.5001 30.0527"
				fill="white"
			/>
			<path
				d="M26.5014 30.0527C26.573 30.0528 26.6414 30.0668 26.7041 30.0921L26.5014 30.0527Z"
				fill="white"
			/>
			<path
				d="M21.5975 36.5895C21.8983 36.5895 22.1422 36.8334 22.1422 37.1343V39.3132C22.1422 39.4577 22.1996 39.5962 22.3018 39.6984C22.4039 39.8005 22.5425 39.8579 22.6869 39.8579H30.3133C30.4577 39.8579 30.5963 39.8005 30.6984 39.6984C30.8006 39.5962 30.858 39.4577 30.858 39.3132V37.1343C30.858 36.8334 31.1019 36.5895 31.4027 36.5895C31.7036 36.5895 31.9475 36.8334 31.9475 37.1343V39.3132C31.9475 39.7466 31.7753 40.1623 31.4688 40.4688C31.1623 40.7752 30.7467 40.9474 30.3133 40.9474H22.6869C22.2535 40.9474 21.8379 40.7752 21.5314 40.4688C21.2249 40.1623 21.0527 39.7466 21.0527 39.3132V37.1343C21.0527 36.8334 21.2966 36.5895 21.5975 36.5895Z"
				fill="white"
			/>
		</svg>
		<p class="text-[var(--color-text-primary)]">
			Drag and drop a file here or
			<button type="button" class="underline" onclick={() => fileInput?.click()}>
				choose a file
			</button>
		</p>
	{:else}
		<svg width="30" height="39" viewBox="0 0 30 39" fill="none" aria-hidden="true">
			<path
				d="M0 6C0 2.68629 2.68629 0 6 0H17L30 13V33C30 36.3137 27.3137 39 24 39H6C2.68629 39 0 36.3137 0 33V6Z"
				fill="#F4F4FF"
			/>
			<path d="M17 0L30 13H23C19.6863 13 17 10.3137 17 7V0Z" fill="#8A8F94" />
		</svg>
		<!-- The left padding balances the button, so the name stays centred. -->
		<div class="mt-3 flex max-w-full items-center gap-1 pl-9">
			<span class="truncate font-medium text-[var(--color-text-primary)]" title={file.name}
				>{file.name}</span
			>
			<button
				type="button"
				aria-label="Remove file"
				title="Remove"
				disabled={submitting}
				onclick={clear}
				class="flex size-8 shrink-0 items-center justify-center rounded-lg text-[var(--color-text-secondary)] transition-colors hover:bg-[var(--color-bg-card)] hover:text-[var(--color-text-primary)] disabled:opacity-50"
			>
				<XIcon class="size-4" />
			</button>
		</div>
		<span class="text-sm text-[var(--color-text-secondary)]">
			{kind ? `${kind.label} · ` : ''}{formatBytes(file.size)}
		</span>

		<div
			class="mt-4 flex flex-wrap items-center justify-center gap-x-5 gap-y-2 text-sm text-[var(--color-text-primary)] [&_svg]:size-3.5 [&_svg]:shrink-0 [&_svg]:text-[var(--color-text-secondary)] [&>span]:inline-flex [&>span]:items-center [&>span]:gap-1.5"
		>
			{#if known}
				{#if known.verdict && known.verdict !== 'unknown'}
					<VerdictBadge classification={known.verdict} size="sm" incomplete={known.incomplete} />
				{/if}
				{#if known.lastRun}
					<span><ClockIcon />{splitDateTime(known.lastRun).date}</span>
				{/if}
				<span><HistoryIcon />{known.runs} {known.runs === 1 ? 'run' : 'runs'}</span>
			{:else}
				{#each plan as fact (fact.icon)}
					<span><fact.icon />{fact.text}</span>
				{/each}
			{/if}
		</div>

		{#if kind?.archive && !known}
			<input
				type="text"
				aria-label="Archive password"
				placeholder="Password, if it has one"
				value={config.passwords[0] ?? ''}
				oninput={(e) => setPassword(e.currentTarget.value)}
				class="mt-4 h-9 w-60 max-w-full rounded-lg border border-[var(--color-border)] bg-[var(--color-bg-tertiary)] px-3 text-sm text-[var(--color-text-primary)] placeholder:text-[var(--color-text-secondary)] focus:border-[var(--color-accent)] focus:ring-1 focus:ring-[var(--color-accent)] focus:outline-none max-md:h-11"
			/>
		{/if}
		{#if !known}
			<div class="mt-4 empty:hidden">
				<ChangeChips
					{config}
					hide={PLANNED}
					ignore={kind?.archive ? ['passwords'] : []}
					onchange={(c) => (config = c)}
					onmore={() => (optionsOpen = true)}
				/>
			</div>
		{/if}

		<div class="mt-6 flex justify-center gap-2 max-md:w-full max-md:flex-col-reverse">
			{#if known}
				<button
					type="button"
					class={SECONDARY}
					disabled={submitting}
					onclick={() => (optionsOpen = true)}
				>
					{submitting ? 'Submitting…' : 'Analyse again'}
				</button>
				<a href="/samples/{known.sha256}" class={PRIMARY}>Open report</a>
			{:else}
				<button
					type="button"
					class={SECONDARY}
					disabled={submitting}
					onclick={() => (optionsOpen = true)}
				>
					<SlidersHorizontalIcon class="size-4" />
					Options
				</button>
				<button type="button" class={PRIMARY} disabled={submitting} onclick={submit}>
					{submitting ? 'Submitting…' : 'Submit for analysis'}
				</button>
			{/if}
		</div>
	{/if}
</div>

<OptionsDialog
	open={optionsOpen}
	{config}
	submitLabel={known ? 'Analyse again' : 'Submit'}
	disabled={submitting}
	onchange={(c) => (config = c)}
	onsubmit={submit}
	onclose={() => (optionsOpen = false)}
/>
