<script lang="ts">
	import { goto } from '$app/navigation';
	import { searchHref } from '#lib/search/query.ts';
	import { recentSearches } from '#lib/search/history.svelte.ts';

	interface Props {
		/** Bound so the page can fill the field (search-by chips, examples). */
		value?: string;
	}

	let { value = $bindable('') }: Props = $props();

	const HINTS = [
		'Search hashes, domains, IPs, URLs, file names…',
		'Try cdn-update.net',
		'Try ttp:T1055*',
		'Try verdict:malicious AND label:packed',
		'Paste a SHA256 to open its report'
	];
	// One hint per cycle; matches the slide-in/out animation length.
	const CYCLE_MS = 3200;

	let hint = $state(0);
	let input: HTMLInputElement | undefined = $state();

	$effect(() => {
		// With reduced motion the first hint stays put instead of cycling.
		if (window.matchMedia('(prefers-reduced-motion: reduce)').matches) return;
		const timer = setInterval(() => (hint = (hint + 1) % HINTS.length), CYCLE_MS);
		return () => clearInterval(timer);
	});

	function submit(e: SubmitEvent) {
		e.preventDefault();
		const q = value.trim();
		if (!q) return;
		recentSearches.add(q);
		void goto(searchHref({ q }));
	}

	/** Puts the caret at the end of the field, ready to type a value. */
	export function focus() {
		input?.focus();
		const end = value.length;
		input?.setSelectionRange(end, end);
	}
</script>

<div
	class="sweep rounded-[11px] p-px shadow-[0_0_0_4px_rgba(81,108,249,0.08),0_12px_32px_-16px_rgba(81,108,249,0.55)]"
>
	<form
		onsubmit={submit}
		role="search"
		class="flex h-[52px] items-center gap-3 rounded-[10px] bg-[var(--color-bg-secondary)] px-4"
	>
		<svg
			class="h-5 w-5 shrink-0 overflow-visible text-[#8b9cfc]"
			viewBox="0 0 24 24"
			fill="none"
			stroke="currentColor"
			stroke-width="2"
			stroke-linecap="round"
			stroke-linejoin="round"
			aria-hidden="true"
		>
			<g class="star">
				<path
					d="M9.937 15.5A2 2 0 0 0 8.5 14.063l-6.135-1.582a.5.5 0 0 1 0-.962L8.5 9.936A2 2 0 0 0 9.937 8.5l1.582-6.135a.5.5 0 0 1 .963 0L14.063 8.5A2 2 0 0 0 15.5 9.937l6.135 1.581a.5.5 0 0 1 0 .964L15.5 14.063a2 2 0 0 0-1.437 1.437l-1.582 6.135a.5.5 0 0 1-.963 0z"
				/>
			</g>
			<g class="spark"><path d="M20 3v4" /><path d="M22 5h-4" /></g>
			<g class="spark late"><path d="M4 17v2" /><path d="M5 18H3" /></g>
		</svg>
		<div class="relative flex h-full min-w-0 flex-1 items-center">
			<label for="search-hero" class="sr-only">Search</label>
			<input
				bind:this={input}
				bind:value
				id="search-hero"
				type="text"
				autocomplete="off"
				spellcheck="false"
				class="w-full min-w-0 bg-transparent text-[15px] text-[var(--color-text-primary)] focus:outline-none"
			/>
			{#if !value}
				{#key hint}
					<span
						aria-hidden="true"
						class="hint pointer-events-none absolute inset-x-0 top-1/2 -mt-[11px] h-[22px] truncate text-[15px] leading-[22px] text-[var(--color-text-secondary)]"
						>{HINTS[hint]}</span
					>
				{/key}
			{/if}
		</div>
	</form>
</div>

<style>
	/* A slow light sweeping around the border. */
	.sweep {
		background: linear-gradient(
			90deg,
			var(--color-border) 0%,
			var(--color-border) 35%,
			var(--color-accent) 45%,
			#8b9cfc 50%,
			var(--color-accent) 55%,
			var(--color-border) 65%,
			var(--color-border) 100%
		);
		background-size: 200% 100%;
		animation: sheen 5s linear infinite;
	}
	.star {
		transform-box: fill-box;
		transform-origin: center;
		animation: twinkle 2.8s ease-in-out infinite;
	}
	.spark {
		animation: spark 2.8s ease-in-out infinite;
	}
	.spark.late {
		animation-delay: 1.4s;
	}
	.hint {
		animation: hint 3.2s ease-in-out both;
	}
	@keyframes sheen {
		from {
			background-position: 100% 50%;
		}
		to {
			background-position: -100% 50%;
		}
	}
	@keyframes twinkle {
		0%,
		100% {
			transform: scale(1) rotate(0deg);
		}
		50% {
			transform: scale(0.84) rotate(14deg);
		}
	}
	@keyframes spark {
		0%,
		100% {
			opacity: 0.2;
		}
		50% {
			opacity: 1;
		}
	}
	@keyframes hint {
		0% {
			opacity: 0;
			transform: translateY(8px);
		}
		14%,
		84% {
			opacity: 1;
			transform: translateY(0);
		}
		100% {
			opacity: 0;
			transform: translateY(-8px);
		}
	}
	@media (prefers-reduced-motion: reduce) {
		.sweep,
		.star,
		.spark,
		.hint {
			animation: none;
		}
	}
</style>
