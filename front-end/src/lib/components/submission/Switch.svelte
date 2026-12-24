<script lang="ts">
	interface Props {
		label: string;
		checked: boolean;
		disabled?: boolean;
		title?: string;
		onchange: (checked: boolean) => void;
	}

	let { label, checked, disabled = false, title, onchange }: Props = $props();
</script>

<button
	type="button"
	role="switch"
	aria-checked={checked}
	aria-label={label}
	{disabled}
	{title}
	onclick={() => onchange(!checked)}
	class="relative h-5 w-9 shrink-0 rounded-full transition-colors focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[var(--color-accent)] disabled:cursor-not-allowed disabled:opacity-50 motion-reduce:transition-none
		{checked ? 'bg-[var(--color-accent)]' : 'bg-[var(--color-border)]'}"
>
	<span
		class="absolute top-0.5 left-0.5 size-4 rounded-full bg-[var(--color-text-primary)] transition-transform motion-reduce:transition-none
			{checked ? 'translate-x-4' : ''}"
	></span>
</button>
