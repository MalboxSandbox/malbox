<script lang="ts">
	import { onDestroy, type Snippet } from 'svelte';
	import { ICONS } from '#lib/report/findings/icons.ts';
	import StrokeIcon from '../processes/StrokeIcon.svelte';

	/** A button that copies `text` and says so for a moment. */
	interface Props {
		text: string;
		label: string;
		class: string;
		size?: number;
		/** Out of the tab order, for one that repeats what the details offer. */
		skip?: boolean;
		children?: Snippet<[boolean]>;
	}
	let { text, label, class: cls, size = 14, skip = false, children }: Props = $props();

	let copied = $state(false);
	let timer: ReturnType<typeof setTimeout> | undefined;
	onDestroy(() => clearTimeout(timer));

	async function copy() {
		try {
			await navigator.clipboard.writeText(text);
		} catch {
			return;
		}
		copied = true;
		clearTimeout(timer);
		timer = setTimeout(() => (copied = false), 1200);
	}
</script>

<button
	type="button"
	class={cls}
	aria-label={children ? undefined : label}
	title={children ? undefined : label}
	tabindex={skip ? -1 : undefined}
	onclick={copy}
>
	<StrokeIcon path={copied ? ICONS.check : ICONS.copy} {size} />
	{@render children?.(copied)}
</button>
