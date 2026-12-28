<script lang="ts">
	import { getHeadingLevel, headingClass, headingTag } from '#lib/components/ui/heading.ts';

	/**
	 * A heading a plugin put inside its section. Its level counts from the
	 * section that holds it, without skipping one: a plugin's level 2 or 3 is
	 * one below that section's heading, 4 two below (size follows depth, see
	 * ui/heading.ts).
	 */
	interface Props {
		level: number;
		text: string;
	}
	let { level, text }: Props = $props();
	const base = getHeadingLevel(3);
	const own = $derived(base + (level >= 4 ? 2 : 1));
</script>

<svelte:element this={headingTag(own)} class={headingClass(own)}>{text}</svelte:element>
