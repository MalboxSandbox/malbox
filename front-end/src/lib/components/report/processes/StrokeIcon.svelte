<script lang="ts">
	interface Props {
		path: string;
		size?: number;
		width?: number;
		class?: string;
	}
	let { path, size = 14, width = 2, class: cls = '' }: Props = $props();
</script>

<svg
	width={size}
	height={size}
	viewBox="0 0 24 24"
	fill="none"
	stroke="currentColor"
	stroke-width={width}
	stroke-linecap="round"
	stroke-linejoin="round"
	class="shrink-0 {cls}"
	aria-hidden="true"
>
	<path d={path} />
</svg>
