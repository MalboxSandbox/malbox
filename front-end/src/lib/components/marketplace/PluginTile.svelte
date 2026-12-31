<script lang="ts" module>
	import type { Component } from 'svelte';
	import {
		ActivityIcon,
		BracesIcon,
		FileDigitIcon,
		FileSearchIcon,
		GlobeIcon,
		PackageIcon,
		PackageOpenIcon,
		RadarIcon,
		ScanSearchIcon
	} from '@lucide/svelte';
	import type { PluginKind } from '#lib/marketplace/browse.ts';

	const ICON: Record<PluginKind, Component> = {
		detection: RadarIcon,
		intel: GlobeIcon,
		config: BracesIcon,
		metadata: FileDigitIcon,
		static: FileSearchIcon,
		signatures: ScanSearchIcon,
		unpacking: PackageOpenIcon,
		dynamic: ActivityIcon,
		other: PackageIcon
	};
</script>

<script lang="ts">
	/** What a plugin does, as an icon on a tile. */
	interface Props {
		kind: PluginKind;
		large?: boolean;
	}
	let { kind, large = false }: Props = $props();

	const KindIcon = $derived(ICON[kind]);
</script>

<span
	class="inline-flex shrink-0 items-center justify-center bg-[var(--color-accent)]/12 text-[#8b9cfc] {large
		? 'size-11 rounded-[11px]'
		: 'size-9 rounded-[9px]'}"
	aria-hidden="true"
>
	<KindIcon size={large ? 21 : 17} strokeWidth={1.75} />
</span>
