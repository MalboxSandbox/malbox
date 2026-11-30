<script lang="ts">
	import { resolveArtifact } from '../artifact';
	import ArtifactCard from '../artifacts/ArtifactCard.svelte';
	import { fromArtifactLink } from '#lib/artifacts/view.ts';
	import type { ArtifactLink } from '#lib/api/types.ts';

	interface Props {
		artifact: string;
		label: string;
		artifacts: ArtifactLink[];
	}
	let { artifact, label, artifacts }: Props = $props();
	const link = $derived(resolveArtifact(artifact, artifacts));
</script>

<ArtifactCard
	artifact={link ? fromArtifactLink(link) : null}
	name={artifact}
	variant="file"
	{label}
/>
