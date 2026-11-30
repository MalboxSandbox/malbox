<script lang="ts">
	import { resolveArtifact } from '../artifact';
	import ArtifactCard from '../artifacts/ArtifactCard.svelte';
	import { fromArtifactLink } from '#lib/artifacts/view.ts';
	import type { ArtifactLink } from '#lib/api/types.ts';

	interface Props {
		artifact: string;
		caption?: string;
		artifacts: ArtifactLink[];
	}
	let { artifact, caption, artifacts }: Props = $props();
	const link = $derived(resolveArtifact(artifact, artifacts));
</script>

<ArtifactCard
	artifact={link ? fromArtifactLink(link) : null}
	name={artifact}
	variant="image"
	label={caption}
/>
