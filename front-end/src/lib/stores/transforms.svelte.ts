import {
	TransformRegistry,
	AutoDetect,
	Pipeline,
	registerBuiltins,
	loadYamlTransform
} from '#lib/transforms/index.ts';
import { runInSandbox } from '#lib/transforms/engines/sandbox.ts';
import { listCustomTransforms } from '#lib/api/transforms.ts';
import type { TransformDefinition } from '#lib/transforms/index.ts';
import type { CustomTransform } from '#lib/api/types.ts';

function createRegistry(): TransformRegistry {
	const registry = new TransformRegistry();
	registerBuiltins(registry);
	return registry;
}

/**
 * Wraps a custom JS or WASM-wrapper transform so that its code is evaluated and
 * executed only inside the sandbox worker, never on the main thread.
 */
function sandboxedTransform(
	ct: CustomTransform & { kind: 'js' | 'wasm' },
	provenance: TransformDefinition['provenance']
): TransformDefinition {
	const { kind, content } = ct;
	return {
		id: ct.transform_id,
		name: ct.name,
		category: ct.category as TransformDefinition['category'],
		provenance,
		apply(input, params) {
			return runInSandbox(kind, content, input, params);
		}
	};
}

class TransformRegistryStore {
	registry = $state(createRegistry());
	autoDetect = $derived(new AutoDetect(this.registry));
	pipeline = $derived(new Pipeline(this.registry));
	loaded = $state(false);

	get transforms(): TransformDefinition[] {
		return this.registry.list();
	}

	get categories(): string[] {
		const cats = new Set(this.registry.list().map((t) => t.category));
		return Array.from(cats).sort();
	}

	async loadCustomTransforms(fetchFn: typeof fetch): Promise<void> {
		try {
			this.syncCustomTransforms(await listCustomTransforms(fetchFn));
		} catch {
			// API may not be available yet
		} finally {
			this.loaded = true;
		}
	}

	/**
	 * Rebuilds the registry from the builtins plus the enabled entries of
	 * `customs`, so disabled, edited, or deleted custom transforms take effect
	 * immediately.
	 */
	syncCustomTransforms(customs: CustomTransform[]): void {
		const registry = createRegistry();
		for (const ct of customs) {
			if (ct.enabled) this.registerCustomTransform(registry, ct);
		}
		this.registry = registry;
	}

	private registerCustomTransform(registry: TransformRegistry, ct: CustomTransform): void {
		const provenance = ct.git_synced ? ('git-synced' as const) : ('ui-managed' as const);
		try {
			if (ct.kind === 'yaml') {
				registry.register(loadYamlTransform(ct.content, registry, provenance));
			} else {
				registry.register(sandboxedTransform({ ...ct, kind: ct.kind }, provenance));
			}
		} catch (e) {
			console.warn(`Failed to load custom transform "${ct.transform_id}":`, e);
		}
	}
}

export const transformStore = new TransformRegistryStore();
