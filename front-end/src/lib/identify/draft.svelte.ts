import { putIdentifyConfig } from '#lib/api/identify.ts';
import type { IdentifyDraft, IdentifySourceKind, IdentifyUserConfig } from '#lib/api/types.ts';

/** File name rules of user sources (mirrors malbox-identify). */
export const SOURCE_NAME: Record<IdentifySourceKind, RegExp> = {
	rules: /^[a-z0-9][a-z0-9_-]{0,63}\.(yar|yara)$/,
	magic: /^[a-z0-9][a-z0-9_-]{0,63}\.magic$/
};

/**
 * Unsaved edits of the identification settings page: source file contents
 * by name (`null` = delete) and a working copy of `identify.toml`.
 */
export class IdentifyDraftState {
	rules = $state<Record<string, string | null>>({});
	magic = $state<Record<string, string | null>>({});
	/** Working copy of the user configuration; null while unedited. */
	config = $state<IdentifyUserConfig | null>(null);
	/** Saves in flight; change events that arrive meanwhile wait for them. */
	saving = $state(0);
	/** Generations this page's own saves produced (not rendered, so a plain Set). */
	// eslint-disable-next-line svelte/prefer-svelte-reactivity -- read only in event handling
	private readonly own = new Set<number>();

	get dirty(): boolean {
		return (
			Object.keys(this.rules).length > 0 ||
			Object.keys(this.magic).length > 0 ||
			this.config !== null
		);
	}

	files(kind: IdentifySourceKind): Record<string, string | null> {
		return kind === 'rules' ? this.rules : this.magic;
	}

	setSource(kind: IdentifySourceKind, name: string, content: string | null): void {
		this.files(kind)[name] = content;
	}

	clearSource(kind: IdentifySourceKind, name: string): void {
		delete this.files(kind)[name];
	}

	/** The working copy of the configuration, started from `saved` on first edit. */
	editConfig(saved: IdentifyUserConfig): IdentifyUserConfig {
		if (this.config === null) this.config = $state.snapshot(saved) as IdentifyUserConfig;
		return this.config;
	}

	/** Runs a write, remembering the generation it produced as this page's own. */
	async save<T extends { generation: number }>(write: () => Promise<T>): Promise<T> {
		this.saving++;
		try {
			const res = await write();
			this.own.add(res.generation);
			return res;
		} finally {
			this.saving--;
		}
	}

	/** Whether `generation` came from one of this page's saves. */
	isOwn(generation: number): boolean {
		return this.own.has(generation);
	}

	/** Saves the working configuration as `identify.toml`; returns the new generation. */
	async saveConfig(etag: string | null): Promise<number> {
		if (this.config === null) throw new Error('no configuration changes to save');
		const config = $state.snapshot(this.config) as IdentifyUserConfig;
		const res = await this.save(() => putIdentifyConfig(fetch, config, etag));
		this.config = null;
		return res.generation;
	}

	toDraft(): IdentifyDraft {
		const draft: IdentifyDraft = {};
		if (Object.keys(this.rules).length > 0) draft.rules = $state.snapshot(this.rules);
		if (Object.keys(this.magic).length > 0) draft.magic = $state.snapshot(this.magic);
		if (this.config !== null) draft.config = $state.snapshot(this.config) as IdentifyUserConfig;
		return draft;
	}

	reset(): void {
		this.rules = {};
		this.magic = {};
		this.config = null;
	}
}
