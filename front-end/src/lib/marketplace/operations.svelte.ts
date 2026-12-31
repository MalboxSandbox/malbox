import { getOperation, listOperations } from '#lib/api/marketplace.ts';
import { watchOperation, type OperationOutcome } from '#lib/api/operations.ts';
import type { FetchLike } from '#lib/api/client.ts';
import type { PluginOperation } from '#lib/api/types.ts';
import { applyEvent, emptyView, type OperationView } from './operation.ts';

/** Wait before a broken event stream is opened again. */
const RECONNECT_MS = 2000;

/** A plugin operation being followed, or one that failed and was not dismissed. */
export interface FollowedOperation {
	op: PluginOperation;
	view: OperationView;
	/** Starts the same operation again; `null` when this page did not start it. */
	retry: (() => Promise<PluginOperation>) | null;
}

/**
 * The marketplace's plugin operations, at most one per plugin. A finished one
 * is dropped, a failed one stays until dismissed or tried again.
 */
export class PluginOperations {
	#items = $state<Record<string, FollowedOperation>>({});
	// eslint-disable-next-line svelte/prefer-svelte-reactivity -- bookkeeping, never rendered
	#stops = new Map<string, () => void>();
	#closed = false;

	constructor(
		private fetchFn: FetchLike,
		private onend: (op: PluginOperation, outcome: OperationOutcome) => void
	) {}

	get list(): FollowedOperation[] {
		return Object.values(this.#items);
	}

	/** The operation on the plugin `name`. */
	of(name: string): FollowedOperation | null {
		return this.#items[name] ?? null;
	}

	isBusy(name: string): boolean {
		const item = this.#items[name];
		return !!item && !item.view.outcome;
	}

	follow(op: PluginOperation, retry: FollowedOperation['retry'] = null): void {
		if (this.#closed) return;
		this.#stops.get(op.plugin)?.();
		this.#items[op.plugin] = { op, view: emptyView(), retry };
		const stop = watchOperation(
			op.id,
			(e) => {
				const item = this.#current(op);
				if (!item) return;
				applyEvent(item.view, e);
				if (e.type === 'finished') this.#end(item);
			},
			(url) => {
				const source = new EventSource(url);
				source.addEventListener('error', () => void this.#fallBack(op));
				return source;
			}
		);
		this.#stops.set(op.plugin, stop);
	}

	/** Picks up the operations still running, such as after a reload. */
	async resume(): Promise<void> {
		const running = (await listOperations(this.fetchFn)).filter(
			(op) => op.status === 'queued' || op.status === 'running'
		);
		for (const op of running) if (this.of(op.plugin)?.op.id !== op.id) this.follow(op);
	}

	dismiss(name: string): void {
		this.#stops.get(name)?.();
		this.#stops.delete(name);
		delete this.#items[name];
	}

	/** Stops following; the operations themselves go on. */
	close(): void {
		this.#closed = true;
		for (const stop of this.#stops.values()) stop();
		this.#stops.clear();
	}

	/** What is followed for `op`, unless a later operation took its place. */
	#current(op: PluginOperation): FollowedOperation | null {
		const item = this.#items[op.plugin];
		return !this.#closed && item?.op.id === op.id ? item : null;
	}

	#end(item: FollowedOperation): void {
		const { outcome } = item.view;
		if (!outcome) return;
		if (outcome.status === 'succeeded') this.dismiss(item.op.plugin);
		this.onend(item.op, outcome);
	}

	/**
	 * The stream broke before `finished`: read the operation once instead, and
	 * follow it again if it still runs. The stream replays every event.
	 */
	async #fallBack(op: PluginOperation): Promise<void> {
		if (!this.#current(op) || this.#current(op)?.view.outcome) return;
		let outcome: OperationOutcome;
		try {
			const read = await getOperation(this.fetchFn, op.id);
			if (read.status === 'queued' || read.status === 'running') {
				setTimeout(() => {
					const item = this.#current(op);
					if (item) this.follow(op, item.retry);
				}, RECONNECT_MS);
				return;
			}
			const item = this.#current(op);
			if (!item) return;
			item.view = emptyView();
			for (const e of read.events) if (e.type !== 'finished') applyEvent(item.view, e);
			outcome = { status: read.status, version: read.version, error: read.error };
		} catch {
			outcome = { status: 'failed', version: null, error: 'Lost the connection to the daemon.' };
		}
		const item = this.#current(op);
		if (!item || item.view.outcome) return;
		item.view.outcome = outcome;
		this.#end(item);
	}
}
