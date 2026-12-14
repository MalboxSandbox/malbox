import { describe, expect, it } from 'vitest';
import type { EventSourceLike } from './events';
import { outcomeToast, watchOperation } from './operations';
import type { PluginOperationEvent } from './types';

/** In-memory EventSource: tests fire events by name. */
class FakeSource implements EventSourceLike {
	readyState = 0;
	closed = false;
	private listeners = new Map<string, ((ev: MessageEvent) => void)[]>();

	constructor(readonly url: string) {}

	addEventListener(type: string, listener: (ev: MessageEvent) => void) {
		const list = this.listeners.get(type) ?? [];
		list.push(listener);
		this.listeners.set(type, list);
	}

	close() {
		this.closed = true;
		this.readyState = 2;
	}

	fire(type: string, data?: unknown) {
		const ev = { data: data === undefined ? '' : JSON.stringify(data) } as MessageEvent;
		for (const l of this.listeners.get(type) ?? []) l(ev);
	}
}

function watch(id: string) {
	const events: PluginOperationEvent[] = [];
	let source: FakeSource | null = null;
	const stop = watchOperation(
		id,
		(e) => events.push(e),
		(url) => (source = new FakeSource(url))
	);
	return { events, stop, source: source as unknown as FakeSource };
}

const started: PluginOperationEvent = { type: 'step_started', step: 'Downloading asset' };
const download: PluginOperationEvent = {
	type: 'download_progress',
	done: 1048576,
	total: 2097152,
	label: 'plugin archive'
};
const completed: PluginOperationEvent = {
	type: 'step_completed',
	step: 'Downloading asset',
	detail: '2 MiB'
};
const finished: PluginOperationEvent = {
	type: 'finished',
	status: 'succeeded',
	error: null,
	version: '0.1.0'
};

describe('watchOperation', () => {
	it('opens the operation stream and delivers typed events in order', () => {
		const { events, source } = watch('abc');
		expect(source.url).toBe('/v1/marketplace/operations/abc/events');
		for (const e of [started, download, completed]) source.fire(e.type, e);
		expect(events).toEqual([started, download, completed]);
		expect(source.closed).toBe(false);
	});

	it('closes the source after finished', () => {
		const { events, source } = watch('abc');
		source.fire(started.type, started);
		source.fire(finished.type, finished);
		expect(source.closed).toBe(true);
		source.fire(completed.type, completed);
		expect(events).toEqual([started, finished]);
	});

	it('closes the source on error', () => {
		const { source } = watch('abc');
		source.fire('error');
		expect(source.closed).toBe(true);
	});

	it('closes the source when unsubscribed', () => {
		const { events, stop, source } = watch('abc');
		stop();
		expect(source.closed).toBe(true);
		source.fire(started.type, started);
		expect(events).toEqual([]);
	});
});

describe('outcomeToast', () => {
	it('names the plugin and version on success, the error on failure', () => {
		const op = { kind: 'install' as const, plugin: 'file-info' };
		expect(outcomeToast(op, { status: 'succeeded', version: '0.1.0', error: null })).toEqual({
			kind: 'success',
			message: 'file-info 0.1.0 installed'
		});
		expect(outcomeToast(op, { status: 'failed', version: null, error: 'sha256 mismatch' })).toEqual(
			{ kind: 'error', message: 'sha256 mismatch' }
		);
	});
});
