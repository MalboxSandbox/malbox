import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import {
	EventHub,
	RECONNECT_MS,
	REFRESH_DEBOUNCE_MS,
	debounce,
	eventsUrl,
	isJobFinished,
	refreshOnEvents,
	type EventSourceLike
} from './events';
import type {
	IdentifyLiveEvent,
	IndicatorLiveEvent,
	JobLiveEvent,
	ProgressLiveEvent
} from './types';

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

function setup() {
	const sources: FakeSource[] = [];
	const hub = new EventHub((url) => {
		const s = new FakeSource(url);
		sources.push(s);
		return s;
	});
	return { hub, sources };
}

const job = (state: JobLiveEvent['state']): JobLiveEvent => ({
	kind: 'job',
	task_id: 1,
	job_id: 2,
	artifact_id: 3,
	plugin: 'pe',
	state,
	attempt: 1,
	error_code: null,
	skip_reason: null,
	canceled_by: null,
	error_message: null,
	gaps: [],
	detonation_end: null
});

const progress: ProgressLiveEvent = {
	kind: 'progress',
	task_id: 1,
	job_id: 2,
	plugin: 'pe',
	progress: 0.5,
	message: 'half'
};

beforeEach(() => {
	vi.useFakeTimers();
});

afterEach(() => {
	vi.useRealTimers();
});

describe('eventsUrl', () => {
	it('scopes by task', () => {
		expect(eventsUrl({})).toBe('/v1/events');
		expect(eventsUrl({ taskId: 7 })).toBe('/v1/events?task_id=7');
	});
});

describe('debounce', () => {
	it('collapses a burst into one call', () => {
		const fn = vi.fn();
		const d = debounce(fn, 100);
		d();
		d();
		vi.advanceTimersByTime(99);
		d();
		vi.advanceTimersByTime(99);
		expect(fn).not.toHaveBeenCalled();
		vi.advanceTimersByTime(1);
		expect(fn).toHaveBeenCalledTimes(1);
	});

	it('cancel drops the pending call', () => {
		const fn = vi.fn();
		const d = debounce(fn, 100);
		d();
		d.cancel();
		vi.advanceTimersByTime(200);
		expect(fn).not.toHaveBeenCalled();
	});
});

describe('refreshOnEvents', () => {
	it('refreshes once per burst of matching events', () => {
		const { hub, sources } = setup();
		const refresh = vi.fn();
		refreshOnEvents({ taskId: 1 }, refresh, { hub });
		const [source] = sources;
		source.fire('open');
		source.fire('job', job('running'));
		source.fire('job', job('completed'));
		source.fire('artifact', { kind: 'artifact', task_id: 1, artifact_id: 3, state: 'done' });
		vi.advanceTimersByTime(REFRESH_DEBOUNCE_MS);
		expect(refresh).toHaveBeenCalledTimes(1);
	});

	it('ignores progress by default and honours a filter', () => {
		const { hub, sources } = setup();
		const all = vi.fn();
		const finished = vi.fn();
		refreshOnEvents({ taskId: 1 }, all, { hub });
		refreshOnEvents({ taskId: 1 }, finished, { hub, filter: isJobFinished });
		const [source] = sources;
		source.fire('progress', progress);
		source.fire('job', job('running'));
		vi.advanceTimersByTime(REFRESH_DEBOUNCE_MS);
		expect(all).toHaveBeenCalledTimes(1);
		expect(finished).not.toHaveBeenCalled();
	});

	it('refreshes on resync and on a reopen, not on the first open', () => {
		const { hub, sources } = setup();
		const refresh = vi.fn();
		refreshOnEvents({}, refresh, { hub });
		const [source] = sources;
		source.fire('open');
		vi.advanceTimersByTime(REFRESH_DEBOUNCE_MS);
		expect(refresh).not.toHaveBeenCalled();

		source.fire('error');
		source.fire('open');
		vi.advanceTimersByTime(REFRESH_DEBOUNCE_MS);
		expect(refresh).toHaveBeenCalledTimes(1);

		source.fire('resync', {});
		vi.advanceTimersByTime(REFRESH_DEBOUNCE_MS);
		expect(refresh).toHaveBeenCalledTimes(2);
	});

	it('unsubscribing cancels a pending refresh', () => {
		const { hub, sources } = setup();
		const refresh = vi.fn();
		const stop = refreshOnEvents({}, refresh, { hub });
		sources[0].fire('task', { kind: 'task', task_id: 1, status: 'running' });
		stop();
		vi.advanceTimersByTime(REFRESH_DEBOUNCE_MS);
		expect(refresh).not.toHaveBeenCalled();
	});
});

describe('EventHub', () => {
	it('shares one connection per scope and closes it with the last subscriber', () => {
		const { hub, sources } = setup();
		const a = hub.subscribe({ taskId: 1 }, {});
		const b = hub.subscribe({ taskId: 1 }, {});
		const c = hub.subscribe({}, {});
		expect(sources.map((s) => s.url)).toEqual(['/v1/events?task_id=1', '/v1/events']);
		a();
		expect(sources[0].closed).toBe(false);
		b();
		expect(sources[0].closed).toBe(true);
		c();
		expect(sources[1].closed).toBe(true);
	});

	it('delivers typed events to handlers', () => {
		const { hub, sources } = setup();
		const onProgress = vi.fn();
		hub.subscribe({ taskId: 1 }, { progress: onProgress });
		sources[0].fire('progress', progress);
		expect(onProgress).toHaveBeenCalledWith(progress);
	});

	it('delivers identify events to handlers', () => {
		const { hub, sources } = setup();
		const onIdentify = vi.fn();
		hub.subscribe({}, { identify: onIdentify });
		const event: IdentifyLiveEvent = { kind: 'identify', generation: 4, ok: true, error: null };
		sources[0].fire('identify', event);
		expect(onIdentify).toHaveBeenCalledWith(event);
	});

	it('delivers indicator events to handlers', () => {
		const { hub, sources } = setup();
		const onIndicator = vi.fn();
		hub.subscribe({}, { indicator: onIndicator });
		const event: IndicatorLiveEvent = {
			kind: 'indicator',
			task_id: 3,
			indicator_id: 9,
			indicator_kind: 'network.domain',
			value: 'a.example',
			from: 'clean',
			to: 'malicious'
		};
		sources[0].fire('indicator', event);
		expect(onIndicator).toHaveBeenCalledWith(event);
	});

	it('reconnects a source the browser gave up on and resyncs', () => {
		const { hub, sources } = setup();
		const resync = vi.fn();
		hub.subscribe({}, { resync });
		sources[0].fire('open');
		sources[0].readyState = 2;
		sources[0].fire('error');
		vi.advanceTimersByTime(RECONNECT_MS);
		expect(sources).toHaveLength(2);
		sources[1].fire('open');
		expect(resync).toHaveBeenCalledTimes(1);
	});
});
