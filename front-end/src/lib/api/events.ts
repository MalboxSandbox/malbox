import type {
	ArtifactLiveEvent,
	IdentifyLiveEvent,
	IndicatorLiveEvent,
	JobLiveEvent,
	JobState,
	LiveEvent,
	LiveEventKind,
	ProgressLiveEvent,
	TaskLiveEvent
} from './types';

/**
 * Which events to receive: every event of one task (`taskId`), or only
 * task-level, identification and indicator events (no `taskId`).
 */
export interface EventScope {
	taskId?: number;
}

export interface EventHandlers {
	task?: (e: TaskLiveEvent) => void;
	artifact?: (e: ArtifactLiveEvent) => void;
	job?: (e: JobLiveEvent) => void;
	progress?: (e: ProgressLiveEvent) => void;
	/** Identification sources changed (global scope only). */
	identify?: (e: IdentifyLiveEvent) => void;
	/** An indicator seen in a task got a worse verdict after the task's analysis. */
	indicator?: (e: IndicatorLiveEvent) => void;
	/**
	 * Events may have been missed (the connection dropped and came back, or
	 * the server sent `resync`): refetch everything shown.
	 */
	resync?: () => void;
}

/** The subset of `EventSource` the wrapper uses. */
export interface EventSourceLike {
	readonly readyState: number;
	addEventListener(type: string, listener: (ev: MessageEvent) => void): void;
	close(): void;
}

export type EventSourceFactory = (url: string) => EventSourceLike;

const KINDS: readonly LiveEventKind[] = [
	'task',
	'artifact',
	'job',
	'progress',
	'identify',
	'indicator'
];
/** `EventSource.CLOSED`: the browser gave up and will not reconnect. */
const CLOSED = 2;
/** Delay before reconnecting a source the browser gave up on. */
export const RECONNECT_MS = 5000;
/** Default debounce of event-driven refreshes. */
export const REFRESH_DEBOUNCE_MS = 250;

const TERMINAL_JOB_STATES: Record<JobState, boolean> = {
	blocked: false,
	ready: false,
	running: false,
	completed: true,
	failed: true,
	skipped: true,
	cached: true,
	canceled: true
};

export function eventsUrl(scope: EventScope): string {
	return scope.taskId === undefined ? '/v1/events' : `/v1/events?task_id=${scope.taskId}`;
}

/** Whether `e` reports a job reaching a final state (its results changed). */
export function isJobFinished(e: LiveEvent): boolean {
	return e.kind === 'job' && TERMINAL_JOB_STATES[e.state];
}

/** One shared EventSource per URL, fanned out to its subscribers. */
class Connection {
	readonly subscribers = new Set<{ handlers: EventHandlers }>();
	private source: EventSourceLike | null = null;
	private opened = false;
	private timer: ReturnType<typeof setTimeout> | null = null;

	constructor(
		private readonly url: string,
		private readonly factory: EventSourceFactory
	) {
		this.connect();
	}

	private connect() {
		this.timer = null;
		const source = this.factory(this.url);
		this.source = source;
		source.addEventListener('open', () => {
			// The first open is the initial load; any later one follows a gap.
			if (this.opened) this.resync();
			this.opened = true;
		});
		source.addEventListener('error', () => {
			// The browser retries dropped streams itself; it only gives up on
			// HTTP errors, so reconnect those by hand.
			if (source.readyState === CLOSED && this.source === source && this.timer === null) {
				this.timer = setTimeout(() => this.connect(), RECONNECT_MS);
			}
		});
		source.addEventListener('resync', () => this.resync());
		for (const kind of KINDS) {
			source.addEventListener(kind, (ev) => this.dispatch(kind, ev.data));
		}
	}

	private dispatch(kind: LiveEventKind, data: unknown) {
		let event: LiveEvent;
		try {
			event = JSON.parse(String(data)) as LiveEvent;
		} catch {
			return;
		}
		for (const { handlers } of this.subscribers) {
			(handlers[kind] as ((e: LiveEvent) => void) | undefined)?.(event);
		}
	}

	private resync() {
		for (const { handlers } of this.subscribers) handlers.resync?.();
	}

	close() {
		clearTimeout(this.timer ?? undefined);
		this.timer = null;
		this.source?.close();
		this.source = null;
	}
}

/** Shares one connection per scope among all subscribers. */
export class EventHub {
	private readonly connections = new Map<string, Connection>();

	constructor(private readonly factory: EventSourceFactory) {}

	/** Subscribe to the events of `scope`. Returns the unsubscribe function. */
	subscribe(scope: EventScope, handlers: EventHandlers): () => void {
		const url = eventsUrl(scope);
		let connection = this.connections.get(url);
		if (!connection) {
			connection = new Connection(url, this.factory);
			this.connections.set(url, connection);
		}
		const entry = { handlers };
		connection.subscribers.add(entry);
		const conn = connection;
		return () => {
			conn.subscribers.delete(entry);
			if (conn.subscribers.size === 0 && this.connections.get(url) === conn) {
				conn.close();
				this.connections.delete(url);
			}
		};
	}
}

let defaultHub: EventHub | null = null;

function hub(): EventHub {
	defaultHub ??= new EventHub((url) => new EventSource(url));
	return defaultHub;
}

/** Subscribe to live events through the app-wide hub. */
export function subscribeEvents(scope: EventScope, handlers: EventHandlers): () => void {
	return hub().subscribe(scope, handlers);
}

export interface Debounced {
	(): void;
	cancel(): void;
}

/** Calls `fn` once, `ms` after the last of a burst of calls. */
export function debounce(fn: () => void, ms: number): Debounced {
	let timer: ReturnType<typeof setTimeout> | null = null;
	const call = () => {
		clearTimeout(timer ?? undefined);
		timer = setTimeout(() => {
			timer = null;
			fn();
		}, ms);
	};
	call.cancel = () => {
		clearTimeout(timer ?? undefined);
		timer = null;
	};
	return call;
}

export interface RefreshOptions {
	/** Which events trigger a refresh. Default: every event except progress. */
	filter?: (e: LiveEvent) => boolean;
	debounceMs?: number;
	/** Hub to subscribe through (tests); defaults to the app-wide one. */
	hub?: EventHub;
}

/**
 * Run `refresh` (debounced) whenever an event of `scope` passes the filter,
 * and on every resync. Returns the unsubscribe function.
 */
export function refreshOnEvents(
	scope: EventScope,
	refresh: () => unknown,
	opts: RefreshOptions = {}
): () => void {
	const run = debounce(() => void refresh(), opts.debounceMs ?? REFRESH_DEBOUNCE_MS);
	const filter = opts.filter ?? ((e: LiveEvent) => e.kind !== 'progress');
	const on = (e: LiveEvent) => {
		if (filter(e)) run();
	};
	const unsubscribe = (opts.hub ?? hub()).subscribe(scope, {
		task: on,
		artifact: on,
		job: on,
		progress: on,
		resync: run
	});
	return () => {
		unsubscribe();
		run.cancel();
	};
}
