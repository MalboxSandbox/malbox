import type { EventSourceFactory } from './events';
import type {
	PluginOperation,
	PluginOperationEvent,
	PluginOperationEventType,
	PluginOperationStatus
} from './types';

const EVENT_TYPES: readonly PluginOperationEventType[] = [
	'step_started',
	'step_completed',
	'step_failed',
	'build_progress',
	'build_output',
	'download_progress',
	'finished'
];

export function operationEventsUrl(id: string): string {
	return `/v1/marketplace/operations/${encodeURIComponent(id)}/events`;
}

/**
 * Follow the events of plugin operation `id`: past ones first, then live
 * ones. The stream closes after `finished`, on any error (no reconnect; read
 * the operation instead), and when the returned function is called.
 */
export function watchOperation(
	id: string,
	onEvent: (e: PluginOperationEvent) => void,
	factory: EventSourceFactory = (url) => new EventSource(url)
): () => void {
	const source = factory(operationEventsUrl(id));
	let closed = false;
	const close = () => {
		if (closed) return;
		closed = true;
		source.close();
	};
	for (const type of EVENT_TYPES) {
		source.addEventListener(type, (ev) => {
			if (closed) return;
			let event: PluginOperationEvent;
			try {
				event = JSON.parse(String(ev.data)) as PluginOperationEvent;
			} catch {
				return;
			}
			onEvent(event);
			if (event.type === 'finished') close();
		});
	}
	source.addEventListener('error', close);
	return close;
}

/** How a finished operation ended, as carried by its `finished` event. */
export interface OperationOutcome {
	status: PluginOperationStatus;
	version: string | null;
	error: string | null;
}

/** The toast announcing how `op` ended. */
export function outcomeToast(
	op: Pick<PluginOperation, 'kind' | 'plugin'>,
	outcome: OperationOutcome
): { kind: 'success' | 'error'; message: string } {
	if (outcome.status !== 'succeeded') {
		return { kind: 'error', message: outcome.error ?? `${op.plugin}: ${op.kind} failed` };
	}
	const label = outcome.version ? `${op.plugin} ${outcome.version}` : op.plugin;
	const verb = { install: 'installed', update: 'updated', remove: 'removed' }[op.kind];
	return { kind: 'success', message: `${label} ${verb}` };
}
