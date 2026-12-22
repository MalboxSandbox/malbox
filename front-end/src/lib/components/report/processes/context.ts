import { getContext, setContext } from 'svelte';

/** What the report page knows that a process tree block does not say. */
export interface ProcessContext {
	/** File name of the submitted sample. */
	sampleName: string | null;
	/** Names of the run's ATT&CK techniques by id. */
	techniques: ReadonlyMap<string, string>;
	/** Id of the process a link asked for. */
	requested: string | null;
}

const KEY = Symbol('processes');

/** Takes a getter, so that the values stay reactive. */
export function setProcessContext(get: () => ProcessContext): void {
	setContext(KEY, get);
}

export function getProcessContext(): () => ProcessContext {
	const get = getContext<(() => ProcessContext) | undefined>(KEY);
	return get ?? (() => ({ sampleName: null, techniques: new Map(), requested: null }));
}
