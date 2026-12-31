// DTOs mirroring malbox-http response shapes.
// Machine, Snapshot, ProvisionRun, and the full Image shape are stubbed to
// `unknown`-like records here and will be tightened against live responses
// in the relevant route tasks (machines list, machine detail, images).

export type TaskStatus = 'pending' | 'running' | 'completed' | 'failed' | 'canceled';
export type Platform = 'windows' | 'linux';
export type Arch = 'x64' | 'x86';
export type PluginType = 'guest' | 'host';

export interface Sample {
	file_size: number;
	file_type: string;
	md5: string;
	crc32: string;
	sha1: string;
	sha256: string;
	sha512: string;
	ssdeep: string;
}

export interface Task {
	id: number;
	status: TaskStatus;
	target: string;
	platform: Platform;
	timeout: number;
	priority: number;
	owner: string | null;
	owner_id: string | null;
	visibility: TaskVisibility;
	machine_id: number | null;
	plugins: string[];
	tags: string[] | null;
	created_on: string;
	started_on: string | null;
	completed_on: string | null;
	params: SubmissionParams;
	excluded_plugins: string[];
	max_depth: number;
	max_artifacts: number;
	max_detonations: number;
	error_count: number;
	artifact_count: number;
	partial: boolean;
	parent_task_id: number | null;
	root_artifact_id: number | null;
	verdict: {
		classification: Classification;
		score: number | null;
		artifact_id: number | null;
	} | null;
	sample?: Sample & { id: number };
}

/** One task (`GET /v1/tasks/{id}`). */
export interface TaskDetail extends Task {
	/** What the results are missing; `partial` is whether there is any. */
	gaps: TaskGap[];
}

export interface PaginatedTasks {
	items: Task[];
	next_cursor: string | null;
	has_more: boolean;
}

export interface TaskCounts {
	total: number;
	by_status: Record<string, number>;
}

// --- Artifact tree (GET /v1/tasks/{id}/tree)

export type ArtifactRelation =
	| 'root'
	| 'extracted'
	| 'dropped'
	| 'unpacked'
	| 'memdump'
	| 'downloaded'
	| 'pcap'
	| 'output'
	| 'telemetry';
export type ArtifactState = 'stored' | 'dropped' | 'pending' | 'running' | 'done' | 'canceled';
export type JobKind = 'host' | 'detonation';
export type JobState =
	| 'blocked'
	| 'ready'
	| 'running'
	| 'completed'
	| 'failed'
	| 'skipped'
	| 'cached'
	| 'canceled';
export type AnalysisStage =
	| 'filter'
	| 'extract'
	| 'static'
	| 'dynamic'
	| 'post'
	| 'review'
	| 'final';

// --- Outcomes (mirror malbox_database::outcome, malbox_plugin_core::report
// --- and malbox_scheduler::gaps); in words in `lib/jobs/outcomes.ts`

/** Why a job failed. */
export type ErrorCode =
	| 'plugin_error'
	| 'configuration'
	| 'invalid_input'
	| 'unsupported_input'
	| 'tool_failed'
	| 'tool_timeout'
	| 'resource_limit'
	| 'unavailable'
	| 'timeout'
	| 'plugin_crashed'
	| 'plugin_not_ready'
	| 'plugin_missing'
	| 'plugin_incompatible'
	| 'protocol_violation'
	| 'invalid_report'
	| 'params_changed'
	| 'no_machine'
	| 'machine_unavailable'
	| 'no_profile'
	| 'snapshot_invalid'
	| 'machine_lost'
	| 'launch_failed'
	| 'interrupted'
	| 'internal';
/** Why a job was closed without running. */
export type SkipReason =
	| 'dropped_by_plugin'
	| 'members_detonated'
	| 'detonation_budget'
	| 'not_enough_time'
	| 'task_incomplete'
	| 'no_indicators';
/** What canceled an artifact or a job. */
export type CancelCause =
	| 'user'
	| 'task_canceled'
	| 'parent_canceled'
	| 'task_deadline'
	| 'artifact_deadline';
/** Why an artifact was kept without being analysed, or not stored. */
export type DropReason =
	| 'too_large'
	| 'max_depth'
	| 'max_artifacts'
	| 'max_total_bytes'
	| 'discarded';
/** What a completed job's results are missing. */
export type GapCode =
	| 'time_limit'
	| 'event_limit'
	| 'events_lost'
	| 'file_limit'
	| 'size_limit'
	| 'tool_failed'
	| 'stopped_early'
	| 'monitor_failed'
	| 'monitor_silent'
	| 'plugin_failed'
	| 'capture_failed'
	| 'log_limit'
	| 'unknown';
/** Why a detonation stopped observing the sample. */
export type StopReason =
	| 'timeout'
	| 'sample_exited'
	| 'rule'
	| 'runner_ended'
	| 'launch_failed'
	| 'reboot_failed'
	| 'canceled'
	| 'failed';

interface GapDetails {
	/** What is missing, for the user. */
	message: string;
	/** How many items are affected. */
	count?: number;
	/** The setting or plugin parameter that raises the limit. */
	setting?: string;
	/** Id of the `Report.sources` entry it concerns. */
	source?: string;
	/** Id of the report section the data is missing from. */
	section?: string;
}

/** Something a completed job's results are missing. */
export interface JobGap extends GapDetails {
	/** Plugin whose results are incomplete: a detonation runs several. */
	plugin: string;
	code: GapCode;
}

/** One thing missing from a task's results; `kind` names the vocabulary of `code`. */
export type TaskGap = GapDetails & {
	plugin?: string;
	/** The artifact concerned, when it is a single one. */
	artifact_id?: number;
	/** The job concerned, when it is a single one. */
	job_id?: number;
} & (
		| { kind: 'gap'; code: GapCode }
		| { kind: 'job_failed'; code: ErrorCode }
		| { kind: 'job_skipped'; code: SkipReason }
		| { kind: 'artifact_dropped'; code: DropReason }
		| { kind: 'canceled'; code: CancelCause }
	);

/** How a detonation's observation ended: a fact about the run, not a gap. */
export interface DetonationEnd {
	reason: StopReason;
	/** 0 when the sample never started. */
	observed_secs: number;
	window_secs: number;
	/** Whether a process of the sample was still running at the end; null when not known. */
	sample_running: boolean | null;
}

/** How a job ended. */
export interface JobOutcome {
	error_code: ErrorCode | null;
	skip_reason: SkipReason | null;
	canceled_by: CancelCause | null;
	error_message: string | null;
	gaps: JobGap[];
	/** Null for a job that is not a detonation, or has not ended. */
	detonation_end: DetonationEnd | null;
}

export interface TaskArtifact {
	id: number;
	sha256: string;
	size_bytes: number;
	analyze: boolean;
	sample_id: number | null;
	depth: number;
	artifact_type: string;
	mime: string;
	state: ArtifactState;
	drop_reason: DropReason | null;
	/** Index of the `params.artifact_rules` entry that decided the artifact. */
	artifact_rule: number | null;
	priority: number;
	canceled_by: CancelCause | null;
	promoted_task_id: number | null;
	name: string;
	relation: ArtifactRelation;
	verdict?: { classification: Classification; score: number | null } | null;
	content_url?: string | null;
	/** How the type was identified; null for artifacts identified before traces existed. */
	identification: IdentifyTrace | null;
}

export interface ArtifactEdge {
	parent_artifact_id: number;
	child_artifact_id: number;
	relation: ArtifactRelation;
	name: string | null;
	source_job_id: number | null;
	source_plugin: string | null;
}

export interface TaskJob extends JobOutcome {
	id: number;
	artifact_id: number;
	kind: JobKind;
	analyzer: string;
	stage: AnalysisStage;
	state: JobState;
	attempts: number;
	max_attempts: number;
	reruns: number;
	cached_from_job_id: number | null;
	machine_id: number | null;
	started_on: string | null;
	completed_on: string | null;
	/** Latest progress of each plugin of a running job, sorted by plugin; empty when none. */
	progress: JobPluginProgress[];
	/** Stored logs of the job. */
	log_count: number;
}

/** A diagnostic log a plugin or guest stored for a job. */
export interface JobLog {
	id: number;
	job_id: number;
	plugin: string;
	name: string;
	format: 'json' | 'text' | 'bytes';
	size_bytes: number;
	truncated: boolean;
	attempt: number;
	created_on: string;
	content_url: string;
}

/** Latest progress one plugin reported for a running job. */
export interface JobPluginProgress {
	plugin: string;
	/** Completion fraction, 0–1. */
	progress: number;
	message: string;
}

export interface TaskTree {
	task_id: number;
	root_artifact_id: number | null;
	artifacts: TaskArtifact[];
	edges: ArtifactEdge[];
	jobs: TaskJob[];
	/** What the results are missing; empty when the analysis is complete. */
	gaps: TaskGap[];
}

// --- Live events (GET /v1/events; mirrors malbox_scheduler::LiveEvent and
// --- malbox_identify::IdentifyEvent)

export interface TaskLiveEvent {
	kind: 'task';
	task_id: number;
	status: TaskStatus;
}

export interface ArtifactLiveEvent {
	kind: 'artifact';
	task_id: number;
	artifact_id: number;
	state: ArtifactState;
	drop_reason: DropReason | null;
	canceled_by: CancelCause | null;
}

export interface JobLiveEvent extends JobOutcome {
	kind: 'job';
	task_id: number;
	job_id: number;
	artifact_id: number;
	plugin: string;
	state: JobState;
	attempt: number;
}

export interface ProgressLiveEvent {
	kind: 'progress';
	task_id: number;
	job_id: number;
	plugin: string;
	progress: number;
	message: string;
}

/** Identification sources were applied (`ok`) or failed to reload. Global scope only. */
export interface IdentifyLiveEvent {
	kind: 'identify';
	generation: number;
	ok: boolean;
	error: string | null;
}

/**
 * An indicator seen in a task got a worse verdict after the task's analysis
 * (global scope and that task's scope).
 */
export interface IndicatorLiveEvent {
	kind: 'indicator';
	task_id: number;
	indicator_id: number;
	indicator_kind: string;
	value: string;
	from: Classification | null;
	to: Classification;
}

export type LiveEvent =
	| TaskLiveEvent
	| ArtifactLiveEvent
	| JobLiveEvent
	| ProgressLiveEvent
	| IdentifyLiveEvent
	| IndicatorLiveEvent;
export type LiveEventKind = LiveEvent['kind'];

// --- Submission parameters (mirrors malbox_scheduler::SubmissionParams)

export type DetonateMode = 'auto' | 'always' | 'never';
export type ArtifactAction = 'plugin' | 'analyze' | 'store' | 'discard';
export type ChildDetonate = 'auto' | 'profile' | 'submission' | 'never';

/** Which child artifacts an artifact rule applies to; every field set must match. */
export interface ArtifactMatch {
	relation?: Exclude<ArtifactRelation, 'root'>[];
	source?: string[];
	name?: string[];
	type?: string;
	max_depth?: number;
	max_size?: number;
	requested?: boolean;
}

/** One entry of `artifact_rules`; the first matching rule decides. */
export interface ArtifactRule {
	match?: ArtifactMatch;
	action?: ArtifactAction;
	detonate?: ChildDetonate;
	plugins?: string[];
	excluded_plugins?: string[];
}

export interface SubmissionParams {
	detonate?: DetonateMode;
	artifact_rules?: ArtifactRule[];
	max_depth?: number;
	max_artifacts?: number;
	max_detonations?: number;
	max_total_bytes?: number;
	max_artifact_time_secs?: number;
	deadline_secs?: number;
	deep_scan?: boolean;
	ignore_cache?: boolean;
	ignore_recursion_prevention?: boolean;
	ignore_filtering?: boolean;
	ignore_size?: boolean;
	detonate_alone?: boolean;
	plugin_params?: Record<string, Record<string, unknown>>;
	initial_data?: { passwords?: string[] };
	detonation?: {
		profile?: string;
		package?: string;
		package_params?: Record<string, unknown>;
		args?: string[];
		cwd?: string;
		env?: Record<string, string>;
		plugins?: string[];
	};
}

export interface Plugin {
	name: string;
	version: string;
	description: string | null;
	plugin_type: PluginType;
	state: string;
	execution: string;
	binary_path: string;
	plugin_dir: string;
	/** Plugin API the plugin targets (`MAJOR.MINOR`). */
	api: string;
}

/** A plugin setting a submission may change. */
export interface PluginParameter {
	type: 'bool' | 'int' | 'string' | 'list';
	default: boolean | number | string | string[];
	description: string | null;
}

export interface HostPluginInfo {
	name: string;
	version: string;
	description: string | null;
	execution: string;
	parameters?: Record<string, PluginParameter>;
}

export interface GuestPluginInfo {
	name: string;
	version: string;
	description: string | null;
	execution: string;
	provisioned: boolean;
	snapshot_ids: string[];
	parameters?: Record<string, PluginParameter>;
}

export interface AvailablePlugins {
	host: HostPluginInfo[];
	guest: GuestPluginInfo[];
}

export interface SnapshotForSubmission {
	id: string;
	machine_id: number;
	machine_name: string;
	name: string;
	description: string | null;
	guest_plugins: string[] | null;
	is_active: boolean;
	platform: string;
	created_at: string | null;
}

export type MachineStatus =
	| 'creating'
	| 'provisioning'
	| 'ready'
	| 'assigned'
	| 'reverting'
	| 'deleting'
	| 'failed';

export type ProvisionRunStatus = 'running' | 'success' | 'failed';

export interface Image {
	id: string;
	name: string;
	platform: Platform;
	arch: Arch;
	format: string;
	description: string | null;
	path: string;
	available: boolean;
	created_at: string;
	updated_at: string;
}

export interface Machine {
	id: number | null;
	name: string;
	label: string | null;
	arch: Arch;
	platform: Platform;
	ip: string | null;
	tags: string[] | null;
	status: MachineStatus;
	image_id: string | null;
	provider: string | null;
	provider_id: string | null;
	last_seen: string | null;
	current_task_id: number | null;
	error_message: string | null;
	created_at: string | null;
	updated_at: string | null;
	cpus: number | null;
	memory_mb: number | null;
	disk_size_mb: number | null;
	image_name: string | null;
	provider_config_hash: string | null;
}

export interface Snapshot {
	id: string;
	machine_id: number;
	name: string;
	provider_snapshot_id: string;
	description: string | null;
	tags: string[] | null;
	guest_plugins: unknown | null;
	is_active: boolean;
	created_at: string | null;
	updated_at: string | null;
}

export interface ProvisionRun {
	id: string;
	machine_id: number;
	provisioner: string;
	status: ProvisionRunStatus;
	config: unknown | null;
	output: unknown | null;
	error_message: string | null;
	snapshot_id: string | null;
	created_at: string | null;
	updated_at: string | null;
}

/** Submission options, the same for an upload, a URL and a stored sample. */
export interface SubmissionFields {
	timeout?: number;
	priority?: number;
	platform?: Platform;
	/** Comma-separated. */
	tags?: string;
	/** Omitted: the server's default visibility applies. */
	visibility?: TaskVisibility;
	target_filename?: string;
	/** Comma-separated plugins to run instead of every routed one. */
	plugins?: string;
	/** Comma-separated host plugins never to run. */
	excluded_plugins?: string;
	snapshot_id?: string;
	machine_id?: number;
	params?: SubmissionParams;
}

export interface CreateTaskFromFileRequest extends SubmissionFields {
	file: File;
}

export type RescanSampleRequest = SubmissionFields;

export interface CreateTaskFromUrlRequest extends SubmissionFields {
	url: string;
}

export interface ProvisionMachineRequest {
	provisioner: string;
	config?: Record<string, unknown>;
	plugins?: string[];
	snapshot?: string;
	revert_to?: string;
}

export interface RegisterImageRequest {
	name: string;
	platform: Platform;
	arch: Arch;
	format?: string;
	description?: string;
	path: string;
}

// --- Report envelope (matches malbox-plugin-sdk::types::report and
// --- malbox-http::http::tasks::report response shapes).

export type Classification = 'clean' | 'suspicious' | 'malicious' | 'unknown';
export type Confidence = 'low' | 'medium' | 'high';
/**
 * `error` = malicious, `warn` = suspicious, `info`/`success` = informational;
 * `note` is a remark about the analysis itself (tool failed, output truncated)
 * and never a signal.
 */
export type CalloutLevel = 'info' | 'success' | 'warn' | 'error' | 'note';

export interface PluginInfo {
	id: string;
	version: string;
	display_name?: string;
}

export interface Verdict {
	classification: Classification;
	score?: number;
	confidence?: Confidence;
	labels?: string[];
}

export interface Indicator {
	kind: string;
	value: string;
	context?: string;
	first_seen?: string;
}

export interface Ttp {
	id: string;
	name: string;
	evidence?: string;
}

export interface ArtifactRef {
	result_name: string;
	kind: string;
	description?: string;
}

export interface KvPair {
	key: string;
	value: string;
	mono?: boolean;
}

/**
 * How a table column is shown: `datetime` (ISO 8601, shown in UTC), `mono`
 * (hashes, paths), `hex` (`0x…`, sorted numerically), `link` (http(s) only).
 */
export type ColumnType = 'string' | 'number' | 'bool' | 'datetime' | 'mono' | 'hex' | 'link';

export interface Column {
	key: string;
	label: string;
	type?: ColumnType;
}

/** `process` (default) renders a process tree; `plain` a generic hierarchy. */
export type TreeStyle = 'process' | 'plain';

export interface TreeNode {
	label: string;
	children?: TreeNode[];
	meta?: unknown;
}

export interface TimelineEvent {
	ts: string;
	label: string;
	severity?: string;
	meta?: unknown;
}

export interface GraphNode {
	id: string;
	label: string;
	meta?: unknown;
}

export interface GraphEdge {
	from: string;
	to: string;
	label?: string;
}

export type Block =
	| { type: 'markdown'; text: string }
	| { type: 'callout'; level: CalloutLevel; text: string }
	| { type: 'heading'; level: number; text: string }
	| { type: 'divider' }
	| { type: 'kv'; pairs: KvPair[] }
	| {
			type: 'table';
			columns: Column[];
			rows: Record<string, unknown>[];
			sortable?: boolean;
			searchable?: boolean;
	  }
	| { type: 'code'; language: string; text: string }
	| { type: 'json'; data: unknown; collapsed?: boolean }
	| { type: 'hex'; bytes_b64: string; offset?: number }
	| { type: 'image'; artifact: string; caption?: string }
	| { type: 'download'; artifact: string; label: string }
	| { type: 'iocs'; items: Indicator[] }
	| { type: 'ttps'; items: Ttp[] }
	| { type: 'tree'; nodes: TreeNode[]; style?: TreeStyle }
	| { type: 'timeline'; events: TimelineEvent[] }
	| { type: 'graph'; nodes: GraphNode[]; edges: GraphEdge[] };

export interface Section {
	id: string;
	title: string;
	blocks?: Block[];
	/** Id of the `Report.sources` entry that produced this section (top-level sections only). */
	source?: string;
	/** Start collapsed. */
	collapsed?: boolean;
	/** Id of the `Report.views` entry that shows this section (top-level sections only). */
	view?: string;
	/** What the section is about, e.g. `imports` (top-level sections only); see `lib/report/topics.ts`. */
	topic?: string;
	/** Nested sub-sections, shown after the blocks. */
	children?: Section[];
	/** Blocks an outline report (`include=outline`) left out of this section. */
	omitted_blocks?: number;
}

/** A tab a plugin adds to the report page, holding the sections that name it. */
export interface ReportView {
	id: string;
	title: string;
	/** Icon name; a generic icon is shown when absent or unknown. */
	icon?: string;
}

/** A sub-analyzer of a plugin that bundles several tools. */
export interface ReportSource {
	id: string;
	display_name?: string;
	version?: string;
	summary?: string;
	verdict?: Verdict;
	failed?: boolean;
}

export interface Report {
	schema_version: number;
	plugin: PluginInfo;
	verdict?: Verdict;
	indicators?: Indicator[];
	ttps?: Ttp[];
	artifacts?: ArtifactRef[];
	summary?: string;
	sections?: Section[];
	/** Sub-analyzers; the top-level `verdict` is their aggregate. */
	sources?: ReportSource[];
	/** Tabs the plugin adds to the report page. */
	views?: ReportView[];
	raw?: unknown;
}

export interface ArtifactLink {
	result_name: string;
	format: string;
	size_bytes: number;
	url: string;
	artifact_id: number;
	analyze: boolean;
}

export interface PluginReportView {
	plugin_name: string;
	failed?: boolean;
	report: Report | null;
	synthesized: boolean;
	artifacts: ArtifactLink[];
	source_task_id?: number;
}

export interface AggregateView {
	verdict?: Classification;
	score?: number;
	classifications: Record<string, number>;
	indicators: Indicator[];
	ttps: Ttp[];
	plugin_count: number;
	report_count: number;
}

// Task report. Plugin reports are summary envelopes (no sections) unless
// requested with `include=sections` (full reports) or `include=outline`
// (full reports keeping only the blocks the Overview reads: callouts, images
// and process trees; each section counts the rest in `omitted_blocks`).
export interface TaskReport {
	task: Task;
	aggregate: AggregateView;
	plugins: PluginReportView[];
}

export interface ReportOptions {
	/** Embed every plugin's full report (`sections`) or its outline (`outline`). */
	include?: 'sections' | 'outline';
}

// Single plugin full report (with sections)
export interface SinglePluginReport {
	plugin_name: string;
	task_id: number;
	report: Report | null;
	synthesized: boolean;
	failed: boolean;
	artifacts: ArtifactLink[];
}

// --- Indicators (GET /v1/indicators*, GET /v1/tasks/{id}/indicators)

/** An indicator in a list. Times are RFC 3339. */
export interface IndicatorSummary {
	id: number;
	/** Dotted indicator kind, such as `network.domain`. */
	kind: string;
	/** Canonical value. */
	value: string;
	verdict: Classification | null;
	score: number | null;
	/** Reports in tasks you can see that contain the indicator. */
	sighting_count: number;
	first_seen: string | null;
	last_seen: string | null;
	/** Whether you looked it up. */
	looked_up: boolean;
}

/** A page of indicators, newest first. */
export interface IndicatorPage {
	items: IndicatorSummary[];
	/** `before` of the next page; `null` on the last page. */
	next_cursor: number | null;
}

export type IndicatorAnswer = 'found' | 'not_found' | 'failed';

/** What one indicator connector answered about an indicator. */
export interface IndicatorEnrichment {
	connector: string;
	connector_version: string;
	answer: IndicatorAnswer;
	verdict: Classification | null;
	score: number | null;
	summary: string | null;
	labels: string[];
	fields: { key: string; value: string }[];
	ttps: Ttp[];
	/** The last failure; `null` after a successful answer. */
	error: string | null;
	fetched_on: string;
	refresh_after: string;
	/** The next task or refresh asks again. */
	stale: boolean;
}

/** An indicator a connector relates to another one. */
export interface RelatedIndicator {
	kind: string;
	value: string;
	context: string | null;
	connector: string;
	/** Its id, when you may open it. */
	indicator_id: number | null;
}

/** An indicator with each connector's stored answer. */
export interface IndicatorDetail extends IndicatorSummary {
	/** Tasks you can see that contain the indicator. */
	task_count: number;
	enrichments: IndicatorEnrichment[];
	related: RelatedIndicator[];
	/** Connectors with a queued lookup. */
	pending: string[];
}

/** A report that contains the indicator. */
export interface IndicatorSighting {
	report_id: number;
	task_id: number;
	plugin_name: string;
	artifact_sha256: string;
	sample_id: number | null;
	seen_on: string;
}

/** A page of sightings, newest report first. */
export interface SightingPage {
	items: IndicatorSighting[];
	next_cursor: number | null;
}

/** An earlier answer of a connector. */
export interface EnrichmentHistoryEntry {
	connector: string;
	connector_version: string;
	answer: Exclude<IndicatorAnswer, 'failed'>;
	verdict: Classification | null;
	score: number | null;
	summary: string | null;
	labels: string[];
	fetched_on: string;
}

export interface LookupRequest {
	kind: string;
	value: string;
	/** Connectors to ask; every one looking up the kind when omitted. */
	connectors?: string[];
}

export interface RefreshRequest {
	connectors?: string[];
}

/** Lookups queued. */
export interface LookupResponse {
	indicator_id: number;
	/** The connectors asked. */
	queued: string[];
}

/** A connector whose classification changed since the task's analysis. */
export interface EnrichmentChange {
	connector: string;
	analysis_verdict: Classification | null;
	live_verdict: Classification | null;
	fetched_on: string;
}

/** An indicator seen in a task, with its live verdict. */
export interface TaskIndicator {
	indicator_id: number;
	kind: string;
	/** Canonical value. */
	value: string;
	verdict: Classification | null;
	score: number | null;
	changes: EnrichmentChange[];
}

export interface TaskIndicatorsResponse {
	indicators: TaskIndicator[];
	total: number;
}

export interface TtpsResponse {
	ttps: Ttp[];
	total: number;
}

// Sample lookup
export interface SampleLookup {
	sample: Sample & { id: number };
	task_ids: number[];
}

// --- Sample-centric types (cross-task aggregation)

export interface TaskSummary {
	id: number;
	status: TaskStatus;
	platform: string;
	plugins: string[];
	timeout: number;
	owner: string | null;
	tags: string[] | null;
	created_on: string;
	started_on: string | null;
	completed_on: string | null;
	error_count: number;
	artifact_count: number;
	partial: boolean;
}

export interface SampleInfo {
	id: number;
	file_size: number;
	file_type: string;
	md5: string;
	crc32: string;
	sha1: string;
	sha256: string;
	sha512: string;
	ssdeep: string;
}

export interface SampleAggregate {
	worst_verdict: string | null;
	worst_score: number | null;
	indicator_count: number;
	ttp_count: number;
	plugin_names: string[];
	task_count: number;
}

export interface SampleOverviewResponse {
	sample: SampleInfo;
	tasks: TaskSummary[];
	aggregate: SampleAggregate;
	appearances: { task_id: number; artifact_id: number; depth: number }[];
}

export interface SampleReportResponse {
	sample: SampleInfo;
	aggregate: AggregateView;
	plugins: PluginReportView[];
}

export type RecipeScope = 'personal' | 'shared';

export interface RecipeStep {
	transform_id: string;
	params: Record<string, string | number | boolean>;
}

export interface Recipe {
	id: string;
	name: string;
	description: string | null;
	author: string;
	scope: RecipeScope;
	tags: string[];
	steps: RecipeStep[];
	created_on: string;
	updated_at: string | null;
}

export type TransformKind = 'yaml' | 'js' | 'wasm';

export interface CustomTransform {
	id: string;
	transform_id: string;
	name: string;
	category: string;
	kind: TransformKind;
	content: string;
	enabled: boolean;
	git_synced: boolean;
	created_on: string;
	updated_at: string | null;
}

// --- Search

export type SearchIndex = 'samples' | 'tasks' | 'results';

export interface SearchFieldInfo {
	name: string;
	type: 'keyword' | 'text' | 'integer' | 'date' | 'boolean' | 'enum';
	multi: boolean;
	facetable: boolean;
	indicator: boolean;
	values: string[] | null;
}

export interface SearchCapabilities {
	backend: 'postgres' | 'opensearch';
	state: 'ready' | 'reindexing' | 'degraded';
	operators: { fuzzy: boolean; proximity: boolean };
	trigram_index: boolean | null;
	facet_window_days: number | null;
	pending_updates: number;
	last_error: string | null;
	indices: Record<SearchIndex, SearchFieldInfo[]>;
}

export interface SampleHit {
	id: number;
	sha256: string;
	sha1: string;
	md5: string;
	sha512: string;
	ssdeep: string;
	size: number;
	magic: string;
	type: string | null;
	created: string;
	verdict: Classification | null;
	score: number | null;
	task_count: number;
	indicator_count: number;
	plugins: string[];
}

export interface TaskHit {
	id: number;
	status: TaskStatus;
	target: string;
	platform: Platform | null;
	owner: string | null;
	tags: string[];
	created: string;
	completed: string | null;
	verdict: Classification | null;
	score: number | null;
	sha256: string | null;
	partial: boolean;
	error_count: number;
	artifact_count: number;
}

export interface ResultHit {
	id: number;
	task_id: number;
	artifact_id: number;
	sha256: string;
	type: string;
	plugin: string;
	plugin_version: string;
	verdict: Classification | null;
	score: number | null;
	confidence: 'low' | 'medium' | 'high' | null;
	labels: string[];
	summary: string | null;
	ttps: string[];
	source: 'static' | 'dynamic';
	created: string;
	indicator_count: number;
	indicators: { kind: string; value: string }[];
}

export interface SearchPage<T> {
	items: T[];
	next_cursor: string | null;
	has_more: boolean;
	total: { value: number; relation: 'eq' | 'gte' };
}

export interface FacetBucket {
	value: string;
	count: number;
}

export interface FacetResponse {
	facets: Record<string, FacetBucket[]>;
	window_days: number | null;
}

// --- Identification (/v1/identify)

export type IdentifyStage =
	| 'empty'
	| 'libmagic'
	| 'custom_magic'
	| 'mapping'
	| 'refiner'
	| 'yara'
	| 'magika'
	| 'untrusted_mime'
	| 'unmatched';

export interface IdentifyTraceStep {
	stage: IdentifyStage;
	outcome: string;
	artifact_type: string | null;
}

export interface IdentifyTrace {
	/** Source generation used; 0 for a draft. */
	generation: number;
	decided_by: IdentifyStage;
	detail: string;
	steps: IdentifyTraceStep[];
}

export interface Identification {
	artifact_type: string;
	mime: string;
	description: string;
	trace: IdentifyTrace;
}

export interface IdentifyStatus {
	generation: number;
	loaded_at_unix: number;
	last_error: string | null;
	magika: { available: boolean; model: string | null; error: string | null };
	counts: {
		user_mapping_rows: number;
		stock_mapping_rows: number;
		user_yara_rules: number;
		stock_yara_rules: number;
		disabled_stock_rules: number;
		user_magic_files: number;
		user_magika_labels: number;
	};
}

export type IdentifySourceKind = 'rules' | 'magic';
export type IdentifyOrigin = 'stock' | 'user';

export interface IdentifyRuleSummary {
	namespace: string;
	name: string;
	artifact_type: string | null;
	score: number;
	applies_to: string | null;
	private: boolean;
	enabled: boolean;
}

export interface IdentifySourceFile {
	name: string;
	origin: IdentifyOrigin;
	etag: string | null;
	size: number;
	rules: IdentifyRuleSummary[];
}

export interface IdentifySources {
	rules: IdentifySourceFile[];
	magic: IdentifySourceFile[];
	config_etag: string | null;
}

export interface IdentifySourceContent {
	name: string;
	origin: IdentifyOrigin;
	content: string;
	etag: string;
}

export interface IdentifyMappingRow {
	type: string;
	mime?: string | null;
	description?: string | null;
	extension?: string[];
}

export interface IdentifyTypeConfig {
	extension?: string | null;
	description?: string | null;
}

export interface IdentifyUserConfig {
	disabled_stock_rules: string[];
	mapping: IdentifyMappingRow[];
	magika_labels: Record<string, string>;
	untrusted_mimes: Record<string, string>;
	types: Record<string, IdentifyTypeConfig>;
}

export interface IdentifyStock {
	mappings: IdentifyMappingRow[];
	magika_labels: Record<string, string>;
	untrusted_mimes: Record<string, string>;
	types: Record<string, IdentifyTypeConfig>;
}

export interface IdentifyTypeEntry {
	artifact_type: string;
	extension: string | null;
	origin: IdentifyOrigin;
}

/** Unsaved changes: file contents by name (`null` deletes) and a replacement config. */
export interface IdentifyDraft {
	rules?: Record<string, string | null>;
	magic?: Record<string, string | null>;
	config?: IdentifyUserConfig | null;
}

// --- Accounts, credentials and audit

export type TaskVisibility = 'private' | 'instance';

/** The authenticated principal (`GET /v1/auth/me`). */
export interface Me {
	id: string;
	username: string;
	display_name: string | null;
	roles: string[];
	permissions: string[];
	credential: 'session' | 'api_key';
	password_change_required: boolean;
}

export interface ApiKey {
	id: string;
	name: string;
	prefix: string;
	/** `null`: every permission of the owner. */
	permissions: string[] | null;
	created_on: string;
	expires_on: string | null;
	last_used_on: string | null;
}

export interface CreateApiKeyRequest {
	name: string;
	permissions?: string[];
	expires_in_days?: number;
}

export interface CreatedApiKey {
	key: ApiKey;
	token: string;
}

export interface Session {
	id: string;
	created_on: string;
	last_seen_on: string;
	expires_on: string;
	user_agent: string | null;
	current: boolean;
}

export interface User {
	id: string;
	username: string;
	display_name: string | null;
	roles: string[];
	disabled: boolean;
	password_change_required: boolean;
	created_on: string;
}

export interface CreateUserRequest {
	username: string;
	display_name?: string;
	password: string;
	roles: string[];
}

export interface UpdateUserRequest {
	display_name?: string;
	roles?: string[];
	disabled?: boolean;
}

export interface RoleInfo {
	name: string;
	permissions: string[];
}

export interface RegisterRequest {
	username: string;
	display_name?: string;
	password: string;
}

/** A self-registration waiting for an administrator. */
export interface RegistrationRequest {
	id: string;
	username: string;
	display_name: string | null;
	created_on: string;
}

export interface AuditEvent {
	id: number;
	occurred_on: string;
	actor: string | null;
	credential: string;
	action: string;
	target: string | null;
	detail: Record<string, unknown>;
}

export interface AuditPage {
	items: AuditEvent[];
	next_before: number | null;
}

// --- Plugin marketplace

/** What executes a release. */
export type PluginRuntime = 'native' | 'python' | 'wasm';

/** How the registry knows where a release's archives were built. */
export type Provenance = 'malbox-release-workflow' | 'none';

/** How an installed plugin was located. */
export type PluginInstallSource = 'registry' | 'direct' | 'local';

/** Whether a plugin was installed prebuilt or built from source. */
export type PluginInstallMethod = 'prebuilt' | 'source';

/** Prebuilt or source: `auto` takes a prebuilt archive when one fits. */
export type InstallStrategy = 'auto' | 'prebuilt' | 'source';

/** The capabilities a WASM release is granted on install. */
export interface ReleaseCapabilities {
	sample: boolean;
	/** `host:port` destinations the plugin may reach. */
	egress: string[];
	secrets: string[];
	/** Request rate limits as `N/unit`. */
	rate: string[];
	memory_mb: number | null;
}

/** One published release. */
export interface MarketplaceRelease {
	version: string;
	/** Plugin API it targets (`MAJOR.MINOR`). */
	api: string;
	runtime: PluginRuntime;
	provenance: Provenance;
	/** Why it was withdrawn; a yanked release is never installed. */
	yanked: string | null;
	/** Whether this daemon supports its plugin API. */
	compatible: boolean;
	/** `any`, `linux-x64`, `windows-x64`. */
	targets: string[];
	/** Whether a prebuilt archive fits this daemon host. */
	installable: boolean;
	capabilities: ReleaseCapabilities | null;
}

/** How a marketplace plugin is installed on this daemon. */
export interface InstalledPluginState {
	version: string;
	/** What the install tracks, e.g. `v1.2.0` or `branch main`. */
	pin: string;
	source: PluginInstallSource;
	registry: string | null;
	method: PluginInstallMethod;
}

/** A plugin listed by a registry. */
export interface MarketplacePlugin {
	registry: string;
	name: string;
	description: string;
	plugin_type: PluginType;
	official: boolean;
	authors: string[];
	license: string | null;
	categories: string[];
	keywords: string[];
	homepage: string | null;
	/** GitHub `owner/repo` of its sources. */
	repository: string;
	/** The release an install picks. */
	latest: MarketplaceRelease | null;
	installed: InstalledPluginState | null;
	update_available: boolean;
}

/** A plugin another plugin needs. */
export interface MarketplaceDependency {
	name: string;
	/** Version requirement. */
	version: string;
	/** Why the installed plugins do not satisfy it; `null` when they do. */
	unmet: string | null;
}

/** A registry plugin with all its releases (newest first). */
export interface MarketplacePluginDetail {
	plugin: MarketplacePlugin;
	releases: MarketplaceRelease[];
	requires: MarketplaceDependency[];
}

/** A configured plugin registry. */
export interface MarketplaceRegistry {
	name: string;
	kind: 'git' | 'path';
	/** Git URL or directory. */
	location: string;
	/** `branch <name>` or `rev <sha>` for a git registry. */
	reference: string | null;
	rev: string | null;
	/** RFC 3339. */
	fetched_at: string | null;
	plugins: number;
	/** Why it is missing, stale or incomplete. */
	problems: string[];
}

/** What a refresh did to one registry. */
export interface RegistryRefresh {
	name: string;
	previous: string | null;
	rev: string | null;
	error: string | null;
}

export interface RefreshRegistriesRequest {
	registry?: string;
	reset?: boolean;
}

export interface InstallPluginRequest {
	/** `name`, `name@version`, `owner/repo`, `owner/repo@version`, or an absolute path. */
	plugin: string;
	registry?: string;
	release?: string;
	branch?: string;
	rev?: string;
	/** Subdirectory of an `owner/repo` holding the plugin. */
	path?: string;
	strategy?: InstallStrategy;
	pre?: boolean;
	ignore_api?: boolean;
	force?: boolean;
}

export interface UpdatePluginRequest {
	plugin: string;
	force?: boolean;
	pre?: boolean;
	ignore_api?: boolean;
}

export type PluginOperationKind = 'install' | 'update' | 'remove';

export type PluginOperationStatus = 'queued' | 'running' | 'succeeded' | 'failed';

/** One progress event of a plugin operation; the SSE event is named after `type`. */
export type PluginOperationEvent =
	| { type: 'step_started'; step: string }
	| { type: 'step_completed'; step: string; detail: string }
	| { type: 'step_failed'; step: string; error: string }
	| { type: 'build_progress'; done: number; total: number; label: string }
	| { type: 'build_output'; line: string }
	| { type: 'download_progress'; done: number; total: number | null; label: string }
	| {
			type: 'finished';
			status: PluginOperationStatus;
			error: string | null;
			version: string | null;
	  };

export type PluginOperationEventType = PluginOperationEvent['type'];

/** A plugin install, update or removal running on the daemon. */
export interface PluginOperation {
	id: string;
	kind: PluginOperationKind;
	plugin: string;
	status: PluginOperationStatus;
	error: string | null;
	version: string | null;
	requested_by: string;
	started_at: string;
	finished_at: string | null;
	/** Events so far, oldest first; empty in lists. */
	events: PluginOperationEvent[];
}
