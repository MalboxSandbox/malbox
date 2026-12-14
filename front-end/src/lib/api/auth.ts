import { request, requestJson, type FetchLike } from './client';
import type {
	ApiKey,
	AuditPage,
	CreateApiKeyRequest,
	CreateUserRequest,
	CreatedApiKey,
	Me,
	RegisterRequest,
	RegistrationRequest,
	RoleInfo,
	Session,
	UpdateUserRequest,
	User
} from './types';

const JSON_HEADERS = { 'content-type': 'application/json' };

function post(body: unknown) {
	return { method: 'POST', headers: JSON_HEADERS, body: JSON.stringify(body) };
}

export async function login(fetchFn: FetchLike, username: string, password: string): Promise<Me> {
	return requestJson<Me>(fetchFn, '/v1/auth/login', post({ username, password }));
}

/** Files an account request; it signs in nobody until an administrator approves it. */
export async function register(fetchFn: FetchLike, req: RegisterRequest): Promise<void> {
	await request(fetchFn, '/v1/auth/register', post(req));
}

export async function logout(fetchFn: FetchLike): Promise<void> {
	await request(fetchFn, '/v1/auth/logout', { method: 'POST' });
}

export async function getMe(fetchFn: FetchLike): Promise<Me> {
	return requestJson<Me>(fetchFn, '/v1/auth/me');
}

export async function changePassword(
	fetchFn: FetchLike,
	currentPassword: string,
	newPassword: string
): Promise<void> {
	await request(
		fetchFn,
		'/v1/auth/password',
		post({ current_password: currentPassword, new_password: newPassword })
	);
}

export async function listApiKeys(fetchFn: FetchLike): Promise<ApiKey[]> {
	return requestJson<ApiKey[]>(fetchFn, '/v1/auth/api-keys');
}

/** The returned token is shown by the server only this once. */
export async function createApiKey(
	fetchFn: FetchLike,
	req: CreateApiKeyRequest
): Promise<CreatedApiKey> {
	return requestJson<CreatedApiKey>(fetchFn, '/v1/auth/api-keys', post(req));
}

export async function revokeApiKey(fetchFn: FetchLike, id: string): Promise<void> {
	await request(fetchFn, `/v1/auth/api-keys/${encodeURIComponent(id)}`, { method: 'DELETE' });
}

export async function listSessions(fetchFn: FetchLike): Promise<Session[]> {
	return requestJson<Session[]>(fetchFn, '/v1/auth/sessions');
}

export async function revokeSession(fetchFn: FetchLike, id: string): Promise<void> {
	await request(fetchFn, `/v1/auth/sessions/${encodeURIComponent(id)}`, { method: 'DELETE' });
}

export async function listUsers(fetchFn: FetchLike): Promise<User[]> {
	return requestJson<User[]>(fetchFn, '/v1/users');
}

export async function createUser(fetchFn: FetchLike, req: CreateUserRequest): Promise<User> {
	return requestJson<User>(fetchFn, '/v1/users', post(req));
}

export async function updateUser(
	fetchFn: FetchLike,
	id: string,
	req: UpdateUserRequest
): Promise<User> {
	return requestJson<User>(fetchFn, `/v1/users/${encodeURIComponent(id)}`, {
		method: 'PATCH',
		headers: JSON_HEADERS,
		body: JSON.stringify(req)
	});
}

/** Sets a temporary password; the user must change it at the next login. */
export async function resetUserPassword(
	fetchFn: FetchLike,
	id: string,
	password: string
): Promise<void> {
	await request(fetchFn, `/v1/users/${encodeURIComponent(id)}/password`, post({ password }));
}

export async function listRegistrations(fetchFn: FetchLike): Promise<RegistrationRequest[]> {
	return requestJson<RegistrationRequest[]>(fetchFn, '/v1/registrations');
}

/** Creates the account with the requester's own password and these roles. */
export async function approveRegistration(
	fetchFn: FetchLike,
	id: string,
	roles: string[]
): Promise<User> {
	return requestJson<User>(
		fetchFn,
		`/v1/registrations/${encodeURIComponent(id)}/approve`,
		post({ roles })
	);
}

export async function rejectRegistration(fetchFn: FetchLike, id: string): Promise<void> {
	await request(fetchFn, `/v1/registrations/${encodeURIComponent(id)}`, { method: 'DELETE' });
}

export async function listRoles(fetchFn: FetchLike): Promise<RoleInfo[]> {
	return requestJson<RoleInfo[]>(fetchFn, '/v1/roles');
}

export interface ListAuditParams {
	/** Exclusive id cursor: only events older than this one. */
	before?: number;
	limit?: number;
	/** Action prefix, e.g. `user.`. */
	action?: string;
	actor?: string;
}

export async function listAudit(
	fetchFn: FetchLike,
	params: ListAuditParams = {}
): Promise<AuditPage> {
	const qs = new URLSearchParams();
	if (params.before !== undefined) qs.set('before', String(params.before));
	if (params.limit !== undefined) qs.set('limit', String(params.limit));
	if (params.action) qs.set('action', params.action);
	if (params.actor) qs.set('actor', params.actor);
	const s = qs.toString();
	return requestJson<AuditPage>(fetchFn, `/v1/audit${s ? `?${s}` : ''}`);
}
