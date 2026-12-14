<script lang="ts">
	import { invalidate } from '$app/navigation';
	import {
		approveRegistration,
		createUser,
		rejectRegistration,
		resetUserPassword,
		updateUser
	} from '#lib/api/auth.ts';
	import { isApiError } from '#lib/api/errors.ts';
	import { toasts } from '#lib/stores/toasts.svelte.ts';
	import type { RegistrationRequest, UpdateUserRequest, User } from '#lib/api/types.ts';
	import type { PageData } from './$types';

	let { data }: { data: PageData } = $props();

	let showCreate = $state(false);
	let username = $state('');
	let displayName = $state('');
	let password = $state('');
	let roles = $state<string[]>([]);
	let busy = $state(false);
	let fieldErrors = $state<Record<string, string[]>>({});

	/** The row being edited: its roles, or a temporary password for it. */
	let editing = $state<{ id: string; mode: 'roles' | 'password' } | null>(null);
	let editRoles = $state<string[]>([]);
	let editPassword = $state('');
	let rowBusy = $state(false);
	let rowErrors = $state<Record<string, string[]>>({});

	/** Roles an approval grants, per request id; unset means the least-privileged default. */
	let approvalRoles = $state<Record<string, string[]>>({});
	let decisionBusy = $state(false);
	const DEFAULT_APPROVAL_ROLES = ['viewer'];

	function rolesFor(request: RegistrationRequest): string[] {
		return approvalRoles[request.id] ?? DEFAULT_APPROVAL_ROLES;
	}

	function fail(err: unknown, fallback: string) {
		toasts.push({ kind: 'error', message: isApiError(err) ? err.message : fallback });
	}

	async function decide(action: () => Promise<unknown>, done: string, fallback: string) {
		if (decisionBusy) return;
		decisionBusy = true;
		try {
			await action();
			toasts.push({ kind: 'success', message: done });
			await invalidate('malbox:users');
		} catch (err) {
			// A conflict means an account with the username was created meanwhile.
			fail(err, fallback);
		} finally {
			decisionBusy = false;
		}
	}

	function handleApprove(request: RegistrationRequest) {
		const roles = rolesFor(request);
		return decide(
			() => approveRegistration(fetch, request.id, roles),
			`"${request.username}" approved as ${roles.join(', ') || 'no role'}. They can sign in now.`,
			'Approval failed.'
		);
	}

	function handleReject(request: RegistrationRequest) {
		if (!confirm(`Reject the registration of "${request.username}"?`)) return;
		return decide(
			() => rejectRegistration(fetch, request.id),
			`Registration of "${request.username}" rejected.`,
			'Rejection failed.'
		);
	}

	async function handleCreate(e: SubmitEvent) {
		e.preventDefault();
		if (busy) return;
		busy = true;
		fieldErrors = {};
		try {
			const name = username.trim();
			await createUser(fetch, {
				username: name,
				...(displayName.trim() && { display_name: displayName.trim() }),
				password,
				roles
			});
			toasts.push({
				kind: 'success',
				message: `User "${name}" created. They must change the password at first sign-in.`
			});
			username = '';
			displayName = '';
			password = '';
			roles = [];
			showCreate = false;
			await invalidate('malbox:users');
		} catch (err) {
			if (isApiError(err) && err.kind === 'validation' && err.fieldErrors) {
				fieldErrors = err.fieldErrors;
			} else if (isApiError(err) && err.kind === 'conflict') {
				fieldErrors = { username: ['This username is already taken'] };
			} else {
				fail(err, 'User creation failed.');
			}
		} finally {
			busy = false;
		}
	}

	function startEdit(user: User, mode: 'roles' | 'password') {
		rowErrors = {};
		editRoles = [...user.roles];
		editPassword = '';
		editing = { id: user.id, mode };
	}

	async function update(user: User, req: UpdateUserRequest, done: string) {
		if (rowBusy) return;
		rowBusy = true;
		rowErrors = {};
		try {
			await updateUser(fetch, user.id, req);
			toasts.push({ kind: 'success', message: done });
			editing = null;
			await invalidate('malbox:users');
		} catch (err) {
			if (isApiError(err) && err.kind === 'validation' && err.fieldErrors) {
				rowErrors = err.fieldErrors;
			} else {
				// A conflict means the change would leave no enabled administrator.
				fail(err, 'Update failed.');
			}
		} finally {
			rowBusy = false;
		}
	}

	function handleToggleDisabled(user: User) {
		if (
			!user.disabled &&
			!confirm(`Disable "${user.username}"? Their sessions end and their API keys stop working.`)
		)
			return;
		return update(
			user,
			{ disabled: !user.disabled },
			`User "${user.username}" ${user.disabled ? 'enabled' : 'disabled'}.`
		);
	}

	async function handleResetPassword(e: SubmitEvent, user: User) {
		e.preventDefault();
		if (rowBusy) return;
		rowBusy = true;
		rowErrors = {};
		try {
			await resetUserPassword(fetch, user.id, editPassword);
			toasts.push({
				kind: 'success',
				message: `Password of "${user.username}" reset. Their sessions were signed out.`
			});
			editing = null;
			await invalidate('malbox:users');
		} catch (err) {
			if (isApiError(err) && err.kind === 'validation' && err.fieldErrors) {
				rowErrors = err.fieldErrors;
			} else {
				fail(err, 'Password reset failed.');
			}
		} finally {
			rowBusy = false;
		}
	}

	const INPUT =
		'w-full rounded-lg bg-[var(--color-bg-tertiary)] px-4 py-2 text-sm text-[var(--color-text-primary)] placeholder:text-[var(--color-text-secondary)] focus:outline-none focus:ring-2 focus:ring-[var(--color-accent)]/30';
	const GRID = 'grid grid-cols-[1.2fr_1.2fr_110px_300px] gap-4';
	const ACTION =
		'rounded-lg px-3 py-1 text-xs text-[var(--color-text-secondary)] transition-colors hover:bg-[var(--color-bg-tertiary)] hover:text-[var(--color-text-primary)] disabled:opacity-50';
	const SUBMIT =
		'rounded-lg bg-[var(--color-accent)] px-4 py-1.5 text-xs font-medium text-white transition-colors hover:bg-[var(--color-accent-hover)] disabled:opacity-50';
</script>

<div class="mx-auto max-w-7xl space-y-6">
	<div class="flex items-center gap-3 text-sm text-[var(--color-text-secondary)]">
		<a href="/settings" class="hover:text-[var(--color-text-primary)]">Settings</a>
		<span>/</span>
		<span class="text-[var(--color-text-primary)]">Users</span>
	</div>

	<div class="flex items-center justify-between">
		<h1 class="text-3xl font-semibold text-[var(--color-text-primary)]">Users</h1>
		<button
			onclick={() => (showCreate = !showCreate)}
			class="rounded-lg bg-[var(--color-accent)] px-4 py-2 text-sm font-medium text-white transition-colors hover:opacity-90"
		>
			{showCreate ? 'Cancel' : 'Create user'}
		</button>
	</div>

	{#if showCreate}
		<div class="rounded-xl border border-[var(--color-border)] bg-[var(--color-bg-secondary)] p-6">
			<form onsubmit={handleCreate} class="grid grid-cols-1 gap-4 md:grid-cols-2">
				<div>
					<label for="user-name" class="mb-1 block text-xs text-[var(--color-text-secondary)]"
						>Username</label
					>
					<input
						id="user-name"
						type="text"
						bind:value={username}
						required
						autocomplete="off"
						autocapitalize="none"
						spellcheck="false"
						placeholder="lowercase letters, digits, . _ -"
						class={INPUT}
					/>
					{#if fieldErrors.username}
						<span class="mt-1 block text-xs text-red-400">{fieldErrors.username.join(', ')}</span>
					{/if}
				</div>
				<div>
					<label for="user-display" class="mb-1 block text-xs text-[var(--color-text-secondary)]"
						>Display name</label
					>
					<input
						id="user-display"
						type="text"
						bind:value={displayName}
						placeholder="optional"
						class={INPUT}
					/>
					{#if fieldErrors.display_name}
						<span class="mt-1 block text-xs text-red-400"
							>{fieldErrors.display_name.join(', ')}</span
						>
					{/if}
				</div>
				<div>
					<label for="user-password" class="mb-1 block text-xs text-[var(--color-text-secondary)]"
						>Temporary password</label
					>
					<input
						id="user-password"
						type="password"
						bind:value={password}
						required
						autocomplete="new-password"
						class={INPUT}
					/>
					{#if fieldErrors.password}
						<span class="mt-1 block text-xs text-red-400">{fieldErrors.password.join(', ')}</span>
					{/if}
				</div>
				<fieldset>
					<legend class="mb-2 text-xs text-[var(--color-text-secondary)]">Roles</legend>
					<div class="flex flex-wrap gap-x-4 gap-y-2">
						{#each data.roles as role (role.name)}
							<label
								class="flex items-center gap-2 text-sm text-[var(--color-text-primary)]"
								title={role.permissions.join(', ')}
							>
								<input type="checkbox" value={role.name} bind:group={roles} />
								{role.name}
							</label>
						{/each}
					</div>
					{#if fieldErrors.roles}
						<span class="mt-1 block text-xs text-red-400">{fieldErrors.roles.join(', ')}</span>
					{/if}
				</fieldset>
				<div class="md:col-span-2">
					<button
						type="submit"
						class="rounded-lg bg-[var(--color-accent)] px-6 py-2 text-sm font-medium text-white transition-colors hover:bg-[var(--color-accent-hover)] disabled:opacity-50"
						disabled={busy}
					>
						{busy ? 'Creating...' : 'Create'}
					</button>
				</div>
			</form>
		</div>
	{/if}

	{#if data.registrations.length > 0}
		<div class="space-y-3 rounded-2xl bg-[var(--color-bg-secondary)] p-6">
			<div class="flex items-center gap-2">
				<h2 class="text-lg font-semibold text-[var(--color-text-primary)]">
					Pending registrations
				</h2>
				<span class="rounded bg-amber-400/10 px-2 py-0.5 text-xs font-medium text-amber-400">
					{data.registrations.length}
				</span>
			</div>
			<div class="overflow-hidden rounded-lg border border-[var(--color-border)]">
				{#each data.registrations as request (request.id)}
					<div
						class="flex flex-wrap items-center gap-x-6 gap-y-2 border-b border-[var(--color-border)] px-4 py-3 text-sm last:border-b-0"
					>
						<div class="min-w-40">
							<div class="text-[var(--color-text-primary)]">{request.username}</div>
							<div class="text-xs text-[var(--color-text-secondary)]">
								{request.display_name ? `${request.display_name} · ` : ''}requested
								{new Date(request.created_on).toLocaleString()}
							</div>
						</div>
						<fieldset class="flex flex-1 flex-wrap gap-x-4 gap-y-2">
							<legend class="sr-only">Roles for {request.username}</legend>
							{#each data.roles as role (role.name)}
								<label
									class="flex items-center gap-2 text-sm text-[var(--color-text-primary)]"
									title={role.permissions.join(', ')}
								>
									<input
										type="checkbox"
										value={role.name}
										checked={rolesFor(request).includes(role.name)}
										onchange={(e) => {
											const current = rolesFor(request);
											approvalRoles[request.id] = e.currentTarget.checked
												? [...current, role.name]
												: current.filter((r) => r !== role.name);
										}}
									/>
									{role.name}
								</label>
							{/each}
						</fieldset>
						<div class="flex gap-1">
							<button class={SUBMIT} disabled={decisionBusy} onclick={() => handleApprove(request)}>
								Approve
							</button>
							<button
								class="rounded-lg px-3 py-1 text-xs text-red-400 transition-colors hover:bg-red-400/10 hover:text-red-300 disabled:opacity-50"
								disabled={decisionBusy}
								onclick={() => handleReject(request)}
							>
								Reject
							</button>
						</div>
					</div>
				{/each}
			</div>
		</div>
	{/if}

	<div class="rounded-2xl bg-[var(--color-bg-secondary)] p-6">
		<div class="overflow-hidden rounded-lg border border-[var(--color-border)]">
			<div
				class="{GRID} border-b border-[var(--color-border)] bg-[var(--color-bg-tertiary)] px-4 py-2 text-xs font-medium text-[var(--color-text-secondary)]"
			>
				<div>User</div>
				<div>Roles</div>
				<div>State</div>
				<div></div>
			</div>
			{#each data.users as user (user.id)}
				<div class="border-b border-[var(--color-border)] px-4 py-3 text-sm last:border-b-0">
					<div class="{GRID} items-center">
						<div class="min-w-0">
							<div class="truncate text-[var(--color-text-primary)]">{user.username}</div>
							{#if user.display_name}
								<div class="truncate text-xs text-[var(--color-text-secondary)]">
									{user.display_name}
								</div>
							{/if}
						</div>
						<div class="text-[var(--color-text-secondary)]">
							{user.roles.join(', ') || 'none'}
						</div>
						<div>
							{#if user.disabled}
								<span class="rounded bg-red-400/10 px-2 py-0.5 text-xs font-medium text-red-400">
									disabled
								</span>
							{:else if user.password_change_required}
								<span
									class="rounded bg-amber-400/10 px-2 py-0.5 text-xs font-medium text-amber-400"
									title="Must change password at next sign-in"
								>
									new password
								</span>
							{:else}
								<span
									class="rounded bg-emerald-400/10 px-2 py-0.5 text-xs font-medium text-emerald-400"
								>
									active
								</span>
							{/if}
						</div>
						<div class="flex justify-end gap-1">
							<button class={ACTION} onclick={() => startEdit(user, 'roles')}>Edit roles</button>
							<button class={ACTION} onclick={() => startEdit(user, 'password')}>
								Reset password
							</button>
							<button
								class="rounded-lg px-3 py-1 text-xs transition-colors disabled:opacity-50 {user.disabled
									? 'text-emerald-400 hover:bg-emerald-400/10'
									: 'text-red-400 hover:bg-red-400/10 hover:text-red-300'}"
								disabled={rowBusy}
								onclick={() => handleToggleDisabled(user)}
							>
								{user.disabled ? 'Enable' : 'Disable'}
							</button>
						</div>
					</div>

					{#if editing?.id === user.id && editing.mode === 'roles'}
						<form
							class="mt-3 flex flex-wrap items-center gap-x-4 gap-y-2"
							onsubmit={(e) => {
								e.preventDefault();
								update(user, { roles: editRoles }, `Roles of "${user.username}" updated.`);
							}}
						>
							{#each data.roles as role (role.name)}
								<label
									class="flex items-center gap-2 text-sm text-[var(--color-text-primary)]"
									title={role.permissions.join(', ')}
								>
									<input type="checkbox" value={role.name} bind:group={editRoles} />
									{role.name}
								</label>
							{/each}
							<button type="submit" class={SUBMIT} disabled={rowBusy}>Save</button>
							<button type="button" class={ACTION} onclick={() => (editing = null)}>Cancel</button>
							{#if rowErrors.roles}
								<span class="w-full text-xs text-red-400">{rowErrors.roles.join(', ')}</span>
							{/if}
						</form>
					{:else if editing?.id === user.id && editing.mode === 'password'}
						<form
							class="mt-3 flex flex-wrap items-center gap-3"
							onsubmit={(e) => handleResetPassword(e, user)}
						>
							<input
								type="password"
								aria-label="Temporary password"
								placeholder="Temporary password"
								autocomplete="new-password"
								bind:value={editPassword}
								required
								class="{INPUT} max-w-xs"
							/>
							<button type="submit" class={SUBMIT} disabled={rowBusy}>Reset</button>
							<button type="button" class={ACTION} onclick={() => (editing = null)}>Cancel</button>
							{#if rowErrors.password}
								<span class="w-full text-xs text-red-400">{rowErrors.password.join(', ')}</span>
							{/if}
						</form>
					{/if}
				</div>
			{/each}
		</div>
	</div>
</div>
