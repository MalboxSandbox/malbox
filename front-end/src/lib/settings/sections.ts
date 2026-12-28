import type { icons } from '#lib/icons/index.ts';

/** One settings page: a card on the settings index and a row in the sidebar's panel. */
export interface SettingsSection {
	href: string;
	title: string;
	description: string;
	icon: keyof typeof icons;
	/** Shown only to principals holding this permission. */
	permission?: string;
}

export const SETTINGS_SECTIONS: readonly SettingsSection[] = [
	{
		href: '/settings/account',
		title: 'Account',
		description: 'Change your password and review your signed-in sessions.',
		icon: 'settings'
	},
	{
		href: '/settings/users',
		title: 'Users',
		description:
			'Create accounts, approve registrations, assign roles, disable users and reset passwords.',
		icon: 'system',
		permission: 'user:manage'
	},
	{
		href: '/settings/audit',
		title: 'Audit log',
		description: 'Sign-ins, account changes and other security-relevant events.',
		icon: 'summary',
		permission: 'audit:read'
	},
	{
		href: '/settings/machines',
		title: 'Machines',
		description: 'Virtual machines registered with the analysis platform.',
		icon: 'machines'
	},
	{
		href: '/settings/images',
		title: 'Images',
		description: 'Disk images used to provision analysis machines.',
		icon: 'images'
	},
	{
		href: '/settings/plugins',
		title: 'Installed plugins',
		description: 'Guest and host plugins registered with the analysis daemon.',
		icon: 'plugin'
	},
	{
		href: '/settings/identification',
		title: 'Identification',
		description: 'File type rules, mappings and Magika used to route artifacts.',
		icon: 'lookup'
	},
	{
		href: '/settings/transforms',
		title: 'Transforms & Recipes',
		description: 'Manage custom transform definitions and reusable pipelines.',
		icon: 'workbench'
	},
	{
		href: '/settings/context-menu',
		title: 'Context menu',
		description:
			'Configure the right-click context menu - lookup providers, built-in actions, defang format, and custom actions.',
		icon: 'providers'
	}
];
