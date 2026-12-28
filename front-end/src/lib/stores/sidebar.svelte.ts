import { reportStore } from '#lib/stores/report.svelte.ts';

/** The icon rail, always shown. */
export const RAIL_WIDTH = 60;
/** The panel beside the rail on pages that have one. */
export const PANEL_WIDTH = 248;

/** Settings pages other than the index list the settings sections in the panel. */
export function isSettingsPage(pathname: string): boolean {
	return pathname.startsWith('/settings/');
}

let collapsed = $state(false);

/**
 * The sidebar: an icon rail with the app's places, and on a submission or a
 * settings page a panel beside it. `collapsed` hides the panel.
 */
export const sidebar = {
	get collapsed() {
		return collapsed;
	},
	toggle() {
		collapsed = !collapsed;
	},
	/** Whether the page at `pathname` has a panel to show. */
	hasPanel(pathname: string): boolean {
		return reportStore.samplePage !== null || isSettingsPage(pathname);
	},
	/** Whether the panel is showing on the page at `pathname`. */
	panelOpen(pathname: string): boolean {
		return !collapsed && this.hasPanel(pathname);
	},
	/** Width the sidebar takes on the page at `pathname`, in px. */
	width(pathname: string): number {
		return RAIL_WIDTH + (this.panelOpen(pathname) ? PANEL_WIDTH : 0);
	}
};
