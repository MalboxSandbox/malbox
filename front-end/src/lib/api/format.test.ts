import { describe, it, expect } from 'vitest';
import { SIDEBAR_NAME_MAX, truncateMiddle } from './format';

describe('truncateMiddle', () => {
	it('defaults to 24 characters', () => {
		const out = truncateMiddle('chrome_security_patch_installer_x64_build_2026_11_final.exe');
		expect([...out]).toHaveLength(24);
		expect(out).toBe('chrome_security_p…al.exe');
		expect(truncateMiddle('0a2fe00c0b0f62315b35c7e6')).toBe('0a2fe00c0b0f62315b35c7e6');
	});

	it('fits the sidebar as start…last five', () => {
		const sha = 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855';
		expect(truncateMiddle(sha, SIDEBAR_NAME_MAX)).toBe('e3b0c44298fc…2b855');
		expect(truncateMiddle('invoice_2026_05_final.exe', SIDEBAR_NAME_MAX)).toBe(
			'invoice_202…al.exe'
		);
	});

	it('leaves short names alone', () => {
		expect(truncateMiddle('invoice.exe')).toBe('invoice.exe');
		expect(truncateMiddle('a'.repeat(24))).toBe('a'.repeat(24));
	});

	it('keeps the start and the end with the extension', () => {
		const out = truncateMiddle('quarterly_report_final_review_copy_draft_v2.docm', 32);
		expect([...out]).toHaveLength(32);
		expect(out).toBe('quarterly_report_final_r…v2.docm');
		expect(out.endsWith('.docm')).toBe(true);
	});

	it('keeps a long extension whole', () => {
		const out = truncateMiddle('abcdefghijklmnopqrstuvwxyz.longexten', 20);
		expect(out.endsWith('.longexten')).toBe(true);
		expect([...out]).toHaveLength(20);
	});

	it('counts characters, not UTF-16 units', () => {
		const out = truncateMiddle('📄'.repeat(30), 11);
		expect([...out]).toHaveLength(11);
		expect(out).toContain('…');
	});
});
