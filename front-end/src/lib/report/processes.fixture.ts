import type { TreeNode } from '#lib/api/types.ts';

/** The process tree `host-report-demo` reports. */
export const DEMO_TREE: TreeNode[] = [
	{
		label: 'invoice_2026_05.exe (PID 3312) [packed]',
		meta: {
			timestamp: '+0.0s',
			ended: '+3.4s',
			technique: 'T1027.002',
			severity: 'malicious',
			parent: 'explorer.exe (1840)',
			path: 'C:\\Users\\admin\\Desktop\\invoice_2026_05.exe'
		},
		children: [
			{
				label: 'svchost.exe (PID 4120) [dropped]',
				meta: {
					timestamp: '+2.9s',
					ended: 'Still running',
					technique: 'T1003.001',
					severity: 'malicious',
					commandline: '"C:\\Users\\admin\\AppData\\Roaming\\svchost.exe" -k netsvc'
				},
				children: [
					{
						label: 'persistence -> HKCU\\...\\Run\\Updater',
						meta: { technique: 'T1547.001', timestamp: '+3.0s' }
					},
					{
						label: 'credential dump -> lsass.exe (PID 680)',
						meta: { technique: 'T1003.001', timestamp: '+5.8s', output: 'lsass_680.dmp' }
					},
					{
						label: 'explorer.exe (PID 2264) [injected]',
						meta: {
							timestamp: '+6.1s',
							ended: 'Still running',
							technique: 'T1071.001',
							severity: 'suspicious',
							path: 'C:\\Windows\\explorer.exe'
						},
						children: [
							{
								label: 'C2 beacon -> 203.0.113.42:443',
								meta: { technique: 'T1071.001', timestamp: '+64.3s', interval: '60s' }
							}
						]
					},
					{
						label: 'powershell.exe (PID 4388)',
						meta: {
							timestamp: '+8.7s',
							ended: '+9.6s',
							technique: 'T1059.001',
							severity: 'suspicious',
							commandline: 'powershell.exe -nop -w hidden -ep bypass -f "%TEMP%\\update.ps1"'
						},
						children: [
							{
								label: 'download -> http://198.51.100.7/st2.bin',
								meta: { technique: 'T1105', timestamp: '+9.0s' }
							},
							{
								label: 'conhost.exe (PID 4396)',
								meta: {
									timestamp: '+8.7s',
									ended: '+9.6s',
									commandline: '\\??\\C:\\Windows\\system32\\conhost.exe 0xffffffff -ForceV1'
								}
							}
						]
					}
				]
			}
		]
	}
];

/** A sample that starts the same `cmd.exe` (with its `conhost.exe`) `count` times. */
export function repeatedTree(count: number): TreeNode[] {
	return [
		{
			label: 'loader.exe (PID 100) [packed]',
			children: Array.from({ length: count }, (_, i) => ({
				label: `cmd.exe (PID ${200 + i * 2})`,
				meta: { timestamp: `+${i + 1}.0s`, commandline: 'cmd.exe /c exit' },
				children: [
					{ label: `conhost.exe (PID ${201 + i * 2})`, meta: { timestamp: `+${i + 1}.1s` } }
				]
			}))
		}
	];
}
