import type { Ttp } from '#lib/api/types.ts';

/** ATT&CK tactics in kill-chain order, the order the report shows them in. */
export const TACTIC_ORDER = [
	'Reconnaissance',
	'Resource Development',
	'Initial Access',
	'Execution',
	'Persistence',
	'Privilege Escalation',
	'Defense Evasion',
	'Credential Access',
	'Discovery',
	'Lateral Movement',
	'Collection',
	'Command and Control',
	'Exfiltration',
	'Impact',
	'Other'
] as const;

export type Tactic = (typeof TACTIC_ORDER)[number];

// Technique id prefixes of each tactic. A technique that belongs to several
// tactics is listed under the first one that matches.
const TACTIC_PATTERNS: [RegExp, Tactic][] = [
	[/^T1595|^T1592|^T1589|^T1590|^T1591|^T1598|^T1597|^T1596/, 'Reconnaissance'],
	[/^T1583|^T1586|^T1584|^T1587|^T1585|^T1588|^T1608/, 'Resource Development'],
	[/^T1189|^T1190|^T1133|^T1200|^T1566|^T1091|^T1195|^T1199|^T1078/, 'Initial Access'],
	[/^T1059|^T1203|^T1559|^T1106|^T1053|^T1129|^T1072|^T1569|^T1204|^T1047/, 'Execution'],
	[/^T1098|^T1197|^T1547|^T1037|^T1136|^T1543|^T1546|^T1574/, 'Persistence'],
	[/^T1548|^T1134|^T1484|^T1611/, 'Privilege Escalation'],
	[
		/^T1140|^T1006|^T1480|^T1211|^T1222|^T1564|^T1070|^T1202|^T1036|^T1556|^T1578|^T1562|^T1027|^T1542|^T1055|^T1207|^T1014|^T1218|^T1216|^T1221|^T1205|^T1127|^T1535|^T1550|^T1497/,
		'Defense Evasion'
	],
	[
		/^T1557|^T1110|^T1555|^T1212|^T1187|^T1606|^T1056|^T1111|^T1621|^T1040|^T1003|^T1528|^T1558|^T1539|^T1552/,
		'Credential Access'
	],
	[
		/^T1087|^T1010|^T1217|^T1580|^T1538|^T1526|^T1619|^T1613|^T1622|^T1482|^T1083|^T1046|^T1135|^T1120|^T1069|^T1057|^T1012|^T1018|^T1518|^T1082|^T1016|^T1049|^T1033|^T1007/,
		'Discovery'
	],
	[/^T1210|^T1534|^T1570|^T1563|^T1021|^T1080/, 'Lateral Movement'],
	[
		/^T1560|^T1123|^T1119|^T1185|^T1115|^T1530|^T1602|^T1213|^T1005|^T1039|^T1025|^T1074|^T1113|^T1125/,
		'Collection'
	],
	[
		/^T1071|^T1132|^T1001|^T1568|^T1573|^T1008|^T1104|^T1095|^T1571|^T1572|^T1090|^T1219|^T1102|^T1105/,
		'Command and Control'
	],
	[/^T1020|^T1030|^T1048|^T1041|^T1011|^T1052|^T1567|^T1029|^T1537/, 'Exfiltration'],
	[
		/^T1531|^T1485|^T1486|^T1565|^T1491|^T1561|^T1499|^T1495|^T1490|^T1498|^T1496|^T1489|^T1529/,
		'Impact'
	]
];

/** The tactic a technique id belongs to, or `Other` when it isn't known. */
export function tacticOf(id: string): Tactic {
	for (const [pattern, tactic] of TACTIC_PATTERNS) {
		if (pattern.test(id)) return tactic;
	}
	return 'Other';
}

export interface TacticGroup {
	tactic: Tactic;
	ttps: Ttp[];
}

/** Techniques grouped by tactic, in kill-chain order; tactics with none are left out. */
export function groupByTactic(ttps: Ttp[]): TacticGroup[] {
	const groups = new Map<Tactic, Ttp[]>();
	for (const t of ttps) {
		const tactic = tacticOf(t.id);
		const list = groups.get(tactic);
		if (list) list.push(t);
		else groups.set(tactic, [t]);
	}
	return TACTIC_ORDER.filter((t) => groups.has(t)).map((tactic) => ({
		tactic,
		ttps: groups.get(tactic)!
	}));
}
