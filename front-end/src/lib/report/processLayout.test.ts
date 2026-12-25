import { describe, expect, it } from 'vitest';
import { buildProcessGraph } from './processes.ts';
import {
	disclose,
	graphLayout,
	graphLine,
	listLayout,
	relate,
	reveal,
	treeLayout,
	type Disclosure
} from './processLayout.ts';
import { DEMO_TREE, repeatedTree } from './processes.fixture.ts';

const NONE: Disclosure = { more: {}, unstacked: {} };
const demo = relate(buildProcessGraph(DEMO_TREE, { sampleName: 'invoice_2026_05.exe' }));

/** A loader that starts `count` different quiet programs. */
const spread = (count: number) =>
	relate(
		buildProcessGraph([
			{
				label: 'loader.exe (PID 1) [packed]',
				children: Array.from({ length: count }, (_, i) => ({ label: `p${i}.exe (PID ${10 + i})` }))
			}
		])
	);

describe('disclose', () => {
	it('stacks identical flows and stands for all of them', () => {
		const rel = relate(buildProcessGraph(repeatedTree(10)));
		const shown = disclose(rel, NONE, null);
		expect([...shown.visible]).toEqual(['100', '200', '201']);
		expect(shown.peers.get('200')).toHaveLength(10);
		expect(shown.peers.get('201')).toHaveLength(10);
		expect(shown.more.size).toBe(0);
	});

	it('opens a stack a few at a time', () => {
		const rel = relate(buildProcessGraph(repeatedTree(10)));
		const shown = disclose(rel, { more: {}, unstacked: { '200': true } }, null);
		expect(shown.children.get('100')).toHaveLength(4);
		expect(shown.more.get('100')).toBe(6);
		expect(shown.peers.get('200')).toEqual(['200']);
	});

	it('caps quiet processes but never those with findings', () => {
		const rel = spread(11);
		expect(disclose(rel, NONE, null).more.get('1')).toBe(7);
		expect(disclose(rel, { more: { '1': 4 }, unstacked: {} }, null).more.get('1')).toBe(3);
		expect(disclose(demo, NONE, null).visible.size).toBe(8);
	});

	it('brings up what a search finds', () => {
		const rel = spread(11);
		const shown = disclose(rel, NONE, (id) => rel.byId.get(id)!.name === 'p9.exe');
		expect(shown.visible.has('19')).toBe(true);
	});

	it('reveals a hidden process', () => {
		const rel = spread(11);
		expect(disclose(rel, reveal(rel, NONE, '20'), null).visible.has('20')).toBe(true);
		const stacked = relate(buildProcessGraph(repeatedTree(10)));
		expect(disclose(stacked, reveal(stacked, NONE, '219'), null).visible.has('219')).toBe(true);
	});
});

describe('layouts', () => {
	it('puts a generation in a column and gives every node its own place', () => {
		const shown = disclose(demo, NONE, null);
		const g = graphLayout(demo, shown);
		expect(['3312', '4120', '680', '203.0.113.42:443'].map((id) => g.at.get(id)!.x)).toEqual([
			92, 272, 452, 632
		]);
		expect(g.width).toBe(792);
		const spots = [...shown.visible].map((id) => `${g.at.get(id)!.x}:${g.at.get(id)!.y}`);
		expect(new Set(spots).size).toBe(spots.length);
		for (const id of demo.byId.keys()) {
			expect(g.at.get(id)!.y).toBeGreaterThan(0);
			expect(g.at.get(id)!.y).toBeLessThan(g.height);
		}
	});

	it('places every node in every view, hidden ones behind something', () => {
		for (const rel of [spread(30), relate(buildProcessGraph(repeatedTree(10)))]) {
			const shown = disclose(rel, NONE, null);
			for (const l of [
				graphLayout(rel, shown),
				treeLayout(rel, shown, {}, 792, 200),
				listLayout(rel, shown, 'severity', false, 792)
			]) {
				expect(l.at.size).toBe(rel.byId.size);
				expect(l.order).toHaveLength(shown.visible.size);
			}
		}
	});

	it('collapses a branch of the tree', () => {
		const shown = disclose(demo, NONE, null);
		const t = treeLayout(demo, shown, { '4120': true }, 792, 200);
		expect(t.order).toEqual(['3312', '4120']);
		expect(t.at.get('680')).toEqual({ ...t.at.get('4120'), visible: false });
	});

	it('ranks the list worst first', () => {
		const l = listLayout(demo, disclose(demo, NONE, null), 'severity', false, 792);
		expect(l.order[0]).toBe('4120');
		expect(l.order.at(-1)).toBe('4396');
	});

	it('survives processes that acted on each other and a deep chain', () => {
		const both = relate({
			nodes: buildProcessGraph([{ label: 'a.exe (PID 1)' }, { label: 'b.exe (PID 2)' }]).nodes,
			edges: [
				{ from: '1', to: '2', action: 'inject', verb: '', severity: null, time: null },
				{ from: '2', to: '1', action: 'inject', verb: '', severity: null, time: null }
			],
			events: [],
			end: 0
		});
		expect(both.roots).toHaveLength(1);
		expect(disclose(both, NONE, null).visible.size).toBe(2);

		let chain = { label: 'p0.exe (PID 1)', children: [] as object[] };
		for (let i = 1; i < 24; i++) {
			chain = { label: `p${i}.exe (PID ${i + 1})`, children: [chain] };
		}
		const deep = relate(buildProcessGraph([chain as never]));
		const t = treeLayout(deep, disclose(deep, NONE, null), {}, 792, 240);
		expect(Math.max(...[...t.at.values()].map((p) => p.x))).toBeLessThan(400);
	});
});

describe('graphLine', () => {
	it('leaves a nearly level action from the side, a distant one from the top', () => {
		expect(graphLine({ x: 92, y: 100 }, { x: 272, y: 88 }, 'action', false).d).toBe('M115 88H242');
		expect(graphLine({ x: 92, y: 100 }, { x: 272, y: 20 }, 'action', false).d).toBe(
			'M92 74V28L100 20H242'
		);
	});

	it('takes an action that goes down past the name, between the columns', () => {
		const down = graphLine({ x: 92, y: 100 }, { x: 272, y: 140 }, 'action', false);
		expect(down.d).toBe('M115 100H174L182 108V132L190 140H242');
		// A name reaches at most 88 to the right; the icon is 20 wide.
		expect(down.icon!.x - 10).toBeGreaterThan(92 + 88);
		expect(graphLine({ x: 92, y: 100 }, { x: 272, y: 108 }, 'action', false).d).toBe(
			'M115 108H242'
		);
	});

	it('draws ordinary contact as an arrow without an icon, up and down alike', () => {
		const [up, down] = [60, 140].map((y) =>
			graphLine({ x: 92, y: 100 }, { x: 272, y }, 'contact', false)
		);
		expect(up.d).toBe('M115 100H174L182 92V68L190 60H242');
		expect(down.d).toBe('M115 100H174L182 108V132L190 140H242');
		expect([up.icon, down.icon]).toEqual([null, null]);
		expect(up.head).not.toBe('');
	});

	it('goes around the shapes to reach an earlier or the same column', () => {
		const down = graphLine({ x: 272, y: 50 }, { x: 272, y: 200 }, 'action', false);
		expect(down.d).toBe('M249 50H218L210 58V192L218 200H242');
		const back = graphLine({ x: 272, y: 50 }, { x: 92, y: 200 }, 'action', false);
		expect(back.d.endsWith('H122')).toBe(true);
		expect(back.head).toBe('M115.5 200l7 -4v8z');
	});
});
