import { expect, test } from "vitest";
import type { ArchGraph } from "../types/generated/ArchGraph";
import type { ArchNode } from "../types/generated/ArchNode";
import { edgePath, type GraphLayout, layoutGraph } from "./graph";

const BOX = { width: 720, height: 540 };
const node = (id: string): ArchNode => ({ id, label: id, kind: "service", sources: [], replicas: null, details: [] });
const edge = (from: string, to: string): ArchGraph["edges"][number] => ({ from, to, label: null, origin: "config" });
const chain = (ids: string[]): ArchGraph => ({ nodes: ids.map(node), edges: ids.slice(1).map((id, i) => edge(ids[i]!, id)) });

function overlaps({ nodes }: GraphLayout): boolean {
  return nodes.some((a, i) => nodes.slice(i + 1).some((b) => a.x < b.x + b.width && b.x < a.x + a.width && a.y < b.y + b.height && b.y < a.y + a.height));
}

test("an empty graph has no size", () => {
  expect(layoutGraph({ nodes: [], edges: [] }, BOX)).toEqual({ nodes: [], edges: [], width: 0, height: 0 });
});

test("nodes stay inside the drawing and never cover each other, even in a cycle", () => {
  const placed = layoutGraph({ nodes: ["a", "b", "c", "d"].map(node), edges: [edge("a", "b"), edge("b", "c"), edge("c", "a"), edge("a", "d")] }, BOX);
  expect(overlaps(placed)).toBe(false);
  for (const n of placed.nodes) {
    expect(n.x).toBeGreaterThanOrEqual(0);
    expect(n.y).toBeGreaterThanOrEqual(0);
    expect(n.x + n.width).toBeLessThanOrEqual(placed.width);
    expect(n.y + n.height).toBeLessThanOrEqual(placed.height);
  }
});

test("a chain runs along the longer side of the box", () => {
  const graph = chain(["a", "b", "c", "d", "e"]);
  const wide = layoutGraph(graph, { width: 1200, height: 300 });
  const tall = layoutGraph(graph, { width: 300, height: 1200 });
  expect(wide.width).toBeGreaterThan(wide.height);
  expect(tall.height).toBeGreaterThan(tall.width);
});

test("an edge to an unknown component is dropped and invents no node", () => {
  const placed = layoutGraph({ nodes: [node("a"), node("b")], edges: [edge("a", "b"), edge("a", "ghost")] }, BOX);
  expect(placed.nodes.map((n) => n.node.id)).toEqual(["a", "b"]);
  expect(placed.edges.map((e) => e.edge.to)).toEqual(["b"]);
});

test("two edges between the same pair are both drawn", () => {
  const graph: ArchGraph = { nodes: [node("a"), node("b")], edges: [edge("a", "b"), { ...edge("a", "b"), origin: "trace" }] };
  const placed = layoutGraph(graph, BOX);
  expect(new Set(placed.edges.map((e) => e.id)).size).toBe(2);
  expect(placed.edges.map((e) => e.edge.origin)).toEqual(["config", "trace"]);
});

test("a path starts and ends exactly on the route's ends", () => {
  const path = edgePath([
    { x: 0, y: 0 },
    { x: 100, y: 0 },
    { x: 100, y: 80 },
  ]);
  expect(path.startsWith("M0,0")).toBe(true);
  expect(path.endsWith("L100,80")).toBe(true);
  expect(edgePath([])).toBe("");
});
