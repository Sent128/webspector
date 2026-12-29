import { Graph, layout } from "@dagrejs/dagre";
import type { ArchEdge } from "../types/generated/ArchEdge";
import type { ArchGraph } from "../types/generated/ArchGraph";
import type { ArchNode } from "../types/generated/ArchNode";

export interface Point {
  x: number;
  y: number;
}
export interface PlacedNode {
  node: ArchNode;
  /** Top left corner. */
  x: number;
  y: number;
  width: number;
  height: number;
}
export interface PlacedEdge {
  id: string;
  edge: ArchEdge;
  points: Point[];
  label: Point;
}
export interface GraphLayout {
  nodes: PlacedNode[];
  edges: PlacedEdge[];
  width: number;
  height: number;
}

const NODE_HEIGHT = 56;
const nodeWidth = (label: string) => Math.min(280, Math.max(140, 62 + label.length * 8));

/** Lays the graph out left to right and top to bottom, and keeps whichever stays larger inside `box`. */
export function layoutGraph(graph: ArchGraph, box: { width: number; height: number }): GraphLayout {
  if (graph.nodes.length === 0) return { nodes: [], edges: [], width: 0, height: 0 };
  const scale = (l: GraphLayout) => Math.min(box.width / l.width, box.height / l.height);
  const across = place(graph, "LR");
  const down = place(graph, "TB");
  return scale(down) > scale(across) ? down : across;
}

function place(graph: ArchGraph, rankdir: "LR" | "TB"): GraphLayout {
  const g = new Graph({ multigraph: true });
  g.setGraph({ rankdir, nodesep: 26, ranksep: rankdir === "LR" ? 76 : 52, edgesep: 14, marginx: 12, marginy: 12 });
  g.setDefaultEdgeLabel(() => ({}));

  for (const node of graph.nodes) g.setNode(node.id, { width: nodeWidth(node.label), height: NODE_HEIGHT });
  // An edge whose end is not in the graph has nowhere to point. dagre would invent a node for it.
  const edges = graph.edges
    .filter((e) => g.hasNode(e.from) && g.hasNode(e.to))
    .map((edge, i) => ({ id: `${edge.from}>${edge.to}#${i}`, edge }));
  for (const { id, edge } of edges) {
    g.setEdge(edge.from, edge.to, { width: edge.label ? labelWidth(edge.label) : 0, height: edge.label ? 20 : 0, labelpos: "c" }, id);
  }
  layout(g);

  const size = g.graph() as { width?: number; height?: number };
  return {
    nodes: graph.nodes.map((node) => {
      const p = g.node(node.id) as { x: number; y: number; width: number; height: number };
      return { node, x: p.x - p.width / 2, y: p.y - p.height / 2, width: p.width, height: p.height };
    }),
    edges: edges.map(({ id, edge }) => {
      const p = g.edge(edge.from, edge.to, id) as { points: Point[]; x?: number; y?: number };
      const middle = p.points[Math.floor(p.points.length / 2)] ?? { x: 0, y: 0 };
      return { id, edge, points: p.points, label: { x: p.x ?? middle.x, y: p.y ?? middle.y } };
    }),
    width: size.width ?? 0,
    height: size.height ?? 0,
  };
}

/** Room for an edge label at 12px. */
export const labelWidth = (label: string) => label.length * 6.6 + 10;

const CORNER = 14;

/** An SVG path along the points with short rounded corners, so a label placed on the route stays on the line. */
export function edgePath(points: Point[]): string {
  return points
    .map((p, i) => {
      const before = points[i - 1];
      const after = points[i + 1];
      if (!before) return `M${p.x},${p.y}`;
      if (!after) return `L${p.x},${p.y}`;
      const start = towards(p, before);
      const end = towards(p, after);
      return `L${start.x},${start.y}Q${p.x},${p.y} ${end.x},${end.y}`;
    })
    .join("");
}

function towards(from: Point, to: Point): Point {
  const length = Math.hypot(to.x - from.x, to.y - from.y);
  const t = length === 0 ? 0 : Math.min(CORNER, length / 2) / length;
  return { x: from.x + (to.x - from.x) * t, y: from.y + (to.y - from.y) * t };
}
