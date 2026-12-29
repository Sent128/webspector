import { BaseEdge, Controls, type Edge, type EdgeProps, EdgeLabelRenderer, Handle, MarkerType, type Node, type NodeProps, type OnNodesChange, Position, ReactFlow, useReactFlow, useViewportStore } from "@xyflow/react";
import { type ReactNode, useEffect, useMemo, useState } from "react";
import { edgePath, labelWidth, layoutGraph, type PlacedEdge, type PlacedNode } from "../lib/graph";
import { t } from "../lib/i18n";
import { EDGE_ORIGINS, edgeOriginLabel, nodeKindLabel } from "../lib/labels";
import type { ArchGraph } from "../types/generated/ArchGraph";
import type { EdgeOrigin } from "../types/generated/EdgeOrigin";
import type { NodeKind } from "../types/generated/NodeKind";
import { Button, Empty } from "./ui";

const LINE: Record<EdgeOrigin, { stroke: string; dash?: string; width: number }> = {
  config: { stroke: "var(--edge-config)", width: 1.5 },
  trace: { stroke: "var(--edge-trace)", dash: "9 5", width: 2 },
  ai: { stroke: "var(--edge-ai)", dash: "2 4", width: 2 },
};

/** One outline per kind, drawn on a 20 by 20 grid. */
const GLYPH: Record<NodeKind, ReactNode> = {
  service: <path d="M3 5h14v10H3zM3 8.5h14" />,
  database: <path d="M4 5.5c0-3 12-3 12 0v9c0 3-12 3-12 0zM4 5.5c0 3 12 3 12 0M4 10c0 3 12 3 12 0" />,
  cache: <path d="M11.5 2.5 5 11h4.5l-1 6.5L15 9h-4.5z" />,
  queue: <path d="M2.5 6h4v8h-4zM8 6h4v8H8zM13.5 6h4v8h-4z" />,
  proxy: <path d="M10 2.5 17.5 10 10 17.5 2.5 10zM7 10h6m-2.2-2.2L13 10l-2.2 2.2" />,
  storage: <path d="M3 5.5h14L15 16H5zM3 5.5 5 3h10l2 2.5" />,
  external: <path d="M8 4H4v12h12v-4M11 3.5h5.5V9M16.5 3.5 9.5 10.5" />,
};

function Glyph({ kind, className }: { kind: NodeKind; className?: string }) {
  return (
    <svg width="20" height="20" viewBox="0 0 20 20" fill="none" stroke="currentColor" strokeWidth="1.4" strokeLinejoin="round" strokeLinecap="round" aria-hidden="true" className={className}>
      {GLYPH[kind]}
    </svg>
  );
}

type FlowNode = Node<{ placed: PlacedNode }, "arch">;
type FlowEdge = Edge<{ placed: PlacedEdge }, "arch">;

function ArchNodeBox({ data, selected }: NodeProps<FlowNode>) {
  const { node, width, height } = data.placed;
  return (
    <div
      style={{ width, height }}
      className={`flex items-center gap-2.5 rounded-[3px] border bg-panel px-3 ${node.kind === "external" ? "border-dashed" : ""} ${
        selected ? "border-accent ring-2 ring-accent" : "border-line-strong"
      }`}
    >
      <Handle type="target" position={Position.Left} isConnectable={false} className="opacity-0" />
      <Glyph kind={node.kind} className="shrink-0 text-ink-2" />
      <div className="min-w-0 text-left">
        <p className="truncate text-sm font-semibold">{node.label}</p>
        <p className="truncate text-xs text-ink-3 tabular-nums">
          {nodeKindLabel[node.kind]}
          {node.replicas !== null && ` ×${node.replicas}`}
        </p>
      </div>
      <Handle type="source" position={Position.Right} isConnectable={false} className="opacity-0" />
    </div>
  );
}

function ArchEdgeLine({ data, markerEnd }: EdgeProps<FlowEdge>) {
  if (!data) return null;
  const { edge, points, label } = data.placed;
  const line = LINE[edge.origin];
  return (
    <>
      <BaseEdge path={edgePath(points)} markerEnd={markerEnd} style={{ stroke: line.stroke, strokeWidth: line.width, strokeDasharray: line.dash }} />
      {edge.label && (
        <EdgeLabelRenderer>
          <span className="absolute bg-panel px-1 text-xs text-ink-2" style={{ transform: `translate(-50%, -50%) translate(${label.x}px, ${label.y}px)` }}>
            {edge.label}
          </span>
        </EdgeLabelRenderer>
      )}
    </>
  );
}

const CANVAS = { width: 720, height: 540 };
const PAGE = { width: 680, height: 760 };
/** The left side leaves room for the zoom buttons. */
const FIT = { padding: { top: "4%", right: "4%", bottom: "4%", left: "56px" }, maxZoom: 1 } as const;

/** React Flow fits the graph once. This fits it again when the canvas changes width, as on a window resize. */
function FitToWidth() {
  const width = useViewportStore((s) => s.width);
  const { fitView } = useReactFlow();
  useEffect(() => {
    if (width > 0) fitView(FIT);
  }, [width, fitView]);
  return null;
}

const nodeTypes = { arch: ArchNodeBox };
const edgeTypes = { arch: ArchEdgeLine };

export function ArchGraphView({ graph }: { graph: ArchGraph }) {
  const placed = useMemo(() => layoutGraph(graph, CANVAS), [graph]);
  const [selectedId, setSelectedId] = useState<string | null>(null);

  const nodes = useMemo<FlowNode[]>(
    () =>
      placed.nodes.map((p) => ({
        id: p.node.id,
        type: "arch",
        position: { x: p.x, y: p.y },
        width: p.width,
        height: p.height,
        data: { placed: p },
        selected: p.node.id === selectedId,
        ariaLabel: `${nodeKindLabel[p.node.kind]} ${p.node.label}`,
      })),
    [placed, selectedId],
  );
  const edges = useMemo<FlowEdge[]>(
    () =>
      placed.edges.map((p) => ({
        id: p.id,
        type: "arch",
        source: p.edge.from,
        target: p.edge.to,
        focusable: false,
        data: { placed: p },
        markerEnd: { type: MarkerType.ArrowClosed, color: LINE[p.edge.origin].stroke, width: 16, height: 16, markerUnits: "userSpaceOnUse" },
      })),
    [placed],
  );

  if (graph.nodes.length === 0) {
    return <Empty title={t("No diagram yet")}>{t("No services were found in this workspace's Dockerfile, docker-compose, Kubernetes, Terraform or nginx.conf files")}</Empty>;
  }

  const onNodesChange: OnNodesChange<FlowNode> = (changes) => {
    const selections = changes.getByType("select");
    if (selections.length > 0) setSelectedId(selections.find((c) => c.selected)?.id ?? null);
  };

  return (
    <>
      <div className="no-print">
        <Legend origins={EDGE_ORIGINS.filter((o) => graph.edges.some((e) => e.origin === o))} />
        <div className="grid border border-line bg-panel min-[1160px]:grid-cols-[minmax(0,1fr)_280px]">
          <div className="h-[540px] min-w-0">
            <ReactFlow
              nodes={nodes}
              edges={edges}
              nodeTypes={nodeTypes}
              edgeTypes={edgeTypes}
              onNodesChange={onNodesChange}
              nodesDraggable={false}
              nodesConnectable={false}
              elevateNodesOnSelect={false}
              deleteKeyCode={null}
              multiSelectionKeyCode={null}
              fitView
              fitViewOptions={FIT}
              minZoom={0.2}
              maxZoom={2}
              ariaLabelConfig={{
                "controls.ariaLabel": t("Diagram controls"),
                "controls.zoomIn.ariaLabel": t("Zoom in"),
                "controls.zoomOut.ariaLabel": t("Zoom out"),
                "controls.fitView.ariaLabel": t("Fit diagram"),
                "node.a11yDescription.default": t("Press Enter for details"),
              }}
            >
              <Controls showInteractive={false} fitViewOptions={FIT} />
              <FitToWidth />
            </ReactFlow>
          </div>
          <aside aria-label={t("Component details")} className="max-h-[540px] overflow-y-auto border-line p-4 max-[1159px]:border-t min-[1160px]:border-l">
            <NodeAside graph={graph} selectedId={selectedId} onSelect={setSelectedId} />
          </aside>
        </div>
      </div>
      <PrintedGraph graph={graph} />
    </>
  );
}

function Legend({ origins }: { origins: EdgeOrigin[] }) {
  return (
    <ul aria-label={t("Line styles")} className="flex flex-wrap gap-x-6 gap-y-1 pb-2 text-xs text-ink-2">
      {origins.map((o) => (
        <li key={o} className="flex items-center gap-2">
          <svg width="34" height="6" aria-hidden="true">
            <line x1="0" y1="3" x2="34" y2="3" style={{ stroke: LINE[o].stroke, strokeWidth: LINE[o].width, strokeDasharray: LINE[o].dash }} />
          </svg>
          {t(edgeOriginLabel[o])}
        </li>
      ))}
    </ul>
  );
}

function NodeAside({ graph, selectedId, onSelect }: { graph: ArchGraph; selectedId: string | null; onSelect: (id: string | null) => void }) {
  const node = graph.nodes.find((n) => n.id === selectedId);
  if (!node) {
    return (
      <>
        <h3 className="text-sm">{t("All components ({count})", { count: graph.nodes.length })}</h3>
        <p className="pb-2 text-xs text-ink-3">{t("Select one here or in the diagram to see where it comes from")}</p>
        <ul>
          {graph.nodes.map((n) => (
            <li key={n.id}>
              <button type="button" onClick={() => onSelect(n.id)} className="flex w-full items-center gap-2 py-1 text-left text-sm hover:bg-accent-soft">
                <Glyph kind={n.kind} className="scale-80 text-ink-3" />
                <span className="min-w-0 flex-1 truncate">{n.label}</span>
                <span className="text-xs text-ink-3">{nodeKindLabel[n.kind]}</span>
              </button>
            </li>
          ))}
        </ul>
      </>
    );
  }
  const label = (id: string) => graph.nodes.find((n) => n.id === id)?.label ?? id;
  const links = [
    ...graph.edges.filter((e) => e.from === node.id).map((e) => ({ edge: e, text: t("To {label}", { label: label(e.to) }) })),
    ...graph.edges.filter((e) => e.to === node.id).map((e) => ({ edge: e, text: t("From {label}", { label: label(e.from) }) })),
  ];
  return (
    <div className="space-y-4">
      <div className="flex items-start justify-between gap-2">
        <div className="min-w-0">
          <h3 className="wrap-anywhere">{node.label}</h3>
          <p className="text-xs text-ink-3 tabular-nums">
            {nodeKindLabel[node.kind]}
            {node.replicas !== null && ` · ${node.replicas} replica`}
          </p>
        </div>
        <Button variant="quiet" small onClick={() => onSelect(null)}>
          {t("Show all")}
        </Button>
      </div>
      <Lines title={t("Found in files")} lines={node.sources} none={t("No file mentions it. It is known only from traces or AI")} />
      {node.details.length > 0 && <Lines title={t("Details")} lines={node.details} />}
      <div>
        <h4 className="pb-1 text-xs text-ink-3">{t("Connections")}</h4>
        {links.length === 0 && <p className="text-sm text-ink-2">{t("None")}</p>}
        <ul className="space-y-1.5 text-sm">
          {links.map(({ edge, text }, i) => (
            <li key={i}>
              {text}
              <span className="block text-xs text-ink-3">
                {edge.label && `${edge.label} · `}
                {t(edgeOriginLabel[edge.origin])}
              </span>
            </li>
          ))}
        </ul>
      </div>
    </div>
  );
}

function Lines({ title, lines, none }: { title: string; lines: string[]; none?: string }) {
  return (
    <div>
      <h4 className="pb-1 text-xs text-ink-3">{title}</h4>
      {lines.length === 0 && <p className="text-sm text-ink-2">{none}</p>}
      <ul className="mono space-y-0.5">
        {lines.map((line) => (
          <li key={line} className="wrap-anywhere">
            {line}
          </li>
        ))}
      </ul>
    </div>
  );
}

/** The canvas prints at whatever zoom it was left at, so paper gets its own drawing that scales to the page. */
function PrintedGraph({ graph }: { graph: ArchGraph }) {
  const { nodes, edges, width, height } = useMemo(() => layoutGraph(graph, PAGE), [graph]);
  return (
    <div className="print-only keep">
      <Legend origins={EDGE_ORIGINS.filter((o) => graph.edges.some((e) => e.origin === o))} />
      <svg viewBox={`0 0 ${width} ${height}`} width="100%" role="img" aria-label={t("System diagram")} style={{ maxWidth: width, maxHeight: "200mm" }}>
        {edges.map(({ id, edge, points, label }) => {
          const line = LINE[edge.origin];
          return (
            <g key={id}>
              <path d={edgePath(points)} fill="none" style={{ stroke: line.stroke, strokeWidth: line.width, strokeDasharray: line.dash }} />
              <ArrowHead points={points} color={line.stroke} />
              {edge.label && (
                <>
                  <rect x={label.x - labelWidth(edge.label) / 2} y={label.y - 9} width={labelWidth(edge.label)} height="18" fill="var(--panel)" />
                  <text x={label.x} y={label.y + 4} textAnchor="middle" fontSize="12" fill="var(--ink-2)">
                    {edge.label}
                  </text>
                </>
              )}
            </g>
          );
        })}
        {nodes.map(({ node, x, y, width: w, height: h }) => (
          <g key={node.id} transform={`translate(${x},${y})`}>
            <rect width={w} height={h} rx="3" fill="var(--panel)" stroke="var(--line-strong)" strokeDasharray={node.kind === "external" ? "4 3" : undefined} />
            <g transform="translate(12,18)" fill="none" stroke="var(--ink-2)" strokeWidth="1.4">
              {GLYPH[node.kind]}
            </g>
            <text x="42" y="25" fontSize="13" fontWeight="600" fill="var(--ink)">
              {node.label}
            </text>
            <text x="42" y="42" fontSize="12" fill="var(--ink-3)">
              {nodeKindLabel[node.kind]}
              {node.replicas !== null && ` ×${node.replicas}`}
            </text>
          </g>
        ))}
      </svg>
    </div>
  );
}

function ArrowHead({ points, color }: { points: { x: number; y: number }[]; color: string }) {
  const end = points.at(-1);
  const before = points.at(-2);
  if (!end || !before) return null;
  const angle = (Math.atan2(end.y - before.y, end.x - before.x) * 180) / Math.PI;
  return <path d="M0,0 L-9,-4.5 L-9,4.5 Z" fill={color} transform={`translate(${end.x},${end.y}) rotate(${angle})`} />;
}
