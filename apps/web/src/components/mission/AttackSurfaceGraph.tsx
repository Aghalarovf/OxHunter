"use client";

import React, { useMemo, useState } from "react";
import {
  Background,
  Controls,
  Handle,
  MarkerType,
  MiniMap,
  Position,
  ReactFlow,
  type Edge,
  type Node,
  type NodeProps,
} from "@xyflow/react";
import "@xyflow/react/dist/style.css";
import { Crosshair, FileJson2, Globe, RefreshCw, Route, ShieldAlert, Zap } from "lucide-react";
import { useI18n } from "@/lib/i18n";
import type { SurfaceGraphData, SurfaceGraphNode } from "@/lib/types";

interface TacticalNodeData extends Record<string, unknown> {
  raw: SurfaceGraphNode;
}

const NODE_STYLE_MAP: Record<
  SurfaceGraphNode["type"],
  { border: string; accent: string; bg: string }
> = {
  target: { border: "#06B6D4", accent: "#06B6D4", bg: "#0D111A" },
  subdomain: { border: "#6366F1", accent: "#818CF8", bg: "#0D111A" },
  route: { border: "#334155", accent: "#38BDF8", bg: "#0D111A" },
  joint: { border: "#F59E0B", accent: "#F59E0B", bg: "#141B29" },
  finding: { border: "#F43F5E", accent: "#F43F5E", bg: "#1A0D14" },
};

function TacticalNode({ data, selected }: NodeProps<Node<TacticalNodeData>>) {
  const node = data.raw;
  const palette = NODE_STYLE_MAP[node.type];
  const Icon =
    node.type === "target"
      ? Crosshair
      : node.type === "subdomain"
      ? Globe
      : node.type === "route"
      ? Route
      : node.type === "joint"
      ? Zap
      : ShieldAlert;

  return (
    <div
      className="px-3.5 py-2.5 rounded-lg min-w-[205px] max-w-[240px] transition-shadow"
      style={{
        backgroundColor: palette.bg,
        border: `1.5px solid ${selected ? "#06B6D4" : palette.border}`,
        boxShadow: selected
          ? "0 0 0 2px rgba(6,182,212,0.35), 0 12px 24px -10px rgba(0,0,0,0.85)"
          : "0 8px 20px -10px rgba(0,0,0,0.85)",
      }}
    >
      <Handle type="target" position={Position.Left} style={{ background: palette.accent }} />
      <div className="flex items-start gap-2.5">
        <Icon className="h-4 w-4 shrink-0 mt-0.5" style={{ color: palette.accent }} />
        <div className="min-w-0">
          <div className="font-mono text-xs font-semibold text-white truncate">{node.label}</div>
          <div className="text-[10px] font-mono text-slate-400 truncate mt-0.5">
            {node.subtitle}
          </div>
        </div>
      </div>
      <Handle type="source" position={Position.Right} style={{ background: palette.accent }} />
    </div>
  );
}

const nodeTypes = { tactical: TacticalNode };

export function AttackSurfaceGraph({
  graph,
  onRefresh,
}: {
  graph: SurfaceGraphData;
  onRefresh?: () => void;
}) {
  const { t } = useI18n();
  const [selectedNode, setSelectedNode] = useState<SurfaceGraphNode | null>(
    graph.nodes[graph.nodes.length - 1] ?? null
  );

  const flowNodes = useMemo<Node<TacticalNodeData>[]>(
    () =>
      graph.nodes.map((n) => ({
        id: n.id,
        type: "tactical",
        position: n.position,
        data: { raw: n },
      })),
    [graph.nodes]
  );

  const flowEdges = useMemo<Edge[]>(
    () =>
      graph.edges.map((e) => ({
        id: e.id,
        source: e.source,
        target: e.target,
        label: e.label,
        animated: e.animated,
        markerEnd: { type: MarkerType.ArrowClosed, color: "#06B6D4" },
        style: { stroke: e.animated ? "#06B6D4" : "#334155", strokeWidth: 1.6 },
        labelStyle: { fill: "#CBD5E1", fontSize: 10, fontFamily: "var(--font-mono)" },
        labelBgStyle: { fill: "#0D111A", stroke: "#1C2536" },
      })),
    [graph.edges]
  );

  if (graph.nodes.length === 0) {
    return (
      <div className="p-12 rounded-xl tactical-card text-center space-y-2">
        <div className="font-display text-base font-semibold text-white">
          {t("mission.graphEmptyTitle")}
        </div>
        <p className="text-xs text-slate-400 max-w-md mx-auto">
          {t("mission.graphEmptyDesc")}
        </p>
      </div>
    );
  }

  return (
    <div className="grid xl:grid-cols-12 gap-4">
      <div className="xl:col-span-9 rounded-xl tactical-card overflow-hidden">
        <div className="px-4 py-2.5 border-b border-obsidian-border flex flex-wrap items-center justify-between gap-3 text-[11px] font-mono">
          <div className="flex flex-wrap items-center gap-4">
            <span className="flex items-center gap-1.5 text-tactical-cyan">
              <span className="h-2 w-2 rounded-full bg-tactical-cyan" />
              {t("mission.graphLegendTarget")}
            </span>
            <span className="flex items-center gap-1.5 text-indigo-300">
              <span className="h-2 w-2 rounded-full bg-tactical-indigo" />
              {t("mission.graphLegendSubdomain")}
            </span>
            <span className="flex items-center gap-1.5 text-sky-300">
              <span className="h-2 w-2 rounded-full bg-sky-400" />
              {t("mission.graphLegendRoute")}
            </span>
            <span className="flex items-center gap-1.5 text-tactical-amber">
              <span className="h-2 w-2 rounded-full bg-tactical-amber" />
              {t("mission.graphLegendJoint")}
            </span>
            <span className="flex items-center gap-1.5 text-tactical-crimson">
              <span className="h-2 w-2 rounded-full bg-tactical-crimson" />
              {t("mission.graphLegendFinding")}
            </span>
          </div>

          <div className="flex items-center gap-2">
            <span className="inline-flex items-center gap-1.5 px-2 py-0.5 rounded bg-obsidian-root border border-obsidian-border text-[10px] text-tactical-cyan">
              <FileJson2 className="h-3 w-3" />
              <span>
                {t("mission.graphJsonBadge", {
                  file: graph.source_file || "attack_surface_graph.json",
                })}
              </span>
            </span>
            {onRefresh && (
              <button
                type="button"
                onClick={onRefresh}
                className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-obsidian-elevated hover:bg-obsidian-border border border-obsidian-border text-[10px] text-slate-200 transition-colors"
              >
                <RefreshCw className="h-3 w-3 text-tactical-cyan" />
                <span>{t("mission.graphRefreshButton")}</span>
              </button>
            )}
          </div>
        </div>

        <div className="h-[440px] w-full bg-obsidian-root">
          <ReactFlow
            nodes={flowNodes}
            edges={flowEdges}
            nodeTypes={nodeTypes}
            fitView
            onNodeClick={(_, node) => setSelectedNode((node.data as TacticalNodeData).raw)}
          >
            <Background color="#1C2536" gap={24} size={1} />
            <Controls />
            <MiniMap
              nodeColor={(n) => {
                const raw = (n.data as TacticalNodeData)?.raw;
                return raw ? NODE_STYLE_MAP[raw.type].accent : "#06B6D4";
              }}
              maskColor="rgba(6, 8, 13, 0.72)"
            />
          </ReactFlow>
        </div>
      </div>

      {/* Inspector */}
      <div className="xl:col-span-3 p-4 rounded-xl tactical-card space-y-4">
        <div className="border-b border-obsidian-border pb-3">
          <h3 className="font-display text-sm font-semibold text-white">
            {t("mission.graphInspectorTitle")}
          </h3>
          <p className="mt-1 text-xs text-slate-400">{t("mission.graphInspectorHint")}</p>
        </div>

        {selectedNode ? (
          <div className="space-y-3">
            <div>
              <div className="text-xs font-mono uppercase text-tactical-cyan">
                {selectedNode.type}
              </div>
              <div className="mt-1 font-mono text-sm font-semibold text-white break-all">
                {selectedNode.label}
              </div>
              <div className="text-xs text-slate-400 mt-0.5">{selectedNode.subtitle}</div>
            </div>

            <div className="space-y-2 pt-2 border-t border-obsidian-border">
              {Object.entries(selectedNode.metadata).map(([k, v]) => (
                <div
                  key={k}
                  className="flex items-center justify-between gap-2 px-2.5 py-1.5 rounded bg-obsidian-root border border-obsidian-border text-xs font-mono"
                >
                  <span className="text-slate-500">{k}</span>
                  <span className="text-slate-200">{String(v)}</span>
                </div>
              ))}
            </div>
          </div>
        ) : (
          <div className="text-xs text-slate-500">{t("common.noData")}</div>
        )}
      </div>
    </div>
  );
}
