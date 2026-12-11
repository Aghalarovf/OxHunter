"use client";

import React, { useMemo, useState } from "react";
import { Check, Code2, Copy, GitBranch } from "lucide-react";
import { useI18n } from "@/lib/i18n";
import { cn } from "@/lib/utils";

type Block =
  | { type: "heading"; level: number; text: string }
  | { type: "paragraph"; text: string }
  | { type: "code"; lang: string; content: string }
  | { type: "table"; headers: string[]; alignments: Array<"left" | "center" | "right">; rows: string[][] }
  | { type: "ul"; items: string[] }
  | { type: "ol"; items: string[] }
  | { type: "blockquote"; lines: string[] }
  | { type: "hr" };

function isTableSeparator(line: string): boolean {
  const trimmed = line.trim();
  if (!trimmed.includes("|") || !trimmed.includes("-")) return false;
  const cells = splitTableRow(trimmed);
  return cells.length > 0 && cells.every((c) => /^:?-{2,}:?$/.test(c.trim()));
}

function splitTableRow(line: string): string[] {
  let raw = line.trim();
  if (raw.startsWith("|")) raw = raw.slice(1);
  if (raw.endsWith("|")) raw = raw.slice(0, -1);
  return raw.split("|").map((c) => c.trim());
}

function parseAlignments(line: string): Array<"left" | "center" | "right"> {
  return splitTableRow(line).map((cell) => {
    const c = cell.trim();
    if (c.startsWith(":") && c.endsWith(":")) return "center";
    if (c.endsWith(":")) return "right";
    return "left";
  });
}

function parseMarkdownBlocks(input: string): Block[] {
  const lines = (input || "").replace(/\r\n/g, "\n").split("\n");
  const blocks: Block[] = [];
  let i = 0;

  while (i < lines.length) {
    const line = lines[i];
    const trimmed = line.trim();

    if (!trimmed) {
      i += 1;
      continue;
    }

    // Fenced code block (```lang ... ```) — streaming-safe if unclosed
    const fenceMatch = trimmed.match(/^(`{3,}|~{3,})\s*([\w+-]*)/);
    if (fenceMatch) {
      const fence = fenceMatch[1];
      const lang = (fenceMatch[2] || "").toLowerCase();
      const codeLines: string[] = [];
      i += 1;
      while (i < lines.length && !lines[i].trim().startsWith(fence)) {
        codeLines.push(lines[i]);
        i += 1;
      }
      if (i < lines.length) i += 1; // skip closing fence
      blocks.push({ type: "code", lang, content: codeLines.join("\n") });
      continue;
    }

    // Horizontal rule
    if (/^(-{3,}|\*{3,}|_{3,})$/.test(trimmed)) {
      blocks.push({ type: "hr" });
      i += 1;
      continue;
    }

    // Heading (# .. ####)
    const headingMatch = trimmed.match(/^(#{1,4})\s+(.+)$/);
    if (headingMatch) {
      blocks.push({
        type: "heading",
        level: headingMatch[1].length,
        text: headingMatch[2].trim(),
      });
      i += 1;
      continue;
    }

    // GFM Table
    if (
      trimmed.includes("|") &&
      i + 1 < lines.length &&
      isTableSeparator(lines[i + 1])
    ) {
      const headers = splitTableRow(trimmed);
      const alignments = parseAlignments(lines[i + 1]);
      i += 2;
      const rows: string[][] = [];
      while (i < lines.length) {
        const rowLine = lines[i].trim();
        if (!rowLine || !rowLine.includes("|")) break;
        const cols = splitTableRow(rowLine);
        while (cols.length < headers.length) cols.push("");
        rows.push(cols.slice(0, headers.length));
        i += 1;
      }
      blocks.push({ type: "table", headers, alignments, rows });
      continue;
    }

    // Blockquote
    if (trimmed.startsWith(">")) {
      const qLines: string[] = [];
      while (i < lines.length && lines[i].trim().startsWith(">")) {
        qLines.push(lines[i].trim().replace(/^>\s?/, ""));
        i += 1;
      }
      blocks.push({ type: "blockquote", lines: qLines });
      continue;
    }

    // Unordered list
    if (/^[-*+]\s+/.test(trimmed)) {
      const items: string[] = [];
      while (i < lines.length && /^\s*[-*+]\s+/.test(lines[i])) {
        items.push(lines[i].trim().replace(/^[-*+]\s+/, ""));
        i += 1;
      }
      blocks.push({ type: "ul", items });
      continue;
    }

    // Ordered list
    if (/^\d+\.\s+/.test(trimmed)) {
      const items: string[] = [];
      while (i < lines.length && /^\s*\d+\.\s+/.test(lines[i])) {
        items.push(lines[i].trim().replace(/^\d+\.\s+/, ""));
        i += 1;
      }
      blocks.push({ type: "ol", items });
      continue;
    }

    // ASCII box/tree diagram block (preserve exact monospace alignment)
    if (/[┌┐└┘├┤┬┴┼─│▼▲►◄]/.test(line)) {
      const diagLines: string[] = [];
      while (i < lines.length && lines[i].trim() !== "") {
        diagLines.push(lines[i]);
        i += 1;
      }
      blocks.push({ type: "code", lang: "diagram", content: diagLines.join("\n") });
      continue;
    }

    // Paragraph
    const paraLines: string[] = [];
    while (i < lines.length) {
      const cur = lines[i];
      const curTrim = cur.trim();
      if (
        !curTrim ||
        /^(`{3,}|~{3,})/.test(curTrim) ||
        /^#{1,4}\s+/.test(curTrim) ||
        /^(-{3,}|\*{3,}|_{3,})$/.test(curTrim) ||
        curTrim.startsWith(">") ||
        /^[-*+]\s+/.test(curTrim) ||
        /^\d+\.\s+/.test(curTrim) ||
        (curTrim.includes("|") && i + 1 < lines.length && isTableSeparator(lines[i + 1]))
      ) {
        break;
      }
      paraLines.push(cur);
      i += 1;
    }
    if (paraLines.length > 0) {
      blocks.push({ type: "paragraph", text: paraLines.join("\n") });
    } else {
      i += 1;
    }
  }

  return blocks;
}

function renderInline(text: string): React.ReactNode[] {
  const nodes: React.ReactNode[] = [];
  const tokenRe =
    /(`[^`\n]+`|\*\*[^*\n]+\*\*|\*[^*\n]+\*|\[([^\]]+)\]\((https?:\/\/[^\s)]+)\))/g;
  let lastIndex = 0;
  let match: RegExpExecArray | null;
  let keyIdx = 0;

  while ((match = tokenRe.exec(text)) !== null) {
    if (match.index > lastIndex) {
      nodes.push(text.slice(lastIndex, match.index));
    }
    const token = match[0];
    if (token.startsWith("`")) {
      nodes.push(
        <code
          key={`ic-${keyIdx++}`}
          className="px-1.5 py-0.5 rounded bg-obsidian-root border border-obsidian-border text-tactical-cyan font-mono text-[11px]"
        >
          {token.slice(1, -1)}
        </code>
      );
    } else if (token.startsWith("**")) {
      nodes.push(
        <strong key={`b-${keyIdx++}`} className="font-semibold text-white">
          {token.slice(2, -2)}
        </strong>
      );
    } else if (token.startsWith("*")) {
      nodes.push(
        <em key={`em-${keyIdx++}`} className="italic text-slate-100">
          {token.slice(1, -1)}
        </em>
      );
    } else if (token.startsWith("[") && match[2] && match[3]) {
      nodes.push(
        <a
          key={`a-${keyIdx++}`}
          href={match[3]}
          target="_blank"
          rel="noopener noreferrer"
          className="text-tactical-cyan underline decoration-tactical-cyan/50 hover:text-cyan-300"
        >
          {match[2]}
        </a>
      );
    }
    lastIndex = match.index + token.length;
  }

  if (lastIndex < text.length) {
    nodes.push(text.slice(lastIndex));
  }
  return nodes;
}

interface ParsedFlowGraph {
  direction: "LR" | "TD";
  nodes: Array<{ id: string; label: string; shape: "rect" | "round" | "diamond" }>;
  edges: Array<{ from: string; to: string; label?: string; dashed?: boolean }>;
}

function parseMermaidFlowchart(src: string): ParsedFlowGraph | null {
  const lines = src
    .split("\n")
    .map((l) => l.trim())
    .filter((l) => l && !l.startsWith("%%"));
  if (lines.length === 0) return null;

  const header = lines[0];
  const dirMatch = header.match(/^(?:graph|flowchart)\s+(LR|RL|TD|TB|BT)\b/i);
  if (!dirMatch) return null;
  const dirRaw = dirMatch[1].toUpperCase();
  const direction: "LR" | "TD" = dirRaw === "LR" || dirRaw === "RL" ? "LR" : "TD";

  const nodeMap = new Map<string, { id: string; label: string; shape: "rect" | "round" | "diamond" }>();
  const edges: Array<{ from: string; to: string; label?: string; dashed?: boolean }> = [];

  const registerNode = (token: string): string => {
    const clean = token.trim();
    const m = clean.match(/^([A-Za-z0-9_-]+)\s*(\[(.+?)\]|\((.+?)\)|\{(.+?)\})?$/);
    if (!m) {
      const id = clean.replace(/[^A-Za-z0-9_-]/g, "_") || `n${nodeMap.size}`;
      if (!nodeMap.has(id)) {
        nodeMap.set(id, { id, label: clean.replace(/^["']|["']$/g, ""), shape: "rect" });
      }
      return id;
    }
    const id = m[1];
    const rawLabel = (m[3] || m[4] || m[5] || id).replace(/^["']|["']$/g, "").trim();
    const shape: "rect" | "round" | "diamond" = m[5] ? "diamond" : m[4] ? "round" : "rect";
    if (!nodeMap.has(id) || (m[2] && nodeMap.get(id)?.label === id)) {
      nodeMap.set(id, { id, label: rawLabel, shape });
    }
    return id;
  };

  for (const line of lines.slice(1)) {
    if (/^(subgraph|end|style|classDef|class|linkStyle)\b/i.test(line)) continue;
    const edgeMatch = line.match(
      /^(.+?)\s*(-->|-.->|==>|--)\s*(?:\|([^|]+)\|\s*)?(.+)$/
    );
    if (edgeMatch) {
      const fromId = registerNode(edgeMatch[1]);
      const toId = registerNode(edgeMatch[4]);
      edges.push({
        from: fromId,
        to: toId,
        label: edgeMatch[3]?.trim(),
        dashed: edgeMatch[2] === "-.->",
      });
    } else if (/^[A-Za-z0-9_-]+\s*[\[\(\{]/.test(line)) {
      registerNode(line);
    }
  }

  if (nodeMap.size === 0) return null;
  return { direction, nodes: Array.from(nodeMap.values()), edges };
}

function MermaidDiagramView({ source }: { source: string }) {
  const parsed = useMemo(() => parseMermaidFlowchart(source), [source]);

  if (!parsed) {
    return (
      <pre className="p-3.5 text-xs font-mono text-cyan-100 overflow-x-auto leading-relaxed">
        {source}
      </pre>
    );
  }

  // Compute topological layers via BFS
  const inDegree = new Map<string, number>();
  const adj = new Map<string, string[]>();
  for (const n of parsed.nodes) {
    inDegree.set(n.id, 0);
    adj.set(n.id, []);
  }
  for (const e of parsed.edges) {
    adj.get(e.from)?.push(e.to);
    inDegree.set(e.to, (inDegree.get(e.to) || 0) + 1);
  }

  const level = new Map<string, number>();
  const queue: string[] = [];
  for (const n of parsed.nodes) {
    if ((inDegree.get(n.id) || 0) === 0) {
      level.set(n.id, 0);
      queue.push(n.id);
    }
  }
  if (queue.length === 0 && parsed.nodes[0]) {
    level.set(parsed.nodes[0].id, 0);
    queue.push(parsed.nodes[0].id);
  }
  while (queue.length > 0) {
    const cur = queue.shift()!;
    const curLvl = level.get(cur) || 0;
    for (const nxt of adj.get(cur) || []) {
      if (!level.has(nxt) || (level.get(nxt) || 0) < curLvl + 1) {
        if ((level.get(nxt) || 0) < parsed.nodes.length) {
          level.set(nxt, curLvl + 1);
          queue.push(nxt);
        }
      }
    }
  }
  for (const n of parsed.nodes) {
    if (!level.has(n.id)) level.set(n.id, 0);
  }

  const layers = new Map<number, typeof parsed.nodes>();
  for (const n of parsed.nodes) {
    const l = level.get(n.id) || 0;
    const arr = layers.get(l) || [];
    arr.push(n);
    layers.set(l, arr);
  }

  const nodeW = 168;
  const nodeH = 44;
  const gapX = 56;
  const gapY = 44;
  const pad = 24;

  const pos = new Map<string, { x: number; y: number }>();
  const sortedLevels = Array.from(layers.keys()).sort((a, b) => a - b);

  let maxW = 320;
  let maxH = 120;

  for (const lvl of sortedLevels) {
    const items = layers.get(lvl) || [];
    items.forEach((n, idx) => {
      const x =
        parsed.direction === "LR"
          ? pad + lvl * (nodeW + gapX)
          : pad + idx * (nodeW + gapX);
      const y =
        parsed.direction === "LR"
          ? pad + idx * (nodeH + gapY)
          : pad + lvl * (nodeH + gapY);
      pos.set(n.id, { x, y });
      maxW = Math.max(maxW, x + nodeW + pad);
      maxH = Math.max(maxH, y + nodeH + pad);
    });
  }

  return (
    <div className="p-3 bg-[#060910] overflow-x-auto">
      <svg
        width={maxW}
        height={maxH}
        viewBox={`0 0 ${maxW} ${maxH}`}
        className="block max-w-full h-auto"
      >
        <defs>
          <marker
            id="ox-arrow"
            viewBox="0 0 10 10"
            refX="9"
            refY="5"
            markerWidth="6"
            markerHeight="6"
            orient="auto-start-reverse"
          >
            <path d="M 0 1 L 10 5 L 0 9 z" fill="#06B6D4" />
          </marker>
        </defs>

        {parsed.edges.map((e, idx) => {
          const a = pos.get(e.from);
          const b = pos.get(e.to);
          if (!a || !b) return null;
          const x1 = parsed.direction === "LR" ? a.x + nodeW : a.x + nodeW / 2;
          const y1 = parsed.direction === "LR" ? a.y + nodeH / 2 : a.y + nodeH;
          const x2 = parsed.direction === "LR" ? b.x : b.x + nodeW / 2;
          const y2 = parsed.direction === "LR" ? b.y + nodeH / 2 : b.y;
          const mx = (x1 + x2) / 2;
          const my = (y1 + y2) / 2;
          return (
            <g key={`edge-${idx}`}>
              <line
                x1={x1}
                y1={y1}
                x2={x2}
                y2={y2}
                stroke="#06B6D4"
                strokeOpacity={0.75}
                strokeWidth={1.6}
                strokeDasharray={e.dashed ? "5 4" : undefined}
                markerEnd="url(#ox-arrow)"
              />
              {e.label && (
                <g>
                  <rect
                    x={mx - Math.min(72, e.label.length * 3.8 + 8)}
                    y={my - 9}
                    width={Math.min(144, e.label.length * 7.6 + 16)}
                    height={18}
                    rx={4}
                    fill="#0D111A"
                    stroke="#1C2536"
                  />
                  <text
                    x={mx}
                    y={my + 3}
                    textAnchor="middle"
                    fill="#94A3B8"
                    fontSize="10"
                    fontFamily="var(--font-mono), monospace"
                  >
                    {e.label.length > 22 ? `${e.label.slice(0, 20)}..` : e.label}
                  </text>
                </g>
              )}
            </g>
          );
        })}

        {parsed.nodes.map((n) => {
          const p = pos.get(n.id);
          if (!p) return null;
          const label = n.label.length > 22 ? `${n.label.slice(0, 20)}..` : n.label;
          return (
            <g key={n.id}>
              <rect
                x={p.x}
                y={p.y}
                width={nodeW}
                height={nodeH}
                rx={n.shape === "round" ? 20 : n.shape === "diamond" ? 2 : 8}
                fill={n.shape === "diamond" ? "#161B2E" : "#0D1320"}
                stroke={n.shape === "diamond" ? "#F59E0B" : "#06B6D4"}
                strokeOpacity={0.65}
                strokeWidth={1.5}
              />
              <text
                x={p.x + nodeW / 2}
                y={p.y + nodeH / 2 + 4}
                textAnchor="middle"
                fill="#F1F5F9"
                fontSize="11"
                fontFamily="var(--font-mono), monospace"
              >
                {label}
              </text>
            </g>
          );
        })}
      </svg>
    </div>
  );
}

function CodeBlockCard({ lang, content }: { lang: string; content: string }) {
  const { t } = useI18n();
  const [copied, setCopied] = useState(false);
  const isMermaid = lang === "mermaid";
  const [showSource, setShowSource] = useState(false);

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(content);
      setCopied(true);
      setTimeout(() => setCopied(false), 1600);
    } catch {
      // Ignore clipboard errors
    }
  };

  return (
    <div className="my-2 rounded-lg border border-obsidian-border bg-[#070B12] overflow-hidden">
      <div className="px-3 py-1.5 border-b border-obsidian-border bg-[#0C1220] flex items-center justify-between gap-2 text-[10px] font-mono">
        <div className="flex items-center gap-1.5 text-tactical-cyan uppercase tracking-wider">
          {isMermaid ? (
            <GitBranch className="h-3 w-3" />
          ) : (
            <Code2 className="h-3 w-3" />
          )}
          <span>{lang || "text"}</span>
        </div>

        <div className="flex items-center gap-1.5">
          {isMermaid && (
            <button
              type="button"
              onClick={() => setShowSource((prev) => !prev)}
              className="px-2 py-0.5 rounded bg-obsidian-root hover:bg-obsidian-elevated border border-obsidian-border text-slate-300 transition-colors"
            >
              {showSource ? t("dashboard.mdDiagramView") : t("dashboard.mdSourceView")}
            </button>
          )}
          <button
            type="button"
            onClick={handleCopy}
            className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-obsidian-root hover:bg-obsidian-elevated border border-obsidian-border text-slate-300 transition-colors"
          >
            {copied ? (
              <>
                <Check className="h-3 w-3 text-tactical-emerald" />
                <span className="text-tactical-emerald">{t("common.copied")}</span>
              </>
            ) : (
              <>
                <Copy className="h-3 w-3 text-tactical-cyan" />
                <span>{t("dashboard.mdCopyCode")}</span>
              </>
            )}
          </button>
        </div>
      </div>

      {isMermaid && !showSource ? (
        <MermaidDiagramView source={content} />
      ) : (
        <pre className="p-3 text-xs font-mono text-cyan-100 overflow-x-auto leading-relaxed">
          {content}
        </pre>
      )}
    </div>
  );
}

export function MarkdownMessage({
  content,
  streaming = false,
}: {
  content: string;
  streaming?: boolean;
}) {
  const blocks = useMemo(() => parseMarkdownBlocks(content), [content]);

  return (
    <div className="space-y-2 text-xs text-slate-200 leading-relaxed break-words font-sans">
      {blocks.map((block, idx) => {
        if (block.type === "heading") {
          const cls =
            block.level === 1
              ? "text-sm font-display font-bold text-white pt-1 border-b border-obsidian-border pb-1"
              : block.level === 2
              ? "text-[13px] font-display font-semibold text-tactical-cyan pt-1"
              : "text-xs font-semibold text-white pt-0.5";
          return (
            <div key={`h-${idx}`} className={cls}>
              {renderInline(block.text)}
            </div>
          );
        }

        if (block.type === "hr") {
          return <hr key={`hr-${idx}`} className="border-obsidian-border my-2" />;
        }

        if (block.type === "code") {
          return <CodeBlockCard key={`c-${idx}`} lang={block.lang} content={block.content} />;
        }

        if (block.type === "table") {
          return (
            <div
              key={`t-${idx}`}
              className="my-2 rounded-lg border border-obsidian-border overflow-x-auto bg-[#070B12]"
            >
              <table className="w-full border-collapse text-left font-mono text-[11px]">
                <thead>
                  <tr className="border-b border-obsidian-border bg-[#0C1220] text-tactical-cyan">
                    {block.headers.map((h, hIdx) => (
                      <th
                        key={`th-${hIdx}`}
                        className={cn(
                          "py-2 px-3 font-semibold whitespace-nowrap",
                          block.alignments[hIdx] === "center" && "text-center",
                          block.alignments[hIdx] === "right" && "text-right"
                        )}
                      >
                        {renderInline(h)}
                      </th>
                    ))}
                  </tr>
                </thead>
                <tbody className="divide-y divide-obsidian-border/70">
                  {block.rows.map((row, rIdx) => (
                    <tr
                      key={`tr-${rIdx}`}
                      className={cn(
                        "hover:bg-obsidian-elevated/50 transition-colors",
                        rIdx % 2 === 1 && "bg-obsidian-root/40"
                      )}
                    >
                      {row.map((cell, cIdx) => (
                        <td
                          key={`td-${cIdx}`}
                          className={cn(
                            "py-2 px-3 text-slate-200 align-top",
                            block.alignments[cIdx] === "center" && "text-center",
                            block.alignments[cIdx] === "right" && "text-right"
                          )}
                        >
                          {renderInline(cell)}
                        </td>
                      ))}
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          );
        }

        if (block.type === "blockquote") {
          return (
            <blockquote
              key={`bq-${idx}`}
              className="pl-3 py-1.5 border-l-2 border-tactical-cyan/60 bg-tactical-cyan/5 rounded-r text-slate-300 space-y-1"
            >
              {block.lines.map((ql, qIdx) => (
                <div key={`ql-${qIdx}`}>{renderInline(ql)}</div>
              ))}
            </blockquote>
          );
        }

        if (block.type === "ul") {
          return (
            <ul key={`ul-${idx}`} className="list-disc pl-5 space-y-1 text-slate-200">
              {block.items.map((item, li) => (
                <li key={`uli-${li}`}>{renderInline(item)}</li>
              ))}
            </ul>
          );
        }

        if (block.type === "ol") {
          return (
            <ol key={`ol-${idx}`} className="list-decimal pl-5 space-y-1 text-slate-200">
              {block.items.map((item, li) => (
                <li key={`oli-${li}`}>{renderInline(item)}</li>
              ))}
            </ol>
          );
        }

        return (
          <p key={`p-${idx}`} className="whitespace-pre-wrap leading-relaxed text-slate-200">
            {renderInline(block.text)}
          </p>
        );
      })}

      {streaming && (
        <span className="inline-block w-1.5 h-3.5 align-middle bg-tactical-cyan animate-pulse" />
      )}
    </div>
  );
}
