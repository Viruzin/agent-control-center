import { useEffect, useMemo, useRef, useState } from "preact/hooks";
import { roleLabel, statusLabel } from "../format.js";
import {
  CANVAS_CARD_H,
  CANVAS_CARD_W,
  findNearestFreeSlot,
  isLiveWorkingStatus,
  isOpenAlert,
  isRootSidebarAgent,
  isVisibleOnCanvas,
  resolveCanvasPositions,
} from "../state.js";
import type { AgentNode, Alert, CanvasNodeState, SubagentCount } from "../types.js";
import { AgentCard } from "./AgentCard.js";

interface CanvasViewProps {
  agents: AgentNode[];
  subagentCounts: Record<string, SubagentCount>;
  subagentsByParent: Record<string, AgentNode[]>;
  expandedParents: Record<string, boolean>;
  loadingSubagentsFor: string | null;
  alerts: Alert[];
  canvasNodes: Record<string, CanvasNodeState>;
  nowMs: number;
  selectedAgentId: string | null;
  compact: boolean;
  pendingFocusTarget?: { agentId: string; seq: number } | null;
  onInspect: (agent: AgentNode) => void;
  onRequestStop: (agent: AgentNode) => void;
  onUpdateLayout: (nodes: CanvasNodeState[]) => void;
  onToggleSubagents: (parentId: string) => void;
  onOpenHistory?: () => void;
}

interface ViewBox {
  x: number;
  y: number;
  w: number;
  h: number;
}

const CARD_W = CANVAS_CARD_W;
const CARD_H = CANVAS_CARD_H;
const DEFAULT_VB: ViewBox = { x: 0, y: 0, w: 1200, h: 720 };

export function CanvasView({
  agents,
  subagentCounts,
  subagentsByParent,
  expandedParents,
  loadingSubagentsFor,
  alerts,
  canvasNodes,
  nowMs,
  selectedAgentId,
  compact,
  pendingFocusTarget,
  onInspect,
  onRequestStop,
  onUpdateLayout,
  onToggleSubagents,
  onOpenHistory,
}: CanvasViewProps) {
  const stageRef = useRef<HTMLDivElement>(null);
  const [stageSize, setStageSize] = useState({ width: 1200, height: 720 });
  const [viewBox, setViewBox] = useState<ViewBox>(DEFAULT_VB);
  // Lock SVG viewBox height to the live container aspect ratio so Bezier edges and HTML cards share an exact uniform scale.
  const renderedVbH = viewBox.w * (stageSize.height / Math.max(1, stageSize.width));
  const [search, setSearch] = useState("");
  const [sidebarOpen, setSidebarOpen] = useState(true);
  const [draftPositions, setDraftPositions] = useState<Record<string, { x: number; y: number }>>({});
  const hasInitialFitRef = useRef(false);
  const lastHandledFocusSeqRef = useRef(0);
  const pendingFrameParentRef = useRef<string | null>(null);
  const pendingResetFitRef = useRef(false);

  const dragRef = useRef<{
    kind: "pan" | "card";
    agentId?: string;
    startClientX: number;
    startClientY: number;
    startVb: ViewBox;
    startPos?: { x: number; y: number };
    moved: boolean;
  } | null>(null);

  useEffect(() => {
    const el = stageRef.current;
    if (!el || typeof ResizeObserver === "undefined") {
      return;
    }
    const observer = new ResizeObserver((entries) => {
      const rect = entries[0]?.contentRect;
      if (rect && rect.width > 0 && rect.height > 0) {
        setStageSize({ width: rect.width, height: rect.height });
      }
    });
    observer.observe(el);
    return () => observer.disconnect();
  }, [compact]);

  const unackedAgentIds = useMemo(() => {
    const set = new Set<string>();
    for (const alert of alerts) {
      if (isOpenAlert(alert) && alert.agent_id) {
        set.add(alert.agent_id);
      }
    }
    return set;
  }, [alerts]);

  const visibleAgents = useMemo(() => {
    const byId = new Map<string, AgentNode>();
    const visibleRootIds = new Set<string>();

    for (const agent of agents) {
      if (!agent.parent_id && isVisibleOnCanvas(agent, canvasNodes[agent.id], unackedAgentIds, nowMs)) {
        byId.set(agent.id, agent);
        visibleRootIds.add(agent.id);
      }
    }
    // Always display genuinely active/blocked subagents connected to their visible parent root.
    for (const agent of agents) {
      if (
        agent.parent_id &&
        visibleRootIds.has(agent.parent_id) &&
        isLiveWorkingStatus(agent.status) &&
        !canvasNodes[agent.id]?.hidden
      ) {
        byId.set(agent.id, agent);
      } else if (
        agent.parent_id &&
        !visibleRootIds.has(agent.parent_id) &&
        isVisibleOnCanvas(agent, canvasNodes[agent.id], unackedAgentIds, nowMs)
      ) {
        byId.set(agent.id, agent);
      }
    }
    // When a parent root is expanded, show all fetched completed subagents (even if previously hidden).
    for (const rootId of visibleRootIds) {
      if (!expandedParents[rootId]) continue;
      for (const child of subagentsByParent[rootId] ?? []) {
        if (!byId.has(child.id)) {
          byId.set(child.id, child);
        }
      }
    }
    return Array.from(byId.values());
  }, [agents, canvasNodes, unackedAgentIds, nowMs, expandedParents, subagentsByParent]);

  const resolvedPositions = useMemo(
    () => resolveCanvasPositions(visibleAgents, canvasNodes, draftPositions),
    [visibleAgents, canvasNodes, draftPositions],
  );

  const visibleIds = useMemo(() => new Set(visibleAgents.map((a) => a.id)), [visibleAgents]);

  const edges = useMemo(() => {
    const list: Array<{
      id: string;
      status: AgentNode["status"];
      d: string;
    }> = [];
    for (const agent of visibleAgents) {
      if (!agent.parent_id || !visibleIds.has(agent.parent_id)) {
        continue;
      }
      const pPos = resolvedPositions[agent.parent_id];
      const cPos = resolvedPositions[agent.id];
      if (!pPos || !cPos) {
        continue;
      }
      const x1 = pPos.x + CARD_W;
      const y1 = pPos.y + CARD_H * 0.48;
      const x2 = cPos.x;
      const y2 = cPos.y + CARD_H * 0.48;
      const dx = Math.max(60, Math.abs(x2 - x1) * 0.5);
      const d = `M ${x1} ${y1} C ${x1 + dx} ${y1}, ${x2 - dx} ${y2}, ${x2} ${y2}`;
      list.push({ id: `${agent.parent_id}->${agent.id}`, status: agent.status, d });
    }
    return list;
  }, [visibleAgents, visibleIds, resolvedPositions]);

  const sidebarAgents = useMemo(() => {
    const rank = (status: AgentNode["status"]): number => {
      switch (status) {
        case "active":
        case "blocked_auth":
        case "open_question":
        case "error":
          return 0;
        case "idle":
          return 1;
        case "completed":
        case "stopped":
          return 2;
      }
    };
    return agents
      .filter((a) => isRootSidebarAgent(a, canvasNodes[a.id], unackedAgentIds))
      .sort(
        (a, b) =>
          rank(a.status) - rank(b.status) ||
          b.updated_at_ms - a.updated_at_ms ||
          a.id.localeCompare(b.id),
      );
  }, [agents, canvasNodes, unackedAgentIds]);

  const activeSubagentsByParent = useMemo(() => {
    const counts: Record<string, number> = {};
    for (const agent of agents) {
      if (agent.parent_id && isLiveWorkingStatus(agent.status)) {
        counts[agent.parent_id] = (counts[agent.parent_id] ?? 0) + 1;
      }
    }
    return counts;
  }, [agents]);

  const filteredSidebarAgents = useMemo(() => {
    const q = search.trim().toLowerCase();
    if (!q) {
      return sidebarAgents;
    }
    return sidebarAgents.filter(
      (a) =>
        a.name.toLowerCase().includes(q) ||
        a.id.toLowerCase().includes(q) ||
        (a.current_task ?? "").toLowerCase().includes(q),
    );
  }, [sidebarAgents, search]);

  function fitToView(targetIds?: ReadonlyArray<string>): void {
    const targets = targetIds
      ? visibleAgents.filter((a) => targetIds.includes(a.id))
      : visibleAgents;
    if (targets.length === 0) {
      setViewBox({ x: 0, y: 0, w: stageSize.width, h: stageSize.height });
      return;
    }
    let minX = Infinity;
    let minY = Infinity;
    let maxX = -Infinity;
    let maxY = -Infinity;
    for (const agent of targets) {
      const pos = resolvedPositions[agent.id] ?? { x: 0, y: 0 };
      minX = Math.min(minX, pos.x);
      minY = Math.min(minY, pos.y);
      maxX = Math.max(maxX, pos.x + CARD_W);
      maxY = Math.max(maxY, pos.y + CARD_H);
    }
    const pad = 64;
    const rawW = maxX - minX + pad * 2;
    const rawH = maxY - minY + pad * 2;
    const contentW = Math.max(stageSize.width * 0.9, rawW);
    const contentH = Math.max(stageSize.height * 0.9, rawH);
    const aspect = stageSize.width / Math.max(1, stageSize.height);
    let w = contentW;
    let h = contentH;
    if (w / h < aspect) {
      w = h * aspect;
    } else {
      h = w / aspect;
    }
    const cx = (minX + maxX) / 2;
    const cy = (minY + maxY) / 2;
    setViewBox({ x: cx - w / 2, y: cy - h / 2, w, h });
  }

  useEffect(() => {
    if (!compact && visibleAgents.length > 0 && !hasInitialFitRef.current) {
      hasInitialFitRef.current = true;
      fitToView();
    }
  }, [compact, visibleAgents.length, stageSize.width, stageSize.height]);

  useEffect(() => {
    if (pendingResetFitRef.current && !compact && visibleAgents.length > 0) {
      pendingResetFitRef.current = false;
      fitToView();
    }
  }, [resolvedPositions, compact, visibleAgents.length]);

  useEffect(() => {
    const parentId = pendingFrameParentRef.current;
    if (!parentId || loadingSubagentsFor === parentId) {
      return;
    }
    if (!expandedParents[parentId]) {
      pendingFrameParentRef.current = null;
      return;
    }
    const ids = visibleAgents
      .filter((a) => a.id === parentId || a.parent_id === parentId)
      .map((a) => a.id);
    if (ids.length > 1) {
      pendingFrameParentRef.current = null;
      fitToView(ids);
    }
  }, [expandedParents, loadingSubagentsFor, visibleAgents, resolvedPositions]);

  useEffect(() => {
    if (
      compact ||
      !pendingFocusTarget ||
      pendingFocusTarget.seq === lastHandledFocusSeqRef.current
    ) {
      return;
    }
    const targetId = pendingFocusTarget.agentId;
    if (!visibleIds.has(targetId)) {
      return;
    }
    lastHandledFocusSeqRef.current = pendingFocusTarget.seq;
    const saved = canvasNodes[targetId];
    if (!saved || (saved.x === 0 && saved.y === 0)) {
      const occupied = visibleAgents
        .filter((a) => a.id !== targetId)
        .map((a) => resolvedPositions[a.id])
        .filter((p): p is { x: number; y: number } => Boolean(p));
      const slot = findNearestFreeSlot(
        { x: viewBox.x + viewBox.w / 2, y: viewBox.y + renderedVbH / 2 },
        occupied,
      );
      onUpdateLayout([
        {
          agent_id: targetId,
          x: slot.x,
          y: slot.y,
          pinned: saved?.pinned ?? true,
          hidden: false,
          updated_at_ms: Date.now(),
        },
      ]);
      const hasChildren = visibleAgents.some((a) => a.parent_id === targetId);
      if (hasChildren) {
        pendingResetFitRef.current = true;
      } else {
        setViewBox((prev) => ({
          ...prev,
          x: slot.x + CARD_W / 2 - prev.w / 2,
          y: slot.y + CARD_H / 2 - prev.h / 2,
        }));
      }
      return;
    }
    const pos = resolvedPositions[targetId];
    if (pos) {
      setViewBox((prev) => ({
        ...prev,
        x: pos.x + CARD_W / 2 - prev.w / 2,
        y: pos.y + CARD_H / 2 - prev.h / 2,
      }));
    }
  }, [pendingFocusTarget, compact, visibleIds, visibleAgents, canvasNodes, resolvedPositions]);

  function handleToggleSubagentsClick(parentId: string): void {
    if (!expandedParents[parentId]) {
      pendingFrameParentRef.current = parentId;
    }
    onToggleSubagents(parentId);
  }

  function resetLayout(): void {
    if (visibleAgents.length === 0) {
      return;
    }
    const updates: CanvasNodeState[] = visibleAgents.map((agent) => {
      const existing = canvasNodes[agent.id];
      const isChild = Boolean(agent.parent_id && visibleIds.has(agent.parent_id));
      return {
        agent_id: agent.id,
        x: 0,
        y: 0,
        pinned: isChild ? false : (existing?.pinned ?? false),
        hidden: false,
        updated_at_ms: Date.now(),
      };
    });
    pendingResetFitRef.current = true;
    onUpdateLayout(updates);
  }

  function focusAgent(agentId: string): void {
    const pos = resolvedPositions[agentId];
    if (!pos) {
      setVisibility(agentId, false, true);
      return;
    }
    const cx = pos.x + CARD_W / 2;
    const cy = pos.y + CARD_H / 2;
    setViewBox((prev) => ({ ...prev, x: cx - prev.w / 2, y: cy - prev.h / 2 }));
  }

  function zoomBy(factor: number, clientX?: number, clientY?: number): void {
    const rect = stageRef.current?.getBoundingClientRect();
    const rx = rect && clientX !== undefined ? (clientX - rect.left) / rect.width : 0.5;
    const ry = rect && clientY !== undefined ? (clientY - rect.top) / rect.height : 0.5;
    setViewBox((prev) => {
      const nextW = Math.min(4800, Math.max(360, prev.w * factor));
      const nextH = (nextW / prev.w) * prev.h;
      const anchorX = prev.x + rx * prev.w;
      const anchorY = prev.y + ry * prev.h;
      return {
        x: anchorX - rx * nextW,
        y: anchorY - ry * nextH,
        w: nextW,
        h: nextH,
      };
    });
  }

  function setVisibility(agentId: string, hidden: boolean, pinned?: boolean): void {
    const existing = canvasNodes[agentId];
    if (hidden) {
      const pos = resolvedPositions[agentId] ?? { x: 0, y: 0 };
      onUpdateLayout([
        {
          agent_id: agentId,
          x: existing?.x ?? pos.x,
          y: existing?.y ?? pos.y,
          pinned: pinned ?? existing?.pinned ?? false,
          hidden: true,
          updated_at_ms: Date.now(),
        },
      ]);
      return;
    }
    const occupied = visibleAgents
      .filter((a) => a.id !== agentId)
      .map((a) => resolvedPositions[a.id])
      .filter((p): p is { x: number; y: number } => Boolean(p));
    const slot = findNearestFreeSlot(
      { x: viewBox.x + viewBox.w / 2, y: viewBox.y + renderedVbH / 2 },
      occupied,
    );
    onUpdateLayout([
      {
        agent_id: agentId,
        x: slot.x,
        y: slot.y,
        pinned: pinned ?? true,
        hidden: false,
        updated_at_ms: Date.now(),
      },
    ]);
    setViewBox((prev) => ({
      ...prev,
      x: slot.x + CARD_W / 2 - prev.w / 2,
      y: slot.y + CARD_H / 2 - prev.h / 2,
    }));
  }

  function togglePin(agentId: string): void {
    const existing = canvasNodes[agentId];
    const pos = resolvedPositions[agentId] ?? { x: 80, y: 60 };
    onUpdateLayout([
      {
        agent_id: agentId,
        x: existing?.x ?? pos.x,
        y: existing?.y ?? pos.y,
        pinned: !(existing?.pinned ?? false),
        hidden: false,
        updated_at_ms: Date.now(),
      },
    ]);
  }

  function hideAll(): void {
    if (visibleAgents.length === 0) {
      return;
    }
    const updates: CanvasNodeState[] = visibleAgents.map((agent) => {
      const existing = canvasNodes[agent.id];
      const pos = resolvedPositions[agent.id] ?? { x: 80, y: 60 };
      return {
        agent_id: agent.id,
        x: existing?.x ?? pos.x,
        y: existing?.y ?? pos.y,
        pinned: existing?.pinned ?? false,
        hidden: true,
        updated_at_ms: Date.now(),
      };
    });
    onUpdateLayout(updates);
  }

  function handleMouseMove(e: MouseEvent): void {
    const drag = dragRef.current;
    if (!drag) {
      return;
    }
    const dxScreen = e.clientX - drag.startClientX;
    const dyScreen = e.clientY - drag.startClientY;
    if (Math.abs(dxScreen) > 2 || Math.abs(dyScreen) > 2) {
      drag.moved = true;
    }
    const scaleX = drag.startVb.w / Math.max(1, stageSize.width);
    const scaleY = drag.startVb.h / Math.max(1, stageSize.height);
    if (drag.kind === "pan") {
      setViewBox({
        ...drag.startVb,
        x: drag.startVb.x - dxScreen * scaleX,
        y: drag.startVb.y - dyScreen * scaleY,
      });
    } else if (drag.kind === "card" && drag.agentId && drag.startPos) {
      const nextX = Math.round(drag.startPos.x + dxScreen * scaleX);
      const nextY = Math.round(drag.startPos.y + dyScreen * scaleY);
      setDraftPositions((prev) => ({ ...prev, [drag.agentId!]: { x: nextX, y: nextY } }));
    }
  }

  function handleMouseUp(): void {
    const drag = dragRef.current;
    dragRef.current = null;
    if (drag && drag.kind === "card" && drag.agentId && drag.moved) {
      const finalPos = draftPositions[drag.agentId];
      if (finalPos) {
        const existing = canvasNodes[drag.agentId];
        onUpdateLayout([
          {
            agent_id: drag.agentId,
            x: finalPos.x,
            y: finalPos.y,
            pinned: existing?.pinned ?? true,
            hidden: existing?.hidden ?? false,
            updated_at_ms: Date.now(),
          },
        ]);
      }
      setDraftPositions((prev) => {
        const next = { ...prev };
        delete next[drag.agentId!];
        return next;
      });
    }
  }

  // Compact list/tree mode for Antigravity aux_pane (<= 560px)
  if (compact) {
    const depthMap = new Map<string, number>();
    const ordered: Array<{ agent: AgentNode; depth: number }> = [];
    const byParent = new Map<string | null, AgentNode[]>();
    for (const a of visibleAgents) {
      const key = a.parent_id && visibleIds.has(a.parent_id) ? a.parent_id : null;
      const list = byParent.get(key) ?? [];
      list.push(a);
      byParent.set(key, list);
    }
    const pushTree = (parentId: string | null, depth: number) => {
      for (const child of byParent.get(parentId) ?? []) {
        if (depthMap.has(child.id)) continue;
        depthMap.set(child.id, depth);
        ordered.push({ agent: child, depth });
        pushTree(child.id, depth + 1);
      }
    };
    pushTree(null, 0);

    return (
      <section class="compact-tree-view" aria-label="Vista compacta de agentes">
        <div class="compact-toolbar">
          <input
            type="search"
            class="search-input"
            placeholder="Filtrar agentes..."
            value={search}
            onInput={(e) => setSearch((e.currentTarget as HTMLInputElement).value)}
          />
          <span class="hygiene-note">Solo activos y fijados · {ordered.length} visibles</span>
        </div>
        {ordered.length === 0 ? (
          <div class="empty-state">
            No hay agentes visibles en este momento. Revisa <strong>Historial</strong> o lanza una
            tarea autorizada.
          </div>
        ) : (
          <div class="compact-list">
            {ordered
              .filter(
                ({ agent }) =>
                  !search.trim() ||
                  agent.name.toLowerCase().includes(search.trim().toLowerCase()) ||
                  agent.id.toLowerCase().includes(search.trim().toLowerCase()),
              )
              .map(({ agent, depth }) => (
                <AgentCard
                  key={agent.id}
                  agent={agent}
                  alerts={alerts}
                  pinned={Boolean(canvasNodes[agent.id]?.pinned)}
                  nowMs={nowMs}
                  selected={selectedAgentId === agent.id}
                  compact
                  depth={depth}
                  activeSubagentsCount={activeSubagentsByParent[agent.id] ?? 0}
                  completedSubagentsCount={subagentCounts[agent.id]?.completed ?? 0}
                  subagentsExpanded={Boolean(expandedParents[agent.id])}
                  loadingSubagents={loadingSubagentsFor === agent.id}
                  onToggleSubagents={handleToggleSubagentsClick}
                  onInspect={onInspect}
                  onRequestStop={onRequestStop}
                  onTogglePin={togglePin}
                />
              ))}
          </div>
        )}
      </section>
    );
  }

  const scale = stageSize.width / Math.max(1, viewBox.w);
  const overlayTransform = `translate(${-viewBox.x * scale}px, ${-viewBox.y * scale}px) scale(${scale})`;

  return (
    <section class="canvas-workspace">
      {sidebarOpen && (
        <aside class="canvas-sidebar" aria-label="Control del lienzo">
          <div class="sidebar-head">
            <h2>Agentes Activos ({sidebarAgents.length})</h2>
            <button
              type="button"
              class="btn btn-ghost btn-xs"
              onClick={() => setSidebarOpen(false)}
              title="Contraer panel lateral"
            >
              Ocultar
            </button>
          </div>
          <input
            type="search"
            class="search-input"
            placeholder="Buscar agente o tarea..."
            value={search}
            onInput={(e) => setSearch((e.currentTarget as HTMLInputElement).value)}
          />
          <div class="sidebar-bulk">
            <button type="button" class="btn btn-secondary btn-xs" onClick={() => fitToView()}>
              Centrar Vista
            </button>
            <button type="button" class="btn btn-secondary btn-xs" onClick={resetLayout}>
              Ordenar
            </button>
            <button type="button" class="btn btn-ghost btn-xs" onClick={hideAll}>
              Ocultar Todos
            </button>
            {onOpenHistory && (
              <button type="button" class="btn btn-ghost btn-xs" onClick={onOpenHistory}>
                Ver Historial
              </button>
            )}
          </div>
          <p class="hygiene-note">
            Solo agentes principales. Sus subagentes aparecen unidos al abrirlos en la cuadrícula.
          </p>
          <ul class="sidebar-list">
            {filteredSidebarAgents.map((agent) => {
              const isVisible = visibleIds.has(agent.id);
              const subTotal = subagentCounts[agent.id]?.total ?? 0;
              return (
                <li key={agent.id} class="sidebar-item">
                  <div class="sidebar-item-info">
                    <span class={`status-dot dot-${agent.status}`} aria-hidden="true" />
                    <div class="sidebar-item-text">
                      <span class="sidebar-name">{agent.name}</span>
                      <span class="sidebar-sub">
                        {roleLabel(agent.role)} · {statusLabel(agent.status)}
                        {subTotal > 0 ? ` · ${subTotal} sub` : ""}
                      </span>
                    </div>
                  </div>
                  <div class="sidebar-item-actions">
                    <button
                      type="button"
                      class="icon-btn"
                      title={isVisible ? "Ocultar de cuadrícula" : "Añadir a cuadrícula"}
                      onClick={() =>
                        isVisible
                          ? setVisibility(agent.id, true)
                          : setVisibility(agent.id, false, true)
                      }
                    >
                      {isVisible ? "Ojo" : "+"}
                    </button>
                    <button
                      type="button"
                      class="icon-btn"
                      title="Centrar en cuadrícula"
                      onClick={() => focusAgent(agent.id)}
                    >
                      Mira
                    </button>
                  </div>
                </li>
              );
            })}
          </ul>
        </aside>
      )}

      <div
        ref={stageRef}
        class="canvas-stage"
        onMouseDown={(e) => {
          if (e.button === 0) {
            dragRef.current = {
              kind: "pan",
              startClientX: e.clientX,
              startClientY: e.clientY,
              startVb: viewBox,
              moved: false,
            };
          }
        }}
        onMouseMove={handleMouseMove}
        onMouseUp={handleMouseUp}
        onMouseLeave={handleMouseUp}
        onWheel={(e) => {
          e.preventDefault();
          zoomBy(e.deltaY > 0 ? 1.12 : 0.89, e.clientX, e.clientY);
        }}
      >
        <div class="canvas-controls">
          {!sidebarOpen && (
            <button
              type="button"
              class="btn btn-secondary btn-xs"
              onClick={() => setSidebarOpen(true)}
            >
              Panel
            </button>
          )}
          <button type="button" class="btn btn-secondary btn-xs" onClick={() => zoomBy(0.85)}>
            +
          </button>
          <button type="button" class="btn btn-secondary btn-xs" onClick={() => zoomBy(1.18)}>
            -
          </button>
          <button type="button" class="btn btn-secondary btn-xs" onClick={() => fitToView()}>
            Fit
          </button>
          <button
            type="button"
            class="btn btn-secondary btn-xs"
            onClick={resetLayout}
            title="Reorganizar tarjetas y agrupar subagentes junto a su agente principal"
          >
            Ordenar
          </button>
        </div>

        <svg
          class="canvas-svg"
          viewBox={`${viewBox.x} ${viewBox.y} ${viewBox.w} ${renderedVbH}`}
          preserveAspectRatio="xMinYMin slice"
          aria-hidden="true"
        >
          <defs>
            <pattern id="acc-dot-grid" width="32" height="32" patternUnits="userSpaceOnUse">
              <circle cx="1.5" cy="1.5" r="1.2" class="grid-dot" />
            </pattern>
          </defs>
          <rect x={viewBox.x} y={viewBox.y} width={viewBox.w} height={renderedVbH} fill="url(#acc-dot-grid)" />
          {edges.map((edge) => (
            <path key={edge.id} d={edge.d} class={`bezier-edge edge-${edge.status}`} />
          ))}
        </svg>

        <div class="canvas-cards-layer" style={{ transform: overlayTransform }}>
          {visibleAgents.map((agent) => (
            <AgentCard
              key={agent.id}
              agent={agent}
              alerts={alerts}
              pinned={Boolean(canvasNodes[agent.id]?.pinned)}
              nowMs={nowMs}
              selected={selectedAgentId === agent.id}
              activeSubagentsCount={activeSubagentsByParent[agent.id] ?? 0}
              completedSubagentsCount={subagentCounts[agent.id]?.completed ?? 0}
              subagentsExpanded={Boolean(expandedParents[agent.id])}
              loadingSubagents={loadingSubagentsFor === agent.id}
              position={resolvedPositions[agent.id]}
              onDragStart={(agentId, clientX, clientY) => {
                const startPos = resolvedPositions[agentId] ?? { x: 80, y: 60 };
                dragRef.current = {
                  kind: "card",
                  agentId,
                  startClientX: clientX,
                  startClientY: clientY,
                  startVb: viewBox,
                  startPos,
                  moved: false,
                };
              }}
              onToggleSubagents={handleToggleSubagentsClick}
              onInspect={onInspect}
              onRequestStop={onRequestStop}
              onTogglePin={togglePin}
            />
          ))}
        </div>

        {visibleAgents.length === 0 && (
          <div class="canvas-empty-overlay">
            <p>No hay agentes activos en el lienzo.</p>
            <p class="muted">
              Conversaciones y tareas completadas se guardan en <strong>Historial</strong>.
            </p>
            {onOpenHistory && (
              <button type="button" class="btn btn-secondary btn-xs" onClick={onOpenHistory}>
                Ver Historial
              </button>
            )}
          </div>
        )}
      </div>
    </section>
  );
}
