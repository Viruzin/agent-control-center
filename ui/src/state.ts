import type {
  AgentNode,
  AgentStatus,
  Alert,
  CanvasNodeState,
  DashboardState,
  NormalizedEvent,
  PollStateSnapshot,
} from "./types.js";

export const TWO_HOURS_MS = 2 * 60 * 60 * 1000;
export const CANVAS_CARD_W = 296;
export const CANVAS_CARD_H = 180;
export const CANVAS_COL_STEP = 350;
export const CANVAS_ROW_STEP = 216;
const MAX_STORED_EVENTS = 250;

export function createInitialDashboardState(): DashboardState {
  return {
    agents: [],
    subagentCounts: {},
    subagentsByParent: {},
    alerts: [],
    canvasNodes: {},
    quotas: [],
    verifier: null,
    allowedTasks: [],
    events: [],
    lastSeq: 0,
    history: [],
    auditLog: [],
    timelines: {},
  };
}

export function isOpenAlert(alert: Alert): boolean {
  return !alert.acknowledged && !alert.resolved;
}

export function applySnapshot(prev: DashboardState, snap: PollStateSnapshot): DashboardState {
  const canvasMap: Record<string, CanvasNodeState> = { ...prev.canvasNodes };
  for (const node of snap.canvas_nodes) {
    canvasMap[node.agent_id] = node;
  }
  const mergedEvents = mergeEvents(prev.events, snap.events);
  const timelines = { ...prev.timelines };
  for (const ev of snap.events) {
    const existing = timelines[ev.agent_id] ?? [];
    timelines[ev.agent_id] = mergeEvents(existing, [ev]);
  }
  return {
    ...prev,
    agents: snap.agents,
    subagentCounts: snap.subagent_counts ?? prev.subagentCounts,
    alerts: snap.alerts,
    canvasNodes: canvasMap,
    quotas: snap.quotas,
    verifier: snap.verifier,
    allowedTasks: snap.allowed_tasks,
    events: mergedEvents,
    lastSeq: Math.max(prev.lastSeq, snap.last_seq),
    timelines,
  };
}

export function applyIncrementalEvent(prev: DashboardState, ev: NormalizedEvent): DashboardState {
  const events = mergeEvents(prev.events, [ev]);
  const agentTimeline = mergeEvents(prev.timelines[ev.agent_id] ?? [], [ev]);
  const timelines = { ...prev.timelines, [ev.agent_id]: agentTimeline };

  let agents = prev.agents;
  let alerts = prev.alerts;
  let quotas = prev.quotas;

  switch (ev.kind.type) {
    case "agent_upserted": {
      agents = upsertAgent(prev.agents, ev.kind.node);
      break;
    }
    case "steps_updated": {
      const steps = ev.kind.steps;
      agents = prev.agents.map((a) =>
        a.id === ev.agent_id ? { ...a, steps, updated_at_ms: ev.timestamp_ms } : a,
      );
      break;
    }
    case "tool_started": {
      const activity = ev.kind.activity;
      agents = prev.agents.map((a) =>
        a.id === ev.agent_id
          ? {
              ...a,
              current_tool: activity,
              current_file: activity.target_path ?? a.current_file,
              current_url: activity.target_url ?? a.current_url,
              action_count: a.action_count + 1,
              updated_at_ms: ev.timestamp_ms,
            }
          : a,
      );
      break;
    }
    case "token_usage_updated": {
      const usage = ev.kind.usage;
      agents = prev.agents.map((a) =>
        a.id === ev.agent_id ? { ...a, token_usage: usage, updated_at_ms: ev.timestamp_ms } : a,
      );
      break;
    }
    case "quota_updated": {
      quotas = ev.kind.buckets;
      break;
    }
    case "alert_raised": {
      const incoming = ev.kind.alert;
      const filtered = prev.alerts.filter((a) => a.id !== incoming.id);
      alerts = [incoming, ...filtered].slice(0, 200);
      break;
    }
    case "alert_resolved": {
      const { agent_id: targetAgent, rule_id: targetRule, resolved_at_ms, reason } = ev.kind;
      alerts = prev.alerts.map((alert) => {
        const matchesAgent = targetAgent === null || alert.agent_id === targetAgent;
        if (matchesAgent && alert.rule_id === targetRule && isOpenAlert(alert)) {
          return {
            ...alert,
            resolved: true,
            resolved_at_ms,
            resolution_reason: reason,
            acknowledged: true,
            acknowledged_at_ms: alert.acknowledged_at_ms ?? resolved_at_ms,
          };
        }
        return alert;
      });
      break;
    }
    case "status_changed": {
      const nextStatus = ev.kind.status;
      const reason = ev.kind.reason;
      const isTerminal = nextStatus === "completed" || nextStatus === "stopped";
      agents = prev.agents.map((a) =>
        a.id === ev.agent_id
          ? {
              ...a,
              status: nextStatus,
              blocked_reason:
                nextStatus === "blocked_auth" ||
                nextStatus === "open_question" ||
                nextStatus === "error"
                  ? (reason ?? a.blocked_reason)
                  : null,
              completed_at_ms: isTerminal ? ev.timestamp_ms : a.completed_at_ms,
              updated_at_ms: ev.timestamp_ms,
            }
          : a,
      );
      break;
    }
    case "log_line":
      break;
  }

  return {
    ...prev,
    agents,
    alerts,
    quotas,
    events,
    lastSeq: Math.max(prev.lastSeq, ev.seq),
    timelines,
  };
}

function upsertAgent(list: AgentNode[], node: AgentNode): AgentNode[] {
  const idx = list.findIndex((a) => a.id === node.id);
  if (idx === -1) {
    return [...list, node];
  }
  const copy = list.slice();
  copy[idx] = node;
  return copy;
}

function mergeEvents(existing: NormalizedEvent[], incoming: NormalizedEvent[]): NormalizedEvent[] {
  if (incoming.length === 0) {
    return existing;
  }
  const seen = new Set(existing.map((e) => e.seq));
  const combined = existing.slice();
  for (const ev of incoming) {
    if (!seen.has(ev.seq)) {
      seen.add(ev.seq);
      combined.push(ev);
    }
  }
  combined.sort((a, b) => a.seq - b.seq);
  return combined.length > MAX_STORED_EVENTS
    ? combined.slice(combined.length - MAX_STORED_EVENTS)
    : combined;
}

export function isTerminalStatus(status: AgentStatus): boolean {
  return status === "completed" || status === "stopped";
}

export function isBlockedStatus(status: AgentStatus): boolean {
  return status === "blocked_auth" || status === "open_question" || status === "error";
}

/**
 * Returns true only when an agent is genuinely working or blocked awaiting attention (never `idle`).
 */
export function isLiveWorkingStatus(status: AgentStatus): boolean {
  return status === "active" || isBlockedStatus(status);
}

/**
 * Finds the nearest non-overlapping card top-left position around `center` on the canvas grid.
 */
export function findNearestFreeSlot(
  center: { x: number; y: number },
  occupied: ReadonlyArray<{ x: number; y: number }>,
): { x: number; y: number } {
  const base = {
    x: Math.round(center.x - CANVAS_CARD_W / 2),
    y: Math.round(center.y - CANVAS_CARD_H / 2),
  };
  const collides = (cand: { x: number; y: number }): boolean =>
    occupied.some(
      (other) =>
        Math.abs(cand.x - other.x) < CANVAS_CARD_W + 24 &&
        Math.abs(cand.y - other.y) < CANVAS_CARD_H + 24,
    );

  if (!collides(base)) {
    return base;
  }

  for (let r = 1; r <= 10; r += 1) {
    const offsets: Array<{ dx: number; dy: number; dist: number }> = [];
    for (let dx = -r; dx <= r; dx += 1) {
      for (let dy = -r; dy <= r; dy += 1) {
        if (Math.max(Math.abs(dx), Math.abs(dy)) !== r) continue;
        offsets.push({ dx, dy, dist: dx * dx + dy * dy });
      }
    }
    offsets.sort((a, b) => a.dist - b.dist || a.dy - b.dy || a.dx - b.dx);
    for (const { dx, dy } of offsets) {
      const cand = {
        x: Math.round(base.x + dx * CANVAS_COL_STEP),
        y: Math.round(base.y + dy * CANVAS_ROW_STEP),
      };
      if (!collides(cand)) {
        return cand;
      }
    }
  }

  return {
    x: Math.round(base.x + CANVAS_COL_STEP),
    y: base.y,
  };
}

/**
 * Resolves card coordinates for `visibleAgents`, anchoring subagents tightly to the right of
 * their parent in compact columns of up to 3 rows (unless explicitly dragged/pinned).
 */
export function resolveCanvasPositions(
  visibleAgents: AgentNode[],
  canvasNodes: Record<string, CanvasNodeState>,
  draftPositions: Record<string, { x: number; y: number }>,
): Record<string, { x: number; y: number }> {
  const visibleIds = new Set(visibleAgents.map((a) => a.id));
  const childrenByParent = new Map<string, AgentNode[]>();
  const roots: AgentNode[] = [];

  for (const agent of visibleAgents) {
    if (agent.parent_id && visibleIds.has(agent.parent_id)) {
      const bucket = childrenByParent.get(agent.parent_id) ?? [];
      bucket.push(agent);
      childrenByParent.set(agent.parent_id, bucket);
    } else {
      roots.push(agent);
    }
  }

  const auto = computeAutoLayout(visibleAgents);
  const out: Record<string, { x: number; y: number }> = {};

  function placeChildren(parentId: string, parentPos: { x: number; y: number }, visited: Set<string>): void {
    const children = childrenByParent.get(parentId);
    if (!children || children.length === 0) return;
    const sorted = children.slice().sort((a, b) => {
      const aLive = isLiveWorkingStatus(a.status) ? 0 : 1;
      const bLive = isLiveWorkingStatus(b.status) ? 0 : 1;
      return aLive - bLive || b.updated_at_ms - a.updated_at_ms || a.id.localeCompare(b.id);
    });

    sorted.forEach((child, idx) => {
      if (visited.has(child.id)) return;
      visited.add(child.id);
      const col = Math.floor(idx / 3);
      const row = idx % 3;
      const rowsInCol = Math.min(3, sorted.length - col * 3);
      const anchored = {
        x: Math.round(parentPos.x + CANVAS_COL_STEP * (1 + col)),
        y: Math.round(parentPos.y + (row - (rowsInCol - 1) / 2) * CANVAS_ROW_STEP),
      };
      const draft = draftPositions[child.id];
      const saved = canvasNodes[child.id];
      const resolved = draft
        ? draft
        : saved && saved.pinned && (saved.x !== 0 || saved.y !== 0)
          ? { x: saved.x, y: saved.y }
          : anchored;
      out[child.id] = resolved;
      placeChildren(child.id, resolved, visited);
    });
  }

  const visited = new Set<string>();
  for (const root of roots) {
    if (visited.has(root.id)) continue;
    visited.add(root.id);
    const draft = draftPositions[root.id];
    const saved = canvasNodes[root.id];
    const pos = draft
      ? draft
      : saved && (saved.x !== 0 || saved.y !== 0)
        ? { x: saved.x, y: saved.y }
        : (auto[root.id] ?? { x: 80, y: 60 });
    out[root.id] = pos;
    placeChildren(root.id, pos, visited);
  }

  for (const agent of visibleAgents) {
    if (!out[agent.id]) {
      out[agent.id] = draftPositions[agent.id] ?? auto[agent.id] ?? { x: 80, y: 60 };
    }
  }
  return out;
}

/**
 * Dashboard sidebar inclusion rule:
 * Keeps active/live/idle/blocked agents, explicitly pinned (non-hidden) sessions,
 * and agents carrying unacknowledged alerts. Completed/stopped history lives in `Historial`.
 */
export function isDashboardActiveAgent(
  agent: AgentNode,
  layout: CanvasNodeState | undefined,
  unackedAgentIds: ReadonlySet<string>,
): boolean {
  return (
    !isTerminalStatus(agent.status) ||
    Boolean(layout?.pinned && !layout?.hidden) ||
    unackedAgentIds.has(agent.id)
  );
}

/**
 * Left sidebar rule: strictly root/principal agents (`!agent.parent_id`) that are active,
 * explicitly pinned, or carry an open alert. Subagents are shown linked to their parent on the grid.
 */
export function isRootSidebarAgent(
  agent: AgentNode,
  layout: CanvasNodeState | undefined,
  unackedAgentIds: ReadonlySet<string>,
): boolean {
  return !agent.parent_id && isDashboardActiveAgent(agent, layout, unackedAgentIds);
}

/**
 * Canvas visibility rule:
 * - Always hidden if user explicitly hid the card (`layout?.hidden === true`).
 * - Always visible if pinned (`layout?.pinned === true`).
 * - Otherwise visible only when non-terminal or carrying an unacknowledged alert.
 */
export function isVisibleOnCanvas(
  agent: AgentNode,
  layout: CanvasNodeState | undefined,
  unackedAgentIds: ReadonlySet<string>,
  _nowMs: number,
): boolean {
  if (layout?.hidden) {
    return false;
  }
  if (layout?.pinned) {
    return true;
  }
  return !isTerminalStatus(agent.status) || unackedAgentIds.has(agent.id);
}

export function computeAutoLayout(agents: AgentNode[]): Record<string, { x: number; y: number }> {
  const byParent = new Map<string | null, AgentNode[]>();
  const ids = new Set(agents.map((a) => a.id));

  for (const agent of agents) {
    const parentKey = agent.parent_id && ids.has(agent.parent_id) ? agent.parent_id : null;
    const bucket = byParent.get(parentKey) ?? [];
    bucket.push(agent);
    byParent.set(parentKey, bucket);
  }

  for (const list of byParent.values()) {
    list.sort((a, b) => b.updated_at_ms - a.updated_at_ms || a.id.localeCompare(b.id));
  }

  const positions: Record<string, { x: number; y: number }> = {};
  const COL_W = 340;
  const ROW_H = 220;
  const GRID_COLS = 3;
  let nextLeafRow = 0;

  function placeSubtree(agent: AgentNode, depth: number, visited: Set<string>): number {
    if (visited.has(agent.id)) {
      return nextLeafRow;
    }
    visited.add(agent.id);
    const children = byParent.get(agent.id) ?? [];
    if (children.length === 0) {
      const row = nextLeafRow;
      nextLeafRow += 1;
      positions[agent.id] = { x: 80 + depth * COL_W, y: 60 + row * ROW_H };
      return row;
    }
    const childRows = children.map((child) => placeSubtree(child, depth + 1, visited));
    const minRow = Math.min(...childRows);
    const maxRow = Math.max(...childRows);
    const midRow = (minRow + maxRow) / 2;
    positions[agent.id] = { x: 80 + depth * COL_W, y: 60 + midRow * ROW_H };
    return midRow;
  }

  const visited = new Set<string>();
  const roots = byParent.get(null) ?? [];
  const treeRoots = roots.filter((root) => (byParent.get(root.id)?.length ?? 0) > 0);
  const soloRoots = roots.filter((root) => (byParent.get(root.id)?.length ?? 0) === 0);

  for (const root of treeRoots) {
    placeSubtree(root, 0, visited);
  }

  const baseY = 60 + nextLeafRow * ROW_H;
  soloRoots.forEach((root, idx) => {
    if (visited.has(root.id)) {
      return;
    }
    visited.add(root.id);
    const col = idx % GRID_COLS;
    const row = Math.floor(idx / GRID_COLS);
    positions[root.id] = { x: 80 + col * COL_W, y: baseY + row * ROW_H };
  });

  if (soloRoots.length > 0) {
    nextLeafRow += Math.ceil(soloRoots.length / GRID_COLS);
  }

  for (const agent of agents) {
    if (!visited.has(agent.id)) {
      placeSubtree(agent, 0, visited);
    }
  }
  return positions;
}
