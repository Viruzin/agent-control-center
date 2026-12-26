import {
  App,
  applyDocumentTheme,
  applyHostStyleVariables,
  type McpUiHostContext,
} from "@modelcontextprotocol/ext-apps";
import { isSafeHttpUrl } from "./security.ts";
import type {
  AgentNode,
  AuditEntry,
  CanvasNodeState,
  ConnectionStatus,
  NormalizedEvent,
  PollStateSnapshot,
  TabId,
  TransportMode,
} from "./types.js";

export interface TransportCallbacks {
  onModeChange: (mode: TransportMode, status: ConnectionStatus, error?: string) => void;
  onSnapshot: (snapshot: PollStateSnapshot) => void;
  onEvent: (event: NormalizedEvent) => void;
  onHostDirective?: (directive: { tab?: TabId; focusAgentId?: string }) => void;
}

export interface McpAppClientLike {
  connect: () => Promise<void>;
  callServerTool: (params: {
    name: string;
    arguments?: Record<string, unknown>;
  }) => Promise<{ isError?: boolean; content?: Array<{ type: string; text?: string }> }>;
  getHostContext?: () => McpUiHostContext | undefined;
  addEventListener?: (type: string, listener: (params: unknown) => void) => void;
  openLink?: (params: { url: string }) => Promise<{ isError?: boolean }>;
  close?: () => Promise<void>;
}

export interface ControlTransport {
  readonly mode: TransportMode;
  start: () => Promise<void>;
  stop: () => void;
  refreshState: (sinceSeq?: number) => Promise<void>;
  stopAgent: (agentId: string, reason: string) => Promise<void>;
  launchAllowedTask: (taskId: string) => Promise<void>;
  ackAlert: (alertId: string) => Promise<void>;
  updateCanvasLayout: (nodes: CanvasNodeState[]) => Promise<void>;
  fetchHistory: (limit?: number) => Promise<AgentNode[]>;
  fetchAuditLog: (limit?: number) => Promise<AuditEntry[]>;
  fetchTimeline: (agentId: string, limit?: number) => Promise<NormalizedEvent[]>;
  fetchSubagents: (parentId: string) => Promise<AgentNode[]>;
  openExternalUrl: (url: string) => Promise<void>;
}

export interface TransportDependencies {
  isEmbeddedIframe?: () => boolean;
  createMcpApp?: () => McpAppClientLike;
  applyTheme?: (ctx: McpUiHostContext) => void;
  fetchFn?: typeof fetch;
  createWebSocket?: (url: string) => WebSocket;
  getLocation?: () => { host: string; protocol: string };
  pollIntervalMs?: number;
  connectTimeoutMs?: number;
}

export class UnauthorizedSessionError extends Error {
  constructor() {
    super("Sesión local requerida");
    this.name = "UnauthorizedSessionError";
  }
}

export function extractToolJson<T>(result: {
  isError?: boolean;
  content?: Array<{ type: string; text?: string }>;
}): T {
  const firstText = result.content?.find((item) => item.type === "text")?.text;
  if (result.isError) {
    throw new Error(firstText ?? "Error ejecutando herramienta MCP");
  }
  if (!firstText) {
    throw new Error("Respuesta MCP vacía");
  }
  return JSON.parse(firstText) as T;
}

function defaultApplyHostTheme(ctx: McpUiHostContext): void {
  if (ctx.theme) {
    applyDocumentTheme(ctx.theme);
  }
  if (ctx.styles?.variables) {
    applyHostStyleVariables(ctx.styles.variables);
  }
}

export function createDualTransport(
  callbacks: TransportCallbacks,
  deps: TransportDependencies = {},
): ControlTransport {
  const isIframe =
    deps.isEmbeddedIframe ??
    (() => typeof window !== "undefined" && window.parent !== undefined && window.parent !== window);
  const fetchFn = deps.fetchFn ?? ((input, init) => fetch(input, init));
  const applyTheme = deps.applyTheme ?? defaultApplyHostTheme;
  const pollIntervalMs = deps.pollIntervalMs ?? 2000;
  const connectTimeoutMs = deps.connectTimeoutMs ?? 1500;

  let activeMode: TransportMode = "detecting";
  let mcpApp: McpAppClientLike | null = null;
  let ws: WebSocket | null = null;
  let pollTimer: ReturnType<typeof setInterval> | null = null;
  let reconnectTimer: ReturnType<typeof setTimeout> | null = null;
  let stopped = false;
  let lastPolledSeq = 0;
  let pollInFlight = false;
  let reconnectAttempt = 0;

  function clearTimers(): void {
    if (pollTimer !== null) {
      clearInterval(pollTimer);
      pollTimer = null;
    }
    if (reconnectTimer !== null) {
      clearTimeout(reconnectTimer);
      reconnectTimer = null;
    }
  }

  function applyHostDirectiveFromUnknown(raw: unknown): void {
    if (!raw || typeof raw !== "object") {
      return;
    }
    const record = raw as Record<string, unknown>;
    const tabRaw = record.tab;
    const focusRaw = record.focus_agent_id;
    const tab: TabId | undefined =
      tabRaw === "canvas" || tabRaw === "history" || tabRaw === "tasks" ? tabRaw : undefined;
    const focusAgentId = typeof focusRaw === "string" && focusRaw.length > 0 ? focusRaw : undefined;
    if (tab || focusAgentId) {
      callbacks.onHostDirective?.({ tab, focusAgentId });
    }
  }

  async function tryConnectMcpApp(): Promise<boolean> {
    if (!isIframe()) {
      return false;
    }
    const app =
      deps.createMcpApp?.() ??
      (new App({ name: "Agent Control Center", version: "0.1.0" }) as unknown as McpAppClientLike);

    app.addEventListener?.("hostcontextchanged", (params) => {
      applyTheme(params as McpUiHostContext);
    });
    app.addEventListener?.("toolinput", (params) => {
      if (params && typeof params === "object" && "arguments" in params) {
        applyHostDirectiveFromUnknown((params as { arguments?: unknown }).arguments);
      }
    });
    app.addEventListener?.("toolresult", (params) => {
      const content = (params as { content?: Array<{ type: string; text?: string }> })?.content;
      const text = content?.find((c) => c.type === "text")?.text;
      if (text) {
        try {
          applyHostDirectiveFromUnknown(JSON.parse(text));
        } catch {
          // Ignore non-JSON tool result notifications
        }
      }
    });

    try {
      await Promise.race([
        app.connect(),
        new Promise<never>((_, reject) =>
          setTimeout(() => reject(new Error("MCP App connect timeout")), connectTimeoutMs),
        ),
      ]);
      mcpApp = app;
      const initialCtx = app.getHostContext?.();
      if (initialCtx) {
        applyTheme(initialCtx);
      }
      return true;
    } catch {
      return false;
    }
  }

  async function pollMcpOnce(sinceSeq?: number): Promise<void> {
    if (!mcpApp || pollInFlight || stopped) {
      return;
    }
    pollInFlight = true;
    try {
      const res = await mcpApp.callServerTool({
        name: "app_poll_state",
        arguments: { since_seq: sinceSeq ?? lastPolledSeq, limit: 100 },
      });
      const snapshot = extractToolJson<PollStateSnapshot>(res);
      lastPolledSeq = Math.max(lastPolledSeq, snapshot.last_seq);
      callbacks.onSnapshot(snapshot);
      callbacks.onModeChange("mcp-app", "connected");
    } catch (err) {
      const message = err instanceof Error ? err.message : "Error de sondeo MCP";
      callbacks.onModeChange("mcp-app", "reconnecting", message);
    } finally {
      pollInFlight = false;
    }
  }

  async function httpJson<T>(path: string, init?: RequestInit): Promise<T> {
    const response = await fetchFn(path, {
      credentials: "same-origin",
      ...init,
      headers: {
        ...(init?.body ? { "Content-Type": "application/json" } : {}),
        ...(init?.headers ?? {}),
      },
    });
    if (response.status === 401) {
      callbacks.onModeChange("websocket", "locked");
      throw new UnauthorizedSessionError();
    }
    if (!response.ok) {
      let detail = `HTTP ${response.status}`;
      try {
        const body = (await response.json()) as { error?: string };
        if (body?.error) {
          detail = body.error;
        }
      } catch {
        // Keep status message
      }
      throw new Error(detail);
    }
    return (await response.json()) as T;
  }

  function buildWsUrl(): string {
    const loc =
      deps.getLocation?.() ??
      (typeof window !== "undefined"
        ? { host: window.location.host, protocol: window.location.protocol }
        : { host: "127.0.0.1:4780", protocol: "http:" });
    const wsProto = loc.protocol === "https:" ? "wss:" : "ws:";
    return `${wsProto}//${loc.host}/ws`;
  }

  function connectWebSocket(): void {
    if (stopped) {
      return;
    }
    const wsUrl = buildWsUrl();
    const socket = deps.createWebSocket ? deps.createWebSocket(wsUrl) : new WebSocket(wsUrl);
    ws = socket;

    socket.addEventListener("open", () => {
      reconnectAttempt = 0;
      callbacks.onModeChange("websocket", "connected");
    });

    socket.addEventListener("message", (event) => {
      try {
        const payload = JSON.parse(String(event.data)) as
          | { type: "snapshot"; data: PollStateSnapshot }
          | { type: "event"; data: NormalizedEvent }
          | { type: "resync" };
        if (payload.type === "snapshot") {
          lastPolledSeq = Math.max(lastPolledSeq, payload.data.last_seq);
          callbacks.onSnapshot(payload.data);
        } else if (payload.type === "event") {
          lastPolledSeq = Math.max(lastPolledSeq, payload.data.seq);
          callbacks.onEvent(payload.data);
        } else if (payload.type === "resync") {
          void refreshStandalone(0);
        }
      } catch {
        // Ignore malformed frame
      }
    });

    socket.addEventListener("close", () => {
      if (stopped) {
        return;
      }
      void handleWsDisconnect();
    });
  }

  async function handleWsDisconnect(): Promise<void> {
    try {
      await refreshStandalone(0);
      if (stopped) {
        return;
      }
      reconnectAttempt += 1;
      const delay = Math.min(10_000, 1000 * 2 ** Math.min(reconnectAttempt - 1, 3));
      callbacks.onModeChange("websocket", "reconnecting");
      reconnectTimer = setTimeout(() => connectWebSocket(), delay);
    } catch (err) {
      if (err instanceof UnauthorizedSessionError) {
        return;
      }
      reconnectAttempt += 1;
      const delay = Math.min(10_000, 1000 * 2 ** Math.min(reconnectAttempt - 1, 3));
      callbacks.onModeChange(
        "websocket",
        "reconnecting",
        err instanceof Error ? err.message : "Desconectado",
      );
      reconnectTimer = setTimeout(() => connectWebSocket(), delay);
    }
  }

  async function refreshStandalone(sinceSeq = 0): Promise<void> {
    const query = sinceSeq > 0 ? `?since_seq=${sinceSeq}&limit=100` : "";
    const snapshot = await httpJson<PollStateSnapshot>(`/api/state${query}`);
    lastPolledSeq = Math.max(lastPolledSeq, snapshot.last_seq);
    callbacks.onSnapshot(snapshot);
  }

  return {
    get mode() {
      return activeMode;
    },

    async start() {
      stopped = false;
      clearTimers();
      callbacks.onModeChange("detecting", "connecting");

      if (await tryConnectMcpApp()) {
        activeMode = "mcp-app";
        callbacks.onModeChange("mcp-app", "connecting");
        await pollMcpOnce(0);
        pollTimer = setInterval(() => {
          void pollMcpOnce();
        }, pollIntervalMs);
        return;
      }

      activeMode = "websocket";
      callbacks.onModeChange("websocket", "connecting");
      try {
        await refreshStandalone(0);
        connectWebSocket();
      } catch (err) {
        if (!(err instanceof UnauthorizedSessionError)) {
          callbacks.onModeChange(
            "websocket",
            "error",
            err instanceof Error ? err.message : "Error de conexión",
          );
        }
      }
    },

    stop() {
      stopped = true;
      clearTimers();
      if (ws) {
        ws.close();
        ws = null;
      }
      void mcpApp?.close?.();
      mcpApp = null;
    },

    async refreshState(sinceSeq = 0) {
      if (activeMode === "mcp-app") {
        await pollMcpOnce(sinceSeq);
      } else {
        await refreshStandalone(sinceSeq);
        if (!ws || ws.readyState > WebSocket.OPEN) {
          connectWebSocket();
        }
      }
    },

    async stopAgent(agentId: string, reason: string) {
      if (activeMode === "mcp-app" && mcpApp) {
        extractToolJson(
          await mcpApp.callServerTool({
            name: "stop_agent",
            arguments: { agent_id: agentId, reason },
          }),
        );
        await pollMcpOnce();
        return;
      }
      await httpJson("/api/actions/stop", {
        method: "POST",
        body: JSON.stringify({ agent_id: agentId, reason }),
      });
      await refreshStandalone(0);
    },

    async launchAllowedTask(taskId: string) {
      if (activeMode === "mcp-app" && mcpApp) {
        extractToolJson(
          await mcpApp.callServerTool({
            name: "launch_allowed_task",
            arguments: { task_id: taskId },
          }),
        );
        await pollMcpOnce();
        return;
      }
      await httpJson("/api/actions/launch", {
        method: "POST",
        body: JSON.stringify({ task_id: taskId }),
      });
      await refreshStandalone(0);
    },

    async ackAlert(alertId: string) {
      if (activeMode === "mcp-app" && mcpApp) {
        extractToolJson(
          await mcpApp.callServerTool({
            name: "ack_alert",
            arguments: { alert_id: alertId },
          }),
        );
        await pollMcpOnce();
        return;
      }
      await httpJson("/api/actions/ack", {
        method: "POST",
        body: JSON.stringify({ alert_id: alertId }),
      });
      await refreshStandalone(0);
    },

    async updateCanvasLayout(nodes: CanvasNodeState[]) {
      if (activeMode === "mcp-app" && mcpApp) {
        extractToolJson(
          await mcpApp.callServerTool({
            name: "app_update_canvas_layout",
            arguments: { nodes },
          }),
        );
        return;
      }
      await httpJson("/api/canvas", {
        method: "POST",
        body: JSON.stringify({ nodes }),
      });
    },

    async fetchHistory(limit = 100) {
      if (activeMode === "mcp-app" && mcpApp) {
        return extractToolJson<AgentNode[]>(
          await mcpApp.callServerTool({
            name: "get_history",
            arguments: { limit },
          }),
        );
      }
      return httpJson<AgentNode[]>(`/api/history?limit=${limit}`);
    },

    async fetchAuditLog(limit = 100) {
      if (activeMode === "mcp-app" && mcpApp) {
        return extractToolJson<AuditEntry[]>(
          await mcpApp.callServerTool({
            name: "app_get_audit_log",
            arguments: { limit },
          }),
        );
      }
      return httpJson<AuditEntry[]>(`/api/audit?limit=${limit}`);
    },

    async fetchTimeline(agentId: string, limit = 50) {
      if (activeMode === "mcp-app" && mcpApp) {
        return extractToolJson<NormalizedEvent[]>(
          await mcpApp.callServerTool({
            name: "get_timeline",
            arguments: { agent_id: agentId, limit },
          }),
        );
      }
      return httpJson<NormalizedEvent[]>(
        `/api/timeline?agent_id=${encodeURIComponent(agentId)}&limit=${limit}`,
      );
    },

    async fetchSubagents(parentId: string) {
      if (activeMode === "mcp-app" && mcpApp) {
        return extractToolJson<AgentNode[]>(
          await mcpApp.callServerTool({
            name: "get_subagents",
            arguments: { parent_id: parentId },
          }),
        );
      }
      return httpJson<AgentNode[]>(`/api/subagents?parent_id=${encodeURIComponent(parentId)}`);
    },

    async openExternalUrl(url: string) {
      if (!isSafeHttpUrl(url)) {
        throw new Error("URL externa bloqueada por política");
      }
      if (activeMode === "mcp-app" && mcpApp?.openLink) {
        await mcpApp.openLink({ url });
        return;
      }
      if (typeof window !== "undefined") {
        window.open(url, "_blank", "noopener,noreferrer");
      }
    },
  };
}
