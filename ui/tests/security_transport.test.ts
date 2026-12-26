import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { isSafeHttpUrl } from "../src/security.ts";
import {
  TWO_HOURS_MS,
  CANVAS_COL_STEP,
  CANVAS_ROW_STEP,
  applyIncrementalEvent,
  applySnapshot,
  computeAutoLayout,
  createInitialDashboardState,
  findNearestFreeSlot,
  isDashboardActiveAgent,
  isLiveWorkingStatus,
  isOpenAlert,
  isRootSidebarAgent,
  isVisibleOnCanvas,
  resolveCanvasPositions,
} from "../src/state.ts";
import { createDualTransport, type McpAppClientLike } from "../src/transport.ts";
import type { AgentNode, PollStateSnapshot } from "../src/types.ts";

function sampleAgent(overrides: Partial<AgentNode> = {}): AgentNode {
  return {
    id: "agent-1",
    parent_id: null,
    name: "Coordinator",
    role: "coordinator",
    provider: "antigravity_transcript",
    status: "active",
    current_task: "Run tests",
    current_file: "ui/src/App.tsx",
    current_url: "https://example.com/docs",
    blocked_reason: null,
    steps: [],
    action_count: 3,
    current_tool: null,
    token_usage: { input_tokens: 10, output_tokens: 20, cached_tokens: 5, total_tokens: 30 },
    process: {
      pid: 1234,
      start_time_secs: 1_766_700_000,
      executable_path: "C:\\Program Files\\Agent\\agy.exe",
      cpu_percent: 2.0,
      memory_bytes: 1024,
    },
    started_at_ms: 1_766_700_000_000,
    updated_at_ms: 1_766_700_005_000,
    completed_at_ms: null,
    ...overrides,
  };
}

function sampleSnapshot(): PollStateSnapshot {
  return {
    events: [],
    last_seq: 42,
    agents: [sampleAgent()],
    alerts: [],
    canvas_nodes: [],
    quotas: [{ name: "gemini-5h", remaining_percent: 82.5, reset_at_ms: null, updated_at_ms: 100 }],
    verifier: {
      active: true,
      mode: "deterministic_only",
      last_check_ms: 100,
      active_rules_count: 5,
      active_alerts_count: 0,
      current_target: "agent-1",
    },
    allowed_tasks: [
      {
        id: "safe-task",
        label: "Safe Task",
        description: "Test",
        timeout_seconds: 60,
        max_concurrent: 1,
        cooldown_seconds: 0,
      },
    ],
  };
}

test("isSafeHttpUrl allows only http/https without credentials or whitespace", () => {
  assert.equal(isSafeHttpUrl("http://127.0.0.1:4780/"), true);
  assert.equal(isSafeHttpUrl("https://docs.rs/preact/latest"), true);
  assert.equal(isSafeHttpUrl("javascript:alert(1)"), false);
  assert.equal(isSafeHttpUrl("data:text/html,<script>alert(1)</script>"), false);
  assert.equal(isSafeHttpUrl("file:///C:/Windows/System32"), false);
  assert.equal(isSafeHttpUrl("https://user:pass@example.com"), false);
  assert.equal(isSafeHttpUrl("https://exa mple.com"), false);
  assert.equal(isSafeHttpUrl("https://evil.com\\path"), false);
  assert.equal(isSafeHttpUrl(""), false);
  assert.equal(isSafeHttpUrl(null), false);
});

test("source files contain zero innerHTML or dangerouslySetInnerHTML", () => {
  const srcDir = path.resolve(import.meta.dirname, "../src");
  const files = fs.readdirSync(srcDir, { recursive: true }) as string[];
  for (const rel of files) {
    if (!rel.endsWith(".ts") && !rel.endsWith(".tsx")) continue;
    const content = fs.readFileSync(path.join(srcDir, rel), "utf8");
    assert.equal(
      content.includes("innerHTML") || content.includes("dangerouslySetInnerHTML"),
      false,
      `Unsafe DOM injection found in ${rel}`,
    );
  }
});

test("active-only dashboard hides unpinned completed/stopped sessions unless pinned or alerted", () => {
  const now = 1_766_800_000_000;
  const oldDone = sampleAgent({
    id: "old-1",
    status: "completed",
    completed_at_ms: now - TWO_HOURS_MS - 1_000,
    updated_at_ms: now - TWO_HOURS_MS - 1_000,
  });
  const recentDone = sampleAgent({
    id: "recent-1",
    status: "completed",
    completed_at_ms: now - 60_000,
    updated_at_ms: now - 60_000,
  });
  const stoppedAgent = sampleAgent({
    id: "stopped-1",
    status: "stopped",
    completed_at_ms: now - 10_000,
    updated_at_ms: now - 10_000,
  });
  const idleAgent = sampleAgent({ id: "idle-1", status: "idle" });
  const blockedAgent = sampleAgent({ id: "blocked-1", status: "blocked_auth" });
  const activeAgent = sampleAgent({ id: "active-1", status: "active" });

  const unacked = new Set<string>(["stopped-1"]);
  assert.equal(isVisibleOnCanvas(oldDone, undefined, unacked, now), false);
  assert.equal(isDashboardActiveAgent(oldDone, undefined, unacked), false);
  assert.equal(isVisibleOnCanvas(recentDone, undefined, unacked, now), false);
  assert.equal(isDashboardActiveAgent(recentDone, undefined, unacked), false);

  assert.equal(
    isVisibleOnCanvas(
      oldDone,
      { agent_id: "old-1", x: 0, y: 0, pinned: true, hidden: false, updated_at_ms: now },
      unacked,
      now,
    ),
    true,
  );
  assert.equal(
    isDashboardActiveAgent(
      oldDone,
      { agent_id: "old-1", x: 0, y: 0, pinned: true, hidden: false, updated_at_ms: now },
      unacked,
    ),
    true,
  );
  assert.equal(
    isDashboardActiveAgent(
      oldDone,
      { agent_id: "old-1", x: 0, y: 0, pinned: true, hidden: true, updated_at_ms: now },
      unacked,
    ),
    false,
  );

  // Unacked alert keeps stopped/completed visible until acknowledged.
  assert.equal(isVisibleOnCanvas(stoppedAgent, undefined, unacked, now), true);
  assert.equal(isDashboardActiveAgent(stoppedAgent, undefined, unacked), true);

  // Live statuses stay visible unless explicitly hidden.
  for (const agent of [activeAgent, idleAgent, blockedAgent]) {
    assert.equal(isVisibleOnCanvas(agent, undefined, unacked, now), true);
    assert.equal(isDashboardActiveAgent(agent, undefined, unacked), true);
    assert.equal(
      isVisibleOnCanvas(
        agent,
        { agent_id: agent.id, x: 0, y: 0, pinned: false, hidden: true, updated_at_ms: now },
        unacked,
        now,
      ),
      false,
    );
  }
});

test("state reducer applies snapshots and incremental events", () => {
  let state = createInitialDashboardState();
  state = applySnapshot(state, sampleSnapshot());
  assert.equal(state.agents.length, 1);
  assert.equal(state.lastSeq, 42);

  state = applyIncrementalEvent(state, {
    seq: 43,
    timestamp_ms: 1_766_700_006_000,
    provider: "antigravity_transcript",
    agent_id: "agent-1",
    kind: {
      type: "status_changed",
      status: "blocked_auth",
      reason: "OAuth login required",
    },
  });
  assert.equal(state.agents[0]?.status, "blocked_auth");
  assert.equal(state.agents[0]?.blocked_reason, "OAuth login required");
  assert.equal(state.lastSeq, 43);
});

test("MCP App transport mode connects, polls app_poll_state, and forwards control tools", async () => {
  const calls: Array<{ name: string; arguments?: Record<string, unknown> }> = [];
  const snapshots: PollStateSnapshot[] = [];
  const modes: string[] = [];
  let themeApplied = false;

  const mockApp: McpAppClientLike = {
    async connect() {},
    getHostContext() {
      return { theme: "dark" };
    },
    async callServerTool(params) {
      calls.push(params);
      if (params.name === "app_poll_state") {
        return { content: [{ type: "text", text: JSON.stringify(sampleSnapshot()) }] };
      }
      if (params.name === "app_get_audit_log") {
        return { content: [{ type: "text", text: "[]" }] };
      }
      return { content: [{ type: "text", text: JSON.stringify({ ok: true }) }] };
    },
  };

  const transport = createDualTransport(
    {
      onModeChange: (m, s) => modes.push(`${m}:${s}`),
      onSnapshot: (snap) => snapshots.push(snap),
      onEvent: () => {},
    },
    {
      isEmbeddedIframe: () => true,
      createMcpApp: () => mockApp,
      applyTheme: () => {
        themeApplied = true;
      },
      pollIntervalMs: 60_000,
    },
  );

  await transport.start();
  assert.equal(transport.mode, "mcp-app");
  assert.equal(themeApplied, true);
  assert.equal(snapshots.length, 1);
  assert.equal(calls[0]?.name, "app_poll_state");

  await transport.stopAgent("agent-1", "Confirmed HITL");
  assert.equal(calls[1]?.name, "stop_agent");
  assert.deepEqual(calls[1]?.arguments, { agent_id: "agent-1", reason: "Confirmed HITL" });

  await transport.updateCanvasLayout([
    { agent_id: "agent-1", x: 100, y: 200, pinned: true, hidden: false, updated_at_ms: 1 },
  ]);
  assert.equal(calls[3]?.name, "app_update_canvas_layout");

  await transport.fetchAuditLog(20);
  assert.equal(calls[4]?.name, "app_get_audit_log");
  assert.ok(modes.includes("mcp-app:connected"));
  transport.stop();
});

test("openExternalUrl rejects dangerous URL schemes and permits safe https URLs", async () => {
  const opened: string[] = [];
  const mockApp: McpAppClientLike = {
    async connect() {},
    async callServerTool(params) {
      if (params.name === "app_poll_state") {
        return { content: [{ type: "text", text: JSON.stringify(sampleSnapshot()) }] };
      }
      return { content: [{ type: "text", text: "{}" }] };
    },
    async openLink({ url }) {
      opened.push(url);
      return {};
    },
  };

  const transport = createDualTransport(
    {
      onModeChange: () => {},
      onSnapshot: () => {},
      onEvent: () => {},
    },
    {
      isEmbeddedIframe: () => true,
      createMcpApp: () => mockApp,
      pollIntervalMs: 60_000,
    },
  );

  await transport.start();
  await assert.rejects(() => transport.openExternalUrl("javascript:alert(1)"), /bloqueada/i);
  await assert.rejects(() => transport.openExternalUrl("file:///C:/Windows/System32"), /bloqueada/i);
  await assert.rejects(
    () => transport.openExternalUrl("data:text/html,<script>alert(1)</script>"),
    /bloqueada/i,
  );
  assert.equal(opened.length, 0);

  await transport.openExternalUrl("https://docs.rs/preact/latest");
  assert.deepEqual(opened, ["https://docs.rs/preact/latest"]);
  transport.stop();
});

test("Standalone transport mode detects 401 locked state and posts actions over HTTP", async () => {
  const modes: string[] = [];
  let lockedCalls = 0;

  const lockedTransport = createDualTransport(
    {
      onModeChange: (m, s) => modes.push(`${m}:${s}`),
      onSnapshot: () => {},
      onEvent: () => {},
    },
    {
      isEmbeddedIframe: () => false,
      fetchFn: async () => {
        lockedCalls += 1;
        return new Response("Unauthorized", { status: 401 });
      },
    },
  );

  await lockedTransport.start();
  assert.equal(lockedCalls, 1);
  assert.ok(modes.includes("websocket:locked"));
  lockedTransport.stop();

  const fetchCalls: Array<{ url: string; method: string; body?: string }> = [];
  const fakeWsListeners = new Map<string, Array<(ev: unknown) => void>>();
  const fakeWs = {
    readyState: 1,
    addEventListener(type: string, fn: (ev: unknown) => void) {
      const list = fakeWsListeners.get(type) ?? [];
      list.push(fn);
      fakeWsListeners.set(type, list);
    },
    close() {},
  } as unknown as WebSocket;

  const wsTransport = createDualTransport(
    {
      onModeChange: () => {},
      onSnapshot: () => {},
      onEvent: () => {},
    },
    {
      isEmbeddedIframe: () => false,
      getLocation: () => ({ host: "127.0.0.1:4780", protocol: "http:" }),
      createWebSocket: () => fakeWs,
      fetchFn: async (input, init) => {
        const url = String(input);
        fetchCalls.push({
          url,
          method: init?.method ?? "GET",
          body: typeof init?.body === "string" ? init.body : undefined,
        });
        if (url.startsWith("/api/state")) {
          return new Response(JSON.stringify(sampleSnapshot()), { status: 200 });
        }
        return new Response(JSON.stringify({ ok: true }), { status: 200 });
      },
    },
  );

  await wsTransport.start();
  await wsTransport.stopAgent("agent-1", "User confirmed");
  await wsTransport.launchAllowedTask("safe-task");
  await wsTransport.ackAlert("alert-1");
  await wsTransport.updateCanvasLayout([
    { agent_id: "agent-1", x: 10, y: 20, pinned: false, hidden: false, updated_at_ms: 1 },
  ]);

  assert.equal(fetchCalls[1]?.url, "/api/actions/stop");
  assert.equal(fetchCalls[1]?.method, "POST");
  assert.equal(fetchCalls[3]?.url, "/api/actions/launch");
  assert.equal(fetchCalls[5]?.url, "/api/actions/ack");
  assert.equal(fetchCalls[7]?.url, "/api/canvas");
  wsTransport.stop();
});

test("computeAutoLayout distributes standalone roots in a 3-column grid and keeps parent-child trees", () => {
  const agents: AgentNode[] = [
    sampleAgent({ id: "tree-parent", updated_at_ms: 5000 }),
    sampleAgent({ id: "tree-child", parent_id: "tree-parent", updated_at_ms: 4900 }),
    sampleAgent({ id: "solo-old", updated_at_ms: 1000 }),
    sampleAgent({ id: "solo-new", updated_at_ms: 4000 }),
    sampleAgent({ id: "solo-2", updated_at_ms: 3000 }),
    sampleAgent({ id: "solo-3", updated_at_ms: 2000 }),
    sampleAgent({ id: "solo-4", updated_at_ms: 1500 }),
  ];

  const pos = computeAutoLayout(agents);
  assert.ok((pos["tree-child"]?.x ?? 0) > (pos["tree-parent"]?.x ?? 0));

  const soloNew = pos["solo-new"];
  const solo2 = pos["solo-2"];
  const solo3 = pos["solo-3"];
  const solo4 = pos["solo-4"];
  const soloOld = pos["solo-old"];
  assert.ok(soloNew && solo2 && solo3 && solo4 && soloOld);
  // First 3 solo roots share row below tree with distinct x columns
  assert.equal(soloNew.y, solo2.y);
  assert.equal(solo2.y, solo3.y);
  assert.ok(soloNew.x < solo2.x && solo2.x < solo3.x);
  // 4th and 5th wrap to next row
  assert.ok(solo4.y > soloNew.y);
  assert.equal(solo4.x, soloNew.x);
  assert.equal(soloOld.y, solo4.y);
  assert.ok((pos["tree-parent"]?.y ?? 9999) < soloNew.y);
});

test("isRootSidebarAgent excludes subagents and alert_resolved updates open alerts live", () => {
  const unacked = new Set<string>();
  const root = sampleAgent({ id: "root-1", parent_id: null, status: "active" });
  const sub = sampleAgent({ id: "sub-1", parent_id: "root-1", status: "active" });
  assert.equal(isRootSidebarAgent(root, undefined, unacked), true);
  assert.equal(isRootSidebarAgent(sub, undefined, unacked), false);

  let state = createInitialDashboardState();
  state = applySnapshot(state, {
    ...sampleSnapshot(),
    subagent_counts: { "root-1": { total: 2, completed: 1 } },
    alerts: [
      {
        id: "al-1",
        agent_id: "root-1",
        rule_id: "step_timeout",
        severity: "warning",
        title: "Timeout",
        detail: "stale",
        created_at_ms: 100,
        acknowledged: false,
        acknowledged_at_ms: null,
        resolved: false,
        resolved_at_ms: null,
        resolution_reason: null,
      },
    ],
  });
  assert.equal(state.subagentCounts["root-1"]?.completed, 1);
  assert.equal(isOpenAlert(state.alerts[0]!), true);

  state = applyIncrementalEvent(state, {
    seq: 44,
    timestamp_ms: 200,
    provider: { external: "verifier" },
    agent_id: "root-1",
    kind: {
      type: "alert_resolved",
      agent_id: "root-1",
      rule_id: "step_timeout",
      resolved_at_ms: 200,
      reason: "Sesión finalizada",
    },
  });
  assert.equal(isOpenAlert(state.alerts[0]!), false);
  assert.equal(state.alerts[0]?.resolved, true);
  assert.equal(state.alerts[0]?.resolution_reason, "Sesión finalizada");
});

test("fetchSubagents uses get_subagents in MCP App mode and /api/subagents in HTTP mode", async () => {
  const mcpCalls: string[] = [];
  const mockApp: McpAppClientLike = {
    async connect() {},
    async callServerTool(params) {
      mcpCalls.push(params.name);
      if (params.name === "app_poll_state") {
        return { content: [{ type: "text", text: JSON.stringify(sampleSnapshot()) }] };
      }
      if (params.name === "get_subagents") {
        return {
          content: [
            {
              type: "text",
              text: JSON.stringify([sampleAgent({ id: "sub-1", parent_id: "agent-1" })]),
            },
          ],
        };
      }
      return { content: [{ type: "text", text: "[]" }] };
    },
  };
  const mcpTransport = createDualTransport(
    { onModeChange: () => {}, onSnapshot: () => {}, onEvent: () => {} },
    { isEmbeddedIframe: () => true, createMcpApp: () => mockApp, pollIntervalMs: 60_000 },
  );
  await mcpTransport.start();
  const mcpSubs = await mcpTransport.fetchSubagents("agent-1");
  assert.equal(mcpSubs[0]?.id, "sub-1");
  assert.ok(mcpCalls.includes("get_subagents"));
  mcpTransport.stop();

  const seenUrls: string[] = [];
  const wsTransport = createDualTransport(
    { onModeChange: () => {}, onSnapshot: () => {}, onEvent: () => {} },
    {
      isEmbeddedIframe: () => false,
      getLocation: () => ({ host: "127.0.0.1:4780", protocol: "http:" }),
      createWebSocket: () =>
        ({ readyState: 1, addEventListener() {}, close() {} }) as unknown as WebSocket,
      fetchFn: async (input) => {
        const url = String(input);
        seenUrls.push(url);
        if (url.startsWith("/api/state")) {
          return new Response(JSON.stringify(sampleSnapshot()), { status: 200 });
        }
        return new Response(JSON.stringify([sampleAgent({ id: "sub-2", parent_id: "agent-1" })]), {
          status: 200,
        });
      },
    },
  );
  await wsTransport.start();
  const httpSubs = await wsTransport.fetchSubagents("agent-1");
  assert.equal(httpSubs[0]?.id, "sub-2");
  assert.ok(seenUrls.some((u) => u === "/api/subagents?parent_id=agent-1"));
  wsTransport.stop();
});

test("isLiveWorkingStatus excludes idle and terminal statuses", () => {
  assert.equal(isLiveWorkingStatus("active"), true);
  assert.equal(isLiveWorkingStatus("blocked_auth"), true);
  assert.equal(isLiveWorkingStatus("open_question"), true);
  assert.equal(isLiveWorkingStatus("error"), true);
  assert.equal(isLiveWorkingStatus("idle"), false);
  assert.equal(isLiveWorkingStatus("completed"), false);
  assert.equal(isLiveWorkingStatus("stopped"), false);
});

test("findNearestFreeSlot places at center when clear and avoids collisions when occupied", () => {
  const free = findNearestFreeSlot({ x: 500, y: 400 }, []);
  assert.deepEqual(free, { x: 352, y: 310 });

  const avoided = findNearestFreeSlot({ x: 500, y: 400 }, [free]);
  assert.notDeepEqual(avoided, free);
  assert.ok(
    Math.abs(avoided.x - free.x) >= CANVAS_COL_STEP ||
      Math.abs(avoided.y - free.y) >= CANVAS_ROW_STEP,
  );
});

test("resolveCanvasPositions anchors subagents in compact 3-row columns beside their parent", () => {
  const parent = sampleAgent({ id: "root", parent_id: null, status: "active" });
  const children = [1, 2, 3, 4, 5].map((i) =>
    sampleAgent({
      id: `sub-${i}`,
      parent_id: "root",
      status: i === 1 ? "active" : "completed",
      updated_at_ms: 1000 + i,
    }),
  );
  const canvasNodes = {
    root: { agent_id: "root", x: 400, y: 300, pinned: true, hidden: false, updated_at_ms: 1 },
    // Unpinned stale coordinates on a subagent must be ignored in favor of parent-anchored layout.
    "sub-2": {
      agent_id: "sub-2",
      x: 50,
      y: 2800,
      pinned: false,
      hidden: false,
      updated_at_ms: 1,
    },
  };

  const pos = resolveCanvasPositions([parent, ...children], canvasNodes, {});
  assert.deepEqual(pos["root"], { x: 400, y: 300 });
  // Active subagent placed first in column 1 directly to the right of root.
  assert.equal(pos["sub-1"]?.x, 400 + CANVAS_COL_STEP);
  // 4th and 5th children wrap into column 2 instead of stretching far downward.
  const col1 = children.filter((c) => pos[c.id]?.x === 400 + CANVAS_COL_STEP);
  const col2 = children.filter((c) => pos[c.id]?.x === 400 + CANVAS_COL_STEP * 2);
  assert.equal(col1.length, 3);
  assert.equal(col2.length, 2);
  assert.ok(Math.abs((pos["sub-2"]?.y ?? 9999) - 300) <= CANVAS_ROW_STEP);

  // Dragging the parent drags unpinned subagents along with it.
  const dragged = resolveCanvasPositions([parent, ...children], canvasNodes, {
    root: { x: 800, y: 600 },
  });
  assert.equal(dragged["sub-1"]?.x, 800 + CANVAS_COL_STEP);
});
