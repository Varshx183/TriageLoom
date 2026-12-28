"use client";
import { BehaviorPanel } from "./Behavior";
import { Assurance } from "./Assurance";
import { Copilot } from "./Copilot";
import { useState, useEffect, useRef } from "react";
import {
  LayoutDashboard,
  Globe2,
  ScanLine,
  Server,
  MailWarning,
  Radio,
  FolderSearch,
  Sparkles,
  ListChecks,
  Files,
  Activity,
  Settings,
  Search,
  Menu,
  X,
  ChevronRight,
  RefreshCw,
  ArrowUpRight,
  CalendarDays,
  LockKeyhole,
  LogOut,
  Send,
  Download,
  Plus,
  Check,
} from "lucide-react";
import {
  AreaChart,
  Area,
  CartesianGrid,
  XAxis,
  YAxis,
  Tooltip,
  ResponsiveContainer,
  PieChart,
  Pie,
  Cell,
} from "recharts";
const pages = [
  "Overview",
  "Threat Intelligence",
  "Vulnerability Center",
  "Asset Inventory",
  "Phishing Lab",
  "SOC Alerts",
  "Investigations",
  "AI Analyst",
  "Remediation Queue",
  "Reports",
  "Source & Agent Health",
  "Settings",
];
const icons = [
  LayoutDashboard,
  Globe2,
  ScanLine,
  Server,
  MailWarning,
  Radio,
  FolderSearch,
  Sparkles,
  ListChecks,
  Files,
  Activity,
  Settings,
];
const kinds = [
  "",
  "intel",
  "cve",
  "asset",
  "phish",
  "event",
  "case",
  "",
  "task",
  "report",
  "health",
  "audit",
];
const colors = ["#ff637d", "#ffab65", "#ebce6b", "#55b5ff"],
  levels = ["Critical", "High", "Medium", "Low"];
const columns: Record<string, string[]> = {
  intel: ["source", "published"],
  cve: ["cvss", "epss", "kev", "fceb_due"],
  asset: ["importance", "external", "findings"],
  phish: ["score", "status", "at"],
  event: ["severity", "asset", "source", "at"],
  case: ["severity", "owner", "status", "at"],
  task: ["asset", "score", "status"],
  report: ["alerts", "phishing", "at"],
  health: ["status", "count", "success"],
  history: ["status", "count", "at"],
  run: ["adapter", "status", "at"],
  audit: ["actor", "target", "at"],
};
const labels: Record<string, string> = {
  cvss: "CVSS",
  epss: "EPSS",
  kev: "KEV",
  fceb_due: "FCEB due",
  external: "Internet exposed",
  at: "Time",
  success: "Last success",
  count: "Records",
};
type Row = {
  id: string;
  title: string;
  kind: string;
  at: string;
  [key: string]: any;
};
import { Inbox, SignalPanel, type Signals, type Technique } from "./Signals";
type Overview = {
  sensor: null | {
    signals?: Signals;
    online: boolean;
    last_alert?: string;
    last_endpoint?: string;
    accepted: number;
    rejected: number;
    backlog: number;
  };
  scope: "live" | "all";
  role: string;
  roles: string[];
  provider: string;
  alerts: number;
  assets: number;
  cves: number;
  cases: number;
  pending: number;
  recent: Row[];
  health: Row[];
  timeline: { date: string; alerts: number; high: number }[];
  distribution: Record<string, number>;
};
import { ModelReview, type Assessment } from "./ModelReview";
type Detail = {
  mapping?: Technique[];
  record: Row;
  related: Row[];
  history: Row[];
  assessment?: Assessment | null;
  review_status?: string | null;
};
const date = (v: string) =>
  new Date(v).toLocaleString("en-US", {
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
  });
function value(k: string, v: any) {
  if (v == null) return "Unknown";
  if (["at", "success", "attempt"].includes(k)) return date(v);
  if (k === "severity")
    return (
      <span className="badge" style={{ color: colors[levels.indexOf(v)] }}>
        {v}
      </span>
    );
  if (typeof v === "object")
    return (
      <span className="mono">
        {Array.isArray(v) && !v.some((x) => typeof x === "object")
          ? v.join(", ") || "None"
          : JSON.stringify(v, null, 2)}
      </span>
    );
  return typeof v === "boolean" ? (v ? "Yes" : "No") : String(v);
}
import { Briefing, type BriefData } from "./Briefing";
function Brand() {
  return (
    <div className="brand">
      <img width="34" height="34" src="/loom.svg" alt="" />
      <span>
        Triage<b>Loom</b>
      </span>
    </div>
  );
}
export default function Home() {
  const [scope, setScope] = useState("");
  const [brief, setBrief] = useState<BriefData>();
  const [key, setKey] = useState(""),
    [token, login] = useState(""),
    [o, setO] = useState<Overview>(),
    [error, err] = useState(""),
    [busy, wait] = useState(false);
  const [p, page] = useState(0),
    [days, range] = useState("14"),
    [list, rows] = useState<{ items: Row[]; total: number }>(),
    [pg, num] = useState(1),
    [q, search] = useState(""),
    [tab, switchTab] = useState("");
  const [drawer, show] = useState<Detail>(),
    [input, write] = useState(""),
    [note, memo] = useState(""),
    [menu, toggle] = useState(false),
    [revision, reload] = useState(0),
    [notice, tell] = useState("");
  const dialog = useRef<HTMLDialogElement>(null),
    kind = tab || kinds[p];
  async function api(path: string, body?: unknown, auth = token) {
    const r = await fetch("http://" + location.hostname + ":8000/" + path, {
      headers: {
        Authorization: "Bearer " + auth,
        ...(body ? { "Content-Type": "application/json" } : {}),
      },
      method: body ? "POST" : "GET",
      body: body ? JSON.stringify(body) : undefined,
      signal: AbortSignal.timeout(path === "ask" ? 75000 : 20000),
    });
    if (r.status === 401 && token) endSession();
    if (!r.ok)
      throw Error(
        (await r.json().catch(() => ({}))).detail || "Service unavailable",
      );
    return r.json();
  }
  async function run(fn: () => Promise<void>) {
    wait(true);
    err("");
    tell("");
    try {
      await fn();
    } catch (e: any) {
      err(e.message);
    } finally {
      wait(false);
    }
  }
  function endSession() {
    login("");
    setO(undefined);
    show(undefined);
    try {
      for (const key of Object.keys(sessionStorage))
        if (key.startsWith("tl-chat-") || key.startsWith("siq-chat-"))
          sessionStorage.removeItem(key);
    } catch {
      // Privacy settings may deny storage access. Still discard the session.
    }
    location.reload();
  }
  function go(i: number, filter = "") {
    page(i);
    toggle(false);
    show(undefined);
    switchTab("");
    search(filter);
    num(1);
    rows(undefined);
    write("");
    memo("");
    tell("");
    err("");
    if (i === p) reload((x) => x + 1);
  }
  useEffect(() => {
    if (!token || (p !== 0 && p !== 1)) return;
    let active = true;
    const update = () =>
      api("briefing")
        .then((data) => {
          if (active) setBrief(data);
        })
        .catch(() => {
          if (active)
            err("Unable to refresh the daily review. Check source health.");
        });
    update();
    const timer = setInterval(update, 60000);
    return () => {
      active = false;
      clearInterval(timer);
    };
  }, [token, p, revision]);
  useEffect(() => {
    if (!token) return;
    let live = true;
    const update = () =>
      api("overview?days=" + days + (scope ? "&scope=" + scope : ""))
        .then((x) => {
          if (live) setO(x);
        })
        .catch((e) => {
          if (live) err(e.message);
        });
    update();
    const timer = setInterval(update, 10000);
    return () => {
      live = false;
      clearInterval(timer);
    };
  }, [days, revision, token, scope]);
  useEffect(() => {
    if (!token || !kind) return;
    let live = true;
    rows(undefined);
    const update = () =>
      api(
        "list/" +
          kind +
          "?page=" +
          pg +
          "&q=" +
          encodeURIComponent(q) +
          (scope ? "&scope=" + scope : ""),
      )
        .then((x) => {
          if (live) rows(x);
        })
        .catch((e) => {
          if (live) err(e.message);
        });
    const timer = setTimeout(update, 180);
    const poll = ["event", "case", "task"].includes(kind)
      ? setInterval(update, 10000)
      : undefined;
    return () => {
      live = false;
      clearTimeout(timer);
      clearInterval(poll);
    };
  }, [kind, q, pg, revision, token, scope]);
  useEffect(() => {
    if (!drawer?.record.origin || drawer.record.kind !== "case" || busy) return;
    const id = drawer.record.id;
    let active = true;
    async function refresh() {
      try {
        // An evidence check can withdraw a review without changing record.at.
        const next = await api("detail/" + encodeURIComponent(id));
        if (active) show((prev) => (prev?.record.id === id ? next : prev));
      } catch {
        if (active) err("Case refresh failed");
      }
      if (active) timer = setTimeout(refresh, 10000);
    }
    let timer = setTimeout(refresh, 10000);
    return () => {
      active = false;
      clearTimeout(timer);
    };
  }, [drawer?.record.id, busy, token]);
  useEffect(() => {
    if (drawer) dialog.current?.showModal();
    else dialog.current?.close();
  }, [drawer]);
  async function detail(id: string) {
    show(await api("detail/" + encodeURIComponent(id)));
    memo("");
    dialog.current?.scrollTo(0, 0);
  }
  function command(action: string, k = drawer?.record.id || "") {
    run(async () => {
      const result = await api("command", { action, key: k, value: note });
      if (result.id) await detail(result.id);
      else {
        tell("Refresh queued. Reload to see the result.");
        show(undefined);
      }
      reload((x) => x + 1);
    });
  }
  const errorBox = error && <div role="alert">{error}</div>;
  if (!o)
    return (
      <main className="login">
        <form
          className="card entry"
          onSubmit={(e) => {
            e.preventDefault();
            run(async () => {
              setO(await api("overview?days=" + days, undefined, key));
              login(key);
              setKey("");
            });
          }}
        >
          <Brand />
          <h1>Analyst sign in</h1>
          <p>Use your local access key from the project’s .env file.</p>
          <input
            aria-label="Access key"
            autoComplete="current-password"
            required
            type="password"
            placeholder="Access key"
            value={key}
            onChange={(e) => setKey(e.target.value)}
          />
          {errorBox}
          <button className="primary" disabled={busy}>
            <LockKeyhole /> {busy ? "Connecting…" : "Open workspace"}
          </button>
        </form>
      </main>
    );
  const admin = o.role === "admin",
    can = o.role !== "view",
    d = drawer?.record;
  function table(items: Row[], type: string) {
    if (!items.length) return <p className="empty">No matching records</p>;
    return (
      <div className="scroll">
        <table>
          <thead>
            <tr>
              <th>
                {type === "event"
                  ? "Alert"
                  : type === "cve"
                    ? "Vulnerability"
                    : "Record"}
              </th>
              {columns[type].map((c) => (
                <th key={c}>{labels[c] || c}</th>
              ))}
              <th />
            </tr>
          </thead>
          <tbody>
            {items.map((x) => (
              <tr key={x.id} onClick={() => run(() => detail(x.id))}>
                <td>
                  <button className="link">
                    {type === "event" && <Radio size={16} />}
                    <span>
                      {type === "cve" && <b>{x.id} · </b>}
                      {x.title}
                      {x.triage === "Likely false positive" && (
                        <small
                          style={{ display: "block", color: "var(--mint)" }}
                        >
                          Likely false positive
                        </small>
                      )}
                    </span>
                  </button>
                </td>
                {columns[type].map((c) => (
                  <td key={c}>{value(c, x[c])}</td>
                ))}
                <td>
                  <ChevronRight size={15} />
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    );
  }
  const stats = [
    ["SOC alerts", o.alerts, Radio, 5, "#5fdfce"],
    ["Catalog CVEs", o.cves, ScanLine, 2, "#9995ff"],
    ["Active cases", o.cases, FolderSearch, 6, "#faaa69"],
    ["Pending approval", o.pending, ListChecks, 8, "#67b8ff"],
  ] as const;
  const stale = o.health.filter(
    (x) =>
      !x.success ||
      Date.now() - Date.parse(x.success) > 86400000 ||
      x.status !== "Healthy",
  ).length;
  const next: Record<string, string> = {
    Open: "Investigating",
    Investigating: "Contained",
    Contained: "Resolved",
    Resolved: "Closed",
    Proposed: "Approved",
    Approved: "Simulated",
  };
  return (
    <div className="shell">
      {menu && (
        <button
          aria-label="Close menu"
          className="veil"
          onClick={() => toggle(false)}
        />
      )}
      <aside className={menu ? "opened" : ""}>
        <Brand />
        <nav>
          {pages.map((name, i) => {
            const Icon = icons[i];
            return (
              <div key={name}>
                {[0, 5, 10].includes(i) && (
                  <small>
                    {i === 0 ? "Monitor" : i === 5 ? "Operations" : "System"}
                  </small>
                )}
                <button
                  className={p === i ? "active" : ""}
                  onClick={() => go(i)}
                >
                  <Icon />
                  {name}
                  {i === 6 && <em>{o.cases}</em>}
                </button>
              </div>
            );
          })}
        </nav>
        <div className="account">
          <div className="avatar">{o.role[0].toUpperCase()}</div>
          <div className="grow capitalize">
            {o.role}
            <p>Local workspace</p>
          </div>
          <button aria-label="Sign out" onClick={endSession}>
            <LogOut />
          </button>
        </div>
      </aside>
      <main>
        <header>
          <button
            className="mobile"
            aria-label="Menu"
            onClick={() => toggle(true)}
          >
            <Menu />
          </button>
          <span className="crumb">
            Workspace <ChevronRight size={14} />
          </span>
          {pages[p]}
          <div className="grow" />
          {o.sensor?.signals && (
            <Inbox
              items={o.sensor.signals.notices}
              open={(id) => run(() => detail(id))}
            />
          )}
          <span className="demo">
            {o.sensor && [0, 5, 6, 7, 8, 9].includes(p)
              ? o.scope === "live"
                ? "Wazuh lab"
                : "All sources"
              : "Lab"}
          </span>
          <button
            title="Refresh data"
            aria-label="Refresh data"
            onClick={() => {
              err("");
              reload((x) => x + 1);
            }}
          >
            <RefreshCw />
          </button>
          <button className="ask" onClick={() => go(7)}>
            <Sparkles />
            Ask AI
          </button>
        </header>
        <div className="content">
          <section className="heading">
            <div>
              <h1>{p === 0 ? "Security overview" : pages[p]}</h1>
              <p>
                {
                  [
                    "Monitor alerts, investigations and response across your lab.",
                    "Advisories and ATT&CK techniques from monitored sources.",
                    "Catalog membership alone does not confirm asset exposure. FCEB dates apply to covered federal agencies.",
                    o.assets + " lab assets · Exact CVE findings only",
                    "Paste redacted headers, email text or URLs. No links are visited.",
                    o.scope === "live"
                      ? "Incoming manager and endpoint alerts. Suspicious activity opens cases automatically."
                      : "Review normalized events or import a single JSON record.",
                    o.scope === "live"
                      ? "Repeated detections are grouped by agent and rule. Verify each finding before containment."
                      : "Open an alert or phishing report to start an investigation.",
                    o.provider === "ollama"
                      ? "Qwen3 4B runs locally. Verify its recommendations against the cited records."
                      : "Ask about local records. Check cited evidence before acting.",
                    "Review proposed tasks. Approved actions are simulated locally.",
                    "Generate and export the current daily intelligence snapshot.",
                    "Feed freshness, synchronization history and analyst traces.",
                    "Session permissions and activity history.",
                  ][p]
                }
              </p>
            </div>
            {p === 0 && (
              <label className="period">
                <CalendarDays />
                <select
                  aria-label="Alert period"
                  value={days}
                  onChange={(e) => range(e.target.value)}
                >
                  {[7, 14, 30].map((n) => (
                    <option value={n} key={n}>
                      Last {n} days
                    </option>
                  ))}
                </select>
              </label>
            )}
            {p === 9 && can && (
              <button className="primary" onClick={() => command("Report")}>
                <Plus />
                Generate report
              </button>
            )}
          </section>
          {!drawer && errorBox}
          {busy && <p role="status">Working…</p>}
          {notice && <p role="status">{notice}</p>}
          {o.sensor && [0, 5, 6, 8, 10].includes(p) && (
            <article className="card bar wazuh-bar">
              <div>
                <h2>
                  <Radio size={18} />
                  {o.sensor.online
                    ? "Wazuh reader online"
                    : "Wazuh reader offline"}
                </h2>
                <p>
                  {o.sensor.accepted ?? 0} collected · {o.sensor.rejected ?? 0}{" "}
                  rejected ·{" "}
                  {o.sensor.last_endpoint
                    ? "Last endpoint alert " + date(o.sensor.last_endpoint)
                    : "Awaiting endpoint alerts"}
                  {o.sensor.backlog > 0 ? " · Catching up" : ""}
                  {o.sensor.last_endpoint &&
                    Date.now() - Date.parse(o.sensor.last_endpoint) > 3600000 &&
                    " · No endpoint alerts for over an hour. Check agent connectivity in Wazuh."}
                </p>
              </div>
              {p !== 10 && (
                <select
                  aria-label="Operations source"
                  value={scope || o.scope}
                  onChange={(e) => {
                    setScope(e.target.value);
                    search("");
                    num(1);
                    rows(undefined);
                  }}
                >
                  <option value="live">Live Wazuh</option>
                  <option value="all">All including demo</option>
                </select>
              )}
            </article>
          )}
          {p === 6 && o.scope === "live" && (
            <BehaviorPanel api={api} open={(id) => run(() => detail(id))} />
          )}
          {o.scope === "live" && o.sensor?.signals && [0, 5, 6].includes(p) && (
            <SignalPanel
              data={o.sensor.signals}
              days={days}
              open={(id) => run(() => detail(id))}
            />
          )}
          {p === 1 && (
            <Briefing
              data={brief}
              compact={false}
              open={(id) => run(() => detail(id))}
              go={go}
            />
          )}
          {p === 0 && (
            <>
              <div className="stats">
                {stats.map(([title, count, Icon, i, color]) => (
                  <button
                    className="card stat"
                    key={title}
                    onClick={() => go(i)}
                  >
                    <span style={{ color }} className="tile">
                      <Icon />
                    </span>
                    <div>
                      {title}
                      <strong>{count.toLocaleString()}</strong>
                    </div>
                    <ArrowUpRight />
                  </button>
                ))}
              </div>
              <Briefing
                data={brief}
                compact
                open={(id) => run(() => detail(id))}
                go={go}
              />
              <div className="charts">
                <article className="card">
                  <div className="bar">
                    <h2>Alert activity</h2>
                    <span className="legend">
                      <i />
                      All alerts
                      <i />
                      High & critical
                    </span>
                  </div>
                  <div className="plot">
                    <ResponsiveContainer width="100%" height="100%">
                      <AreaChart
                        data={o.timeline}
                        margin={{ top: 10, right: 16, left: -22, bottom: 0 }}
                      >
                        <defs>
                          {["#43dfc5", "#9687ff"].map((c, i) => (
                            <linearGradient
                              key={i}
                              id={"fill" + i}
                              x1="0"
                              x2="0"
                              y1="0"
                              y2="1"
                            >
                              <stop stopColor={c} stopOpacity={0.32} />
                              <stop offset="1" stopColor={c} stopOpacity={0} />
                            </linearGradient>
                          ))}
                        </defs>
                        <CartesianGrid
                          vertical={false}
                          stroke="#273341"
                          strokeDasharray="4 4"
                        />
                        <XAxis
                          axisLine={false}
                          tickLine={false}
                          tickMargin={10}
                          dataKey="date"
                          minTickGap={15}
                          tickFormatter={(x) =>
                            new Date(x + "T12:00").toLocaleDateString("en-US", {
                              month: "short",
                              day: "numeric",
                            })
                          }
                        />
                        <YAxis
                          axisLine={false}
                          tickLine={false}
                          allowDecimals={false}
                        />
                        <Tooltip
                          contentStyle={{
                            background: "#111c29",
                            borderColor: "#364457",
                            borderRadius: 8,
                          }}
                        />
                        {["alerts", "high"].map((k, i) => (
                          <Area
                            key={k}
                            type="monotone"
                            dataKey={k}
                            name={i ? "High & critical" : "All alerts"}
                            stroke={i ? "#9687ff" : "#43dfc5"}
                            strokeWidth={2.4}
                            fill={"url(#fill" + i + ")"}
                          />
                        ))}
                      </AreaChart>
                    </ResponsiveContainer>
                  </div>
                </article>
                <article className="card">
                  <div className="bar">
                    <h2>Alert severity</h2>
                  </div>
                  <div className="severity">
                    <div className="donut">
                      <PieChart
                        width={170}
                        height={170}
                        accessibilityLayer={false}
                      >
                        <Pie
                          data={levels.map((name) => ({
                            name,
                            value: o.distribution[name] || 0,
                          }))}
                          dataKey="value"
                          innerRadius={61}
                          outerRadius={78}
                          paddingAngle={3}
                          stroke="none"
                          startAngle={90}
                          endAngle={-270}
                          onClick={(x) => go(5, x.name)}
                        >
                          {colors.map((c) => (
                            <Cell key={c} fill={c} />
                          ))}
                        </Pie>
                      </PieChart>
                      <div>
                        <strong>{o.alerts}</strong>Total alerts
                      </div>
                    </div>
                    <div className="grow">
                      {levels.map((l, i) => (
                        <button key={l} onClick={() => go(5, l)}>
                          <i style={{ background: colors[i] }} />
                          {l}
                          <b>{o.distribution[l] || 0}</b>
                        </button>
                      ))}
                    </div>
                  </div>
                </article>
              </div>
              <article className="card">
                <div className="bar">
                  <h2>Recent alerts</h2>
                  <button className="text" onClick={() => go(5)}>
                    View all alerts <ChevronRight />
                  </button>
                </div>
                {table(o.recent, "event")}
              </article>
              <button className="muted" onClick={() => go(10)}>
                <Activity />
                {stale} feeds stale or awaiting sync · Review health
              </button>
            </>
          )}
          {p === 7 && (
            <Copilot
              api={api}
              token={token}
              roles={o.roles}
              busy={busy}
              run={run}
              open={(id) => run(() => detail(id))}
            />
          )}
          {[3, 4, 5].includes(p) && (p !== 5 || o.scope !== "live") && can && (
            <form
              className="card entry"
              onSubmit={(e) => {
                e.preventDefault();
                run(async () => {
                  const result = await api(
                    p === 4 ? "phish" : p === 3 ? "assets" : "events",
                    p === 4 ? { text: input } : JSON.parse(input),
                  );
                  await detail(result.id);
                  reload((x) => x + 1);
                  write("");
                });
              }}
            >
              {p !== 4 && (
                <button
                  className="text"
                  type="button"
                  onClick={() =>
                    write(
                      JSON.stringify(
                        p === 3
                          ? {
                              name: "lab-app-01",
                              importance: 4,
                              external: false,
                              findings: ["CVE-2099-1001"],
                            }
                          : {
                              source: "Lab",
                              asset: "edge-gw-01",
                              title: "Lab session review",
                              severity: "High",
                              at: new Date().toISOString(),
                            },
                      ),
                    )
                  }
                >
                  Use example JSON
                </button>
              )}
              <textarea
                required
                maxLength={16000}
                placeholder={
                  p === 4 ? "Redacted message or URL" : "Paste normalized JSON"
                }
                value={input}
                onChange={(e) => write(e.target.value)}
              />
              <button disabled={busy} className="primary">
                <Send />
                {p === 4 ? "Analyze locally" : "Import record"}
              </button>
            </form>
          )}
          {p === 11 && (
            <article className="card entry">
              Access level · {o.role}{" "}
              <p>
                Model provider · {o.provider} · Change server configuration in
                .env
              </p>
              <button className="text" onClick={endSession}>
                End session
              </button>
            </article>
          )}
          {p === 10 && (
            <Assurance api={api} open={(id) => run(() => detail(id))} />
          )}
          {p === 10 && (
            <div className="flex gap-3 flex-wrap">
              {["health", "history", "run"].map((x, i) => (
                <button
                  className={kind === x ? "primary" : "period"}
                  key={x}
                  onClick={() => {
                    switchTab(x);
                    search("");
                    num(1);
                  }}
                >
                  {["Feeds", "Sync history", "Agent runs"][i]}
                </button>
              ))}
              <span>{stale} stale or unsynced</span>
            </div>
          )}
          {kind && (
            <article className="card">
              <div className="bar">
                <h2>
                  {p === 11 ? "Audit trail" : (list?.total ?? "…") + " records"}
                </h2>
                <label className="period">
                  <Search />
                  <input
                    type="search"
                    value={q}
                    maxLength={100}
                    placeholder="Search records"
                    onChange={(e) => {
                      search(e.target.value);
                      num(1);
                    }}
                  />
                </label>
              </div>
              {list ? (
                table(list.items, kind)
              ) : (
                <p className="empty">{error ? "Unable to load" : "Loading…"}</p>
              )}
              <div className="pager">
                <button disabled={pg === 1} onClick={() => num(pg - 1)}>
                  Previous
                </button>
                {pg} / {Math.max(1, Math.ceil((list?.total || 0) / 10))}
                <button
                  disabled={pg * 10 >= (list?.total || 0)}
                  onClick={() => num(pg + 1)}
                >
                  Next
                </button>
              </div>
            </article>
          )}
        </div>
      </main>
      <dialog ref={dialog} onClose={() => show(undefined)}>
        {d && drawer && (
          <>
            <div className="bar">
              <b>Record details</b>
              <button aria-label="Close" onClick={() => show(undefined)}>
                <X />
              </button>
            </div>
            <section className="entry">
              <h2>{d.title}</h2>
              {errorBox}
              {d.origin && (
                <div className="wazuh-detail">
                  <b>
                    {d.source} · {d.asset}
                  </b>
                  <p>
                    {d.summary ||
                      d.reason ||
                      "Below the automatic investigation threshold."}
                  </p>
                  {d.kind === "case" && (
                    <p>
                      {d.first_alert && date(d.first_alert)} –{" "}
                      {date(d.last_alert)} · {d.alerts} alerts
                    </p>
                  )}
                  {d.triage && (
                    <p>
                      <strong style={{ color: "var(--mint)" }}>
                        {d.triage}
                      </strong>
                      {d.basis && " · " + d.basis}
                    </p>
                  )}
                  {drawer.review_status && (
                    <p>AI review · {drawer.review_status}</p>
                  )}
                  {drawer.mapping?.map((t) => (
                    <p key={t.id}>
                      <a
                        className="text"
                        href={
                          "https://attack.mitre.org/techniques/" +
                          t.id.replace(".", "/") +
                          "/"
                        }
                        target="_blank"
                        rel="noreferrer"
                      >
                        {t.id} · {t.name} ↗
                      </a>
                      {" · " + t.tactics.join(", ").replaceAll("-", " ")}
                    </p>
                  ))}
                  {d.network && (
                    <p>Network intelligence · {d.network.status}</p>
                  )}
                  {!!d.matches?.length && (
                    <p>
                      Spamhaus DROP · {d.matches.join(", ")}. Verify the
                      connection in Wazuh.
                    </p>
                  )}
                  {d.case && (
                    <button
                      className="text"
                      onClick={() => run(() => detail(d.case))}
                    >
                      Open linked investigation <ChevronRight />
                    </button>
                  )}
                </div>
              )}
              {o.provider === "ollama" &&
                [
                  "case",
                  "event",
                  "phish",
                  "asset",
                  "cve",
                  "intel",
                  "brief",
                  "task",
                ].includes(d.kind) && (
                  <>
                    <ModelReview
                      review={drawer.assessment}
                      open={(id) => run(() => detail(id))}
                    />
                    <button
                      className="primary"
                      disabled={busy}
                      onClick={() =>
                        run(async () => {
                          const assessment = await api("ask", {
                            text: "Review evidence",
                            record: d.id,
                          });
                          show((prev) =>
                            prev?.record.id === d.id
                              ? { ...prev, assessment }
                              : prev,
                          );
                        })
                      }
                    >
                      <Sparkles />
                      {busy ? "Analyzing…" : "Analyze with Qwen3"}
                    </button>
                  </>
                )}
              {can && !d.case && ["event", "phish"].includes(d.kind) && (
                <button
                  className="primary"
                  onClick={() => command("Investigate")}
                >
                  Investigate
                </button>
              )}
              {admin && d.kind === "health" && (
                <button
                  className="primary"
                  onClick={() => command("Refresh", d.title)}
                >
                  Refresh feed
                </button>
              )}
              {d.kind === "report" && (
                <button
                  className="primary"
                  onClick={() => {
                    const a = document.createElement("a");
                    a.href = URL.createObjectURL(
                      new Blob([JSON.stringify(d, null, 2)], {
                        type: "application/json",
                      }),
                    );
                    a.download = "intelligence.json";
                    a.click();
                    setTimeout(() => URL.revokeObjectURL(a.href), 1000);
                  }}
                >
                  <Download />
                  Export JSON
                </button>
              )}
              {can && d.kind === "case" && (
                <div className="flex flex-wrap gap-3">
                  <input
                    placeholder="Analyst alias or note"
                    value={note}
                    maxLength={1000}
                    onChange={(e) => memo(e.target.value)}
                  />
                  <button onClick={() => command("Assign")}>Assign</button>
                  <button onClick={() => command("Note")}>Add note</button>
                </div>
              )}
              {next[d.status] &&
                ((d.kind === "case" && can) ||
                  (d.kind === "task" && admin)) && (
                  <button
                    className="primary"
                    disabled={busy}
                    onClick={() => command(next[d.status])}
                  >
                    <Check />
                    {d.kind === "task"
                      ? d.status === "Proposed"
                        ? "Approve task"
                        : "Simulate locally"
                      : "Move to " + next[d.status]}
                  </button>
                )}
              {Object.entries(d)
                .filter(
                  ([k]) =>
                    k !== "title" &&
                    !(
                      d.origin && ["bucket", "evidence", "summary"].includes(k)
                    ),
                )
                .map(([k, v]) => (
                  <div className="field" key={k}>
                    <p>{labels[k] || k}</p>
                    <div>{value(k, v)}</div>
                  </div>
                ))}
              {drawer.related.length > 0 && <h2>Related evidence</h2>}
              {drawer.related.map((x) => (
                <button
                  key={x.id}
                  className="text"
                  onClick={() => run(() => detail(x.id))}
                >
                  {date(x.at)} · {x.title}
                </button>
              ))}
              {drawer.history.map((x) => (
                <div key={x.id}>
                  {date(x.at)} · {x.actor} · {x.title} {x.detail}
                </div>
              ))}
            </section>
          </>
        )}
      </dialog>
    </div>
  );
}
