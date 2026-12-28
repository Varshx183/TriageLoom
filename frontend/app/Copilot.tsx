import { BehaviorResults, type BehaviorData } from "./Behavior";
import { Quality, type Snapshot } from "./Assurance";
import { useEffect, useRef, useState } from "react";
import {
  ArrowUp,
  Plus,
  Sparkles,
  History,
  Paperclip,
  CornerDownRight,
} from "lucide-react";
import { ModelReview } from "./ModelReview";

type Link = {
  id: string;
  title: string;
  reason?: string;
  status: string;
  at: string;
};
type Investigation = {
  intent: string;
  case: Link;
  asset: string;
  severity: string;
  rule: string;
  techniques: string[];
  expected: number;
  linked_alerts: number;
  sample_size: number;
  patterns: Record<string, number>;
  history: string;
  prior: Link[];
  related: Link[];
  alternatives: Link[];
  task?: Link;
  timeline: { id: string; at: string; label: string; basis: string }[];
};
type Turn = {
  behavior?: BehaviorData;
  assurance?: Snapshot;
  question: string;
  role: string;
  adapter: string;
  focus?: string;
  summary?: string;
  missing: string;
  inference?: string;
  investigation?: Investigation;
  assessment?: React.ComponentProps<typeof ModelReview>["review"];
  claims: { evidence: string; fact: string; citations: string[] }[];
};
type Thread = { id: string; turns: Turn[] };
const prompts = [
  "Investigate LSASS access",
  "Review Linux alerts",
  "Show attack chains",
  "Behavioral anomalies",
  "AI health",
  "Open cases",
  "PowerShell alerts",
  "Daily threat vectors",
  "Affected assets",
  "Phishing findings",
  "Recommended mitigations",
  "Current threats",
  "Daily score outliers",
];
const follow = [
  "Has this happened before?",
  "Show the timeline",
  "Why was this flagged?",
  "What should I check next?",
];
const stamp = (at: string) => new Date(at).toLocaleString();
function CaseReview({
  d,
  open,
  ask,
  busy,
}: {
  d: Investigation;
  open: (id: string) => void;
  ask: (text: string) => void;
  busy: boolean;
}) {
  return (
    <section className="caseBrief">
      <div className="flex items-center gap-2 flex-wrap">
        <b>WAZUH</b>
        <span>{d.asset}</span>
        <span>{d.severity} at detection</span>
        <span>{d.case.status}</span>
        {d.techniques.map((t) => (
          <span key={t}>{t}</span>
        ))}
      </div>
      <button className="text" onClick={() => open(d.case.id)}>
        {d.case.title} ↗
      </button>
      {d.case.reason && (
        <div>
          <strong>Recorded decision</strong>
          <p>{d.case.reason}</p>
        </div>
      )}
      <div>
        {d.linked_alerts} linked alerts · {d.sample_size} sampled for model
        review
      </div>
      {d.expected !== d.linked_alerts && (
        <strong>Incomplete evidence · case lists {d.expected} alerts</strong>
      )}
      <p>
        {Object.entries(d.patterns)
          .map(([k, v]) => k.replaceAll("_", " ") + " × " + v)
          .join(" · ")}
      </p>
      <details open={d.intent === "timeline"}>
        <summary>
          Alert timeline · {d.timeline.length} of {d.linked_alerts} by receipt
          time
        </summary>
        <div className="trail">
          {d.timeline.map((e) => (
            <button key={e.id} onClick={() => open(e.id)}>
              <time>{stamp(e.at)}</time>
              <div>
                {e.label.replaceAll("_", " ")}
                <p>{e.basis}</p>
              </div>
            </button>
          ))}
        </div>
      </details>
      <div>
        <strong>Historical comparison</strong>
        <p>{d.history}</p>
      </div>
      {d.prior.map((x) => (
        <div key={x.id}>
          <button className="text" onClick={() => open(x.id)}>
            {x.title} · {stamp(x.at)} ↗
          </button>
          <p>{x.reason}</p>
        </div>
      ))}
      {d.task && (
        <button className="text" onClick={() => open(d.task!.id)}>
          Review task · {d.task.status} ↗
        </button>
      )}
      {[d.related, d.alternatives].map(
        (group, i) =>
          group.length > 0 && (
            <details key={i}>
              <summary>
                {i ? "Other search matches" : "Same endpoint that day (UTC)"} ·{" "}
                {group.length}
              </summary>
              {group.map((x) => (
                <button
                  className="text"
                  key={x.id}
                  disabled={busy}
                  onClick={() => ask("Investigate " + x.id)}
                >
                  <CornerDownRight />
                  {x.title} · {stamp(x.at)}
                </button>
              ))}
            </details>
          ),
      )}
    </section>
  );
}
export function Copilot({
  api,
  open,
  roles,
  token,
  run,
  busy,
}: {
  api: (path: string, body: unknown) => Promise<any>;
  open: (id: string) => void;
  roles: string[];
  token: string;
  run: (fn: () => Promise<void>) => Promise<void>;
  busy: boolean;
}) {
  const [threads, setThreads] = useState<Thread[]>([]),
    [id, select] = useState(""),
    [input, write] = useState(""),
    [role, specialize] = useState(""),
    [pending, setPending] = useState("");
  const [key, setKey] = useState(""),
    box = useRef<HTMLTextAreaElement>(null),
    feed = useRef<HTMLDivElement>(null);
  useEffect(() => {
    let active = true;
    if (crypto.subtle)
      crypto.subtle
        .digest("SHA-256", new TextEncoder().encode(token))
        .then((bytes) => {
          if (!active) return;
          const k = "tl-chat-" + Array.from(new Uint8Array(bytes)).join("-");
          try {
            const previous = k.replace(/^tl-/, "siq-");
            const oldChat = sessionStorage.getItem(previous);
            if (oldChat && !sessionStorage.getItem(k)) sessionStorage.setItem(k,oldChat);
            if (oldChat) sessionStorage.removeItem(previous);
            const saved = JSON.parse(sessionStorage.getItem(k) || "[]");
            if (Array.isArray(saved)) {
              setThreads(saved);
              select(saved[0]?.id || "");
            }
          } catch {}
          setKey(k);
        });
    return () => {
      active = false;
    };
  }, [token]);
  const turns = threads.find((t) => t.id === id)?.turns || [],
    last = turns.at(-1);
  useEffect(() => {
    const el = feed.current;
    if (el)
      el.scrollTop =
        el.lastElementChild instanceof HTMLElement
          ? el.lastElementChild.offsetTop
          : 0;
  }, [id, last, pending]);
  function save(next: Thread[]) {
    setThreads(next);
    try {
      if (key) sessionStorage.setItem(key, JSON.stringify(next));
    } catch {
      if (key) sessionStorage.removeItem(key);
    }
  }
  function switchTo(value: string) {
    select(value);
    write("");
    specialize("");
    box.current?.focus();
  }
  function ask(text: string) {
    const question = text.trim();
    if (!question || busy) return;
    const current = id || String(Date.now());
    setPending(question);
    run(async () => {
      try {
        const response = await api("ask", {
          text: question,
          role: role || null,
          focus: last?.focus || last?.claims[0]?.evidence || null,
        });
        const turn = { ...response, question };
        save(
          [
            { id: current, turns: [...turns, turn].slice(-12) },
            ...threads.filter((t) => t.id !== current),
          ].slice(0, 8),
        );
        select(current);
        write("");
      } finally {
        setPending("");
      }
    });
  }
  return (
    <div className="copilot">
      <section className="card sessions">
        <button
          className="primary"
          disabled={busy}
          onClick={() => switchTo("")}
        >
          <Plus />
          New chat
        </button>
        <h2>
          <History /> Recent chats
        </h2>
        {threads.map((t) => (
          <button
            key={t.id}
            disabled={busy}
            className={t.id === id ? "selected" : ""}
            onClick={() => switchTo(t.id)}
          >
            {t.turns[0].question}
          </button>
        ))}
        <p>
          Tab history · up to 8 chats, 12 turns each. Keep secrets out of chat.
        </p>
        {!!threads.length && (
          <button
            disabled={busy}
            className="text"
            onClick={() => {
              save([]);
              switchTo("");
            }}
          >
            Clear history
          </button>
        )}
      </section>
      <section className="card conversation">
        <div
          className="transcript"
          ref={feed}
          role="log"
          aria-label="Analyst conversation"
        >
          {!last && !pending && (
            <div className="welcome">
              <Sparkles size={32} />
              <h2>What would you like to investigate?</h2>
              <p>Start with a Wazuh alert, an endpoint or a CVE.</p>
              <div className="suggest">
                {prompts.map((x) => (
                  <button
                    key={x}
                    onClick={() => {
                      write(x);
                      box.current?.focus();
                    }}
                  >
                    {x}
                  </button>
                ))}
              </div>
            </div>
          )}
          {turns.map((a, i) => (
            <article key={i}>
              <div className="bubble">{a.question}</div>
              <b className="flex gap-2 items-center">
                <Sparkles size={16} />
                {a.role} · {a.adapter}
              </b>
              {a.summary && <h2>{a.summary}</h2>}
              {a.behavior && (
                <BehaviorResults
                  data={a.behavior}
                  open={open}
                  initial={/anomal/i.test(a.question)}
                />
              )}
              {a.assurance && <Quality data={a.assurance} open={open} />}
              {a.investigation && (
                <CaseReview
                  d={a.investigation}
                  open={open}
                  ask={ask}
                  busy={busy}
                />
              )}
              <ModelReview review={a.assessment} open={open} />
              {a.claims.map((c) => (
                <div key={c.evidence}>
                  <button className="text" onClick={() => open(c.evidence)}>
                    Recorded · {c.evidence}
                  </button>
                  <details>
                    <summary>View facts and sources</summary>
                    {c.fact}
                    <p>{c.citations.join(" · ")}</p>
                  </details>
                </div>
              ))}
              {!a.assessment?.hypothesis && a.inference && <p>{a.inference}</p>}
              <p>{a.missing}</p>
            </article>
          ))}
          {pending && (
            <article>
              <div className="bubble">{pending}</div>
              <b role="status">Checking linked evidence…</b>
            </article>
          )}
        </div>
        <form
          onSubmit={(e) => {
            e.preventDefault();
            ask(input);
          }}
        >
          {last && (
            <div className="suggest">
              {(last.investigation ? follow : prompts.slice(0, 5)).map((x) => (
                <button
                  type="button"
                  key={x}
                  disabled={busy}
                  onClick={() => ask(x)}
                >
                  {x}
                </button>
              ))}
            </div>
          )}
          {last?.investigation && (
            <p className="flex items-center gap-2">
              <Paperclip size={14} />
              Following {last.investigation.asset} · Rule{" "}
              {last.investigation.rule}
            </p>
          )}
          <textarea
            ref={box}
            required
            aria-label="Question"
            disabled={busy}
            maxLength={500}
            placeholder="Ask about an alert or follow up on the evidence…"
            value={input}
            onChange={(e) => write(e.target.value)}
            onKeyDown={(e) => {
              if (
                e.key === "Enter" &&
                !e.shiftKey &&
                !e.nativeEvent.isComposing
              ) {
                e.preventDefault();
                ask(input);
              }
            }}
          />
          <div className="flex justify-between flex-wrap gap-2">
            <select
              aria-label="Analyst role"
              value={role}
              onChange={(e) => specialize(e.target.value)}
            >
              <option value="">Auto route</option>
              {roles.map((r) => (
                <option key={r}>{r}</option>
              ))}
            </select>
            <button className="primary" disabled={busy || !input.trim()}>
              <ArrowUp />
              Ask analyst
            </button>
          </div>
        </form>
      </section>
    </div>
  );
}
