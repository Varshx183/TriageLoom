import { useState, useEffect } from "react";
import { Waypoints, Sparkles, ChevronRight } from "lucide-react";
type Evidence = {
  id: string;
  at: string;
  asset: string;
  rule: string;
  level: number;
  techniques: string[];
  tactics: string[];
  case: string | null;
  context: string;
  closed: boolean;
  score: number | null;
  reason?: string;
  baseline?: number;
};
type Chain = {
  events: Evidence[];
  link: string;
  context: string;
  seconds: number;
};
export type BehaviorData = {
  checked: string;
  profiles: { asset: string; count: number; scored: number; flagged: number }[];
  chains: Chain[];
  total: number;
  anomalies: Evidence[];
  flagged: number;
  threshold: number;
  limited: boolean;
  incomplete: number;
  review?: {
    status: string;
    at: string;
    model: string;
    hypothesis: string;
    check: string;
    evidence: string[];
  };
};
type Open = (id: string) => void;
const date = (t: string) => new Date(t).toLocaleString();
function Stage({ e, open }: { e: Evidence; open: Open }) {
  return (
    <div className="behaviorStage">
      <button className="text" onClick={() => open(e.id)}>
        Rule {e.rule} ↗
      </button>
      <span>{e.techniques.join(" · ") || "No technique tag"}</span>
      <p>{e.tactics?.join(" · ").replaceAll("-", " ")}</p>
      <p>
        {date(e.at)} · Level {e.level}
      </p>
      {e.score !== null && (
        <span className="unusual">Outlier {e.score.toFixed(3)}</span>
      )}
      {e.case && (
        <button className="text" onClick={() => open(e.case!)}>
          Open record ↗
        </button>
      )}
    </div>
  );
}
export function BehaviorResults({
  data: d,
  open,
  initial = false,
}: {
  data: BehaviorData;
  open: Open;
  initial?: boolean;
}) {
  const [outliers, toggle] = useState(initial),
    [asset, filter] = useState(""),
    [include, history] = useState(true);
  const chosen = (e: Evidence) => d.review?.evidence.includes(e.id);
  const show = (e: Evidence) =>
    (!asset || asset === e.asset) && (include || !e.closed);
  const chains = d.chains
    .filter((c) => show(c.events[0]))
    .sort(
      (a, b) => Number(!!chosen(b.events[0])) - Number(!!chosen(a.events[0])),
    );
  const anomalies = d.anomalies.filter(show);
  return (
    <section className="behavior" aria-label="Endpoint behavior">
      <div className="flex justify-between items-center gap-2 flex-wrap">
        <h2 className="flex items-center gap-2">
          <Waypoints size={19} />
          Endpoint behavior
        </h2>
        <p>Checked {date(d.checked)}</p>
      </div>
      {Date.now() - Date.parse(d.checked) > 300000 && (
        <strong className="unusual">
          Snapshot is over five minutes old. Check the worker and scheduler.
        </strong>
      )}
      <div className="profiles">
        {d.profiles.map((p) => (
          <div key={p.asset}>
            <strong>{p.asset}</strong>
            <span>
              {p.count} alerts · {p.scored} scored
            </span>
            <b>{p.scored ? p.flagged + " unusual" : "Building baseline"}</b>
          </div>
        ))}
      </div>
      <p>
        Last 30 days{d.limited ? " · latest 5,000 endpoint alerts" : ""} ·
        Manager receipt times may differ from activity times. Technique tags
        describe detections. A sequence does not establish compromise.
      </p>
      {d.incomplete > 0 && (
        <p className="unusual">
          {d.incomplete} {d.incomplete === 1 ? "case excluded" : "cases excluded"}{" "}
          from attack chains due to incomplete evidence. Individual alerts can
          still appear in anomalies.
        </p>
      )}
      <div className="flex flex-wrap items-center gap-2">
        <button
          aria-pressed={!outliers}
          className={outliers ? "period" : "primary"}
          onClick={() => toggle(false)}
        >
          Attack chains · {d.total}
        </button>
        <button
          aria-pressed={outliers}
          className={outliers ? "primary" : "period"}
          onClick={() => toggle(true)}
        >
          Anomalies · {d.flagged}
        </button>
        <select
          aria-label="Behavior endpoint"
          value={asset}
          onChange={(e) => filter(e.target.value)}
        >
          <option value="">All endpoints</option>
          {d.profiles.map((p) => (
            <option key={p.asset}>{p.asset}</option>
          ))}
        </select>
        <label className="flex items-center gap-2">
          <input
            type="checkbox"
            checked={include}
            onChange={(e) => history(e.target.checked)}
          />
          Include closed cases
        </label>
      </div>
      {outliers ? (
        <>
          <p>
            Isolation Forest · first 32 alerts per endpoint build the baseline.
            Scores of {d.threshold} or higher flag unusual activity. Scores are
            not probabilities. Short histories and delayed batches can raise
            them.
          </p>
          <p>
            Showing {anomalies.length} of {d.flagged} · up to 100 before
            filtering
          </p>
          <div className="behaviorList">
            {anomalies.map((e) => (
              <details key={e.id}>
                <summary>
                  <span className="unusual">{e.score?.toFixed(3)}</span> ·{" "}
                  {e.asset} · Rule {e.rule} · {e.context} · {date(e.at)}
                </summary>
                <p>
                  {e.reason} · Trained on {e.baseline} earlier alerts
                </p>
                <Stage e={e} open={open} />
              </details>
            ))}
          </div>
        </>
      ) : (
        <>
          <p>
            Showing {chains.length} of {d.total} candidates · up to 10 before
            filtering. Process matches use a shared reference within 30 seconds.
            Timing alone within 10 minutes is weak evidence.
          </p>
          {d.chains.length > 0 && d.review?.status !== "Generated" && (
            <p className="unusual">
              AI review {d.review ? "unavailable" : "disabled"}. Showing
              recorded links only.
            </p>
          )}
          <div className="behaviorList">
            {chains.map((c, i) => (
              <details key={c.events[0].id} open={i === 0}>
                <summary>
                  {chosen(c.events[0]) && <b>Qwen pick · </b>}
                  {c.events[0].asset} · {c.link} · {c.context} ·{" "}
                  {c.seconds.toFixed(1)}s
                </summary>
                <div className="behaviorPath">
                  {c.events.map((e, j) => (
                    <div className="behaviorNode" key={e.id}>
                      {j > 0 && <ChevronRight size={17} />}
                      <Stage e={e} open={open} />
                    </div>
                  ))}
                </div>
                {chosen(c.events[0]) && d.review && (
                  <div className="chainAdvice">
                    <b className="flex items-center gap-2">
                      <Sparkles size={15} />
                      {d.review.model} · Hypothesis to verify
                    </b>
                    <div>{d.review.hypothesis}</div>
                    <p>{d.review.check}</p>
                  </div>
                )}
              </details>
            ))}
          </div>
        </>
      )}
      {(outliers ? !anomalies.length : !chains.length) && (
        <p>No results for this view.</p>
      )}
    </section>
  );
}
export function BehaviorPanel({
  api,
  open,
}: {
  api: (path: string) => Promise<{ behavior: BehaviorData | null }>;
  open: Open;
}) {
  const [data, setData] = useState<BehaviorData | null>(),
    [failed, error] = useState(false);
  useEffect(() => {
    let active = true;
    const read = () =>
      api("behavior")
        .then((d) => {
          if (active) {
            setData(d.behavior);
            error(false);
          }
        })
        .catch(() => {
          if (active) error(true);
        });
    read();
    const handle = setInterval(read, 30000);
    return () => {
      active = false;
      clearInterval(handle);
    };
  }, []);
  return (
    <article className="card entry">
      {failed && (
        <p role="alert">Behavior refresh failed. Results may be outdated.</p>
      )}
      {data ? (
        <BehaviorResults data={data} open={open} />
      ) : (
        !failed && (
          <p>
            {data === null
              ? "Waiting for the first behavior scan."
              : "Loading endpoint behavior…"}
          </p>
        )
      )}
    </article>
  );
}
