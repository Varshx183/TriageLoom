import { useEffect, useState } from "react";
import { Activity, Download, RefreshCw } from "lucide-react";

export type Snapshot = {
  at: string;
  online: boolean;
  backlog: number | null;
  endpoints: { name: string; last: string; quiet: boolean }[];
  warnings: string[];
  cases: number;
  alerts: number;
  reviewed: number;
  incomplete: number;
  issues: {
    id: string;
    asset: string;
    title: string;
    status: string;
    problems: string[];
  }[];
  runs: number;
  generated: number;
  failed: number;
  recovered: number;
  p95: number | null;
  timed: number;
  failures: { id: string; at: string; reason: string }[];
};
const date = (at: string) => new Date(at).toLocaleString();
type Open = (id: string) => void;
export function Quality({ data: d, open }: { data: Snapshot; open: Open }) {
  function download() {
    const url = URL.createObjectURL(
      new Blob([JSON.stringify(d, null, 2)], { type: "application/json" }),
    );
    const a = document.createElement("a");
    a.href = url;
    a.download = "TriageLoom-health-" + d.at.slice(0, 10) + ".json";
    a.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }
  return (
    <section className="quality" aria-label="AI and monitoring health">
      <div className="flex justify-between items-center gap-3 flex-wrap">
        <h2 className="flex items-center gap-2">
          <Activity size={18} />
          AI and monitoring health
        </h2>
        <button className="text" onClick={download}>
          <Download />
          Export snapshot
        </button>
      </div>
      <p>
        Live Wazuh data · {date(d.at)} · Latest {d.cases} cases, up to 200
      </p>
      <div className="qualityGrid">
        {[
          [
            "Reader heartbeat",
            d.online ? "Online" : "Missing",
            d.backlog === null
              ? "Backlog unknown"
              : d.backlog + " bytes waiting",
            !d.online || !!d.backlog,
          ],
          [
            "Current cited reviews",
            d.reviewed + " / " + d.cases,
            "Saved case assessments",
            d.reviewed !== d.cases,
          ],
          [
            "Evidence gaps",
            d.incomplete,
            d.alerts + " linked alerts checked",
            d.incomplete > 0,
          ],
          [
            "Model runs · 24h",
            d.generated + " / " + d.runs,
            d.failed + " failed · " + d.recovered + " recovered on retry",
            d.failed > 0,
          ],
        ].map(([label, value, detail, flag]) => (
          <div key={String(label)}>
            <p>{label}</p>
            <strong className={flag ? "attention" : ""}>{value}</strong>
            <p>{detail}</p>
          </div>
        ))}
      </div>
      <p>
        Qwen runs across all workflows exclude cache hits.{" "}
        {d.timed
          ? "95th percentile response time " +
            ((d.p95 ?? 0) / 1000).toFixed(1) +
            "s across " +
            d.timed +
            " timed runs."
          : "No timed runs yet."}{" "}
        Completion does not measure accuracy.
      </p>
      {d.warnings.map((x) => (
        <div className="attention" key={x}>
          {x}
        </div>
      ))}
      <details>
        <summary>Endpoint activity · {d.endpoints.length} observed</summary>
        {d.endpoints.map((e) => (
          <p key={e.name}>
            {e.name} · {e.quiet ? "Quiet" : "Recent alert"} · {date(e.last)}
          </p>
        ))}
      </details>
      {!!d.issues.length && (
        <details open>
          <summary>Cases to check · {d.issues.length}</summary>
          {d.issues.map((x) => (
            <button className="text" key={x.id} onClick={() => open(x.id)}>
              {x.title} · {x.asset} · {x.status} · {x.problems.join(" / ")} ↗
            </button>
          ))}
        </details>
      )}
      {!!d.failures.length && (
        <details>
          <summary>Recent failures · up to five</summary>
          {d.failures.map((x) => (
            <button className="text" key={x.id} onClick={() => open(x.id)}>
              {date(x.at)} · {x.reason} ↗
            </button>
          ))}
        </details>
      )}
    </section>
  );
}
export function Assurance({
  api,
  open,
}: {
  api: (path: string) => Promise<Snapshot>;
  open: Open;
}) {
  const [data, setData] = useState<Snapshot>(),
    [failed, setFailed] = useState(false),
    [refresh, setRefresh] = useState(0);
  useEffect(() => {
    let active = true;
    const update = () =>
      api("assurance")
        .then((d) => {
          if (active) {
            setData(d);
            setFailed(false);
          }
        })
        .catch(() => {
          if (active) setFailed(true);
        });
    update();
    const id = setInterval(update, 60000);
    return () => {
      active = false;
      clearInterval(id);
    };
  }, [refresh]);
  return (
    <div className="card entry">
      {failed && (
        <p role="alert">Refresh failed. Displayed results may be stale.</p>
      )}
      {data ? (
        <Quality data={data} open={open} />
      ) : (
        !failed && <p>Checking live records…</p>
      )}
      <button className="text" onClick={() => setRefresh((x) => x + 1)}>
        <RefreshCw />
        Refresh health · updates every minute
      </button>
    </div>
  );
}
