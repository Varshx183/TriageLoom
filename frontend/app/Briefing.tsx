import { Sparkles, ChevronRight, Radio, ShieldAlert } from "lucide-react";
import { useState } from "react";
import { ModelReview, type Assessment } from "./ModelReview";

type Finding = {
  id: string;
  title: string;
  assets: string[];
  kev: boolean | null;
  vector: string;
  epss: number | null;
  cvss: number | null;
  outlier: number | null;
  review: string;
};
type Match = {
  cve: string;
  technique: string;
  title: string;
  terms: string[];
  similarity: number;
};
export type BriefData = {
  assessment?: Assessment | null;
  issues?: string[];
  review: null | {
    generated: string;
    summary: string;
    issues: string[];
    published: number;
    updated: number;
    listed: number;
    matched: number;
    total: number;
    vectors: Record<string, number>;
    priorities: Finding[];
    anomalies: Finding[];
    scored: number;
    techniques: Match[];
  };
};
type Props = {
  data?: BriefData;
  compact: boolean;
  open: (id: string) => void;
  go: (page: number) => void;
};
export function Briefing({ data, compact, open, go }: Props) {
  const [tab, select] = useState(0);
  if (!data) return <p role="status">Loading threat review…</p>;
  const r = data.review;
  if (!r)
    return (
      <article className="card bar">
        <p>Waiting for the first daily intelligence review.</p>
        <button className="text" onClick={() => go(10)}>
          Check worker and feeds
        </button>
      </article>
    );
  const stale = Date.now() - Date.parse(r.generated) > 8 * 3600000;
  const issues = Array.from(
    new Set([
      ...(data.issues || []),
      ...r.issues,
      ...(stale ? ["Review overdue"] : []),
    ]),
  );
  return (
    <article className="card brief">
      <div className="bar">
        <h2>
          <Sparkles size={18} />
          Daily threat review
        </h2>
        <span className="muted">
          {new Date(r.generated).toLocaleString()} · Local ML
        </span>
      </div>
      {issues.length > 0 && (
        <button className="coverage" onClick={() => go(10)}>
          <ShieldAlert size={16} />
          Partial coverage · {issues.join(" · ")}
        </button>
      )}
      {compact ? (
        <div className="brief-summary">
          <p>{r.summary}</p>
          <button className="text" onClick={() => go(1)}>
            Review intelligence <ChevronRight />
          </button>
        </div>
      ) : (
        <>
          <div className="daily-counts">
            {[
              ["Published · 24h", r.published],
              ["Other updates · 24h", r.updated],
              ["KEV additions · UTC today", r.listed],
              ["Matched CVEs", r.matched],
            ].map(([title, count]) => (
              <div key={title}>
                <strong>{count}</strong>
                <p>{title}</p>
              </div>
            ))}
          </div>
          <ModelReview review={data.assessment} open={open} />
          <div className="vectors">
            <h3>
              <Radio size={16} /> Attack vectors · {r.total} unique CVEs
            </h3>
            {Object.entries(r.vectors).map(([k, n]) => (
              <div className="vector-row" key={k}>
                <span>{k.toLowerCase().replaceAll("_", " ")}</span>
                <progress max={r.total} value={n} />
                <b>{n}</b>
              </div>
            ))}
            {!r.total && (
              <p>No public changes in this snapshot. Check feed coverage.</p>
            )}
          </div>
          <div className="pills">
            {["Priority CVEs", "Possible ATT&CK links", "Score outliers"].map(
              (t, i) => (
                <button
                  key={i}
                  aria-pressed={tab === i}
                  onClick={() => select(i)}
                >
                  {t}
                </button>
              ),
            )}
          </div>
          <p className="explain">
            {
              [
                "Up to eight changes, ordered by exact findings, KEV, CVSS and EPSS. Confirm exposure before acting.",
                "TF-IDF compares up to 100 priority descriptions to ATT&CK. Similar wording does not confirm a technique.",
                "Isolation Forest reviewed " +
                  r.scored +
                  " complete score pairs. Up to five unusual combinations are shown for review. Risk scores are unchanged.",
              ][tab]
            }
          </p>
          {tab === 1
            ? r.techniques.map((x) => (
                <div className="intel-line" key={x.cve}>
                  <button className="text" onClick={() => open(x.cve)}>
                    {x.cve}
                  </button>
                  <button onClick={() => open(x.technique)}>
                    {x.technique} · {x.title}
                  </button>
                  <p>
                    {x.terms.join(", ")} · similarity {x.similarity}
                  </p>
                </div>
              ))
            : (tab === 0 ? r.priorities : r.anomalies).map((x) => (
                <button
                  className="intel-line"
                  key={x.id}
                  onClick={() => open(x.id)}
                >
                  <span className="text">
                    {x.id}
                    {x.kev ? " · KEV" : ""}
                  </span>
                  <span>
                    {x.title.slice(0, 115)}
                    {x.title.length > 115 ? "…" : ""}
                    <small>
                      {x.assets.length
                        ? x.assets.join(", ")
                        : "No exact asset match"}{" "}
                      · {x.vector}
                    </small>
                  </span>
                  <span>
                    CVSS {x.cvss ?? "—"}
                    <small>
                      EPSS{" "}
                      {x.epss === null ? "—" : (100 * x.epss).toFixed(2) + "%"}
                    </small>
                  </span>
                </button>
              ))}
          {![r.priorities, r.techniques, r.anomalies][tab].length && (
            <p className="empty">No qualifying records in this review</p>
          )}
        </>
      )}
    </article>
  );
}
