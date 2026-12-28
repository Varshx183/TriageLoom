import { Sparkles } from "lucide-react";
export type Assessment = {
  model: string;
  status: "Unavailable" | "Generated";
  generated: string;
  hypothesis: string;
  investigation: string;
  uncertainty: string;
  recommendations: string[];
  evidence: string[];
  tokens: number;
};
export function ModelReview({
  review,
  open,
}: {
  review?: Assessment | null;
  open: (id: string) => void;
}) {
  if (!review) return null;
  return (
    <section className="model-review">
      <div className="model-label">
        <Sparkles size={16} />
        {review.model}
        <span>
          {review.status === "Generated" ? "Advisory only" : "Unavailable"}
        </span>
      </div>
      {review.status === "Generated" && (
        <>
          <h3>Working hypothesis</h3>
          <div>{review.hypothesis}</div>
          <h3>Investigation</h3>
          <div>{review.investigation}</div>
          <h3>Proposed remediation</h3>
          <ol>
            {review.recommendations.map((step, i) => (
              <li key={i}>{step}</li>
            ))}
          </ol>
        </>
      )}
      <p>{review.uncertainty}</p>
      <div className="flex gap-2 flex-wrap">
        {review.evidence.map((k) => (
          <button key={k} onClick={() => open(k)}>
            {k}
          </button>
        ))}
      </div>
      <small>
        {new Date(review.generated).toLocaleString()} · Verify against the
        linked records before acting.
      </small>
    </section>
  );
}
