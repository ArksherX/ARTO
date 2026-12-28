import { useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Card, Chip, PageHeader } from "../components/ui";
import { ErrorNote, LoadingLine } from "../components/states";
import { Button, Field, Outcome } from "../components/form";
import { call, useAction } from "../lib/actions";
import { verityflux } from "../lib/api";

interface Ask { id: string; title: string; description: string; risk_level: string; requested_by?: string; expires_at: string }

export default function Approvals() {
  const client = useQueryClient();
  const q = useQuery<Ask[]>({ queryKey: ["vf", "approvals"], retry: 0, refetchInterval: 5000,
    queryFn: () => call(verityflux, "GET", "/api/v1/approvals/pending") });
  const [why, setWhy] = useState<Record<string, string>>({});
  const act = useAction<string>();
  const decide = (a: Ask, decision: "approve" | "deny") =>
    act.run(async () => {
      await call(verityflux, "POST", `/api/v1/approvals/${encodeURIComponent(a.id)}/decide`, { decision, justification: why[a.id] ?? "" });
      client.invalidateQueries({ queryKey: ["vf", "approvals"] });
      return `${decision === "approve" ? "Approved" : "Denied"}: ${a.title}`;
    });
  return (
    <>
      <PageHeader title="Approvals" sub={<span>Tool calls waiting for a person. The tool does not run until someone approves it.</span>} />
      {q.error && <ErrorNote message={`VerityFlux: ${q.error.message}`} />}
      <LoadingLine show={q.isPending} />
      {act.error && <Outcome good={false} title="Your decision was not recorded">{act.error}</Outcome>}
      {act.result && <Outcome good title={act.result} />}
      <div className="mt-4 grid max-w-[760px] gap-4">
        {q.data?.length === 0 && <Card><p className="text-[13px] text-muted">Nothing is waiting.</p></Card>}
        {(q.data ?? []).map((a) => (
          <Card key={a.id}>
            <div className="flex flex-wrap items-center gap-3">
              <h2 className="font-display text-base font-bold">{a.title}</h2>
              <Chip sev={a.risk_level === "critical" ? "crit" : a.risk_level === "high" ? "high" : "med"}>{a.risk_level}</Chip>
            </div>
            <p className="mt-1 text-[13px] text-muted">{a.description}. Asked by {a.requested_by ?? "unknown"}. Expires {new Date(a.expires_at).toLocaleTimeString()}.</p>
            <div className="mt-3"><Field label="Reason" value={why[a.id] ?? ""} onChange={(e) => setWhy({ ...why, [a.id]: e.target.value })} hint="Kept with the decision" /></div>
            <div className="mt-3 flex gap-3">
              <Button disabled={act.busy || !why[a.id]?.trim()} onClick={() => decide(a, "approve")}>Approve</Button>
              <Button quiet disabled={act.busy || !why[a.id]?.trim()} onClick={() => decide(a, "deny")}>Deny</Button>
            </div>
          </Card>
        ))}
      </div>
    </>
  );
}
