import { useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Card, Chip, PageHeader } from "../components/ui";
import { ErrorNote, LoadingLine } from "../components/states";
import { Button, Field, Outcome } from "../components/form";
import { call, useAction } from "../lib/actions";
import { verityflux } from "../lib/api";

interface Incident {
  id: string; number: string; title: string; description: string; priority: string; status: string;
  created_at: string; assigned_to?: string; affected_agents?: string[]; resolution_summary?: string;
}
interface Page { items: Incident[]; total: number }

const FINISHED = ["resolved", "closed", "false_positive"];
const WORDS: Record<string, string> = { false_positive: "false alarm", open: "new", acknowledged: "being looked at" };
const words = (status: string) => WORDS[status] ?? status.replace(/_/g, " ");
// The API's times are UTC without saying so.
const when = (t: string) => new Date(/Z|[+-]\d\d:\d\d$/.test(t) ? t : `${t}Z`).toLocaleString();
const level = (p: string) => (p.startsWith("p1") ? "crit" : p.startsWith("p2") ? "high" : p.startsWith("p3") ? "med" : "low");
const plain = (title: string) => title.replace(/^[A-Z]+: /, "");
/** "Tool: send_email" and "Violations: ..." lines from the description. */
const line = (i: Incident, name: string) => i.description?.split("\n").find((l) => l.startsWith(`${name}: `))?.slice(name.length + 2);

export default function VerityFluxIncidents() {
  const client = useQueryClient();
  const q = useQuery<Page>({ queryKey: ["vf", "incidents"], retry: 0, refetchInterval: 10_000,
    queryFn: () => call(verityflux, "GET", "/api/v1/soc/incidents?limit=200") });
  const [why, setWhy] = useState<Record<string, string>>({});
  const act = useAction<string>();
  const send = (i: Incident, done: string, method: "POST" | "PATCH", path: string, body?: object) =>
    act.run(async () => {
      await call(verityflux, method, `/api/v1/soc/incidents/${encodeURIComponent(i.id)}${path}`, body);
      client.invalidateQueries({ queryKey: ["vf"] });
      return `${done}: ${plain(i.title)}`;
    });

  const all = q.data?.items ?? [];
  const open = all.filter((i) => !FINISHED.includes(i.status));
  const finished = all.filter((i) => FINISHED.includes(i.status)).sort((a, b) => b.created_at.localeCompare(a.created_at));
  return (
    <>
      <PageHeader title="Incidents" sub={<span>Serious blocks, and calls refused three times. Read the reason, then close it.</span>} />
      {q.error && <ErrorNote message={`VerityFlux: ${q.error.message}`} />}
      <LoadingLine show={q.isPending} />
      {act.error && <Outcome good={false} title="That was not saved">{act.error}</Outcome>}
      {act.result && <Outcome good title={act.result} />}
      <div className="mt-4 grid max-w-[760px] gap-4">
        {q.data && open.length === 0 && <Card><p className="text-[13px] text-muted">Nothing is open.</p></Card>}
        {open.map((i) => {
          const reason = why[i.id]?.trim();
          return (
            <Card key={i.id}>
              <div className="flex flex-wrap items-center gap-3">
                <h2 className="min-w-0 break-words font-display text-base font-bold">{plain(i.title)}</h2>
                <Chip sev={level(i.priority)}>{i.priority.replace(/^p\d_/, "")}</Chip>
              </div>
              <p className="mt-1 text-[13px] text-muted">{i.number}, {words(i.status)}. Since {when(i.created_at)}.</p>
              <dl className="mt-3 grid grid-cols-[auto_minmax(0,1fr)] gap-x-4 gap-y-1 text-[13px]">
                {([["Agent", i.affected_agents?.join(", ")], ["Tool", line(i, "Tool")], ["Reason", line(i, "Violations")]] as const)
                  .filter(([, v]) => v).map(([k, v]) => (
                    <div key={k} className="contents"><dt className="text-muted">{k}</dt><dd className="break-words">{v}</dd></div>
                  ))}
              </dl>
              <div className="mt-3"><Field label="What did you find?" value={why[i.id] ?? ""} onChange={(e) => setWhy({ ...why, [i.id]: e.target.value })} hint="Kept with the incident. Needed to close it." /></div>
              <div className="mt-3 flex flex-wrap gap-3">
                <Button disabled={act.busy || !reason} onClick={() => send(i, "Solved", "POST", "/resolve", { root_cause: reason, resolution_summary: reason })}>Mark as solved</Button>
                <Button quiet disabled={act.busy || !reason} onClick={() => send(i, "False alarm", "PATCH", "", { status: "false_positive", resolution_summary: reason })}>False alarm</Button>
                {i.status === "open" && <Button quiet disabled={act.busy} onClick={() => send(i, "You are looking at it", "POST", "/acknowledge")}>I'm looking at it</Button>}
              </div>
            </Card>
          );
        })}
        {finished.length > 0 && (
          <Card>
            <h2 className="font-display text-sm font-bold">Finished</h2>
            <ul className="mt-2 grid gap-2 text-[13px]">
              {finished.slice(0, 20).map((i) => (
                <li key={i.id} className="break-words">{plain(i.title)} <span className="text-muted">({words(i.status)}, {when(i.created_at)}){i.resolution_summary ? `: ${i.resolution_summary}` : ""}</span></li>
              ))}
            </ul>
          </Card>
        )}
      </div>
    </>
  );
}
