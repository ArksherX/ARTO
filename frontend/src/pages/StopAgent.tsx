import { useState } from "react";
import { useQueryClient } from "@tanstack/react-query";
import { Card, Chip, PageHeader } from "../components/ui";
import { EmptyRow, ErrorNote, LoadingLine } from "../components/states";
import { Button, Field, Outcome } from "../components/form";
import { useAction } from "../lib/actions";
import { quarantine, reactivate, release, suspend, useTesseraAgents, useWatchedAgents } from "../data/agents";

interface Row { name: string; tessera?: { id: string; status: string }; verityflux?: { id: string; status: string } }
interface Step { tool: string; ok: boolean; text: string }

const stoppedIn = (r: Row) => [r.tessera && r.tessera.status !== "active", r.verityflux && r.verityflux.status === "quarantined"];

/** One agent can be known to Tessera, VerityFlux or both; the name is what links them. */
export default function StopAgent() {
  const t = useTesseraAgents();
  const v = useWatchedAgents();
  const client = useQueryClient();
  const [chosen, setChosen] = useState<Row | null>(null);
  const [typed, setTyped] = useState("");
  const [reason, setReason] = useState("");
  const action = useAction<{ stop: boolean; name: string; steps: Step[] }>();

  const rows = new Map<string, Row>();
  for (const a of t.data ?? []) rows.set(a.agent_id.toLowerCase(), { name: a.agent_id, tessera: { id: a.agent_id, status: a.status } });
  for (const a of v.data ?? []) {
    const k = a.name.toLowerCase();
    rows.set(k, { ...(rows.get(k) ?? { name: a.name }), verityflux: { id: a.id, status: a.status } });
  }

  async function go(row: Row, stop: boolean) {
    const jobs: [string, Promise<any>, string][] = [];
    if (row.tessera) jobs.push(["Tessera", (stop ? suspend : reactivate)(row.tessera.id, reason), stop ? "its tokens no longer work" : "it can get and use tokens again"]);
    if (row.verityflux && (stop || row.verityflux.status === "quarantined"))
      jobs.push(["VerityFlux", (stop ? quarantine : release)(row.verityflux.id, reason), stop ? "its tool calls are blocked" : "its tool calls are checked normally again"]);
    await action.run(async () => ({
      stop, name: row.name,
      steps: await Promise.all(jobs.map(async ([tool, job, text]): Promise<Step> => {
        try { await job; return { tool, ok: true, text }; } catch (e) { return { tool, ok: false, text: (e as Error).message }; }
      })),
    }));
    setChosen(null); setTyped(""); setReason("");
    client.invalidateQueries();
  }

  const done = action.result;
  const allOk = done?.steps.every((s) => s.ok) ?? false;
  const restoring = chosen ? stoppedIn(chosen).some(Boolean) : false;

  return (
    <>
      <PageHeader title="Stop an agent" sub={<span>Suspends it in Tessera and quarantines it in VerityFlux, in one step.</span>} />
      {t.error && <ErrorNote message={`Tessera: ${t.error.message} Agents known only to Tessera are missing below.`} />}
      {v.error && <ErrorNote message={`VerityFlux: ${v.error.message} Agents known only to VerityFlux are missing below.`} />}
      <LoadingLine show={t.isPending || v.isPending} />
      {done && (
        <div className="mb-4 max-w-[760px]">
          <Outcome good={allOk} title={allOk ? `${done.name} is ${done.stop ? "stopped" : "running again"}` : `${done.name} is NOT fully ${done.stop ? "stopped" : "restored"}`}>
            {done.steps.map((s) => <div key={s.tool}>{s.tool}: {s.ok ? s.text : `failed. ${s.text}`}</div>)}
          </Outcome>
        </div>
      )}
      <Card>
        <div className="overflow-x-auto">
          <table className="w-full min-w-[560px] border-collapse text-[13px]">
            <thead><tr className="text-left text-[12px] text-muted">
              {["Agent", "Tessera", "VerityFlux", ""].map((h) => <th key={h} className="border-b border-bd pb-2 pr-3 font-semibold">{h}</th>)}
            </tr></thead>
            <tbody>
              {!t.isPending && !v.isPending && rows.size === 0 && <EmptyRow cols={4} message="No agents to show." />}
              {[...rows.values()].map((r) => {
                const stopped = stoppedIn(r).some(Boolean);
                return (
                  <tr key={r.name}>
                    <td className="border-b border-bdsoft py-2.5 pr-3 font-mono text-[12px]">{r.name}</td>
                    <td className="border-b border-bdsoft py-2.5 pr-3">{r.tessera ? <Chip sev={r.tessera.status === "active" ? "ok" : "crit"}>{r.tessera.status}</Chip> : <span className="text-muted">not registered</span>}</td>
                    <td className="border-b border-bdsoft py-2.5 pr-3">{r.verityflux ? <Chip sev={r.verityflux.status === "quarantined" ? "crit" : "ok"}>{r.verityflux.status}</Chip> : <span className="text-muted">not watched</span>}</td>
                    <td className="border-b border-bdsoft py-2.5 text-right"><Button quiet onClick={() => { setChosen(r); setTyped(""); }}>{stopped ? "Restore" : "Stop"}</Button></td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </Card>
      {chosen && (
        <Card className="mt-4 max-w-[640px]">
          <form className="grid gap-4" onSubmit={(e) => { e.preventDefault(); if (typed === chosen.name) go(chosen, !restoring); }}>
            <h2 className="font-display text-lg font-bold">{restoring ? "Restore" : "Stop"} {chosen.name}</h2>
            <Field label="Type the agent's name to confirm" required value={typed} onChange={(e) => setTyped(e.target.value)} />
            <Field label="Reason" required value={reason} onChange={(e) => setReason(e.target.value)} hint="Kept in the record" />
            <div className="flex gap-3">
              <Button type="submit" danger={!restoring} disabled={action.busy || typed !== chosen.name || !reason.trim()}>{restoring ? "Restore this agent" : "Stop this agent"}</Button>
              <Button quiet onClick={() => setChosen(null)}>Cancel</Button>
            </div>
          </form>
        </Card>
      )}
    </>
  );
}
