import { useState } from "react";
import { useQueryClient } from "@tanstack/react-query";
import { Card } from "./ui";
import { ErrorNote } from "./states";
import { Button, Field, Outcome } from "./form";
import { useAction } from "../lib/actions";
import { quarantine, reactivate, release, suspend, useTesseraAgents, useWatchedAgents } from "../data/agents";

export interface Row { name: string; tessera?: { id: string; status: string }; verityflux?: { id: string; status: string } }
interface Step { tool: string; ok: boolean; text: string }

const tesseraStopped = (r: Row) => !!r.tessera && r.tessera.status !== "active";
const verityfluxStopped = (r: Row) => !!r.verityflux && r.verityflux.status === "quarantined";
/** Stopped in at least one tool, so it can be restored. */
const canRestore = (r: Row) => tesseraStopped(r) || verityfluxStopped(r);
/** Still working in at least one tool, so it can be stopped. After a stop that only one tool accepted, both are true. */
const canStop = (r: Row) => (!!r.tessera && !tesseraStopped(r)) || (!!r.verityflux && !verityfluxStopped(r));

export function StopButtons({ row, choose }: { row: Row; choose: (row: Row, stop: boolean) => void }) {
  const half = canStop(row) && canRestore(row);
  return (
    <span className="inline-flex gap-2">
      {canStop(row) && <Button quiet aria-label={`${half ? "Finish stopping" : "Stop"} ${row.name}`} onClick={() => choose(row, true)}>{half ? "Finish stopping" : "Stop"}</Button>}
      {canRestore(row) && <Button quiet aria-label={`Restore ${row.name}`} onClick={() => choose(row, false)}>Restore</Button>}
    </span>
  );
}

/** Stopping an agent, shared by "Stop an agent" and the Tessera registry so both do exactly the same thing.
 *  One agent can be known to Tessera, VerityFlux or both; the name is what links them. */
export function useStopAgent() {
  const t = useTesseraAgents();
  const v = useWatchedAgents();
  const client = useQueryClient();
  const [chosen, setChosen] = useState<Row | null>(null);
  const [restoring, setRestoring] = useState(false);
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
    if (row.tessera && tesseraStopped(row) !== stop) jobs.push(["Tessera", (stop ? suspend : reactivate)(row.tessera.id, reason), stop ? "its tokens no longer work" : "it can get and use tokens again"]);
    if (row.verityflux && verityfluxStopped(row) !== stop)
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

  const choose = (row: Row, stop: boolean) => { setChosen(row); setRestoring(!stop); setTyped(""); setReason(""); };
  const errors = (
    <>
      {t.error && <ErrorNote message={`Tessera: ${t.error.message} Agents known only to Tessera are missing below.`} />}
      {v.error && <ErrorNote message={`VerityFlux: ${v.error.message} Agents known only to VerityFlux are missing below.`} />}
    </>
  );
  const outcome = (
    <>
      {done && (
        <div className="mb-4 max-w-[760px]">
          <Outcome good={allOk} title={allOk ? `${done.name} is ${done.stop ? "stopped" : "running again"}` : `${done.name} is NOT fully ${done.stop ? "stopped" : "restored"}`}>
            {done.steps.map((s) => <div key={s.tool}>{s.tool}: {s.ok ? s.text : `failed. ${s.text}`}</div>)}
          </Outcome>
        </div>
      )}
    </>
  );
  const form = (
    <>
      {chosen && (
        <Card className="mt-4 max-w-[640px]">
          <form className="grid gap-4" onSubmit={(e) => { e.preventDefault(); if (typed === chosen.name) go(chosen, !restoring); }}>
            <h2 className="font-display text-lg font-bold">{restoring ? "Restore" : "Stop"} {chosen.name}</h2>
            <Field label="Type the agent's name to confirm" required autoFocus value={typed} onChange={(e) => setTyped(e.target.value)} />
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
  return { rows, pending: t.isPending || v.isPending, choose, errors, outcome, form };
}
