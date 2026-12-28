import { Card, Chip, PageHeader, SourceTag } from "../components/ui";
import { EmptyRow, LoadingLine } from "../components/states";
import { useState } from "react";
import { useQueryClient } from "@tanstack/react-query";
import { useTessera } from "../data/tessera.live";
import { Button, Field, Outcome } from "../components/form";
import { call, list, useAction } from "../lib/actions";
import { tessera } from "../lib/api";
import { StopButtons, useStopAgent } from "../components/stopAgent";

export default function TesseraRegistry() {
  const q = useTessera();
  const source = q.data?.source ?? "sample";
  const rows = q.data?.data.registry ?? [];
  const s = useStopAgent();

  return (
    <>
      <PageHeader title="Tessera · Agent Registry" sub={<><span>registered identities</span><SourceTag source={source} /></>} />
      <LoadingLine show={q.isPending} />
      {source === "live" && s.errors}
      {s.outcome}
      <Card>
        <div className="overflow-x-auto">
          <table className="w-full min-w-[640px] border-collapse text-[12.5px]">
            <thead>
              <tr className="text-left text-[10px] uppercase tracking-wide text-muted2">
                <th className="border-b border-bd pb-2 pr-2 font-semibold">Agent</th>
                <th className="border-b border-bd pb-2 pr-2 font-semibold">Owner</th>
                <th className="border-b border-bd pb-2 pr-2 font-semibold">Scopes</th>
                <th className="border-b border-bd pb-2 pr-2 font-semibold">Token</th>
                <th className="border-b border-bd pb-2 pr-2 font-semibold">Trust</th>
                <th className="border-b border-bd pb-2 pr-2 font-semibold">Status</th>
                <th className="border-b border-bd pb-2" aria-label="Stop or restore" />
              </tr>
            </thead>
            <tbody>
              {rows.length === 0 && !q.isPending && <EmptyRow cols={7} message={source === "live" ? "Nothing here yet." : "Not connected."} />}
              {rows.map((a) => {
                const known = source === "live" ? s.rows.get(a.id.toLowerCase()) : undefined;
                return (
                <tr key={a.id} className="hover:bg-surface2">
                  <td className="border-b border-bdsoft py-2.5 pr-2 font-mono text-[11.5px] text-acc-300">{a.id}</td>
                  <td className="border-b border-bdsoft py-2.5 pr-2 text-[12px] text-muted">{a.role}</td>
                  <td className="max-w-[260px] truncate border-b border-bdsoft py-2.5 pr-2 font-mono text-[10.5px] text-muted">{a.scopes.join(" · ") || "—"}</td>
                  <td className="border-b border-bdsoft py-2.5 pr-2 text-[11.5px]" style={{ color: a.bound ? "var(--muted)" : "var(--high)" }}>{a.bound ? "bound" : "unbound"}</td>
                  <td className="border-b border-bdsoft py-2.5 pr-2 font-mono text-[11.5px]">{Number.isNaN(a.trust) ? "—" : a.trust}</td>
                  <td className="border-b border-bdsoft py-2.5 pr-2"><Chip sev={a.status === "active" ? "ok" : "med"}>{a.status}</Chip></td>
                  <td className="border-b border-bdsoft py-2.5 text-right">
                    {known && !s.pending && <StopButtons row={known} choose={s.choose} />}
                  </td>
                </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </Card>
      {s.form}
      <RegisterAgent />
    </>
  );
}

function RegisterAgent() {
  const client = useQueryClient();
  const [f, setF] = useState({ id: "", owner: "", tools: "" });
  const save = useAction<string>();
  const set = (k: keyof typeof f) => (e: { target: { value: string } }) => setF({ ...f, [k]: e.target.value });
  return (
    <Card className="mt-4 max-w-[640px]">
      <h2 className="font-display text-lg font-bold">Register an agent</h2>
      <form className="mt-3 grid gap-4" onSubmit={async (e) => {
        e.preventDefault();
        const id = f.id.trim();
        const ok = await save.run(async () => {
          await call(tessera, "POST", "/agents/register", { agent_id: id, owner: f.owner.trim(), allowed_tools: list(f.tools) });
          return id;
        });
        if (ok) { setF({ id: "", owner: "", tools: "" }); client.invalidateQueries(); }
      }}>
        <Field label="Agent name" required value={f.id} onChange={set("id")} hint="Use the same name in the VerityFlux SDK, so both tools know it is one agent" />
        <Field label="Owner" required value={f.owner} onChange={set("owner")} hint="The person or team responsible for it" />
        <Field label="Tools it may use" required value={f.tools} onChange={set("tools")} hint="Separate with commas, for example read_file, send_email. Anything else is refused." />
        <div><Button type="submit" disabled={save.busy}>{save.busy ? "Registering" : "Register agent"}</Button></div>
      </form>
      {save.error && <Outcome good={false} title="The agent was not registered">{save.error}</Outcome>}
      {save.result && <Outcome good title={`${save.result} is registered`} />}
    </Card>
  );
}
