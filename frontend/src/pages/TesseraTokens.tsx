import { useState } from "react";
import { Card, PageHeader } from "../components/ui";
import { ErrorNote } from "../components/states";
import { Button, Field, Outcome, Pick } from "../components/form";
import { call, useAction } from "../lib/actions";
import { tessera } from "../lib/api";
import { useTesseraAgents } from "../data/agents";

export default function TesseraTokens() {
  const agents = useTesseraAgents();
  const [agent, setAgent] = useState("");
  const [tool, setTool] = useState("");
  const [minutes, setMinutes] = useState("15");
  const issue = useAction<any>();
  const tools = agents.data?.find((a) => a.agent_id === agent)?.allowed_tools ?? [];

  return (
    <>
      <PageHeader title="Issue a token" sub={<span>A token lets one agent use one tool, for a short time.</span>} />
      {agents.error && <ErrorNote message={`Tessera: ${agents.error.message}`} />}
      <Card className="max-w-[640px]">
        <form className="grid gap-4" onSubmit={(e) => {
          e.preventDefault();
          issue.run(() => call(tessera, "POST", "/tokens/request", { agent_id: agent, tool, duration_minutes: Number(minutes) }));
        }}>
          <Pick label="Agent" value={agent} options={(agents.data ?? []).filter((a) => a.status === "active").map((a) => a.agent_id)}
            empty="No active agents. Register one first." onChange={(v) => { setAgent(v); setTool(""); }} />
          <Pick label="Tool" value={tool} options={tools} empty="Choose an agent first" onChange={setTool} />
          <Field label="Minutes it lasts" type="number" min={1} max={60} required value={minutes} onChange={(e) => setMinutes(e.target.value)} />
          <div><Button type="submit" disabled={issue.busy}>{issue.busy ? "Issuing" : "Issue token"}</Button></div>
        </form>
        {issue.error && <Outcome good={false} title="No token was issued">{issue.error}</Outcome>}
        {issue.result && (
          <Outcome good title={`Token issued for ${tool}`}>
            <p>Copy it now. It is not shown again.</p>
            <textarea readOnly aria-label="Token" rows={4} value={issue.result.token} onFocus={(e) => e.target.select()}
              className="mt-2 w-full rounded-[9px] border border-bd bg-surface2 p-2 font-mono text-[11.5px] text-text" />
            <p className="mt-2 break-all font-mono text-[11.5px]">Token ID {issue.result.jti}</p>
          </Outcome>
        )}
      </Card>
    </>
  );
}
