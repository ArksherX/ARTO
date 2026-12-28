import { Link } from "react-router-dom";
import { Card, Chip, PageHeader } from "../components/ui";
import { EmptyRow, ErrorNote, LoadingLine } from "../components/states";
import { useWatchedAgents } from "../data/agents";

export default function VerityFluxAgents() {
  const q = useWatchedAgents();
  return (
    <>
      <PageHeader title="Agent monitoring" sub={<span>Agents connected to VerityFlux through the SDK.</span>} />
      {q.error && <ErrorNote message={`VerityFlux: ${q.error.message}`} />}
      <LoadingLine show={q.isPending} />
      <Card>
        <div className="overflow-x-auto">
          <table className="w-full min-w-[560px] border-collapse text-[13px]">
            <thead><tr className="text-left text-[12px] text-muted">
              {["Agent", "Type", "Heartbeats", "Status"].map((h) => <th key={h} className="border-b border-bd pb-2 pr-3 font-semibold">{h}</th>)}
            </tr></thead>
            <tbody>
              {q.data?.length === 0 && <EmptyRow cols={4} message="No agents connected yet. An agent appears here the first time its SDK client starts." />}
              {(q.data ?? []).map((a) => (
                <tr key={a.id}>
                  <td className="border-b border-bdsoft py-2.5 pr-3 font-mono text-[12px]">{a.name}</td>
                  <td className="border-b border-bdsoft py-2.5 pr-3 text-muted">{a.agent_type}</td>
                  <td className="border-b border-bdsoft py-2.5 pr-3 font-mono text-[12px]">{a.total_requests}</td>
                  <td className="border-b border-bdsoft py-2.5"><Chip sev={a.status === "quarantined" ? "crit" : a.status === "healthy" ? "ok" : "med"}>{a.status}</Chip></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        <p className="mt-4 text-[13px] text-muted">To quarantine one, use <Link className="text-acc-300 underline" to="/vestigia/killswitch">Stop an agent</Link>.</p>
      </Card>
    </>
  );
}
