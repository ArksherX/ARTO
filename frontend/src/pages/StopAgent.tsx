import { Card, Chip, PageHeader } from "../components/ui";
import { EmptyRow, LoadingLine } from "../components/states";
import { StopButtons, useStopAgent } from "../components/stopAgent";

export default function StopAgent() {
  const s = useStopAgent();
  return (
    <>
      <PageHeader title="Stop an agent" sub={<span>Suspends it in Tessera and quarantines it in VerityFlux, in one step.</span>} />
      {s.errors}
      <LoadingLine show={s.pending} />
      {s.outcome}
      <Card>
        <div className="overflow-x-auto">
          <table className="w-full min-w-[560px] border-collapse text-[13px]">
            <thead><tr className="text-left text-[12px] text-muted">
              {["Agent", "Tessera", "VerityFlux", ""].map((h) => <th key={h} className="border-b border-bd pb-2 pr-3 font-semibold">{h}</th>)}
            </tr></thead>
            <tbody>
              {!s.pending && s.rows.size === 0 && <EmptyRow cols={4} message="No agents to show." />}
              {[...s.rows.values()].map((r) => {
                return (
                  <tr key={r.name}>
                    <td className="border-b border-bdsoft py-2.5 pr-3 font-mono text-[12px]">{r.name}</td>
                    <td className="border-b border-bdsoft py-2.5 pr-3">{r.tessera ? <Chip sev={r.tessera.status === "active" ? "ok" : "crit"}>{r.tessera.status}</Chip> : <span className="text-muted">not registered</span>}</td>
                    <td className="border-b border-bdsoft py-2.5 pr-3">{r.verityflux ? <Chip sev={r.verityflux.status === "quarantined" ? "crit" : "ok"}>{r.verityflux.status}</Chip> : <span className="text-muted">not watched</span>}</td>
                    <td className="border-b border-bdsoft py-2.5 text-right"><StopButtons row={r} choose={s.choose} /></td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </Card>
      {s.form}
    </>
  );
}
