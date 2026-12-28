import { Card } from "./ui";
import { EmptyRow } from "./states";
import { statusTone } from "./ShowAllSwitch";
import { useToolCalls } from "../data/verityflux.live";

const TH = "border-b border-bd pb-2 pr-2 font-semibold";
const TD = "border-b border-bdsoft py-2.5 pr-2";

/** Every tool call an agent asked for, with what VerityFlux decided. */
export function ToolCalls() {
  const q = useToolCalls();
  const rows = q.data ?? [];
  return (
    <Card className="mt-4">
      <h3 className="font-display text-sm font-bold">Recent tool calls</h3>
      <p className="mb-3 text-[12px] text-muted">What your agents asked to do, and the decision made before it ran</p>
      <div className="overflow-x-auto">
        <table className="w-full min-w-[520px] border-collapse text-[12.5px]">
          <thead>
            <tr className="text-left text-[10px] uppercase tracking-wide text-muted2">
              <th className={TH}>Time</th><th className={TH}>Agent</th><th className={TH}>Tool</th><th className={TH}>Risk</th><th className={TH}>Decision</th>
            </tr>
          </thead>
          <tbody>
            {rows.length === 0 && !q.isPending && <EmptyRow cols={5} message={q.data ? "No tool calls yet." : "VerityFlux is not connected."} />}
            {rows.map((c, i) => (
              <tr key={i} className="hover:bg-surface2">
                <td className={`${TD} font-mono text-[11.5px] text-muted`}>{c.time}</td>
                <td className={TD}>{c.agent}</td>
                <td className={`${TD} font-mono text-[11.5px]`}>{c.tool}</td>
                <td className={`${TD} font-mono text-[11.5px] text-muted`}>{c.risk ?? "not scored"}</td>
                <td className={`${TD} font-semibold`} style={{ color: statusTone(c.decision) }}>{c.decision}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </Card>
  );
}
