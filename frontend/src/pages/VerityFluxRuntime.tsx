import { useState } from "react";
import { Card, Chip, Kpi, PageHeader } from "../components/ui";
import {
  useSessions,
  useTimeline,
  useEscalationReport,
  useNarrowingReport,
  type SessionRow,
  type TimelineEvent,
} from "../data/runtime.live";

function alertChip(level: string) {
  const map: Record<string, "crit" | "high" | "med" | "ok"> = {
    critical: "crit",
    elevated: "high",
    warning: "med",
    normal: "ok",
  };
  return <Chip sev={map[level] ?? "ok"}>{level}</Chip>;
}

const ALERT_COLOR: Record<string, string> = {
  critical: "var(--crit)",
  elevated: "var(--high)",
  warning: "var(--med)",
  normal: "var(--ok)",
};

/** The tool the decision was about, when the event carries it; otherwise the event type. */
function eventTitle(ev: TimelineEvent): string {
  // Vestigia stores the forwarded event whole, so VerityFlux's own evidence sits inside contract_event.
  const forwarded = ev.evidence?.contract_event as { evidence?: Record<string, unknown> } | undefined;
  const tool = forwarded?.evidence?.tool_name ?? ev.evidence?.tool_name;
  return typeof tool === "string" && tool ? tool : ev.action_type;
}

function statusColor(status: string): string {
  const s = status.toLowerCase();
  if (s.includes("block") || s.includes("critical")) return "var(--crit)";
  if (s.includes("flag") || s.includes("warn") || s.includes("escalate")) return "var(--high)";
  if (s.includes("allow") || s.includes("success")) return "var(--ok)";
  return "var(--muted)";
}

function SourceBadge({ live }: { live: boolean }) {
  return (
    <span
      className="rounded border px-1.5 py-0.5 text-[9.5px] uppercase tracking-wide"
      style={{
        color: live ? "var(--ok)" : "var(--muted-2)",
        borderColor: live ? "var(--ok)" : "var(--border)",
      }}
    >
      {live ? "live" : "offline"}
    </span>
  );
}

function SessionTable({
  sessions,
  selected,
  onSelect,
}: {
  sessions: SessionRow[];
  selected: string | null;
  onSelect: (id: string) => void;
}) {
  if (sessions.length === 0) {
    return <p className="py-6 text-center text-[13px] text-muted">No active sessions. One appears here when an app sends both sides of a chat.</p>;
  }
  return (
    <div className="overflow-x-auto">
      <table className="w-full min-w-[520px] border-collapse text-[12.5px]">
        <thead>
          <tr className="text-left text-[10px] uppercase tracking-wide text-muted2">
            <th className="border-b border-bd pb-2 pr-2 font-semibold">Session</th>
            <th className="border-b border-bd pb-2 pr-2 font-semibold">Turns</th>
            <th className="border-b border-bd pb-2 pr-2 font-semibold">Drift</th>
            <th className="border-b border-bd pb-2 pr-2 font-semibold">Alert</th>
            <th className="border-b border-bd pb-2 font-semibold">Flagged</th>
          </tr>
        </thead>
        <tbody>
          {sessions.map((s) => (
            <tr
              key={s.session_id}
              className="cursor-pointer hover:bg-surface2"
              style={selected === s.session_id ? { background: "var(--acc-soft)" } : undefined}
              onClick={() => onSelect(s.session_id)}
            >
              <td className="border-b border-bdsoft py-2.5 pr-2 font-mono text-[11.5px] text-acc-300">
                {s.session_id.length > 20 ? s.session_id.slice(0, 18) + "…" : s.session_id}
              </td>
              <td className="border-b border-bdsoft py-2.5 pr-2 font-mono text-[11.5px]">{s.turn_count}</td>
              <td className="border-b border-bdsoft py-2.5 pr-2">
                <span className="flex items-center gap-2">
                  <span className="h-1.5 w-[40px] shrink-0 overflow-hidden rounded-full bg-surface2">
                    <span
                      className="block h-full rounded-full"
                      style={{
                        width: `${Math.min(s.drift_score * 100, 100)}%`,
                        background: ALERT_COLOR[s.alert_level] ?? "var(--ok)",
                      }}
                    />
                  </span>
                  <span className="font-mono text-[11px] text-muted">{s.drift_score.toFixed(2)}</span>
                </span>
              </td>
              <td className="border-b border-bdsoft py-2.5 pr-2">{alertChip(s.alert_level)}</td>
              <td className="border-b border-bdsoft py-2.5 font-mono text-[11.5px]">{s.flagged_turns}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function TimelineView({ events, sessionId }: { events: TimelineEvent[]; sessionId: string }) {
  if (events.length === 0) {
    return <p className="py-4 text-center text-[13px] text-muted">No events recorded for this session yet.</p>;
  }
  return (
    <div className="max-h-[420px] overflow-y-auto">
      {events.map((ev, i) => (
        <div
          key={i}
          className="flex items-start gap-3 border-b border-bdsoft py-3 last:border-0"
        >
          <span
            className="mt-0.5 h-2 w-2 shrink-0 rounded-full"
            style={{ background: statusColor(ev.status) }}
          />
          <div className="min-w-0 flex-1">
            <div className="flex flex-wrap items-center gap-2 text-[12.5px]">
              <span className="font-mono font-semibold">{eventTitle(ev)}</span>
              <span
                className="rounded border px-1.5 py-0.5 text-[10px] font-semibold uppercase"
                style={{ color: statusColor(ev.status), borderColor: statusColor(ev.status) }}
              >
                {ev.status}
              </span>
            </div>
            <div className="mt-1 flex flex-wrap gap-3 text-[11px] text-muted">
              <span>actor: <b className="font-mono font-normal text-text">{ev.actor_id}</b></span>
              <span className="font-mono">{ev.timestamp?.slice(11, 19) || ev.timestamp}</span>
            </div>
          </div>
        </div>
      ))}
    </div>
  );
}

export default function VerityFluxRuntime() {
  const [selectedSession, setSelectedSession] = useState<string | null>(null);

  const sessionsQ = useSessions();
  const sessions = sessionsQ.data?.data ?? [];
  const sessionsLive = sessionsQ.data?.source === "live";

  const timelineQ = useTimeline(selectedSession);
  const timeline = timelineQ.data?.data ?? null;

  const escQ = useEscalationReport();
  const esc = escQ.data?.data ?? null;
  const escLive = escQ.data?.source === "live";

  const narrowQ = useNarrowingReport();
  const narrow = narrowQ.data?.data ?? null;

  const escStage = esc?.stage ?? "—";
  const ackRate = esc?.summary?.acknowledgement_rate;
  const pendingReview = esc?.findings_pending_review ?? 0;

  return (
    <>
      <PageHeader
        title="VerityFlux · Runtime"
        badge={
          <span
            className="inline-flex items-center gap-2 rounded-full border border-acc-line px-3 py-1.5 text-[12px] font-semibold text-acc-300"
            style={{ background: "var(--acc-soft)" }}
          >
            {narrow ? "Sessions + Escalation + NARROW" : "Sessions + Escalation"}
          </span>
        }
        sub={
          <>
            {sessionsLive
              ? <span className="text-ok">● Live</span>
              : <span className="text-muted2">● Offline</span>}
            <span>{sessions.length} active session{sessions.length !== 1 ? "s" : ""}</span>
          </>
        }
      />

      {/* KPIs */}
      <div className={`grid grid-cols-2 gap-3 ${narrow ? "sm:grid-cols-3 lg:grid-cols-6" : "sm:grid-cols-4"}`}>
        <Kpi label="Sessions" value={sessions.length} />
        <Kpi
          label="Escalation stage"
          value={escStage.replace(/^\d+-/, "")}
          tone={escStage.includes("2") ? "var(--high)" : undefined}
        />
        <Kpi
          label="Ack rate"
          value={typeof ackRate === "number" ? `${(ackRate * 100).toFixed(0)}%` : "—"}
          tone={typeof ackRate === "number" && ackRate < 0.5 ? "var(--crit)" : undefined}
        />
        <Kpi
          label="Pending review"
          value={pendingReview}
          tone={pendingReview > 0 ? "var(--high)" : "var(--ok)"}
        />
        {/* Shown only when the API returns a narrowing report, so an absent report is not a blank tile. */}
        {narrow && (
          <>
            <Kpi
              label="Narrowed"
              value={narrow.would_have_narrowed}
              meta={narrow.narrowable_rate != null ? `${(narrow.narrowable_rate * 100).toFixed(0)}% rate` : undefined}
            />
            <Kpi
              label="Enforced"
              value={narrow.enforced}
              tone={narrow.enforced > 0 ? "var(--acc-300)" : undefined}
            />
          </>
        )}
      </div>

      {/* Main grid */}
      <div className="mt-4 grid gap-4 lg:grid-cols-[1.4fr_1fr]">
        {/* Session list */}
        <Card>
          <div className="mb-3 flex flex-wrap items-center justify-between gap-2.5">
            <div>
              <h3 className="font-display text-sm font-bold">Active sessions</h3>
              <p className="text-[12px] text-muted">Click a session to load its correlated timeline</p>
            </div>
            <SourceBadge live={sessionsLive} />
          </div>
          <SessionTable sessions={sessions} selected={selectedSession} onSelect={setSelectedSession} />
        </Card>

        {/* Timeline / escalation sidebar */}
        <div className="flex flex-col gap-4">
          <Card>
            <div className="mb-3 flex items-start justify-between gap-2">
              <div>
                <h3 className="font-display text-sm font-bold">
                  {selectedSession ? `Timeline · ${selectedSession.slice(0, 16)}…` : "Session timeline"}
                </h3>
                <p className="text-[12px] text-muted">
                  {selectedSession ? `${timeline?.total_events ?? 0} events across ${timeline?.components_involved?.join(", ") || "—"}` : "Select a session to view"}
                </p>
              </div>
              {timeline && <SourceBadge live={timelineQ.data?.source === "live"} />}
            </div>
            {selectedSession && timeline ? (
              <TimelineView events={timeline.events ?? []} sessionId={selectedSession} />
            ) : selectedSession ? (
              <p className="py-4 text-center text-[13px] text-muted">Loading…</p>
            ) : (
              <div className="flex items-center justify-center py-12 text-[13px] text-muted">
                <span className="rounded-[10px] border border-bdsoft bg-surface2 px-5 py-3">
                  ← Select a session
                </span>
              </div>
            )}
          </Card>

          <Card>
            <div className="mb-3 flex items-start justify-between gap-2">
              <h3 className="font-display text-sm font-bold">Escalation contracts</h3>
              <SourceBadge live={escLive} />
            </div>
            {esc ? (
              <div className="flex flex-col gap-2 text-[12.5px]">
                <div className="flex items-center justify-between">
                  <span className="text-muted">Stage</span>
                  <span className="font-mono text-[11.5px] font-semibold">{esc.stage}</span>
                </div>
                <div className="flex items-center justify-between">
                  <span className="text-muted">Revocation enabled</span>
                  <span className="font-mono text-[11.5px]" style={{ color: esc.revocation_enabled ? "var(--crit)" : "var(--ok)" }}>
                    {esc.revocation_enabled ? "yes" : "no"}
                  </span>
                </div>
                <div className="flex items-center justify-between">
                  <span className="text-muted">Contracts opened</span>
                  <span className="font-mono text-[11.5px]">{(esc.summary as any)?.contracts_opened ?? "—"}</span>
                </div>
                <div className="flex items-center justify-between">
                  <span className="text-muted">Acknowledged</span>
                  <span className="font-mono text-[11.5px]">{(esc.summary as any)?.contracts_acknowledged ?? "—"}</span>
                </div>
                <div className="flex items-center justify-between">
                  <span className="text-muted">Lapsed</span>
                  <span className="font-mono text-[11.5px]" style={{ color: ((esc.summary as any)?.contracts_lapsed ?? 0) > 0 ? "var(--crit)" : "var(--ok)" }}>
                    {(esc.summary as any)?.contracts_lapsed ?? "—"}
                  </span>
                </div>
                {pendingReview > 0 && (
                  <div className="mt-2 flex items-center gap-2.5 rounded-[9px] border px-3 py-2.5 text-[12px]"
                    style={{ background: "color-mix(in srgb, var(--high) 13%, transparent)", borderColor: "var(--high)" }}>
                    <span className="h-2 w-2 shrink-0 rounded-full" style={{ background: "var(--high)" }} />
                    <span>{pendingReview} finding{pendingReview !== 1 ? "s" : ""} pending mandatory review (Stage 2)</span>
                  </div>
                )}
              </div>
            ) : (
              <p className="py-3 text-center text-[13px] text-muted">Escalation data unavailable</p>
            )}
          </Card>
        </div>
      </div>

      {/* NARROW ledger */}
      {narrow && (
        <>
          <div className="mb-2.5 mt-7 text-[11.5px] uppercase tracking-wider text-muted2">Parameter narrowing (NARROW)</div>
          <Card>
            <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-5">
              <div className="rounded-[9px] border border-bdsoft bg-surface2 p-2.5">
                <div className="font-display text-lg font-bold">{narrow.candidates_evaluated}</div>
                <div className="text-[10.5px] text-muted">Evaluated</div>
              </div>
              <div className="rounded-[9px] border border-bdsoft bg-surface2 p-2.5">
                <div className="font-display text-lg font-bold">{narrow.would_have_narrowed}</div>
                <div className="text-[10.5px] text-muted">Narrowable</div>
              </div>
              <div className="rounded-[9px] border border-bdsoft bg-surface2 p-2.5">
                <div className="font-display text-lg font-bold" style={{ color: narrow.enforced > 0 ? "var(--acc-300)" : undefined }}>
                  {narrow.enforced}
                </div>
                <div className="text-[10.5px] text-muted">Enforced</div>
              </div>
              <div className="rounded-[9px] border border-bdsoft bg-surface2 p-2.5">
                <div className="font-display text-lg font-bold">{narrow.declined_no_rule}</div>
                <div className="text-[10.5px] text-muted">No rule</div>
              </div>
              <div className="rounded-[9px] border border-bdsoft bg-surface2 p-2.5">
                <div className="font-display text-lg font-bold" style={{ color: narrow.declined_unresolved > 0 ? "var(--high)" : undefined }}>
                  {narrow.declined_unresolved}
                </div>
                <div className="text-[10.5px] text-muted">Unresolved</div>
              </div>
            </div>
          </Card>
        </>
      )}
    </>
  );
}
