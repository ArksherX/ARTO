// Live data layer for the VerityFlux Runtime screen.
//
// Fetches session list, timeline, escalation report, and NARROW ledger from
// the VerityFlux API. Falls back gracefully when the backend is unreachable.
import { useQuery } from "@tanstack/react-query";
import { verityflux } from "../lib/api";

export type Source = "live" | "offline";

export interface SessionRow {
  session_id: string;
  turn_count: number;
  drift_score: number;
  alert_level: string;
  flagged_turns: number;
  last_updated: string;
}

export interface TimelineEvent {
  timestamp: string;
  actor_id: string;
  action_type: string;
  status: string;
  evidence?: Record<string, unknown>;
  session_id?: string;
}

export interface Timeline {
  session_id: string;
  total_events: number;
  components_involved: string[];
  time_range: { start: string | null; end: string | null };
  anomalies: unknown[];
  events: TimelineEvent[];
}

export interface EscalationReport {
  stage: string;
  revocation_enabled: boolean;
  summary: Record<string, unknown>;
  findings_pending_review?: number;
}

export interface NarrowingReport {
  candidates_evaluated: number;
  would_have_narrowed: number;
  enforced: number;
  declined_no_rule: number;
  declined_unresolved: number;
  narrowable_rate: number | null;
}

export function useSessions() {
  return useQuery<{ source: Source; data: SessionRow[] }>({
    queryKey: ["rt", "sessions"],
    queryFn: async () => {
      try {
        const r = await verityflux.GET("/api/v2/sessions" as any, {} as any);
        if (r.error) throw r.error;
        const raw = r.data as any;
        const items: SessionRow[] = (Array.isArray(raw) ? raw : []).map((s: any) => ({
          session_id: s.session_id ?? "?",
          turn_count: s.turn_count ?? 0,
          drift_score: s.drift_score ?? 0,
          alert_level: s.alert_level ?? "normal",
          flagged_turns: s.flagged_turns ?? 0,
          last_updated: s.last_updated ?? "",
        }));
        if (items.length === 0) return { source: "offline" as Source, data: [] };
        return { source: "live" as Source, data: items };
      } catch {
        return { source: "offline" as Source, data: [] };
      }
    },
    retry: 0,
    refetchInterval: 15_000,
  });
}

export function useTimeline(sessionId: string | null) {
  return useQuery<{ source: Source; data: Timeline | null }>({
    queryKey: ["rt", "timeline", sessionId],
    enabled: !!sessionId,
    queryFn: async () => {
      if (!sessionId) return { source: "offline" as Source, data: null };
      try {
        const r = await verityflux.GET(`/api/v2/sessions/${sessionId}/timeline` as any, {} as any);
        if (r.error) throw r.error;
        return { source: "live" as Source, data: r.data as unknown as Timeline };
      } catch {
        return { source: "offline" as Source, data: null };
      }
    },
    retry: 0,
  });
}

export function useEscalationReport() {
  return useQuery<{ source: Source; data: EscalationReport | null }>({
    queryKey: ["rt", "escalation"],
    queryFn: async () => {
      try {
        const r = await verityflux.GET("/api/v1/escalation/report" as any, {} as any);
        if (r.error) throw r.error;
        return { source: "live" as Source, data: r.data as unknown as EscalationReport };
      } catch {
        return { source: "offline" as Source, data: null };
      }
    },
    retry: 0,
    refetchInterval: 30_000,
  });
}

export function useNarrowingReport() {
  return useQuery<{ source: Source; data: NarrowingReport | null }>({
    queryKey: ["rt", "narrowing"],
    queryFn: async () => {
      try {
        const r = await verityflux.GET("/api/v1/narrowing/report" as any, {} as any);
        if (r.error) throw r.error;
        const d = r.data as any;
        return { source: "live" as Source, data: d?.summary ?? d ?? null };
      } catch {
        return { source: "offline" as Source, data: null };
      }
    },
    retry: 0,
    refetchInterval: 30_000,
  });
}
