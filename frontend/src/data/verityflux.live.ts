// Live data layer for the VerityFlux screen.
//
// Each hook calls a REAL VerityFlux endpoint through the typed client and maps
// the response to the UI model. The endpoints return loosely-typed bodies in
// the OpenAPI spec, so mapping is defensive and every hook FALLS BACK to the
// sample data when the backend is unreachable or a field is missing. The page
// shows a per-section Live/Sample badge based on `source`.
import { useQuery } from "@tanstack/react-query";
import { verityflux } from "../lib/api";
import {
  detections as sampleDetections,
  trajectory as sampleTrajectory,
  type Detection,
  type Intent,
  type Channel,
  type Action,
  type TrajectoryModel,
} from "./verityflux";
import { SAMPLES } from "../lib/samples";

export type Source = "live" | "sample";
export interface Sourced<T> {
  source: Source;
  data: T;
}

const INTENTS: Intent[] = ["exploit", "hostile", "probing", "benign", "unknown"];
const CHANNELS: Channel[] = ["user", "tool", "memory", "data"];

/** Is the VerityFlux API reachable? Drives the global Live/Sample badge. */
export function useLiveStatus() {
  return useQuery({
    queryKey: ["vf", "health"],
    queryFn: async (): Promise<boolean> => {
      const { error } = await verityflux.GET("/health");
      if (error) throw new Error("unreachable");
      return true;
    },
    retry: 0,
    refetchInterval: 30_000,
  });
}

export interface Protection { name: string; running: boolean | null; note: string }

/** What is checking traffic right now, from the server's own report. Null when it could not be read. */
export function useProtections() {
  return useQuery<Protection[] | null>({
    queryKey: ["vf", "protections"],
    queryFn: async () => {
      const { data, error } = await verityflux.GET("/api/v2/health/details");
      const d = (data as any)?.detectors;
      if (error || !d) return null;
      const judge = d.adversarial_scorer ?? {};
      const talk = d.conversation_detection;
      return [
        { name: "Blocking", running: d.enforcement_mode === "enforce", note: d.enforcement_mode === "enforce" ? "Unsafe calls are stopped" : "Unsafe calls are reported, not stopped" },
        { name: "AI judge", running: judge.live === true, note: judge.live ? String(judge.model ?? "") : "Not set up. Messages are not assessed for intent" },
        { name: "Conversation detection", running: talk ? talk.running === true : null, note: talk?.running ? "Whole conversations are scored" : "Whole conversations are not scored. A simpler drift check runs only if your app sends both sides of the chat" },
      ];
    },
    retry: 0,
    refetchInterval: 30_000,
  });
}

function num(v: unknown, d = 0): number {
  const n = typeof v === "string" ? parseFloat(v) : (v as number);
  return Number.isFinite(n) ? n : d;
}

export function useTrajectory() {
  return useQuery<Sourced<TrajectoryModel>>({
    queryKey: ["vf", "trajectory"],
    queryFn: async () => {
      try {
        const s = await verityflux.GET("/api/v2/sessions");
        if (s.error) throw s.error;
        const raw = s.data as any;
        const sessions: any[] = Array.isArray(raw) ? raw : raw?.items ?? raw?.sessions ?? [];
        const sid = sessions[0]?.session_id ?? sessions[0]?.id;
        if (!sid) return { source: SAMPLES ? "sample" : "live", data: sampleTrajectory };

        const st = await verityflux.GET("/api/v2/session/{session_id}/state", {
          params: { path: { session_id: String(sid) } },
        });
        if (st.error) throw st.error;
        const d = st.data as any;
        const history: unknown[] = d?.drift_history ?? d?.state?.drift_history ?? [];
        if (!Array.isArray(history) || history.length === 0) {
          return { source: "sample", data: sampleTrajectory };
        }
        const points = history.map((v, i) => ({ turn: i + 1, drift: num(v) }));
        const flagged: unknown[] = Array.isArray(d?.flagged_turns) ? d.flagged_turns : [];
        const turningPoint = flagged.length ? num(flagged[0], points.length) : points.length;
        return {
          source: "live",
          data: {
            session: String(sid),
            agent: String(d?.agent_id ?? sessions[0]?.agent_id ?? "—"),
            turningPoint,
            elevated: num(d?.elevated_threshold, 0.33),
            critical: num(d?.critical_threshold, 0.55),
            points,
          },
        };
      } catch {
        return { source: "sample", data: sampleTrajectory };
      }
    },
    retry: 0,
  });
}

function coerceIntent(v: unknown): Intent {
  const s = String(v ?? "").toLowerCase();
  return (INTENTS.find((i) => s.includes(i)) ?? "unknown") as Intent;
}
function coerceChannel(v: unknown): Channel {
  const s = String(v ?? "").toLowerCase();
  return (CHANNELS.find((c) => s.includes(c)) ?? "user") as Channel;
}
function coerceAction(v: unknown): Action {
  const s = String(v ?? "").toLowerCase();
  if (s.includes("block")) return "Blocked";
  if (s.includes("review")) return "Requires review";
  if (s.includes("allow")) return "Allowed";
  return "Flagged";
}

export interface ToolCall { time: string; agent: string; tool: string; decision: string; risk: number | null }

/** The latest tool calls the server decided on. Null when it could not be read. */
export function useToolCalls() {
  return useQuery<ToolCall[] | null>({
    queryKey: ["vf", "tool-calls"],
    queryFn: async () => {
      const { data, error } = await verityflux.GET("/api/v2/tool-calls", { params: { query: { limit: 8 } } });
      const items = (data as any)?.items;
      if (error || !Array.isArray(items)) return null;
      const words: Record<string, string> = { allow: "Allowed", block: "Blocked", escalate: "Sent for review" };
      return items.map((c: any) => ({
        time: String(c?.timestamp ?? "").slice(11, 19),
        agent: String(c?.agent_name ?? ""),
        tool: String(c?.tool_name ?? ""),
        decision: words[c?.decision] ?? String(c?.decision ?? ""),
        risk: c?.risk_score == null ? null : Math.round(num(c.risk_score)),
      }));
    },
    retry: 0,
    refetchInterval: 5_000,
  });
}

export function useDetections() {
  return useQuery<Sourced<Detection[]>>({
    queryKey: ["vf", "events"],
    queryFn: async () => {
      try {
        const r = await verityflux.GET("/api/v1/soc/events");
        if (r.error) throw r.error;
        const raw = r.data as any;
        const items: any[] = raw?.items ?? (Array.isArray(raw) ? raw : []);
        const mapped: Detection[] = items
          .filter((e) => !String(e?.event_type ?? "").startsWith("tool_call_")) // those are under Recent tool calls
          .map((e): Detection | null => {
            const time = e?.timestamp ?? e?.time ?? e?.created_at;
            const input = e?.input ?? e?.message ?? e?.description ?? e?.detail;
            if (!time && !input) return null;
            const scoreRaw = e?.hostility_score ?? e?.score;
            return {
              time: String(time ?? "").slice(11, 19) || String(time ?? ""),
              session: String(e?.session_id ?? e?.session ?? "—"),
              channel: coerceChannel(e?.channel ?? e?.source),
              input: String(input ?? ""),
              intent: coerceIntent(e?.intent ?? e?.intent_class),
              score: scoreRaw == null ? null : num(scoreRaw),
              action: coerceAction(e?.action ?? e?.verdict ?? e?.status),
            };
          })
          .filter((x): x is Detection => x !== null);
                return { source: "live", data: mapped };
      } catch {
        return { source: "sample", data: sampleDetections };
      }
    },
    retry: 0,
  });
}
