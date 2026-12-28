import { useQuery } from "@tanstack/react-query";
import { tessera, verityflux } from "../lib/api";
import { call } from "../lib/actions";

export interface TesseraAgent { agent_id: string; owner: string; status: string; allowed_tools: string[] }
export interface WatchedAgent { id: string; name: string; status: string; agent_type: string; total_requests: number; blocked_requests: number }

export const useTesseraAgents = () =>
  useQuery<TesseraAgent[]>({ queryKey: ["tessera", "agents"], retry: 0,
    queryFn: async () => (await call(tessera, "GET", "/agents/list")).agents ?? [] });

export const useWatchedAgents = () =>
  useQuery<WatchedAgent[]>({ queryKey: ["vf", "agents"], retry: 0,
    queryFn: async () => (await call(verityflux, "GET", "/api/v1/soc/agents")).items ?? [] });

export const suspend = (id: string, reason: string) =>
  call(tessera, "PATCH", `/agents/${encodeURIComponent(id)}`, { status: "suspended", reason });
export const reactivate = (id: string, reason: string) =>
  call(tessera, "PATCH", `/agents/${encodeURIComponent(id)}`, { status: "active", reason });
export const quarantine = (id: string, reason: string) =>
  call(verityflux, "POST", `/api/v1/soc/agents/${encodeURIComponent(id)}/quarantine`, { reason });
export const release = (id: string, reason: string) =>
  call(verityflux, "POST", `/api/v1/soc/agents/${encodeURIComponent(id)}/release`, { reason });
