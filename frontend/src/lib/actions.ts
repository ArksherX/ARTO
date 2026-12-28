import { useState } from "react";

/** Call an ARTO service and return its answer, or throw an Error whose message can be shown as it is. */
export async function call(client: any, method: "GET" | "POST" | "PATCH", path: string, body?: unknown): Promise<any> {
  let r: any;
  try {
    r = await client[method](path, body === undefined ? undefined : { body });
  } catch {
    throw new Error("The service did not answer.");
  }
  if (r.error !== undefined || !r.response?.ok) {
    const d = r.error?.detail;
    throw new Error(typeof d === "string" ? d : d ? JSON.stringify(d) : `Refused (${r.response?.status ?? "no answer"})`);
  }
  return r.data;
}

/** Run one action at a time and keep its result or its error for the page. */
export function useAction<T>() {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [result, setResult] = useState<T | null>(null);
  async function run(f: () => Promise<T>): Promise<T | undefined> {
    setBusy(true);
    setError("");
    setResult(null);
    try {
      const x = await f();
      setResult(x);
      return x;
    } catch (e) {
      setError(e instanceof Error ? e.message : "It did not work.");
    } finally {
      setBusy(false);
    }
  }
  return { busy, error, result, run };
}

export const list = (text: string) => text.split(",").map((x) => x.trim()).filter(Boolean);
