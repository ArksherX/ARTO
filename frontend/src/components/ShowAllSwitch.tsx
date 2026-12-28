/** Agent activity by default; the server's own log of successful calls on request. Nothing is removed from the ledger. */
export function ShowAllSwitch({ on, onChange }: { on: boolean; onChange: (v: boolean) => void }) {
  return (
    <label className="inline-flex min-h-[40px] cursor-pointer items-center gap-2 text-[12px] text-muted">
      <input type="checkbox" className="h-4 w-4 accent-[var(--acc-500,#6E5CF7)]" checked={on} onChange={(e) => onChange(e.target.checked)} />
      Also show routine requests to this server
    </label>
  );
}

/** Blocked and critical entries must not share the colour of a normal one. */
export function statusTone(status: string): string {
  const s = status.toLowerCase();
  if (/block|critical|denied|deny|fail/.test(s)) return "var(--crit)";
  if (/warn|escalate|review/.test(s)) return "var(--high)";
  return "var(--ok)";
}
