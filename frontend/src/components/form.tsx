import type { InputHTMLAttributes, ReactNode } from "react";

const box =
  "mt-1 w-full rounded-[9px] border border-bd bg-surface2 px-3 py-2 text-[13px] text-text placeholder:text-muted2 focus-visible:outline focus-visible:outline-2 focus-visible:outline-acc";

export function Field({ label, hint, ...input }: { label: string; hint?: string } & InputHTMLAttributes<HTMLInputElement>) {
  return (
    <label className="block text-[12.5px] font-semibold">
      {label}
      <input className={box} autoComplete="off" spellCheck={false} {...input} />
      {hint && <span className="mt-1 block text-[11.5px] font-normal text-muted">{hint}</span>}
    </label>
  );
}

export function Pick({ label, value, onChange, options, empty }: {
  label: string; value: string; onChange: (v: string) => void; options: string[]; empty: string;
}) {
  return (
    <label className="block text-[12.5px] font-semibold">
      {label}
      <select className={box} value={value} onChange={(e) => onChange(e.target.value)} required>
        <option value="">{options.length ? "Choose one" : empty}</option>
        {options.map((o) => <option key={o}>{o}</option>)}
      </select>
    </label>
  );
}

export function Button({ children, danger, quiet, ...rest }: {
  children: ReactNode; danger?: boolean; quiet?: boolean; disabled?: boolean; type?: "submit" | "button"; onClick?: () => void;
}) {
  const look = quiet
    ? "border border-bd bg-surface2 text-text hover:border-acc"
    : danger ? "bg-[#C42833] text-white hover:bg-[#A71F2A]" : "bg-[#6E5CF7] text-white hover:bg-[#5A46E6]";
  return (
    <button type="button" {...rest}
      className={"min-h-[40px] rounded-[9px] px-4 text-[13px] font-semibold focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-acc disabled:cursor-not-allowed disabled:opacity-50 " + look}>
      {children}
    </button>
  );
}

/** The outcome of an action: what happened, in words, with the colour as support only. */
export function Outcome({ good, title, children }: { good: boolean; title: string; children?: ReactNode }) {
  const c = good ? "var(--ok)" : "var(--crit)";
  return (
    <div role="status" className="mt-4 rounded-[9px] border px-3 py-2.5 text-[13px]" style={{ borderColor: c, background: `color-mix(in srgb, ${c} 10%, transparent)` }}>
      <div className="font-semibold">{title}</div>
      {children && <div className="mt-1 text-muted">{children}</div>}
    </div>
  );
}
