import { useState } from "react";
import { useNavigate } from "react-router-dom";
import { verityflux } from "../lib/api";
import { setSession, oidcEnabled, authorizeUrl } from "../lib/auth";

export default function Login() {
  const nav = useNavigate();
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [mfaCode, setMfaCode] = useState("");
  const [needMfa, setNeedMfa] = useState(false);
  const [err, setErr] = useState("");
  const [busy, setBusy] = useState(false);

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setErr("");
    try {
      const body = needMfa ? { email, password, mfa_code: mfaCode } : { email, password };
      const r = await (verityflux as any).POST("/api/v1/auth/login", { body });
      if (r.error) {
        const code = String(r.error?.error ?? "");
        if (code === "mfa_required") {
          setNeedMfa(true);
          throw new Error(needMfa ? "That code didn't work. Try the next one." : "Enter the 6-digit code from your authenticator app.");
        }
        if (code.startsWith("mfa_enrollment_required")) {
          throw new Error("This account needs MFA before it can sign in. Ask an admin to run manage_users.py mfa-enroll.");
        }
        if (r.response?.status === 401) throw new Error("That email and password don't match an account.");
        if (r.response?.status === 503) throw new Error(code || "Sign-in is not set up.");
        throw new Error("ARTO isn't answering yet. Try again in a moment.");
      }
      if (!setSession(r.data)) throw new Error("Sign-in failed. Check that this computer's clock is right.");
      nav("/overview", { replace: true });
    } catch (e: any) {
      setErr(e?.message || "Sign-in failed");
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="grid min-h-full place-items-center px-4">
      <div className="w-full max-w-[360px] rounded-[16px] border border-bd bg-surface p-6">
        <div className="mb-5 flex items-center gap-2.5">
          <span className="h-[22px] w-[22px] rounded-[7px]" style={{ background: "linear-gradient(145deg,var(--acc-300),var(--acc-600))" }} />
          <span className="font-display text-[17px] font-extrabold">ARTO</span>
        </div>
        <h1 className="font-display text-xl font-extrabold">Sign in</h1>
        <p className="mt-1 text-[12.5px] text-muted">Access the ARTO console.</p>
        {err && <div className="mt-3 rounded-md border px-3 py-2 text-[12.5px]" style={{ color: "var(--crit)", borderColor: "var(--crit)" }}>{err}</div>}

        {oidcEnabled() ? (
          <button
            type="button"
            onClick={() => { window.location.href = authorizeUrl(); }}
            className="mt-5 w-full rounded-[9px] bg-acc px-4 py-2.5 font-display text-[13.5px] font-bold text-white"
          >
            Sign in with your organization
          </button>
        ) : (
          <form onSubmit={submit}>
            <label className="mt-4 block text-[12px] text-muted">Email
              <input type="email" required value={email} onChange={(e) => setEmail(e.target.value)}
                className="mt-1 w-full rounded-[9px] border border-bd bg-surface2 px-3 py-2 text-[13px] text-text outline-none focus:border-acc" />
            </label>
            <label className="mt-3 block text-[12px] text-muted">Password
              <input type="password" required value={password} onChange={(e) => setPassword(e.target.value)}
                className="mt-1 w-full rounded-[9px] border border-bd bg-surface2 px-3 py-2 text-[13px] text-text outline-none focus:border-acc" />
            </label>
            {needMfa && (
              <label className="mt-3 block text-[12px] text-muted">Authenticator code (or a recovery code)
                <input autoFocus inputMode="text" autoComplete="one-time-code" required value={mfaCode}
                  onChange={(e) => setMfaCode(e.target.value)}
                  className="mt-1 w-full rounded-[9px] border border-bd bg-surface2 px-3 py-2 text-[13px] text-text outline-none focus:border-acc" />
              </label>
            )}
            <button type="submit" disabled={busy}
              className="mt-5 w-full rounded-[9px] bg-acc px-4 py-2.5 font-display text-[13.5px] font-bold text-white disabled:opacity-60">
              {busy ? "Signing in…" : "Sign in"}
            </button>
            <p className="mt-3 text-[11.5px] text-muted">
              No account yet? On the computer running ARTO:
              <code className="mt-1 block font-mono">./scripts/users.sh add --role admin --email you@example.com</code>
            </p>
          </form>
        )}
      </div>
    </div>
  );
}
