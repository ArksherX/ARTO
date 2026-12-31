// The console always asks for a sign-in. VerityFlux /api/v1/auth/login checks the password and gives a short
// access token, which all three services accept, and a longer refresh token, which is only good for renewing it.
const ACCESS = "arto-token";
const REFRESH = "arto-refresh";

function read(key: string): string {
  try {
    return localStorage.getItem(key) ?? "";
  } catch {
    return "";
  }
}
/** Seconds until this token runs out; 0 or less when it has, or when it isn't a token. */
function secondsLeft(token: string): number {
  try {
    const part = token.split(".")[1].replace(/-/g, "+").replace(/_/g, "/");
    return Number(JSON.parse(atob(part)).exp) - Date.now() / 1000 || 0;
  } catch {
    return 0;
  }
}
export function setSession(d: { access_token?: string; refresh_token?: string } | undefined): boolean {
  if (!d?.access_token || secondsLeft(d.access_token) <= 0) return false;
  try {
    localStorage.setItem(ACCESS, d.access_token);
    localStorage.setItem(REFRESH, d.refresh_token ?? "");
    return true;
  } catch {
    return false;
  }
}
export function clearSession(): void {
  try {
    localStorage.removeItem(ACCESS);
    localStorage.removeItem(REFRESH);
  } catch {
    /* ignore */
  }
}
export function isAuthed(): boolean {
  return secondsLeft(read(ACCESS)) > 0 || secondsLeft(read(REFRESH)) > 0;
}
export function signOut(): void {
  clearSession();
  if (window.location.pathname !== "/login") window.location.replace("/login");
}

let renewing: Promise<void> | null = null;
/** A token that still works, renewed when it is about to run out. Empty when the person has to sign in again. */
export async function freshToken(verityfluxBase: string): Promise<string> {
  if (secondsLeft(read(ACCESS)) < 60 && secondsLeft(read(REFRESH)) > 0) {
    renewing ??= (async () => {
      try {
        const r = await fetch(`${verityfluxBase}/api/v1/auth/refresh`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ refresh_token: read(REFRESH) }),
        });
        if (r.ok) setSession(await r.json());
        else if (r.status === 401) clearSession();
      } catch {
        /* the service is away for a moment: keep the sign-in and try again on the next request */
      } finally {
        renewing = null;
      }
    })();
    await renewing;
  }
  return secondsLeft(read(ACCESS)) > 0 ? read(ACCESS) : "";
}

// OIDC (Auth0) config — all non-secret, safe in the browser. The client secret
// stays server-side (VerityFlux does the code exchange).
export const oidc = {
  domain: (import.meta.env.VITE_OIDC_ISSUER ?? "").replace(/^https?:\/\//, "").replace(/\/$/, ""),
  clientId: import.meta.env.VITE_OIDC_CLIENT_ID ?? "",
  redirectUri:
    import.meta.env.VITE_OIDC_REDIRECT_URI ??
    (typeof window !== "undefined" ? `${window.location.origin}/auth/callback` : ""),
};
export function oidcEnabled(): boolean {
  return Boolean(oidc.domain && oidc.clientId);
}
export function authorizeUrl(): string {
  const state = Array.from(crypto.getRandomValues(new Uint8Array(16)), (b) => b.toString(16).padStart(2, "0")).join("");
  try {
    sessionStorage.setItem("arto-oidc-state", state);
  } catch {
    /* ignore */
  }
  const p = new URLSearchParams({
    response_type: "code",
    client_id: oidc.clientId,
    redirect_uri: oidc.redirectUri,
    scope: "openid profile email",
    state,
  });
  return `https://${oidc.domain}/authorize?${p.toString()}`;
}
