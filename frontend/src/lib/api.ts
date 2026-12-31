// Typed API clients, one per ARTO service, generated from the committed
// OpenAPI specs (docs/openapi/*.json). Run `pnpm gen:api` to (re)generate the
// schema types under src/lib/schema/ before building.
//
// Base URLs point at /api/<service> on the console's own address: Vite forwards them locally, nginx in Docker.
import createClient, { type Middleware } from "openapi-fetch";
import type { paths as TesseraPaths } from "./schema/tessera";
import type { paths as VestigiaPaths } from "./schema/vestigia";
import type { paths as VerityfluxPaths } from "./schema/verityflux";
import { freshToken, isAuthed, signOut } from "./auth";

const verityfluxBase = import.meta.env.VITE_VERITYFLUX_API_BASE ?? "/api/verityflux";

// The signed-in person's token is the only credential the console has. When a service no longer accepts it,
// the person signs in again.
const authMiddleware: Middleware = {
  async onRequest({ request, schemaPath }) {
    if (schemaPath.startsWith("/api/v1/auth/login") || schemaPath.startsWith("/api/v1/auth/oidc")) return request;
    const t = await freshToken(verityfluxBase);
    if (t) request.headers.set("Authorization", `Bearer ${t}`);
    else if (!isAuthed()) signOut();
    return request;
  },
  onResponse({ response, schemaPath }) {
    if (response.status === 401 && !schemaPath.startsWith("/api/v1/auth/")) signOut();
    return response;
  },
};

export const tessera = createClient<TesseraPaths>({
  baseUrl: import.meta.env.VITE_TESSERA_API_BASE ?? "/api/tessera",
});
export const vestigia = createClient<VestigiaPaths>({
  baseUrl: import.meta.env.VITE_VESTIGIA_API_BASE ?? "/api/vestigia",
});
export const verityflux = createClient<VerityfluxPaths>({
  baseUrl: verityfluxBase,
});

tessera.use(authMiddleware);
vestigia.use(authMiddleware);
verityflux.use(authMiddleware);
