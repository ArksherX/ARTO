import { useState } from "react";
import { Card, PageHeader } from "../components/ui";
import { Button, Field, Outcome } from "../components/form";
import { call, useAction } from "../lib/actions";
import { tessera } from "../lib/api";

export default function TesseraRevocation() {
  const [id, setId] = useState("");
  const [reason, setReason] = useState("");
  const revoke = useAction<any>();
  return (
    <>
      <PageHeader title="Revoke a token" sub={<span>The token, and anything delegated from it, stops working at its next check.</span>} />
      <Card className="max-w-[640px]">
        <form className="grid gap-4" onSubmit={(e) => {
          e.preventDefault();
          const v = id.trim();
          revoke.run(() => call(tessera, "POST", "/tokens/revoke", { ...(v.split(".").length === 3 ? { token: v } : { jti: v }), reason }));
        }}>
          <Field label="Token or token ID" required value={id} onChange={(e) => setId(e.target.value)} />
          <Field label="Reason" required value={reason} onChange={(e) => setReason(e.target.value)} hint="Kept in the record" />
          <div><Button type="submit" danger disabled={revoke.busy}>{revoke.busy ? "Revoking" : "Revoke token"}</Button></div>
        </form>
        {revoke.error && <Outcome good={false} title="The token was not revoked">{revoke.error}</Outcome>}
        {revoke.result && <Outcome good title="Token revoked"><span className="break-all font-mono text-[11.5px]">{revoke.result.jti}</span></Outcome>}
        <p className="mt-4 text-[12.5px] text-muted">To stop an agent completely, use Stop an agent under Vestigia.</p>
      </Card>
    </>
  );
}
