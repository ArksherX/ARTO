import { useState } from "react";
import { Card, PageHeader } from "../components/ui";
import { Button, Field, Outcome } from "../components/form";
import { call, useAction } from "../lib/actions";
import { tessera } from "../lib/api";

export default function TesseraGatekeeper() {
  const [token, setToken] = useState("");
  const [tool, setTool] = useState("");
  const check = useAction<any>();
  return (
    <>
      <PageHeader title="Check a token" sub={<span>Ask Tessera the question it answers before every tool call.</span>} />
      <Card className="max-w-[640px]">
        <form className="grid gap-4" onSubmit={(e) => {
          e.preventDefault();
          check.run(() => call(tessera, "POST", "/tokens/validate", { token: token.trim(), tool: tool.trim() }));
        }}>
          <Field label="Token" required value={token} onChange={(e) => setToken(e.target.value)} />
          <Field label="Tool" required value={tool} onChange={(e) => setTool(e.target.value)} hint="The tool the agent wants to use, for example read_file" />
          <div><Button type="submit" disabled={check.busy}>{check.busy ? "Checking" : "Check token"}</Button></div>
        </form>
        {check.error && <Outcome good={false} title="Tessera could not check it">{check.error}</Outcome>}
        {check.result && (
          <Outcome good={check.result.valid === true} title={check.result.valid === true ? "Allowed" : "Refused"}>{check.result.reason}</Outcome>
        )}
      </Card>
    </>
  );
}
