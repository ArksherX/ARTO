# Connect your agent

One name ties an agent together across the suite. Use the same name in Tessera and in the VerityFlux SDK.

## 1. Register it in Tessera

In the console (it comes with `./launch_suite.sh`, not with Docker), open **Tessera, Agent Registry** and register the agent with its owner and the tools it may use. Anything not listed is refused: Tessera gives no token for it, and VerityFlux refuses the call. So are calls from an agent nobody registered. A change to the list takes up to five seconds to reach VerityFlux, and if VerityFlux can't reach Tessera it refuses.

The list is checked when the suite runs together. VerityFlux on its own has no list to check; `VERITYFLUX_REQUIRE_LISTED_TOOLS` turns the check on or off.

Without the console:

```bash
set -a; source .env; set +a
curl -X POST http://localhost:8001/agents/register -H "Authorization: Bearer $TESSERA_ADMIN_KEY" \
  -H "Content-Type: application/json" \
  -d '{"agent_id": "support-agent", "owner": "you", "allowed_tools": ["read_file", "send_email"]}'
```

## 2. Put VerityFlux in front of its tools

The SDK is in `verityflux-v2/sdk`. Until it is published as a package, add that folder's parent to your path: `export PYTHONPATH=/path/to/ARTO/verityflux-v2`. Your key is `VERITYFLUX_API_KEY` in `.env`; give it to the agent's environment, never to the model.

```python
import os
from sdk.python.verityflux_sdk import VerityFluxClient

client = VerityFluxClient(
    base_url="http://localhost:8003",
    api_key=os.environ["VERITYFLUX_API_KEY"],
    agent_name="support-agent",   # the name you registered
    session_id="ticket-1042",     # one per job; needed to follow secret data between calls
)
```

Then wrap the tools for the framework you use.

**LangChain and LangGraph**

```python
from sdk.integrations import wrap_tools_with_security

tools = wrap_tools_with_security([read_file, send_email], client, require_approval_for=["send_email"])
agent = create_agent(model, tools)
```

**AutoGen (AgentChat) and AG2**

```python
from sdk.integrations import secure_functions

tools = secure_functions([read_file, send_email], client, require_approval_for=["send_email"])
agent = AssistantAgent("support", model_client=model, tools=tools)
```

**CrewAI**

```python
from sdk.integrations import secure_tools

agent = Agent(role="Support", goal="...", backstory="...", tools=secure_tools([read_file, send_email], client))
```

**TypeScript**

```typescript
const client = new VerityFluxClient({ baseUrl: 'http://localhost:8003', apiKey: '...', agentName: 'support-agent', sessionId: 'ticket-1042' });
const sendEmail = client.wrapFunction(rawSendEmail, 'send_email', { requireApproval: true });
```

**Anything else in Python**

```python
from sdk.integrations import secure_function

@secure_function(client=client)
def send_email(to: str, body: str) -> str: ...
```

## What happens on each call

1. VerityFlux gets the tool name and the full arguments, and answers allow, block, or ask a person.
2. If a person is needed, the call waits in **Approvals** in the console.
3. The tool runs only after a yes. A block, a denial, no answer in time, or VerityFlux being unreachable all mean it does not run.
4. The result is reported back, so a secret it returned is recognised if a later call tries to send it out.

Only wrapped tools are checked. A tool you give the agent without wrapping it is not protected.

### Tell VerityFlux which tools send data out

The check for secrets leaving works on tools it knows send data out, by name: `http_post`, `http_request`, `send_email`, `webhook`, `upload_file`, `slack_send` and a few more. **If yours have other names, list them,** or a secret sent through them is not caught:

```bash
VERITYFLUX_TAINT_EXTRA_SINK_TOOLS=notify_customer,post_to_crm
```

It recognises common key formats and values labelled as secrets (`password=...`) in any tool result, and secret-looking values in files such as `.env`. A secret with no label in an ordinary file is not recognised, nor is one split over several messages.

### What is not checked yet

VerityFlux checks each tool call, and follows secrets between calls in a session. **It does not yet score a whole conversation**, so an attack spread over many harmless-looking messages can go unnoticed. A simpler drift check runs only when `user_input` and `agent_response` are both sent to `/api/v2/evaluate`; the SDKs do not send `agent_response`. What still limits such an attack: the tools the agent may use, the check on secrets leaving, human approval, and stopping the agent.

**Optional, report only.** You can share the chat with your VerityFlux server so it can watch how the conversation moves:

```python
client.share_messages([{"role": "user", "content": question}, {"role": "assistant", "content": answer}])
```

In TypeScript it is `shareMessages`. Send each message once, oldest first. This sends your users' text to your own server, so tell them if you need to. The server holds it in memory until one hour after the last message (`VERITYFLUX_CONVERSATION_TTL_SECONDS`), and never writes it to disk or to the record. The result appears in the verdict's details and the console. **It never blocks a call**, and today it is only the simple drift check, which often flags normal chats.

### Limits

One API key may make 1,200 checks a minute (`RATE_LIMIT_RUNTIME_PER_MINUTE`). A tool call uses two. Over the limit, tools do not run.

## Stopping an agent

**Vestigia, Stop an agent** suspends the agent in Tessera and quarantines it in VerityFlux. Tokens it already holds stop working at their next check, its sub-agents' delegated tokens stop too, and its tool calls are blocked. Registering again does not undo it; only **Restore** does.

Quarantine works in every enforcement mode. Other blocks need `VERITYFLUX_ENFORCEMENT_MODE=enforce`, which is the default.
