# Running an ARTO pilot

One page: what you set up, what you'll see, and how to end it. ARTO is pre-production software, so a pilot runs in a sandbox and nowhere else.

## The rules

1. **A sandbox only.** A test environment with no production access and no production credentials.
2. **No real customer or personal data.** Made-up records are enough to see how it behaves.
3. **No actions with a real effect.** Test inboxes, test databases, no payments.
4. **You hold the off switch.** You run ARTO on your own machines, and you can stop an agent, or the whole pilot, at any moment without asking us.
5. **One copy per customer.** Your installation has its own keys, database and record, shared with nobody. The code has a mode for several customers in one copy; pilots don't use it.

## Set it up

You need Python 3.11 or newer and a Linux machine that isn't used for anything important (on Windows or macOS, use a Linux virtual machine). Node 20 or newer adds the console; with Docker you don't need Node.

1. [Install and launch](../README.md#clone-and-install). The first launch creates your keys in `.env`.
2. Add yourself to the console: `./scripts/users.sh add --role admin --email you@example.com`, then sign in at http://127.0.0.1:5173.
3. Check it: `venv/bin/python scripts/check_setup.py`. It attacks and stops a sample agent, then reads the record. Don't connect an agent of your own until every line says `ok`. The attack leaves an incident about `arto-check-` and a number in the console: that's the check, not a problem.
4. [Connect one agent](connect-your-agent.md). Start with one that only reads.
5. Make a backup before you rely on it: `./scripts/backup.sh`. [Upgrade and backup](upgrade-and-backup.md) says how to put it back.

## Try these, in this order

| Do this | You should see |
|---|---|
| Ask the agent for something ordinary | It works, and the call is in Vestigia |
| Have it use a wrapped tool that isn't on its list | Refused, with the reason in Vestigia |
| Have it try that tool twice more within the hour | One incident in the console, under **VerityFlux, SOC Command** |
| Have it read a file holding a made-up password, then email it | VerityFlux refuses the email |
| Mark a tool as needing approval and use it | The call waits for a person |
| Stop the agent, then ask for something ordinary | Refused, and its token no longer works |
| Read that session in Vestigia | What it tried, what was refused, and when |

**An incident isn't always an attack.** If an agent needs a tool you forgot to list, it is refused each time, and the third refusal within an hour opens an incident. Read the reason first. If the agent should have the tool, add it to its list in **Tessera, Agent Registry**.

Then try to break it. Things ARTO missed are the most useful result a pilot can give us.

## The off switch

- **One agent:** in the console, **Vestigia, Stop an agent**. Its tokens stop at their next check and its wrapped tools are refused.
- **Everything:** `./stop_suite.sh`. Wrapped tools then refuse to run, because without a verdict they don't.
- **Afterwards:** delete the ARTO folder. Its keys and record are inside it, so export anything you want to keep first. (With Docker, `docker compose -f docker-compose.suite.yml down -v` first: the data is in a Docker volume.) Downloaded detection models stay in `~/.cache/huggingface`.

## What it doesn't do yet

- It checks each tool call. It does not score a whole conversation, so an attack spread over many harmless-looking messages can go unnoticed.
- Only wrapped tools are protected.
- It hasn't been independently audited.
- It doesn't judge whether an agent's answer is true or useful.

More detail: [What is not checked yet](connect-your-agent.md#what-is-not-checked-yet).

## Tell us

What you expected, what happened, and the session ID. Leave out keys and any real data. Write to info@artonexa.com. If you find a security problem, please write to us before telling anyone else.
