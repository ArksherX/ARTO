# Upgrade and backup

Everything here runs from the ARTO folder. The scripts work out by themselves whether you started ARTO with `./launch_suite.sh` or with Docker.

## Update ARTO

```bash
git pull && ./scripts/upgrade.sh
```

It makes a backup, stops ARTO, moves what needs moving, starts it again, and checks that your agents, your stopped agents and the record came through. It deletes nothing. If a step fails it stops there, and tells you where the backup is.

An installation from before the keys were created automatically gets new ones. Two things follow:

- **Your agents need the new key.** Give them the new `VERITYFLUX_API_KEY` from `.env`. Tokens they already hold stop working, so they ask for new ones.
- **The record stays without a key.** A record that was started without one can only be checked without one, so `.env` shows `VESTIGIA_SECRET_SALT=` with nothing after it, and `ARTO_RECORD_WITHOUT_KEY=true`. Leave both as they are. Its chain still shows a changed entry, but someone who can write to the record could rebuild the whole chain. To have a keyed record, start a new installation and keep a backup of the old one.

## Back up

```bash
./scripts/backup.sh
```

One file in `backups/`, made while ARTO runs. It holds the agents, stopped agents, approvals, sign-in users, the record, your detection policy, and **your keys**. Store it like a password, and keep a copy on another computer.

Run it every day with cron: `0 3 * * * /path/to/ARTO/scripts/backup.sh`. Old backups are not removed for you.

## Put a backup back

On a new computer, clone ARTO and install it as in the [README](../README.md#clone-and-install), but don't start it. Use the version the backup was made with, or a newer one. Then:

```bash
./scripts/restore.sh backups/arto-20270115-030000.tar.gz
```

Start ARTO and check it:

```bash
./launch_suite.sh                                       # or: docker compose -f docker-compose.suite.yml up -d
python3 scripts/check_setup.py --record
```

If the installation already holds data, stop ARTO and add `--replace`. What was there is moved to `before-restore-DATE`, not deleted; that folder can hold keys too.

A backup from Docker goes back into Docker, and one from `./launch_suite.sh` goes back into that.

**Anything stopped after the backup was made is running again after a restore.** Stop those agents again before you let them work. The same goes for tokens you revoked.

To check that a backup is whole without touching anything: `./scripts/restore.sh --check FILE`.

## Who can sign in

The console always asks for a sign-in. Add yourself, then anyone else who needs it:

```bash
./scripts/users.sh add --role admin --email you@example.com
```

It asks for a password of at least 12 characters. An admin can change things; without `--role admin` a person can look, but not register, change or stop an agent in Tessera, nor add to the record in Vestigia. In VerityFlux they can still decide approvals, handle alerts and incidents, and quarantine or release an agent, so only add people you trust with that. `./scripts/users.sh list` shows everyone, `disable --email` shuts one out within 30 minutes, and `mfa-enroll --email` adds a code from an authenticator app.

If people sign in through your organization (`OIDC_ISSUER`), they come in without admin rights. Name the admins in `.env`: `OIDC_ADMIN_EMAILS=you@example.com,them@example.com`. The button for it needs the `VITE_OIDC_` settings in `frontend/.env.local`, so for now it is only there when you start ARTO with `./launch_suite.sh`, not with Docker.

**Coming from a version where the console opened without a sign-in?** Nobody has an account yet, so run the command above once after upgrading.

The older dashboards on ports 8501 to 8503 have no sign-in: whoever opens one acts with the suite's own keys. They no longer start by themselves. If you still need one, use `SUITE_OLD_DASHBOARDS=true ./launch_suite.sh`, or `--profile ui` with Docker, and only on a computer nobody else uses.
