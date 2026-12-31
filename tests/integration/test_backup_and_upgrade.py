"""Backup, restore and keys on the local route. The scripts run in a throwaway folder; nothing here is touched."""
import json
import os
import shutil
import stat
import subprocess
import sys
import tarfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "vestigia"))
LEDGER = "vestigia/data/vestigia_ledger.json"


@pytest.fixture
def install(tmp_path):
    def make(name):
        home = tmp_path / name
        (home / "scripts").mkdir(parents=True)
        for script in ("backup.sh", "restore.sh", "init_env.sh", "_record.py"):
            shutil.copy2(ROOT / "scripts" / script, home / "scripts" / script)
        (home / "verityflux-v2/config").mkdir(parents=True)
        (home / "verityflux-v2/config/policy.json").write_text('{"rules": []}')
        return home
    return make


def run(home, script, *args):
    env = {"PATH": os.environ["PATH"], "HOME": str(home), "TESSERA_PORT": "1", "VESTIGIA_PORT": "1", "VERITYFLUX_PORT": "1"}
    return subprocess.run([str(home / "scripts" / script), *args], cwd=home, env=env, capture_output=True, text=True, timeout=60)


def key(home, name="VESTIGIA_SECRET_SALT"):
    return dict(line.split("=", 1) for line in (home / ".env").read_text().splitlines() if "=" in line and line[0] != "#").get(name)


def record(home, salt, monkeypatch, add=0):
    monkeypatch.delenv("VESTIGIA_SECRET_SALT", raising=False)
    monkeypatch.chdir(home)
    from core.ledger_engine import VestigiaLedger
    ledger = VestigiaLedger(ledger_path=str(home / LEDGER), secret_salt=salt or None, enable_external_anchor=False)
    for n in range(add):
        ledger.append_event(actor_id="agent", action_type="TOOL_CALL", status="SUCCESS", evidence={"n": n})
    return ledger


def filled(home, monkeypatch, salt=None):
    (home / "vestigia/data").mkdir(parents=True)
    (home / "tessera/data").mkdir(parents=True)
    (home / "tessera/data/tessera_registry.json").write_text(json.dumps({"stopped-one": {"status": "suspended"}}))
    record(home, salt, monkeypatch, add=5)


def test_a_restored_backup_holds_the_agents_the_record_and_the_keys(install, tmp_path, monkeypatch):
    first, second = install("first"), install("second")
    assert run(first, "init_env.sh").returncode == 0
    filled(first, monkeypatch, salt=key(first))
    made = run(first, "backup.sh", str(tmp_path / "b.tar.gz"))
    assert made.returncode == 0, made.stderr
    assert stat.S_IMODE((tmp_path / "b.tar.gz").stat().st_mode) == 0o600
    assert key(first) not in made.stdout + made.stderr
    back = run(second, "restore.sh", str(tmp_path / "b.tar.gz"))
    assert back.returncode == 0, back.stdout + back.stderr
    assert (second / ".env").read_text() == (first / ".env").read_text()
    assert json.loads((second / "tessera/data/tessera_registry.json").read_text())["stopped-one"]["status"] == "suspended"
    assert record(second, key(second), monkeypatch).verify_integrity() == (True, None)
    assert (second / LEDGER).read_text() == (first / LEDGER).read_text()


def test_restore_refuses_to_overwrite_and_moves_old_data_aside(install, tmp_path, monkeypatch):
    home = install("home")
    run(home, "init_env.sh")
    filled(home, monkeypatch, salt=key(home))
    assert run(home, "backup.sh", str(tmp_path / "b.tar.gz")).returncode == 0
    (home / "tessera/data/tessera_registry.json").write_text('{"newer": {}}')
    refused = run(home, "restore.sh", str(tmp_path / "b.tar.gz"))
    assert refused.returncode == 1 and "--replace" in refused.stderr
    assert "newer" in (home / "tessera/data/tessera_registry.json").read_text()
    assert run(home, "restore.sh", "--replace", str(tmp_path / "b.tar.gz")).returncode == 0
    aside = next(home.glob("before-restore-*"))
    assert "newer" in (aside / "tessera/data/tessera_registry.json").read_text() and (aside / ".env").exists()


def test_a_damaged_or_doctored_backup_changes_nothing(install, tmp_path, monkeypatch):
    first, second = install("first"), install("second")
    run(first, "init_env.sh")
    filled(first, monkeypatch, salt=key(first))
    good = tmp_path / "b.tar.gz"
    assert run(first, "backup.sh", str(good)).returncode == 0
    (tmp_path / "cut.tar.gz").write_bytes(good.read_bytes()[:-400])
    with tarfile.open(good) as tar:
        tar.extractall(tmp_path / "x", filter="data")
    (tmp_path / "x/arto/files" / LEDGER).write_text("[]")
    with tarfile.open(tmp_path / "changed.tar.gz", "w:gz") as tar:
        tar.add(tmp_path / "x/arto", "arto")
    with tarfile.open(tmp_path / "escape.tar.gz", "w:gz") as tar:
        tar.add(ROOT / "pytest.ini", "arto/../../escaped")
    before = sorted(p.name for p in second.rglob("*"))
    for name in ("cut", "changed", "escape"):
        assert run(second, "restore.sh", str(tmp_path / f"{name}.tar.gz")).returncode != 0, name
    assert sorted(p.name for p in second.rglob("*")) == before


def test_a_record_started_without_a_key_still_verifies_after_an_upgrade(install, monkeypatch):
    home = install("home")
    filled(home, monkeypatch, salt=None)
    said = run(home, "init_env.sh")
    assert said.returncode == 0 and "stays without one" in said.stdout
    assert key(home) == "" and key(home, "TESSERA_SECRET_KEY")
    assert record(home, key(home), monkeypatch).verify_integrity() == (True, None)
    run(home, "init_env.sh")
    assert key(home) == ""


def test_a_new_installation_gets_a_key_for_its_record(install):
    home = install("home")
    (home / ".env").write_text("VESTIGIA_SECRET_SALT=\n")
    run(home, "init_env.sh")
    assert len(key(home)) == 64 and key(home, "ARTO_DATA_LAYOUT") == "2"


def test_an_older_docker_database_is_never_marked_as_moved_or_given_a_key(install, tmp_path):
    """Someone may run init_env.sh by habit before upgrade.sh. That must not make the old record look changed."""
    home, fake = install("home"), tmp_path / "bin"
    fake.mkdir()
    (fake / "docker").write_text('#!/bin/sh\ncase "$1" in info) ;; ps) echo c0ffee ;; inspect) echo "0a1b2c " ;; esac\n')
    (fake / "docker").chmod(0o755)
    env = {"PATH": f"{fake}:{os.environ['PATH']}", "HOME": str(home)}
    said = subprocess.run([str(home / "scripts/init_env.sh")], cwd=home, env=env, capture_output=True, text=True, timeout=60)
    assert said.returncode == 0 and "upgrade.sh" in said.stdout
    assert key(home) == "" and key(home, "ARTO_DATA_LAYOUT") is None and key(home, "TESSERA_ADMIN_KEY")
    # Later runs, once the database has been moved, must not change their mind: Docker has no record file to go by.
    run(home, "init_env.sh")
    run(home, "init_env.sh")
    assert key(home) == "" and key(home, "ARTO_DATA_LAYOUT") == "2"


def test_the_docker_suite_keeps_its_data_and_says_when_it_cannot():
    yaml = pytest.importorskip("yaml")
    suite = yaml.safe_load((ROOT / "docker-compose.suite.yml").read_text())
    parts = suite["services"]
    assert "arto-db:/var/lib/postgresql/data" in parts["postgres"]["volumes"] and "arto-db" in suite["volumes"]
    assert "upgrade.sh" in parts["postgres"]["environment"]["ARTO_DATA_LAYOUT"]
    for name, setting in (("tessera-api", "TESSERA_REGISTRY_STRICT"), ("vestigia-api", "VESTIGIA_LEDGER_STRICT"),
                          ("verityflux-api", "VERITYFLUX_STORE_STRICT")):
        assert parts[name]["environment"][setting] == "true" and parts[name]["restart"] == "unless-stopped"


@pytest.mark.skipif(not (ROOT / "frontend/node_modules/vite").exists(), reason="the console isn't installed")
def test_the_console_adds_no_keys_of_its_own():
    script = """
    const { loadConfigFromFile } = await import(process.cwd() + '/node_modules/vite/dist/node/index.js');
    const { config } = await loadConfigFromFile({ command: 'serve', mode: 'development' }, 'vite.config.ts');
    const sent = [];
    for (const route of Object.values(config.server.proxy))
      route.configure?.({ on: (_, add) => add({ setHeader: (name) => sent.push(name) }) });
    console.log(sent.length);"""
    env = {**os.environ, "TESSERA_ADMIN_KEY": "a", "VESTIGIA_API_KEY": "b", "VERITYFLUX_API_KEY": "c"}
    done = subprocess.run(["node", "--input-type=module", "-e", script], cwd=ROOT / "frontend", env=env, capture_output=True, text=True, timeout=60)
    assert done.stdout.strip() == "0", done.stdout + done.stderr


def test_sign_in_cannot_be_left_out():
    yaml = pytest.importorskip("yaml")
    parts = yaml.safe_load((ROOT / "docker-compose.suite.yml").read_text())["services"]
    for name in ("tessera-api", "vestigia-api", "verityflux-api"):
        assert parts[name]["environment"]["VERITYFLUX_JWT_SECRET"].startswith("${VERITYFLUX_JWT_SECRET:?")
    console = parts["console"]
    assert console["ports"] == ["127.0.0.1:${CONSOLE_PORT:-5173}:80"]
    # The console holds no keys, and neither its image nor the build is sent any.
    assert "env_file" not in console and all(name.endswith("_UPSTREAM") for name in console["environment"])
    assert "frontend/.env*" in (ROOT / "frontend/Dockerfile.dockerignore").read_text().split()
    # The older dashboards have no sign-in, so nothing starts them unless asked.
    assert all(parts[f"{tool}-ui"]["profiles"] == ["ui"] for tool in ("tessera", "vestigia", "verityflux"))
    assert 'SUITE_OLD_DASHBOARDS="${SUITE_OLD_DASHBOARDS:-false}"' in (ROOT / "launch_suite.sh").read_text()
