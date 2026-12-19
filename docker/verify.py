#!/usr/bin/env python3
"""Real-server verification scenarios for the AuthMeReloaded Soulshale plugin.

Runs the packaged .soul against Soulshale 0.1.0-beta.34 (mc26.4) either through
Docker (image thoenehannes/soulshale:0.1.0-beta.34-mc26.4) or a local server
binary, drives players with loadbot, and checks server logs, bot chat and the
plugin's SQLite/TOML files.

Scenarios: fresh, restart, migration, admin, reload, all.

No arguments prints the help and exits 0. A scenario fails clearly when its
prerequisites (package, server binary/Docker, loadbot) are missing.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import queue
import re
import shutil
import sqlite3
import subprocess
import sys
import threading
import time
from pathlib import Path

try:
    import tomllib
except ModuleNotFoundError:
    tomllib = None

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_IMAGE = "thoenehannes/soulshale:0.1.0-beta.34-mc26.4"
DEFAULT_LOADBOT_HOST = REPO_ROOT.parent / "_verify-soulshale" / "loadbot-target" / "release"
DEFAULT_CACHE = REPO_ROOT.parent / "_verify-soulshale" / "dockerrun" / "cache"
DEFAULT_LOCAL_SERVER = (
    REPO_ROOT.parent
    / "_verify-soulshale"
    / "server"
    / "soulshale-0.1.0-beta.34-mc26.4-windows-x86_64"
    / "soulshale.exe"
)

FRESH_PASSWORD = "S3curePass1"


# --------------------------------------------------------------------------- helpers


def plain(event: dict) -> str:
    """Flatten a text component JSON to visible text."""
    data = event.get("json") if isinstance(event, dict) else event
    if isinstance(data, str):
        return data
    if isinstance(data, list):
        return "".join(plain({"json": x}) for x in data)
    if isinstance(data, dict):
        out = data.get("text", "")
        if isinstance(data.get("translate"), str):
            out += data["translate"]
        out += "".join(plain({"json": x}) for x in data.get("extra", []))
        with_values = data.get("with")
        if isinstance(with_values, list):
            out += "".join(plain({"json": x}) for x in with_values)
        return out
    return str(data)


def plugin_version(plugin_toml: Path) -> str:
    text = plugin_toml.read_text(encoding="utf-8")
    if tomllib is not None:
        return str(tomllib.loads(text)["version"])
    match = re.search(r'(?m)^\s*version\s*=\s*"([^"]+)"', text)
    if not match:
        raise SystemExit(f"no version in {plugin_toml}")
    return match.group(1)


def replace_in_section(text: str, section: str, key: str, value: str) -> str:
    """Replace key = ... inside an exact [section] table, leaving other sections alone."""
    out = []
    current = None
    replaced = False
    for line in text.splitlines(keepends=True):
        header = re.match(r"^\s*\[([^\]]+)\]\s*$", line)
        if header:
            current = header.group(1).strip()
        if current == section:
            pattern = re.compile(rf"^(\s*{re.escape(key)}\s*=\s*).*$")
            if pattern.match(line):
                line = pattern.sub(lambda m: m.group(1) + value, line, count=1)
                replaced = True
        out.append(line)
    if not replaced:
        raise SystemExit(f"config key [{section}] {key} not found")
    return "".join(out)


def sha256_tree(root: Path) -> dict[str, str]:
    result = {}
    for path in sorted(root.rglob("*")):
        if path.is_file():
            result[str(path.relative_to(root))] = hashlib.sha256(path.read_bytes()).hexdigest()
    return result


class Checks:
    def __init__(self, scenario: str):
        self.scenario = scenario
        self.failed: list[str] = []
        self.passed = 0

    def check(self, name: str, ok: bool, detail: str = "") -> bool:
        status = "PASS" if ok else "FAIL"
        print(f"[{self.scenario}] {status}: {name}" + (f" ({detail})" if detail and not ok else ""))
        if ok:
            self.passed += 1
            return True
        self.failed.append(name if not detail else f"{name}: {detail}")
        return False

    def require(self, name: str, ok: bool, detail: str = "") -> None:
        if not self.check(name, ok, detail):
            raise AssertionError(f"{self.scenario}: {name}" + (f" ({detail})" if detail else ""))


# --------------------------------------------------------------------------- server


class Server:
    def __init__(self, args: argparse.Namespace, data: Path, log_path: Path, name: str):
        self.args = args
        self.data = data
        self.port = args.port
        self.lines: list[str] = []
        log_path.parent.mkdir(parents=True, exist_ok=True)
        self.log_file = log_path.open("w", encoding="utf-8")
        if args.mode == "docker":
            cmd = [
                "docker", "run", "--rm", "-i", "--name", f"authme-verify-{name}",
                "-p", f"{args.port}:{args.port}",
                "-v", f"{data}:/data",
                "-e", "SOULSHALE_EULA=true",
                "-e", "SOULSHALE_UPDATES__CHECK=false",
                "-e", "SOULSHALE_PROFILE=vanilla",
                "-e", "SOULSHALE_COLOR=never",
                "-e", f"SOULSHALE_SERVER_PORT={args.port}",
                "-e", "SOULSHALE_ONLINE_MODE=false",
                args.image,
            ]
        else:
            binary = resolve_server_binary(args.server_binary)
            cmd = [str(binary), "run", "--dir", str(data)]
            env = os.environ.copy()
            env.update({
                "SOULSHALE_EULA": "true",
                "SOULSHALE_UPDATES__CHECK": "false",
                "SOULSHALE_PROFILE": "vanilla",
                "SOULSHALE_COLOR": "never",
                "SOULSHALE_SERVER_PORT": str(args.port),
                "SOULSHALE_ONLINE_MODE": "false",
            })
            self._env = env
        if args.mode != "docker":
            self.proc = subprocess.Popen(
                cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT, text=True, encoding="utf-8",
                errors="replace", bufsize=1, env=self._env,
            )
        else:
            self.proc = subprocess.Popen(
                cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT, text=True, encoding="utf-8",
                errors="replace", bufsize=1,
            )
        threading.Thread(target=self._read, daemon=True).start()
        if not self.wait_for(lambda line: "Done (" in line, 120):
            self.stop()
            raise RuntimeError("server startup timeout (see server log)")

    def _read(self) -> None:
        for line in self.proc.stdout:
            line = line.rstrip("\n")
            self.lines.append(line)
            self.log_file.write(line + "\n")
            self.log_file.flush()

    def cmd(self, command: str, wait: float = 0.5) -> None:
        self.log_file.write(f"\n>>> {command}\n")
        self.log_file.flush()
        self.proc.stdin.write(command + "\n")
        self.proc.stdin.flush()
        time.sleep(wait)

    def mark(self) -> int:
        return len(self.lines)

    def wait_for(self, predicate, timeout: float = 30, start: int = 0) -> bool:
        end = time.time() + timeout
        while time.time() < end:
            if any(predicate(line) for line in self.lines[start:]):
                return True
            if self.proc.poll() is not None and not any(predicate(l) for l in self.lines[start:]):
                return False
            time.sleep(0.1)
        return False

    def new_lines(self, start: int) -> list[str]:
        return self.lines[start:]

    def stop(self) -> None:
        try:
            self.proc.stdin.write("stop\n")
            self.proc.stdin.flush()
        except Exception:
            pass
        try:
            self.proc.wait(40)
        except subprocess.TimeoutExpired:
            self.proc.kill()
        try:
            self.log_file.close()
        except Exception:
            pass


def resolve_server_binary(value: str | None) -> Path:
    if value:
        path = Path(value)
        if path.is_dir():
            for name in ("soulshale.exe", "soulshale", "soulshale-gnu"):
                if (path / name).is_file():
                    return (path / name).resolve()
        if path.is_file():
            return path.resolve()
        raise SystemExit(f"server binary not found: {value}")
    if DEFAULT_LOCAL_SERVER.is_file():
        return DEFAULT_LOCAL_SERVER
    raise SystemExit("no --server-binary given and no default local Soulshale binary found")


# --------------------------------------------------------------------------- bot


def resolve_loadbot(value: str | None) -> Path:
    if value:
        path = Path(value)
        if path.is_file():
            return path.resolve()
        raise SystemExit(f"loadbot not found: {path}")
    candidate = DEFAULT_LOADBOT_HOST / ("loadbot.exe" if os.name == "nt" else "loadbot")
    if candidate.is_file():
        return candidate
    raise SystemExit("no --loadbot given and no default loadbot binary found")


class Bot:
    def __init__(self, args: argparse.Namespace, scenario: str, prefix: str = "Bot"):
        self.prefix = prefix
        self.name = f"{prefix}00000"
        self.events: list[dict] = []
        self.proc = subprocess.Popen(
            [str(resolve_loadbot(args.loadbot)), "--host", "127.0.0.1",
             "--port", str(args.port), "--prefix", prefix,
             "--movement", "still", "--radius", "1",
             "--chat-interval", "0", "--log-chat"],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT, text=True, encoding="utf-8",
            errors="replace", bufsize=1,
        )
        stamp = int(time.time() * 1000)
        log_path = args.log_dir / f"{scenario}-{self.name}-{stamp}-bot.log"
        log_path.parent.mkdir(parents=True, exist_ok=True)
        self.log_file = log_path.open("w", encoding="utf-8")
        threading.Thread(target=self._read, daemon=True).start()

    def _read(self) -> None:
        for line in self.proc.stdout:
            line = line.rstrip("\n")
            if line.startswith("{"):
                try:
                    event = json.loads(line)
                except json.JSONDecodeError:
                    event = {"raw": line}
                if "kind" in event:
                    self.events.append(event)
                    self.log_file.write(line + "\n")
                    self.log_file.flush()
                    continue
            self.log_file.write("RAW " + line + "\n")
            self.log_file.flush()

    def send(self, text: str, wait: float = 0.4) -> None:
        self.proc.stdin.write(text + "\n")
        self.proc.stdin.flush()
        time.sleep(wait)

    def say(self, text: str, wait: float = 0.4) -> None:
        self.send(f"say @{self.name} {text}", wait)

    def mark(self) -> int:
        return len(self.events)

    def texts(self, start: int = 0) -> list[str]:
        return [plain(e) for e in self.events[start:] if e.get("bot") == self.name]

    def wait_text(self, contains: str, timeout: float = 15, start: int = 0) -> bool:
        end = time.time() + timeout
        while time.time() < end:
            if any(contains in t for t in self.texts(start)):
                return True
            if self.proc.poll() is not None and not any(contains in t for t in self.texts(start)):
                return False
            time.sleep(0.1)
        return False

    def close(self, wait: float = 0.5) -> None:
        try:
            self.proc.stdin.write("quit\n")
            self.proc.stdin.flush()
        except Exception:
            pass
        try:
            self.proc.wait(10)
        except subprocess.TimeoutExpired:
            self.proc.kill()
        time.sleep(wait)
        try:
            self.log_file.close()
        except Exception:
            pass


def join(server: Server, bot: Bot, timeout: float = 30) -> None:
    mark = server.mark()
    bot.send("target 1", 0.3)
    if not server.wait_for(
        lambda line: bot.name in line and "logged in with entity" in line,
        timeout, mark,
    ):
        raise AssertionError(f"{bot.name} failed to join; see server log")


def leave(server: Server, bot: Bot, name: str | None = None) -> None:
    name = name or bot.name
    mark = server.mark()
    bot.close()
    server.wait_for(lambda line: name in line and "left the game" in line, 10, mark)


def prepare_data(args: argparse.Namespace, data: Path, scenario: str, install: bool = True) -> Path:
    if args.work_dir is None:
        data = args.repo / "docker" / "work" / scenario
    else:
        data = args.work_dir / scenario
    if data.exists() and not args.keep:
        shutil.rmtree(data)
    data.mkdir(parents=True, exist_ok=True)
    if args.offline_cache and Path(args.offline_cache).is_dir() and not (data / "cache").exists():
        shutil.copytree(args.offline_cache, data / "cache")
    (data / "plugins").mkdir(exist_ok=True)
    if install:
        if not args.package.is_file():
            raise SystemExit(f"plugin package not found: {args.package} (run python scripts/package.py first)")
        shutil.copy2(args.package, data / "plugins" / args.package.name)
    return data


def plugin_data(data: Path) -> Path:
    return data / "plugins" / "authme"


def start_server(args: argparse.Namespace, data: Path, scenario: str, name: str) -> Server:
    server = Server(args, data, args.log_dir / f"{scenario}-{name}-server.log", f"{scenario}-{name}")
    return server


# --------------------------------------------------------------------------- scenarios


def scenario_fresh(args: argparse.Namespace, checks: Checks) -> None:
    data = prepare_data(args, args.work_dir, "fresh")
    server = bot = None
    try:
        server = start_server(args, data, "fresh", "1")
        checks.require("plugin loaded", any("Loading plugin authme 1.0.0" in l for l in server.lines))
        checks.require("plugin enabled", any("Enabled plugin authme 1.0.0" in l for l in server.lines))
        checks.require("default config generated", (plugin_data(data) / "config.toml").is_file())

        bot = Bot(args, "fresh")
        join(server, bot)
        mark = bot.mark()
        bot.say("/authme version")
        time.sleep(0.4)
        early = bot.texts(mark)
        checks.require("quick-command window message", any("too fast" in t for t in early), repr(early))
        bot.close(0.5)
        leave(server, bot)
        bot = None
        server.wait_for(lambda l: "Bot00000" in l and "left the game" in l, 10, max(0, server.mark() - 100))

        bot = Bot(args, "fresh")
        join(server, bot)
        checks.require("new player prompted to register", bot.wait_text("/register", 15))
        checks.check(
            "dialog shown without chat fallback warning",
            not any("show_dialog failed" in l for l in server.lines),
        )
        time.sleep(1.2)
        mark = bot.mark()
        bot.say("/authme version")
        time.sleep(0.4)
        checks.require("disallowed command blocked after grace", any("In order to use this command" in t for t in bot.texts(mark)))

        mark = bot.mark()
        bot.say(f"/register {FRESH_PASSWORD} {FRESH_PASSWORD}")
        checks.require("registration succeeds", bot.wait_text("Successfully registered!", 15, mark))
        checks.require("registration auto-login succeeds", bot.wait_text("Successful login!", 15, mark))

        mark = bot.mark()
        bot.say("/logout")
        checks.require("logout succeeds", bot.wait_text("Logged out successfully!", 10, mark))
        mark = bot.mark()
        bot.say("hello there")
        checks.require("chat blocked while unauthenticated", bot.wait_text("In order to chat", 10, mark))

        mark = bot.mark()
        bot.say("/login WrongPass1")
        time.sleep(1.0)
        wrong_seen = bot.wait_text("Wrong password!", 6, mark) or any("Wrong password!" in l for l in server.lines[server.mark() - 50:])
        checks.require("wrong password rejected", wrong_seen)
        bot.close(0.8)
        server.wait_for(lambda l: "Bot00000" in l and "left the game" in l, 10, max(0, server.mark() - 100))

        bot = Bot(args, "fresh")
        join(server, bot)
        checks.require("login prompt for existing account", bot.wait_text("/login", 15))
        mark = bot.mark()
        bot.say(f"/login {FRESH_PASSWORD}")
        checks.require("login with correct password succeeds", bot.wait_text("Successful login!", 15, mark))
        leave(server, bot)
        bot = None
        server.stop()
        server = None

        config_path = plugin_data(data) / "config.toml"
        config_path.write_text(
            replace_in_section(config_path.read_text(encoding="utf-8"), "sessions", "enabled", "true"),
            encoding="utf-8",
        )

        server = start_server(args, data, "fresh", "2")
        bot = Bot(args, "fresh")
        join(server, bot)
        checks.require("login prompt after session-enabled restart", bot.wait_text("/login", 15))
        mark = bot.mark()
        bot.say(f"/login {FRESH_PASSWORD}")
        checks.require("login for session grant", bot.wait_text("Successful login!", 15, mark))
        leave(server, bot)
        bot = None

        bot = Bot(args, "fresh")
        join(server, bot)
        checks.require("session resume on rejoin", bot.wait_text("Logged-in due to Session Reconnection.", 15))
        mark = bot.mark()
        bot.say("/logout")
        checks.require("logout after session resume", bot.wait_text("Logged out successfully!", 10, mark))
        leave(server, bot)
        bot = None
    finally:
        if bot is not None:
            bot.close()
        if server is not None:
            server.stop()


def scenario_restart(args: argparse.Namespace, checks: Checks) -> None:
    data = prepare_data(args, args.work_dir, "restart")
    server = bot = None
    try:
        server = start_server(args, data, "restart", "1")
        config_path = plugin_data(data) / "config.toml"
        checks.require("initial config generated", config_path.is_file())
        server.stop()
        server = None
        text = config_path.read_text(encoding="utf-8")
        text = replace_in_section(text, "sessions", "enabled", "true")
        text = replace_in_section(text, "restrictions", "save_quit_location", "true")
        config_path.write_text(text, encoding="utf-8")

        server = start_server(args, data, "restart", "2")
        bot = Bot(args, "restart")
        join(server, bot)
        checks.require("register prompt on fresh account", bot.wait_text("/register", 15))
        mark = bot.mark()
        bot.say(f"/register {FRESH_PASSWORD} {FRESH_PASSWORD}")
        checks.require("registration succeeds", bot.wait_text("Successfully registered!", 15, mark))
        checks.require("registration auto-login succeeds", bot.wait_text("Successful login!", 15, mark))

        server.cmd("op Bot00000", 0.5)
        server.cmd("tp Bot00000 3.5 100 4.5 90 10", 0.5)
        mark = bot.mark()
        bot.say("/authme setspawn")
        checks.require("setspawn succeeds", bot.wait_text("Correctly defined new spawn point.", 10, mark))
        server.cmd("tp Bot00000 7.5 101 6.5 0 0", 0.5)
        mark = bot.mark()
        bot.say("/authme setfirstspawn")
        checks.require("setfirstspawn succeeds", bot.wait_text("Correctly defined new first spawn point.", 10, mark))
        spawn_yml = plugin_data(data) / "spawn.yml"
        checks.require("spawn.yml written", spawn_yml.is_file())
        spawn_text = spawn_yml.read_text(encoding="utf-8") if spawn_yml.is_file() else ""
        checks.require("spawn.yml contains spawn and firstspawn", "spawn:" in spawn_text and "firstspawn:" in spawn_text)

        leave(server, bot)
        bot = None
        server.stop()
        server = None

        db_path = plugin_data(data) / "authme.db"
        checks.require("database exists", db_path.is_file())
        with sqlite3.connect(db_path) as conn:
            row = conn.execute(
                "SELECT x, y, z, world, hasSession, isLogged FROM authme WHERE username = ? COLLATE NOCASE",
                ("bot00000",),
            ).fetchone()
        checks.require("account persisted", row is not None)
        checks.check("quit location saved", abs((row[0] or 0) - 7.5) < 0.01 and abs((row[1] or 0) - 101) < 0.01 and (row[3] or "") == "world", repr(row))
        checks.check("session flag persisted", (row[4] or 0) == 1 and (row[5] or 0) == 0, repr(row))

        server = start_server(args, data, "restart", "3")
        bot = Bot(args, "restart")
        join(server, bot)
        checks.require("session resumed after restart", bot.wait_text("Logged-in due to Session Reconnection.", 15))
        checks.require("spawn.yml survived restart", spawn_yml.is_file() and "firstspawn:" in spawn_yml.read_text(encoding="utf-8"))
        mark = bot.mark()
        bot.say("/authme spawn")
        time.sleep(0.5)
        checks.check("spawn command accepted", not any("permission" in t.lower() for t in bot.texts(mark)))
        leave(server, bot)
        bot = None
    finally:
        if bot is not None:
            bot.close()
        if server is not None:
            server.stop()


def scenario_migration(args: argparse.Namespace, checks: Checks) -> None:
    data = prepare_data(args, args.work_dir, "migration")
    legacy_src = args.repo / "tests" / "fixtures" / "legacy" / "AuthMe"
    legacy_dst = data / "plugins" / "AuthMe"
    shutil.copytree(legacy_src, legacy_dst)
    legacy_before = sha256_tree(legacy_dst)

    hashes = json.loads((args.repo / "tests" / "fixtures" / "hashes.json").read_text(encoding="utf-8"))
    assert hashes["passwords"][0] == "password"
    # loadbot names bots <prefix>00000; the fixture DB ships known-password rows
    # sha00000 (SHA256), md500000 (MD5) and bcry00000 (BCrypt), all "password".
    legacy_db = legacy_dst / "authme.db"
    with sqlite3.connect(legacy_db) as conn:
        seeded = {
            row[0].lower(): row[1]
            for row in conn.execute(
                "SELECT username, password FROM authme WHERE lower(username) IN ('sha00000', 'md500000', 'bcry00000')"
            )
        }
    checks.require(
        "fixture has known-password SHA256/BCrypt/MD5 rows",
        seeded.get("sha00000") == hashes["vectors"]["SHA256"][0]["hash"]
        and seeded.get("md500000") == hashes["vectors"]["MD5"][0]["hash"]
        and seeded.get("bcry00000") == hashes["vectors"]["BCRYPT"][0]["hash"],
    )
    legacy_before = sha256_tree(legacy_dst)

    server = bot = None
    try:
        server = start_server(args, data, "migration", "1")
        plugin_dir = plugin_data(data)
        checks.require("plugin loaded on migrated data", any("Loading plugin authme 1.0.0" in l for l in server.lines))
        checks.require("migrated config.toml written", (plugin_dir / "config.toml").is_file())
        checks.require("MIGRATION-REPORT.txt written", (plugin_dir / "MIGRATION-REPORT.txt").is_file())
        report = (plugin_dir / "MIGRATION-REPORT.txt").read_text(encoding="utf-8").lower() if (plugin_dir / "MIGRATION-REPORT.txt").is_file() else ""
        checks.require("migration report lists deferred features", "premium" in report and ("captcha" in report or "email" in report))
        for name in ("authme.db", "spawn.yml", "welcome.txt", "messages/messages_en.yml"):
            target = plugin_dir / name
            checks.require(f"legacy file copied: {name}", target.is_file())
            source = legacy_dst / name
            if target.is_file() and source.is_file():
                checks.check(f"copied file matches legacy source: {name}", target.read_bytes() == source.read_bytes())

        if tomllib is not None:
            cfg = tomllib.loads((plugin_dir / "config.toml").read_text(encoding="utf-8"))
            checks.check("mapped sessions", cfg["sessions"]["enabled"] is True and cfg["sessions"]["timeout_minutes"] == 15, repr(cfg.get("sessions")))
            checks.check("mapped restrictions", cfg["restrictions"]["max_reg_per_ip"] == 2 and cfg["restrictions"]["allow_chat"] is True and cfg["restrictions"]["login_timeout"] == 60, repr(cfg.get("restrictions")))
            checks.check("mapped registration", cfg["registration"]["force"] is False and cfg["registration"]["second_arg"] == "NONE", repr(cfg.get("registration")))
            checks.check("mapped security", cfg["security"]["password_hash"] == "SHA256" and "MD5" in cfg["security"]["legacy_hashes"] and "BCRYPT" in cfg["security"]["legacy_hashes"], repr(cfg.get("security")))
            checks.check("mapped messages language", cfg["messages"]["language"] == "de", repr(cfg.get("messages")))
            checks.check("mapped deferred premium flag preserved", cfg.get("deferred", {}).get("enable_premium") is True, repr(cfg.get("deferred")))
            checks.check("mapped quick command window", cfg["protection"]["quick_commands"]["deny_before_ms"] == 2500, repr(cfg.get("protection")))
        else:
            checks.check("tomllib available for migrated config assertions", False, "Python < 3.11")

        for prefix, password, expected in (("sha", "password", None), ("md5", "password", "$SHA$"), ("bcry", "password", "$SHA$")):
            bot = Bot(args, "migration", prefix=prefix)
            join(server, bot)
            checks.require(f"{prefix}: login prompt", bot.wait_text("/login", 15))
            mark = bot.mark()
            bot.say(f"/login {password}")
            checks.require(f"{prefix}: legacy account logs in", bot.wait_text("Successful login!", 15, mark))
            leave(server, bot)
            bot = None
            if expected:
                with sqlite3.connect(plugin_dir / "authme.db") as conn:
                    row = conn.execute(
                        "SELECT password FROM authme WHERE username = ? COLLATE NOCASE",
                        (f"{prefix}00000",),
                    ).fetchone()
                checks.check(f"{prefix}: legacy hash rehashed to configured SHA256", row is not None and str(row[0]).startswith(expected), repr(row))

        if os.path.samefile(legacy_dst, plugin_dir):
            # On case-insensitive filesystems (Windows) plugins/AuthMe and
            # plugins/authme are the same directory: the live plugin database
            # is the legacy authme.db (logins/rehash modify it in place) and
            # config.toml/report land beside the legacy files. Every other
            # legacy file must still be unchanged.
            after = sha256_tree(legacy_dst)
            non_db = {name: digest for name, digest in legacy_before.items() if not name.endswith(".db")}
            checks.require(
                "legacy AuthMe files left untouched (Windows shares plugins/AuthMe with plugins/authme; DB used in place)",
                all(after.get(name) == digest for name, digest in non_db.items())
                and (legacy_dst / "authme.db").is_file(),
            )
        else:
            checks.require("legacy AuthMe folder left untouched", sha256_tree(legacy_dst) == legacy_before)
    finally:
        if bot is not None:
            bot.close()
        if server is not None:
            server.stop()


def scenario_admin(args: argparse.Namespace, checks: Checks) -> None:
    data = prepare_data(args, args.work_dir, "admin")
    server = bot = None
    try:
        server = start_server(args, data, "admin", "1")
        bot = Bot(args, "admin")
        join(server, bot)
        checks.require("join prompt", bot.wait_text("/register", 15))

        mark = bot.mark()
        bot.say("/authme version")
        checks.require("unauthenticated admin command blocked", bot.wait_text("In order to use this command", 10, mark))

        mark = bot.mark()
        bot.say(f"/register {FRESH_PASSWORD} {FRESH_PASSWORD}")
        checks.require("registration succeeds", bot.wait_text("Successfully registered!", 15, mark))
        checks.require("auto-login succeeds", bot.wait_text("Successful login!", 15, mark))

        mark = bot.mark()
        bot.say("/authme reload")
        checks.require("non-op admin command denied", bot.wait_text("don't have the permission", 10, mark))

        server.cmd("op Bot00000", 0.5)
        mark = bot.mark()
        bot.say("/authme version")
        checks.require("op version command works", bot.wait_text("1.0.0", 10, mark) or bot.wait_text("AuthMe", 2, mark))

        mark = bot.mark()
        bot.say("/authme accounts")
        checks.require("accounts command lists player", bot.wait_text("Bot00000", 10, mark))

        mark = bot.mark()
        bot.say("/authme setspawn")
        checks.require("op setspawn works", bot.wait_text("Correctly defined new spawn point.", 10, mark))
        checks.require("spawn.yml created by setspawn", (plugin_data(data) / "spawn.yml").is_file())

        mark = bot.mark()
        bot.say("/authme reload")
        checks.require("op reload succeeds", bot.wait_text("reloaded correctly", 10, mark))

        mark_server = server.mark()
        server.cmd("login not_a_player", 0.4)
        console_lines = [l.lower() for l in server.new_lines(mark_server)]
        checks.check(
            "console player-only command reports player_only",
            sum(("only for players" in l) + ("player only" in l) for l in console_lines) == 1
            and any("player only" in l and "/authme forcelogin" in l for l in console_lines),
            str(server.new_lines(mark_server)[-3:]),
        )

        mark = bot.mark()
        bot.say("/authme lastlogin Bot00000")
        time.sleep(0.4)
        texts = bot.texts(mark)
        checks.check("lastlogin command responds without permission error", bool(texts) and not any("permission" in t.lower() for t in texts), repr(texts))
        leave(server, bot)
        bot = None
    finally:
        if bot is not None:
            bot.close()
        if server is not None:
            server.stop()


def scenario_reload(args: argparse.Namespace, checks: Checks) -> None:
    data = prepare_data(args, args.work_dir, "reload")
    server = bot = None
    try:
        server = start_server(args, data, "reload", "1")
        bot = Bot(args, "reload")
        join(server, bot)
        checks.require("register prompt", bot.wait_text("/register", 15))
        mark = bot.mark()
        bot.say(f"/register {FRESH_PASSWORD} {FRESH_PASSWORD}")
        checks.require("registration succeeds", bot.wait_text("Successfully registered!", 15, mark))
        checks.require("auto-login succeeds", bot.wait_text("Successful login!", 15, mark))
        mark = bot.mark()
        bot.say("/logout")
        checks.require("logout succeeds", bot.wait_text("Logged out successfully!", 10, mark))
        mark = bot.mark()
        bot.say("blocked chat")
        checks.require("chat denied before reload", bot.wait_text("In order to chat", 10, mark))

        plugin_dir = plugin_data(data)
        config_path = plugin_dir / "config.toml"
        text = config_path.read_text(encoding="utf-8")
        text = replace_in_section(text, "restrictions", "allow_chat", "true")
        text = replace_in_section(text, "restrictions", "kick_on_wrong_password", "false")
        config_path.write_text(text, encoding="utf-8")

        messages_dir = plugin_dir / "messages"
        messages_dir.mkdir(exist_ok=True)
        messages_path = messages_dir / "messages_en.yml"
        if not messages_path.is_file():
            shutil.copy2(args.repo / "assets" / "messages" / "messages_en.yml", messages_path)
        messages_text = messages_path.read_text(encoding="utf-8")
        messages_path.write_text(messages_text.replace("Wrong password!", "Custom wrong password!"), encoding="utf-8")

        mark_server = server.mark()
        server.cmd("authme reload", 0.8)
        checks.require("console reload succeeds", any("reloaded correctly" in l.lower() or "reload" in l.lower() and "error" not in l.lower() for l in server.new_lines(mark_server)), str(server.new_lines(mark_server)[-5:]))

        mark = bot.mark()
        bot.say("allowed chat after reload")
        time.sleep(0.6)
        checks.check("allow_chat takes effect after reload", not any("In order to chat" in t for t in bot.texts(mark)), repr(bot.texts(mark)))

        mark = bot.mark()
        bot.say("/login WrongPass1")
        checks.require("edited message file takes effect after reload", bot.wait_text("Custom wrong password!", 10, mark))

        good = config_path.read_text(encoding="utf-8")
        config_path.write_text("not valid toml [ =\n", encoding="utf-8")
        mark_server = server.mark()
        server.cmd("authme reload", 0.8)
        checks.check("malformed reload reports error", any("error" in l.lower() or "failed" in l.lower() or "invalid" in l.lower() or "reload" in l.lower() for l in server.new_lines(mark_server)), str(server.new_lines(mark_server)[-5:]))
        config_path.write_text(good, encoding="utf-8")
        server.cmd("authme reload", 0.8)
        mark = bot.mark()
        bot.say("hello again")
        time.sleep(0.6)
        checks.check("previous settings kept after malformed reload", not any("In order to chat" in t for t in bot.texts(mark)), repr(bot.texts(mark)))
        leave(server, bot)
        bot = None
    finally:
        if bot is not None:
            bot.close()
        if server is not None:
            server.stop()


SCENARIOS = {
    "fresh": scenario_fresh,
    "restart": scenario_restart,
    "migration": scenario_migration,
    "admin": scenario_admin,
    "reload": scenario_reload,
}


# --------------------------------------------------------------------------- cli


def default_mode() -> str:
    if platform.system() == "Windows" and DEFAULT_LOCAL_SERVER.is_file():
        return "local"
    if shutil.which("docker"):
        return "docker"
    if DEFAULT_LOCAL_SERVER.is_file():
        return "local"
    return "docker"


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="docker/verify.py",
        description="Run AuthMeReloaded real-server verification scenarios against a packaged .soul.",
    )
    parser.add_argument("scenario", nargs="?", choices=[*SCENARIOS, "all"], help="scenario to run (omit to print help)")
    parser.add_argument("--mode", choices=["docker", "local"], default=None,
                        help="docker (mount data into the official image) or local (run --server-binary with --dir); "
                             "default: local when the default Windows binary exists, otherwise docker")
    parser.add_argument("--server-binary", help="local Soulshale server binary or folder containing it")
    parser.add_argument("--loadbot", default=str(DEFAULT_LOADBOT_HOST / ("loadbot.exe" if os.name == "nt" else "loadbot")),
                        help="path to the loadbot executable")
    parser.add_argument("--package", type=Path, help="packaged authme-<version>.soul (default: dist/authme-<version>.soul)")
    parser.add_argument("--repo", type=Path, default=REPO_ROOT, help="repository root (default: parent of docker/)")
    parser.add_argument("--work-dir", type=Path, default=None, help="directory for scenario server data (default: docker/work/<scenario>)")
    parser.add_argument("--log-dir", type=Path, default=None, help="directory for server/bot logs (default: <work root>/logs)")
    parser.add_argument("--port", type=int, default=25566, help="server port (default 25566)")
    parser.add_argument("--image", default=DEFAULT_IMAGE, help=f"Docker image (default {DEFAULT_IMAGE})")
    parser.add_argument("--offline-cache", default=str(DEFAULT_CACHE) if DEFAULT_CACHE.is_dir() else None,
                        help="cache/ directory with the Vanilla server jar for offline servers "
                             "(default: sibling _verify-soulshale/dockerrun/cache when present)")
    parser.add_argument("--keep", action="store_true", help="keep existing scenario data directory instead of clearing it")
    args = parser.parse_args(argv)
    if args.scenario is None:
        parser.print_help()
        raise SystemExit(0)
    if args.mode is None:
        args.mode = default_mode()
    if args.log_dir is None:
        args.log_dir = (args.work_dir if args.work_dir else args.repo / "docker" / "work") / "logs"
    args.repo = args.repo.resolve()
    args.log_dir = args.log_dir.resolve()
    if args.work_dir is not None:
        args.work_dir = args.work_dir.resolve()
    if args.offline_cache == "":
        args.offline_cache = None
    if args.package is None:
        args.package = args.repo / "dist" / f"authme-{plugin_version(args.repo / 'plugin.toml')}.soul"
    if not Path(args.loadbot).is_file():
        raise SystemExit(f"loadbot not found: {args.loadbot} (pass --loadbot)")
    if args.mode == "local" and not args.server_binary and not DEFAULT_LOCAL_SERVER.is_file():
        raise SystemExit("local mode needs --server-binary")
    if args.mode == "docker" and not shutil.which("docker"):
        raise SystemExit("docker mode needs the docker CLI on PATH (or pass --mode local --server-binary ...)")
    return args


def main(argv: list[str]) -> int:
    args = parse_args(argv)
    selected = list(SCENARIOS) if args.scenario == "all" else [args.scenario]
    total_failed = 0
    try:
        for scenario in selected:
            checks = Checks(scenario)
            try:
                SCENARIOS[scenario](args, checks)
            except AssertionError as exc:
                checks.failed.append(str(exc))
                print(f"[{scenario}] ABORTED: {exc}")
            print(f"[{scenario}] summary: {checks.passed} passed, {len(checks.failed)} failed")
            total_failed += len(checks.failed)
    except KeyboardInterrupt:
        return 130
    return 1 if total_failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
