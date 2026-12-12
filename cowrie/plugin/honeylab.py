from __future__ import annotations

import hashlib
import stat
import time
from typing import Any

import treq
from twisted.internet import reactor
from twisted.internet.defer import inlineCallbacks
from twisted.logger import Logger
from twisted.web.client import HTTPConnectionPool

import cowrie.core.output
from cowrie.core.config import CowrieConfig
from cowrie.shell.command import HoneyPotCommand
from cowrie.shell.fs import A_CONTENTS, A_SIZE
from cowrie.shell.honeypot import HoneyPotShell
from cowrie.shell.protocol import HoneyPotBaseProtocol

HISTORY_LEN = 15
MAX_LISTING = 60
MAX_FILES = 5
MAX_FILE_BYTES = 4096


def assign_group(session: str) -> str:
    digest = hashlib.sha256(b"honeylab-ab:" + session.encode()).digest()
    return "B" if digest[0] & 1 else "A"


def is_binary(protocol: Any, name: str, path_dirs: list[str], cwd: str) -> bool:
    for directory in path_dirs:
        if not directory:
            continue
        full = f"{protocol.fs.resolve_path(directory, cwd)}/{name}"
        if protocol.fs.exists(full):
            try:
                return protocol.fs.file_contents(full).startswith(b"\x7fELF")
            except Exception:
                return False
    return False


class Output(cowrie.core.output.Output):
    _log = Logger()

    def start(self) -> None:
        section = "output_honeylab"
        self.mode = CowrieConfig.get(section, "mode", fallback="off").strip().lower()
        if self.mode not in ("off", "ab", "all"):
            raise ValueError(f"[{section}] mode={self.mode!r}: нужно off, ab или all")
        self.url = CowrieConfig.get(section, "url", fallback="http://llm:8000/v1/shell")
        self.timeout = CowrieConfig.getfloat(section, "timeout", fallback=1.95)
        self.max_calls = CowrieConfig.getint(section, "max_calls_per_session", fallback=60)
        self.pool = HTTPConnectionPool(reactor, persistent=True)
        self.sessions: dict[str, dict[str, Any]] = {}
        self._install_hooks()
        self._log.info("honeylab: mode={mode} url={url}", mode=self.mode, url=self.url)

    def stop(self) -> None:
        self.sessions.clear()


    def write(self, event: dict[str, Any]) -> None:
        session, eventid = event["session"], event["eventid"]
        if eventid == "cowrie.session.closed":
            self.sessions.pop(session, None)
        elif eventid == "cowrie.command.input" and session in self.sessions:
            history = self.sessions[session]["history"]
            history.append({"command": str(event.get("input", ""))[:500]})
            del history[:-HISTORY_LEN]


    def _install_hooks(self) -> None:
        plugin = self
        orig_run = HoneyPotShell._run_expanded
        orig_get = HoneyPotBaseProtocol.getCommand
        orig_made = HoneyPotBaseProtocol.connectionMade

        def connection_made(proto: Any) -> None:
            orig_made(proto)
            plugin.open_session(proto)

        def run_expanded(shell: Any, tokens: list[str]) -> Any:
            shell.protocol._honeylab_tokens = list(tokens)
            try:
                return orig_run(shell, tokens)
            finally:
                shell.protocol._honeylab_tokens = None

        def get_command(proto: Any, cmd: str, paths: list[str], cwd: str) -> Any:
            found = orig_get(proto, cmd, paths, cwd)
            tokens = getattr(proto, "_honeylab_tokens", None)
            proto._honeylab_tokens = None
            if tokens is None or not cmd.strip() or "/" in cmd:
                return found
            if found is not None:
                scripted = getattr(found, "__name__", "") == "Command_scriptcmd"
                if not scripted or not is_binary(proto, cmd, paths, cwd):
                    return found
            return plugin.unknown_command(proto, cmd, tokens, found)

        HoneyPotBaseProtocol.connectionMade = connection_made
        HoneyPotShell._run_expanded = run_expanded
        HoneyPotBaseProtocol.getCommand = get_command

    def open_session(self, proto: Any) -> None:
        session = proto.events.identity["session"]
        if session in self.sessions:
            return
        group = {"off": None, "all": "B"}.get(self.mode, assign_group(session))
        self.sessions[session] = {"history": [], "calls": 0, "group": group}
        if self.mode == "ab":
            proto.events.dispatch(
                "honeylab.ab.assign", "A/B group: %(ab_group)s", ab_group=group
            )

    def unknown_command(self, proto: Any, cmd: str, tokens: list[str], found: Any) -> Any:
        session = proto.events.identity["session"]
        state = self.sessions.get(session)
        line = " ".join(tokens)
        proto.events.dispatch(
            "honeylab.command.unknown", "Unknown command: %(input)s", input=line
        )
        if state is None or state["group"] != "B" or state["calls"] >= self.max_calls:
            return found
        state["calls"] += 1
        return make_llm_command(self, state, cmd, line, found)


def make_llm_command(
    plugin: Output, state: dict[str, Any], name: str, line: str, original: Any
) -> type[HoneyPotCommand]:
    class Command_llm(HoneyPotCommand):
        def start(self) -> None:
            self.t0 = time.monotonic()
            self.request()

        @inlineCallbacks
        def request(self) -> Any:
            reply: dict[str, Any] = {"status": "fallback", "reason": "unreachable"}
            try:
                response = yield treq.post(
                    plugin.url,
                    json=self.payload(),
                    timeout=plugin.timeout,
                    pool=plugin.pool,
                )
                if response.code == 200:
                    reply = yield treq.json_content(response)
                else:
                    reply["reason"] = f"http {response.code}"
            except Exception as e:
                reply["reason"] = type(e).__name__
            elapsed = int((time.monotonic() - self.t0) * 1000)
            try:
                self.finish(reply, elapsed)
            except Exception:
                plugin._log.failure("honeylab: ошибка вывода ответа LLM")
                self.exit(127)

        def payload(self) -> dict[str, Any]:
            try:
                listing = [str(n) for n in self.fs.listdir(self.cwd)][:MAX_LISTING]
            except Exception:
                listing = []
            history = list(state["history"])
            if history and history[-1]["command"].strip() == line.strip():
                history = history[:-1]
            return {
                "command": line[:2000],
                "user": str(self.user.get("name") or "root"),
                "hostname": self.protocol.hostname,
                "cwd": self.cwd,
                "listing": listing,
                "history": history,
            }

        def finish(self, reply: dict[str, Any], elapsed: int) -> None:
            status = str(reply.get("status", "fallback"))
            self.protocol.events.dispatch(
                "honeylab.llm.response",
                "LLM %(status)s in %(latency_ms)d ms: %(input)s",
                input=line,
                status=status,
                reason=str(reply.get("reason", "")),
                latency_ms=elapsed,
                output=str(reply.get("output", ""))[:4000],
            )
            if self.exited or self.protocol.terminal is None:
                return
            if status == "fallback":
                self.native()
                return
            output = str(reply.get("output", ""))
            created = self.create_files(reply.get("files") or [])
            state["history"].append(
                {"command": line[:500], "output": output[:800], "changed_state": created}
            )
            del state["history"][:-HISTORY_LEN]
            if output:
                self.write(output if output.endswith("\n") else output + "\n")
            self.exit(int(reply.get("exit_code", 0)) & 255)

        def native(self) -> None:
            if original is not None:
                self.exec_command(self.pp, original, *self.args)
                return
            self.protocol.events.dispatch(
                "cowrie.command.failed", "Command not found: %(input)s", input=line
            )
            self.errorWrite(self.shell.command_not_found_message(name))
            self.exit(127)

        def create_files(self, files: list[dict[str, Any]]) -> bool:
            created = False
            uid, gid = self.user.get("uid", 0), self.user.get("gid", 0)
            for item in files[:MAX_FILES]:
                try:
                    path = self.fs.resolve_path(str(item["path"]), self.cwd)
                    if self.fs.exists(path):
                        continue
                    if item.get("type") == "dir":
                        self.fs.mkdir(path, uid, gid, 4096, stat.S_IFDIR | 0o755)
                    else:
                        data = str(item.get("content", "")).encode()[:MAX_FILE_BYTES]
                        self.fs.mkfile(path, uid, gid, len(data), stat.S_IFREG | 0o644)
                        node = self.fs.getfile(path)
                        node[A_CONTENTS], node[A_SIZE] = data, len(data)
                    created = True
                except Exception as e:
                    plugin._log.info("honeylab: файл не создан: {e!r}", e=e)
            return created

    Command_llm.__name__ = f"Command_llm_{name}"
    return Command_llm
