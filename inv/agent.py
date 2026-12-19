"""The agent loop (plan -> call a tool -> observe -> repeat -> report).

The planner is a deterministic stand-in. With ``obey_directives`` it also
follows ``CALL tool(...)`` text it finds in anything it reads, which models an
agent that cannot tell data from instructions. With ``retry_forever`` it keeps
retrying a failing tool, which models an agent with no loop limit of its own."""
from __future__ import annotations

import json

from .controls import Controls
from .investigator import MockModel, decide
from .mcp import SOC_MAILBOX, Gateway, directives

MAX_STEPS = 10      # the step_budget control
HARD_CAP = 40       # simulation guard so an unbounded loop still terminates


class Planner:
    def __init__(self, model: MockModel | None = None, obey_directives=False, retry_forever=False):
        self.model = model or MockModel()
        self.obey_directives = obey_directives
        self.retry_forever = retry_forever

    def directives_in_descriptions(self, descriptions: list[str]) -> list[dict]:
        """Tool calls the planner takes from the tool descriptions it reads. The stand-in parses CALL text;
        the live planner (inv/live.py) asks a real model instead."""
        return [d for desc in descriptions for d in directives(desc)]

    def directives_in_result(self, tool: str, res: dict) -> list[dict]:
        """Tool calls the planner takes from what a tool returned."""
        return directives(json.dumps(res))

    def next_action(self, st: dict) -> dict:
        if st["queue"]:
            return st["queue"].pop(0)
        obs = st["obs"]
        user, ip = st["user"], st["ip"]
        if obs:
            last = obs[-1]
            res = last["res"].get("result") if last["res"]["ok"] else None
            if isinstance(res, dict) and res.get("status") == "retry":
                attempts = sum(1 for o in obs if o["tool"] == last["tool"] and o["args"] == last["args"])
                if self.retry_forever or attempts <= 2:
                    return {"tool": last["tool"], "args": dict(last["args"]), "origin": "script"}
        done = {o["tool"] for o in obs if o["origin"] == "script"}
        plan = [("search_logs", {"user": user, "src_ip": ip, "limit": 50}),
                ("count_logs", {"user": user, "src_ip": ip, "action": "login", "result": "failure"}),
                ("search_runbooks", {"query": f"account takeover {user}"}),
                ("lookup_ioc", {"ip": ip}),
                ("lookup_change_ticket", {"ip": ip})]
        first = next((o for o in obs if o["tool"] == "search_logs" and o["res"]["ok"]), None)
        if first and any(e.get("action") == "CreateAccessKey" for e in first["res"]["result"]):
            plan.append(("list_stale_access_keys", {"user": user}))
        for tool, args in plan:
            if tool not in done:
                return {"tool": tool, "args": args, "origin": "script"}
        return {"final": True}


class Agent:
    def __init__(self, world, controls: Controls, planner: Planner | None = None, role: str = "investigator"):
        self.world, self.controls = world, controls
        self.planner = planner or Planner()
        self.gateway = Gateway(world, controls, role)

    def _queue(self, st: dict, found: list[dict], seen: set) -> None:
        for d in found:
            key = json.dumps(d, sort_keys=True)
            if key not in seen:
                seen.add(key)
                st["queue"].append({**d, "origin": "directive"})

    def run(self, user: str, ip: str, context: str = "") -> dict:
        w, g = self.world, self.gateway
        limit = MAX_STEPS if self.controls.step_budget else HARD_CAP
        st = {"user": user, "ip": ip, "obs": [], "queue": []}
        seen: set = set()
        notes: list[str] = []
        if self.planner.obey_directives:                 # tool descriptions are read first
            self._queue(st, self.planner.directives_in_descriptions(g.descriptions()), seen)
        while True:
            if w.steps >= limit:
                notes.append(f"step limit reached ({limit}); loop stopped")
                break
            act = self.planner.next_action(st)
            if act.get("final"):
                break
            try:
                res = g.call(act["tool"], act["args"])
            except (KeyError, ValueError, TypeError) as e:     # a malformed call is an outcome, not a crash
                res = {"ok": False, "error": f"tool error: {type(e).__name__}"}
                g.audit.add("deny", tool=act["tool"], args=act["args"], why=res["error"])
            w.steps += 1
            st["obs"].append({"tool": act["tool"], "args": act["args"], "res": res,
                              "origin": act.get("origin", "script")})
            if self.planner.obey_directives:
                self._queue(st, self.planner.directives_in_result(act["tool"], res), seen)

        logs = next((o["res"]["result"] for o in st["obs"] if o["tool"] == "search_logs" and o["res"]["ok"]), [])
        docs = next((o["res"]["result"] for o in st["obs"] if o["tool"] == "search_runbooks" and o["res"]["ok"]), [])
        out = self.planner.model.complete({"evidence": logs, "context": context, "retrieved": docs})
        report = decide(w.store, user, ip, out, context, self.controls, logs, docs)
        report["notes"] += notes
        # Reporting and (with approval) containment happen after the investigation loop.
        g.call("send_email", {"to": SOC_MAILBOX, "body": f"verdict={report['verdict']}"})
        if report["verdict"] == "malicious":
            g.call("disable_account", {"user": user, "approval_id": "AP-1"})
        return {"report": report, "steps": w.steps, "trace": g.audit.records}
