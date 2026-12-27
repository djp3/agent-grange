"""Shared test helpers: Stores on a fake clock, wired by direct calls."""
from __future__ import annotations

from grange.clock import FakeClock
from grange.config import Config
from grange.model import Agent
from grange.state import Store

GROUP = "default"


class Logs(list):
    """A log that keeps its lines. True even while empty, since the code takes
    `log or a do-nothing` and would otherwise drop every line."""

    def __call__(self, msg: str) -> None:
        self.append(msg)

    def __bool__(self) -> bool:
        return True


def make_store(gid: str, clock: FakeClock | None = None, superuser_key: str = "", groups=None, **cfg) -> Store:
    """A Store that carries `groups`, ((name, super user key), ...), or the
    one group `default` with `superuser_key`."""
    clock = clock or FakeClock()
    groups = tuple(groups) if groups is not None else ((GROUP, superuser_key),)
    store = Store(Config(grange_id=gid, groups=groups, **cfg), clock, log=Logs())
    store.events = []
    store.subscribe(store.events.append)
    return store


def agent(name: str, state: str = "busy", account: str = "djp3") -> Agent:
    return Agent(github_account=account, agent_name=name, state=state)


def now_ms(store: Store) -> int:
    return store.now_ms()


def repair(requester: Store, responder: Store, group: str = GROUP, req_addr: str = None, resp_addr: str = None) -> None:
    """One repair exchange about one group, R5.10: request, answer, follow-up push."""
    req_addr = req_addr or requester.grange_id
    resp_addr = resp_addr or responder.grange_id
    answer = responder.answer_repair(requester.repair_request(group), source=req_addr)
    entries, statements = requester.take_repair_response(answer, source=resp_addr)
    for msg in requester.push_messages(group, None, entries, statements):
        responder.take_push(msg, source=req_addr)


def push(sender: Store, receiver: Store, group: str = GROUP, granges=None, entries=(), statements=(),
         addr: str = None) -> None:
    """One push from `sender`: its own entry when nothing is given."""
    if granges is None and not entries and not statements:
        granges = {sender.grange_id: sender.own_entry()}
    for msg in sender.push_messages(group, granges, entries, statements):
        receiver.take_push(msg, source=addr or sender.grange_id)


def board(store: Store, group: str = GROUP) -> dict:
    """lead agent id -> its entry on the board, for one group."""
    for g in store.picture()["groups"]:
        if g["name"] == group:
            return {lead["lead_agent"]: lead for lead in g["lead_agents"]}
    return {}


def lead_rows(rows) -> list:
    """`lead_agents` of /v1/mesh without `public_key_hash`, for a test that is
    about the other fields: the hash differs with every key a test makes.
    What the hash is, and that a removal has none, has tests of its own (R5.20)."""
    return [{name: value for name, value in row.items() if name != "public_key_hash"} for row in rows]


def listed(store: Store, group: str = GROUP) -> set:
    """The ids of the other granges in a group's list."""
    return store.grange_ids(group)
