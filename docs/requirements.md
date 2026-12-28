# agent-grange v1 requirements

Status: approved by Don Patterson on 2026-12-03. Revised on 2026-12-23 for
release 1.2.0, in which lead agents sign what a board shows; Don gave the
go-ahead to build that revision the same day. Revised on 2026-12-26 and on
2026-12-27 for release 1.3.0, in which a super user can remove a lead agent's
key, every call to a grange is signed, and a program that only reads has a
key of its own. Each choice in the first revision is Don's, made that day, and
he approved the second the day it was written. Revised with the second for
release 1.4.0, in which a grange's port can be opened to other machines
(decision 105). Revised again on 2026-12-27 for release 1.5.0, in which every
connection to a grange's port is encrypted, with a key of the grange's own
that each caller confirms once; each choice in that revision is Don's, and
he approved it the same day.

## 1. Purpose

agent-grange ("grange") is the communication plane. Initially it serves three
existing programs:

- **agent-farm** ("farm") runs on each developer's machine and watches that
  machine's Claude Code and Codex sessions. It reports the ones its user
  picks.
- **agent-frolic** ("frolic") is a board of open GitHub pull requests. It wants
  to show which agents are working on which pull request, under which human.
- **agent-grange-viz** ("grange-viz") is a dashboard/visualization of the
  grange status.

It is evolving to support:

- **agent-hq** ("HQ"), a game-style, team visualization.

Grange carries what each lead agent says of its agents to every teammate's
board. A lead agent signs what it says, and a grange holds and hands on only
what is signed with a key that the group's super user has signed (section 9.2).
What a program such as farm sees of a machine's sessions reaches grange that
way, as a lead agent's statement (4.5); grange does not know what program holds
a lead agent's key. Grange holds no history, makes no decisions about pull
requests, and stores nothing on disk.

Whoever asks a grange for anything signs the call (R3.13). A lead agent signs
with the key it signs its statements with. A program that only reads, such as
frolic, grange-viz, or HQ, signs with a key of its own, a read-only agent's
(R3.14). Every connection to a grange's port is encrypted, from the grange's
own machine as from another, and a caller confirms the grange's key the first
time it connects (R3.15).

### Non-goals for v1

- Matching agents to pull requests. Frolic does that from the agent name.
- Normalizing states. Grange passes a lead agent's vocabulary through
  unchanged.
- Persistence. State is disposable and rebuilt from the mesh within a few
  repair exchanges.
- Keeping one group's status from the granges of another by anything but the
  group's name. A group that others must not see needs its own tag (R9.13).
- Holding or using a private key that a statement, a key entry, or a call
  rests on. Grange checks those signatures and makes none (R3.11), and how a
  lead agent comes by its key is outside this repo (R9.21). The one private key
  a grange holds is its own TLS key, which signs only the start of a connection
  to its port (R3.15).
- Signing what a grange answers. A call is signed and its answer is not. Since
  release 1.5.0 both travel encrypted, on a connection whose far end the caller
  has confirmed (R3.15, R9.22), but an answer cannot be shown to anyone else as
  the grange's.
- Carrying repo, branch, or folder per agent. Planned for v2.
- Standing up the team's control server. That is outside this repo (R9.0).

## 2. Terms

| term | meaning |
|---|---|
| grange | one instance of this service, on a machine its user runs. A user runs one, or as many as they want (R3.1) |
| grange id | a short name for one grange, set in its `.env`; stable across restarts, and no two granges share one |
| group | a mesh by name: the granges that carry it, its super user, and the lead agents whose key entries name it (R5.39). A grange may carry several |
| lead agent | the agent that speaks for a set of agents: it holds a private key and signs the list of them. Grange cannot tell what kind of program holds the key, and does not need to |
| lead agent id | the name of a lead agent, under the rule for `GRANGE_ID` (section 7) |
| read-only agent | a program that reads a grange and puts nothing on a board, such as frolic or grange-viz. It holds a private key and signs its calls with it (R3.14) |
| read-only agent id | the name of a read-only agent, under the rule for `GRANGE_ID` (section 7). Read-only agents are named apart from lead agents (R4.24) |
| local API | the routes a grange serves on the port it publishes (5.1, 5.2, 5.4 to 5.7), as against the gossip port. A caller is on the grange's machine, or on another when the port is opened (R8.18) |
| call | one request to a grange's local API. Every call is signed (R5.44) |
| signer | the key a call is signed with: a lead agent's, a read-only agent's, or a group's super user's (R5.44) |
| TLS key | a grange's own key pair for its encrypted port, ML-DSA-44, made on its machine at its first start and kept there (R5.51). It signs only the start of a connection |
| confirmed key | the hash of a grange's TLS key that a caller had a person confirm for an address, and holds that address to from then on (R5.52) |
| agent | one session of a coding agent, Claude Code or Codex today, as its lead agent reports it |
| statement | a lead agent's list of its agents, with its signature over it (4.5) |
| statement serial | the number in a statement that says which of a lead agent's statements is the later (R4.19) |
| incarnation | a number chosen once per grange start; separates restarts |
| counter | the liveness version of a grange; moves on every heartbeat |
| entry in `granges` | all a grange says of itself: its incarnation, its counter, and whether it is leaving (4.2) |
| super user | the person whose key signs each lead agent's key and each read-only agent's; one for a group |
| key entry | a lead agent's public key, or a read-only agent's, together with the signature of its group's super user over it (4.4, R4.24) |
| key serial | the number in a key entry that says which of a lead agent's key entries, or of a read-only agent's, is the later (R4.14) |
| removal | a key entry with `null` where the public key would be: the super user's signed word that a lead agent, or a read-only agent, has no key from that serial on (R4.23) |
| discovered peer | a device carrying the grange tag in the sidecar's peer list |
| live peer | a discovered peer in a group's live set (R6.10): an unexpired entry, or an online hint, and no failed mark |
| mesh | all granges that gossip one group with each other |
| sidecar | the Tailscale client container that gives a grange its tailnet address |
| control server | the headscale server the sidecars register with |
| tag | the tailnet tag that marks a device as a grange, `tag:grange` |

## 3. System shape

```
  laptop A                                           laptop B
 ┌───────────────────────────────────────┐         ┌────────────────────────────┐
 │ lead agent ──put───▶ 127.0.0.1:7788   │         │                            │
 │ agent-frolic ◀─long-poll─┐            │         │                            │
 │ agent-grange-viz ◀─reads─┤            │         │                            │
 │                          │            │         │                            │
 │  docker compose project  ▼            │         │  docker compose project    │
 │  ┌─────────────┐  ┌──────────────┐    │ tailnet │  ┌─────────┐ ┌─────────┐   │
 │  │  tailscale  │◀─┤    grange    │◀───┼─gossip──┼─▶│tailscale│ │ grange  │   │
 │  │  sidecar    │  │  (python)    │    │  :7789  │  │ sidecar │ │         │   │
 │  └──────┬──────┘  └──────────────┘    │         │  └────┬────┘ └─────────┘   │
 └─────────┼─────────────────────────────┘         └───────┼────────────────────┘
           │              headscale (operated separately)  │
           └──────────────────────┬────────────────────────┘
                                  ▼
```

- **R3.1** A user runs one grange, or as many as they want (Don, 2026-12-26),
  each on a machine that user runs and each with a grange id of its own
  (section 7). Two granges with one id is a mistake, and R4.8 says what comes
  of it. One machine runs one grange, since the compose project's name is
  fixed (R3.9). A grange has no key and speaks for no one (R3.11, R3.12), so
  another grange needs nothing signed and nothing from the super user: it is
  joined as the first was (R8.4). What a user holds is the private key of a
  lead agent (R9.21), and nothing ties that lead agent to one of the user's
  granges. The design size is 100 granges carrying 100 lead agents in one
  group, however many users run them. Typical load is up to about 10 agents
  per lead agent.
- **R3.2** A grange is one docker compose project with two containers: a
  Tailscale client sidecar and the grange itself. The grange container shares
  the sidecar's network namespace. A one-shot configuration check runs before
  either starts (R8.1).
- **R3.3** A lead agent, frolic, and grange-viz reach grange on one fixed port,
  set in `.env`, that compose publishes. It is published to `127.0.0.1`, where
  only programs on the machine reach it, unless the grange's user opens it to
  other machines, which release 1.4.0 allows (R8.18; Don, 2026-12-27). Every
  connection to it is encrypted (R3.15), and every call on it is signed,
  wherever it comes from (R3.13).
- **R3.4** Granges reach each other only over the tailnet, through the sidecar.
  The gossip port is never published to the host and never reachable from the
  LAN.
- **R3.5** The control server is headscale, operated outside this repo. This
  repo documents what it must provide (section 9) and ships a headscale
  container for local testing only.
- **R3.6** A lead agent puts its statements to a grange (5.1). Grange never
  asks a lead agent for anything.
- **R3.7** Frolic long-polls a grange, as a rule the one on its own machine,
  and always receives the whole board of its group, never a difference (R5.5).
- **R3.8** Granges gossip with peers to spread the full status of each group
  they carry. There is no central hub.
- **R3.9** Names. The kill-switch tag is `agent-grange-latest`, the compose
  project is `agent-grange`, the container label is
  `agent-grange.service=grange`. The current `agentic-grange` names are renamed
  in plan phase 0. The new tag is created on GitHub before the default changes,
  because a strict start refuses until its tag exists. No organization name
  appears anywhere in the repo, the documents, or the implementation.
- **R3.10** Grange-viz reads a grange, as a rule the one on its own machine:
  the views of section 5.5, each call signed with a read-only agent's key
  (R3.14). It reaches the sidecar through grange only, never by itself (R9.14).
- **R3.11** A grange checks signatures and makes none that anything rests on
  (Don, 2026-12-23). It holds no private key of a super user, a lead agent, or a
  read-only agent, and it makes no statement, no key entry, and no call. So a
  grange that is broken into can hold a statement back, and cannot make one.
  The one private key it holds is its own TLS key (R3.15; Don, 2026-12-27),
  which signs only the start of a connection to its port. Whoever takes that
  key from a grange can pose as that grange to a caller, and still cannot make
  a statement or a key entry that any grange takes.
- **R3.12** A key names a lead agent, and not a grange (Don, 2026-12-23). A
  lead agent signs what it has to say about its agents and puts it to any
  grange that carries its group. Every grange of the group takes it and hands
  it on, on the signature alone. Which grange it came through decides nothing,
  and a lead agent has no grange of its own.
- **R3.13** Every call is signed (Don, 2026-12-27). A grange answers a call to
  its local API only when the call carries a signature that checks against a
  key the grange can check: a lead agent's or a read-only agent's, by the key
  entry it remembers, or the super user's of a group it carries (R5.44 to
  R5.47). That holds always, whatever address the port is published on: a call
  from the grange's own machine is signed as one from another machine is. A
  grange could not ask it of the others alone. A call through the published
  port reaches the grange from Docker, never from the machine's own loopback,
  and on Docker Desktop for Mac from one address wherever it began. The one
  call answered without a signature is the grange's own health check, from
  inside its container (R5.48). A grange still signs no answer (R3.11): its
  answer carries no signature, and gossip between granges is as it was, since a
  grange signs no message and its TLS key has no part in gossip (R3.15).
- **R3.14** A read-only agent (Don, 2026-12-27). A program that reads a grange
  and puts nothing on a board has a key of its own, one for each such program,
  as its group's super user names them. It is the same kind of key a lead agent
  has, ML-DSA-44 (R9.18), made by the same tool (R8.16) and signed by the same
  super user, in a key entry that says the key is a read-only agent's (R4.24).
  A grange answers what such a key asks to read, and refuses it every call that
  writes (R5.47).
- **R3.15** The port is encrypted (Don, 2026-12-27; release 1.5.0). Every
  connection to a grange's port is TLS 1.3, with the hybrid post-quantum key
  exchange X25519MLKEM768 and no other, and the grange proves itself on it with
  its own TLS key, ML-DSA-44 (R5.50, R5.51). No caller is answered over plain
  HTTP, the programs on the grange's own machine among them. No authority
  vouches for the key. Each caller confirms it once instead: the first time it
  reaches a grange at an address, it shows a person the key's hash to compare
  with the one the grange's user sent, and from then on it holds that address
  to that key and refuses any other (R5.52). It is the one port of R3.3. Gossip
  is as it was, encrypted by the tailnet (R3.4, R9.18).

## 4. Data model

### 4.1 Agent

The unit of status is a triple that a lead agent reports for each of its
agents:

| field | type | meaning |
|---|---|---|
| `github_account` | string | GitHub login of the human who operates the session |
| `agent_name` | string | the session name as its lead agent gives it |
| `state` | string | the session's raw state, passed through unchanged |

- **R4.1** Grange treats all three as opaque strings. The names are Don's
  (2026-12-23): `github_account` was `owner` and `agent_name` was `name`. The
  vocabulary of `state` today is `busy`, `waiting`, `idle`, `shell`, `dead`,
  `unknown`; grange must not reject a value it has not seen. Mapping to what
  frolic draws (working, at-prompt, waiting) is frolic's job. Grange does not
  check `github_account` against anything (Don, 2026-12-23): a lead agent may
  write any account, and what stands behind it is that lead agent's signature
  and no more (R9.20).
- **R4.2** Agents are a list, not a map. Two sessions with the same name are
  two entries. Grange does not deduplicate. `github_account` stays on every
  agent, as its lead agent writes it. An agent does not name its lead agent:
  that is the statement's own `lead_agent`, which the signature covers, and it
  holds for every agent in the list.
- **R4.3** Every string of an agent is limited to 256 bytes, and a statement
  carries at most 200 agents. A statement that exceeds either limit is not well
  formed (R4.16). The long strings of a key entry and of a statement's
  signature are not under this cap: each has one length it must be (R4.11,
  R4.16).
- **R4.4** No other field about a session leaves the machine: no transcripts,
  prompts, tokens, paths, hostnames, or timestamps. If an agent in a statement
  has any other field, grange drops it, does not refuse the statement, and
  never relays it. Such a field is not in the signed text (R4.15), so the
  signature does not miss it.

### 4.2 A grange in `granges`

All a grange says of itself is one entry in `granges`, the list of granges in a
gossip message (5.3): its id, and `[incarnation, counter, leaving]`. It holds
no agents and no key.

```json
"granges": {
  "alice": [1763323200123, 418, false],
  "djp3":  [1763300000000,  77, false]
}
```

| part | set by | meaning |
|---|---|---|
| the id | grange, from `.env` | the grange id |
| `incarnation` | grange | chosen at start from the local clock in milliseconds, corrected per R4.8 |
| `counter` | grange | liveness version: increases on every heartbeat (R6.2), and once more when the grange sets `leaving` |
| `leaving` | grange | true in the last entry a grange sends, during clean shutdown (R6.16) |

An entry is 33 bytes for `alice`, and the list is about 3.9 KB for 100 granges.
Up to release 1.1.0 a grange had a record, which held its agents and its key,
and a digest entry beside it. R4.5 says what became of the two.

- **R4.5** One list of granges, and one rule for what is newer (Don,
  2026-12-23). `granges` takes the place of the digest and the records
  together: an entry is all a grange says of itself, so nothing is left for a
  digest to be a digest of. Of two entries for one grange the newer is the one
  with the greater `(incarnation, counter)`, and a newer entry takes the place
  of the one held. Anything else is ignored. So an entry can make a grange
  known, replace it after a restart, keep it alive, and say it is leaving. The
  shape is the compact one the digest had (Don, 2026-12-23): written as objects
  with named fields the list would be about 8.2 KB for 100 granges, and it goes
  out in every repair. An entry carries no `proto` and no group (Don,
  2026-12-23): `proto` is at the top of every gossip message, and the group is
  the object the list sits in (R5.39). It carries no `rev` either (Don,
  2026-12-23): that was the version of a record's content, and no content is
  left but `leaving`. No clocks are compared across machines, with the one
  exception of R4.21.
- **R4.7** `incarnation` and `counter` are compared only against the same
  grange's earlier values. Wall-clock values in an entry are never used for
  ordering.
- **R4.8** Incarnation correction. If a grange receives, for its own id, an
  entry whose `(incarnation, counter)` is strictly greater than its own, it
  adopts `incarnation = max(now_ms, seen_incarnation + 1)`, restarts `counter`
  at 1, and pushes its entry (R6.11). An entry equal to its own is its own echo
  in an answer and a lower one is lag; neither triggers. This heals a restart
  after a backward clock step within one repair exchange, as long as some peer
  still holds the old entry. Once every peer has expired that entry nothing
  lists it, the forget map passes the new entry over silently (R6.6), and the
  grange is absent from the other granges' lists until `FORGET_SECONDS` have
  passed since the expiry; its own local API keeps working. A grange's
  incarnation and counter are its own in every group it carries (R5.39), so a
  correction that one group sets off is pushed in all of them. Damping: a
  second trigger within `FORGET_SECONDS` of a correction means two granges
  share an id. The grange then logs the address the entry arrived from, which
  may be a relay and not the duplicate itself, sets `duplicate_id: true` in
  `/health`, does not correct again while the flag is set, and keeps serving
  its local API. The flag clears after `FORGET_SECONDS` with no further foreign
  greater entry. Two granges sharing an id therefore correct a bounded number
  of times, two in the common case, and settle with the one holding the greater
  incarnation listed by the mesh and the other flagged. One entry cannot be
  outranked: an entry for its own id whose incarnation is the greatest a
  message may carry, since one more is a number every grange refuses (R9.10).
  A grange that receives it keeps its own incarnation and says so in its log,
  at most once in `FORGET_SECONDS`. Its messages stay well formed, so it goes
  on exchanging statements, and it is back in the other granges' lists when
  that entry has expired there and been forgotten (R6.4, R6.6). Adopting the
  number would have every message it sends refused, by every grange, until it
  was started again.
- **R4.9** Within one incarnation `counter` starts at 1 and never decreases.
  Two entries for one grange with equal `(incarnation, counter)` are the same
  entry.
- **R4.22** An entry is not signed, because a grange signs nothing (R3.11). A
  device with the tag can therefore send a false one, as it could send a false
  record before. A false entry cannot add, change, or remove an agent on any
  board, since no entry holds an agent (R9.19). What it can do to how fast
  statements spread is not yet measured, and is an open item (section 12).

### 4.3 Worked example: granges

Three teammates, Don (`djp3`), Alice, and Bob, each run one grange, and all
three carry the one group `default`. Don's grange is the one followed
throughout; the others hold copies of its entry. Times are Don's clock, used
only for narration: nothing below compares clocks across machines.

1. **Start.** At 09:00:00 Don's grange starts and reads its clock in
   milliseconds, 1763974800000, written I1 below. That is its incarnation for
   as long as this process lives, and `counter` is 1. The list it sends in its
   startup repairs with Alice and Bob has its own entry in it, so both now hold
   "djp3: I1, counter 1", and each pushes that on once, because it makes a
   grange known (R6.12).

2. **Heartbeats.** Every 10 seconds `counter` goes up by one and nothing is
   pushed. The new value rides in the lists of the repair exchanges that run
   every 3 seconds, so Alice's counter for Don climbs, 2, 3, 4, and each time
   her "seen age" for Don resets to zero. By 09:01:00 the counter is 7.

3. **Agents do not move it.** At 09:00:05 Don's lead agent put its first
   statement to his grange, and at 09:01:12 another, with one agent's state
   changed. Both crossed the mesh as statements (4.6). Neither touched his
   grange's entry: a grange's counter counts its own heartbeats and nothing
   else.

4. **A copy that is behind.** Bob was briefly unreachable and still holds
   counter 9 for Don. At 09:02:00 he repairs with Alice. His list says "djp3:
   I1, counter 9"; Alice holds counter 13, so she takes nothing from that line,
   and her answer carries her whole list, with "djp3: I1, counter 13" in it.
   Bob takes that, because 13 beats 9. Later a slow neighbour offers Alice
   counter 7. It is behind what she holds, so it is ignored.

5. **Update and restart.** At 09:10:03 Don runs `make update`. On SIGTERM the
   grange sets `leaving`, which raises the counter to 62: the starting 1, sixty
   heartbeats, and this. It pushes "I1, counter 62, leaving" to its neighbours,
   and they push it on. Peers remove Don at once and remember "I1, counter 62"
   for ten minutes. The new container starts at 09:10:20 with a fresh
   incarnation I2, which is larger because the clock moved on, and `counter`
   back at 1. His startup repair hands Alice "I2, counter 1". Although counter
   1 is far below the 62 she remembers, I2 is greater than I1, so this is a new
   life of the same grange, and the entry is taken. If Bob, lagging, later
   sends the old I1 entry, it is ignored, because I1 is below the I2 that
   everyone now holds. None of this touched a board. The statement of Don's
   lead agent stood throughout on every grange that held it, since a statement
   depends on no one grange (R3.12); the lead agent only had to wait those 17
   seconds before it could put another to Don's.

6. **Laptop sleeps.** At 12:30 Don closes the lid with the counter at 1199. The
   process is frozen, so no heartbeat moves and no repair answers. By 12:31
   every peer's seen age for Don passes 60 seconds; they remove him from their
   lists, and each remembers "I2, counter 1199" for ten minutes, until about
   12:41. At 13:15 the lid opens. By then no peer holds his entry or remembers
   his version, so the first copy of his entry to reach a peer is taken as new,
   whatever its counter. How soon that happens depends on whether the stopwatch
   the grange measures time with, the monotonic clock, kept running while the
   machine slept. The phase 5 spike measures which it is on each kind of
   laptop.

   *The stopwatch ran on*, as it does under `docker pause`. The ticker sees a
   45-minute gap between two of its runs, bumps the counter, and runs a repair
   immediately (R6.22). The list that repair sends has Don's entry in it; the
   peer takes it and pushes it on, and Don is back in every list within a few
   seconds. In his own list every teammate's seen age is now 45 minutes, so the
   wake first expires everyone and the repair's answer then refills the list.

   *The stopwatch stood still*, which is likely on a real laptop. No gap is
   seen and nothing special happens. The next repair, at most 3 seconds away,
   offers Don's entry with counter 1199; the peer takes it and pushes it on,
   and Don is back in every list within a few seconds of his network returning.
   His own list keeps the picture from before the sleep: the first repair
   corrects the teammates who are still running, and teammates who left while
   he slept drop off within 60 seconds. Until they do, his repairs offer their
   old entries. A peer that still remembers such a grange's last version
   ignores the entry. One that has forgotten it, because it removed that grange
   from its list more than ten minutes ago, takes the entry as new and pushes
   it on, so a grange that is gone is listed again across the mesh for about a
   minute and then expires everywhere. No board is touched by it: a list of granges carries no
   agents.

   *A sleep shorter than ten minutes* differs in one way: peers still remember
   "I2, counter 1199" when Don wakes, say at 12:35. If the stopwatch ran on,
   the bump of R6.22 lifts his counter above the remembered 1199, so the
   immediate repair readmits him. If it stood still, the first repair offers
   counter 1199, which does not beat the remembered 1199 and is ignored. The
   next heartbeat, at most 10 seconds away, makes it 1200, and the next repair
   delivers that, so Don is back in every list within about 13 seconds of his
   network returning.

   *Statements* go by the other clock. Each has the time it expires at signed
   into it, and a grange holds that against its wall clock (R4.20), which is
   right again once the machine is awake. So on waking Don's grange drops the
   statements that expired while it slept, whichever way its stopwatch went,
   and its first repair brings the ones that replaced them.

7. **Clock was wrong.** Suppose Don's clock was an hour ahead when a grange
   started, giving it an incarnation I3 that is too large, and NTP then fixes
   the clock. Thirty seconds later the container crashes, with no chance to
   send a `leaving` entry, and Don starts it again. The new process picks I4
   from the corrected clock, so I4 is less than I3. Peers still hold "I3,
   counter 4", because a crash leaves the old entry in place until it expires.
   The answer to Don's startup repair lists his own id as "I3, counter 4",
   which is greater than his own "I4, counter 1". Had a copy of the I4 entry
   reached a peer first, it would have been ignored as an older incarnation. He
   adopts I3 plus 1, resets `counter` to 1, and pushes; everyone takes it.
   Healed in one exchange. This works only while some peer still holds the I3
   entry. Had the restart come after every peer had expired it, or been a clean
   `make update`, whose `leaving` entry makes peers drop it at once, nothing
   would list I3: Don's new entry would be passed over silently until ten
   minutes had passed since the removal, then taken as a fresh start.

8. **Two granges with one id.** Bob copies Don's `.env` by mistake and starts a
   second `djp3` with incarnation I5, greater than Don's current one. Don sees
   I5 in a list and corrects: with both clocks roughly right, his current clock
   reading is already later than I5, so that becomes his new incarnation. Bob
   sees that and corrects in turn, to his own current reading, later still. Don
   sees that too, his second trigger within ten minutes: he logs the address
   the entry came from, which may be a relaying peer and not Bob's machine,
   sets `duplicate_id` in `/health`, and stops correcting. Bob never sees a
   greater entry again, so his flag never sets. The mesh lists Bob's grange
   under `djp3`; Don's own local API still works, and his health page says why
   the others do not list him. When Bob fixes his `.env` and restarts, peers
   remember Bob's last version for ten minutes, after which Don's entry is
   taken again. No board is wrong in the meantime: what a board shows comes
   from lead agents' statements, and either grange carries those.

What frolic notices in all of this, on Alice's machine: the two statements of
step 3, at 09:00:05 and 09:01:12, and nothing else. A board lists lead agents
and their agents (5.2), and nothing a grange does to its own entry changes a
statement, so no other step moves her cursor. Grange-viz sees every step, in
`/v1/mesh` (5.5).

### 4.4 Key entry

A lead agent has a public key that its group's super user has signed. The super
user is a person. The signing is done somewhere else, and grange never holds a
private key, the super user's, a lead agent's, or one of its own (R3.11). What
grange carries is the result, a key entry. The super user puts an entry to any
grange that carries the group, and every grange of the group comes to remember
it (5.6). A read-only agent has a key entry of the same shape, which names it
where this one names a lead agent (R4.24). Keys and signatures are ML-DSA-44, the post-quantum signature scheme
of FIPS 204 (R9.18), and they are long, so the two long strings are cut short
here:

```json
{
  "signed": {
    "format_version": 1,
    "group": "default",
    "lead_agent": "alice-web",
    "key_serial": 1,
    "public_key": "ml-dsa-44:24egYpRVKL0SEbyvJ0PmWY/j…"
  },
  "sig": "HtJgo3GUZEn8yUuE6oiYiJRu…"
}
```

The whole entry, with the super user key it verifies against, is in
`docker/tests/statement_example.json`. As compact JSON it is 5104 bytes.

| field | meaning |
|---|---|
| `signed` | everything the signature covers, and nothing else |
| `signed.format_version` | which form of signed text this is; 1 |
| `signed.group` | the group the key is for |
| `signed.lead_agent` | the lead agent the key is for (Don, 2026-12-23; `grange` up to release 1.1.0, when a key named a grange). A read-only agent's entry has `signed.read_only_agent` in its place (R4.24) |
| `signed.key_serial` | the entry's serial: which of this lead agent's entries this is, a later one having a higher number (R4.14) |
| `signed.public_key` | the lead agent's public key: `ml-dsa-44:` and the key's 1312 bytes in base64. `null` in a removal (R4.23) |
| `sig` | the super user's ML-DSA-44 signature over the signed text (R4.10): 2420 bytes in base64 |

- **R4.10** The signed text. The signature is over five lines of UTF-8, each
  ended by a line feed: `agent-grange key v1`, then the group, the lead agent
  id, the serial, and the key exactly as `signed.public_key` writes it. The
  serial is written in decimal digits, with no sign and no leading zero. Grange
  builds this text from the fields. It does not take it from the JSON as it
  arrived, so the order of the fields and the spacing of the JSON do not
  matter. The group and the id are in the text so that an entry cannot be moved
  to another lead agent or to another group, and the serial so that an older
  entry cannot be given a higher one. The signature is ML-DSA-44 as FIPS 204
  gives it, over the text itself and not over a hash of it (the standard's pure
  form), with an empty context string. That is what OpenSSL does when it is
  asked for nothing else. The text is the one release 1.1.0 signed, with a lead
  agent id on the line that held a grange id, so an entry signed then is, as it
  stands, the entry of the lead agent of that name. For the example entry the
  text is 1803 bytes, its last line cut short here as above:

  ```
  agent-grange key v1
  default
  alice-web
  1
  ml-dsa-44:24egYpRVKL0SEbyvJ0PmWY/j…
  ```

- **R4.11** A well-formed entry. `signed` and `sig` are present.
  `format_version` is the integer 1. `group` follows the rule for a group's
  name (R5.39). `lead_agent` follows the rule for a lead agent id, which is the
  rule for `GRANGE_ID` (section 7). A read-only agent's entry has
  `read_only_agent` in place of `lead_agent`, under the same rule; an entry
  with both, or with neither, is not well formed (R4.24). `key_serial` is an
  integer from 1 to
  9007199254740991, the largest that every JSON reader keeps exact.
  `public_key` is `ml-dsa-44:` followed by the 1752 characters of base64 that
  1312 bytes make, or it is `null`, which makes the entry a removal (R4.23); the
  field is there either way. `sig` is the 3228 characters of base64 that 2420
  bytes make.
  Base64 here uses the standard alphabet with padding, in the one spelling that
  decoding and encoding again gives back. Any other field is dropped (R9.10).
  Being well formed says nothing about who signed the entry.
- **R4.12** A verified entry. An entry is verified when it is well formed and
  its signature checks, over the text of R4.10, against the public key this
  grange has for the super user of the entry's group (`GRANGE_GROUPS`, section
  7). Every grange that carries a group has the same key for it (R5.34), so
  every one of them reaches the same answer. A grange with no super user key
  for a group verifies nothing in it. A removal is verified in the same way,
  over its own text (R4.23), and a read-only agent's entry over its own
  (R4.24). Example: the entry in
  `docker/tests/statement_example.json` verifies against the super user key in
  that file. Change `alice-web` to `bob-docs` in the entry, its serial to 2, or
  one character of its key, and it no longer does.
- **R4.14** The entry a grange remembers. For each lead agent of each group it
  carries, a grange remembers the newest entry it has taken, the one with the
  highest `key_serial`, while it runs (R6.17). It takes an entry that is put to
  it when the serial is not lower than the one remembered, and one that comes
  by gossip when the serial is higher, or when none is remembered. When it
  takes an entry with a higher serial it does two things at once. It pushes the
  entry to all neighbours except the one it came from (R6.23). And it drops the
  statement it holds of that lead agent, which the older key signed: the cursor
  moves, and the lead agent is off this board until it signs with the new key.
  No entry is for a grange, so none has to be delivered to one. Every grange
  comes to remember every lead agent's entry, by that push and by repair
  (R5.40). The entries of read-only agents are remembered by the same rules, in
  a list of their own (R4.24). A removal is an entry with no key, remembered as
  any other, and
  taken only with a higher serial (R4.23). An entry with the serial and the
  public key of the one remembered is
  the same entry, whatever the bytes of its signature, and changes nothing. Two
  entries with one serial and different keys are equally current, which the
  super user avoids by never giving a second key a serial that a first has had
  (R8.16). A removal is never one of two such entries (Don, 2026-12-27): it
  gives way only to a higher serial (R4.23). A grange that is put such an
  entry takes it in place of the one it
  remembers, drops the statement it holds as it does for a higher serial,
  since the key it now remembers did not sign it, and forgets the serials of
  the statements it had taken under the first key. The other granges keep the
  first key, since gossip carries an entry on only for a higher serial, and
  refuse what the second signs (R5.41); an entry with a higher serial is the
  way out. Only a verified entry is remembered, so only the group's super user
  can raise the serial. At the design size that is 100 entries of about 5 KB
  each, half a megabyte. A grange that has just started remembers nothing and
  takes whichever entry reaches it first (R9.17); repair then brings it the
  newest (R5.40). Example: Don signs a second key for `alice-web` with serial 2
  and puts it to his own grange. Within the 5 seconds of R6.14 every grange has
  taken it, and from then on each answers 409 to her first entry, serial 1,
  when it is put, and passes it over when it comes by gossip.
- **R4.23** A removal (Don, 2026-12-26). A group's super user takes a lead
  agent's key away by signing a removal: a key entry whose `public_key` is
  `null`, with a serial higher than that of the entry it removes.

  ```json
  {
    "signed": {
      "format_version": 1,
      "group": "default",
      "lead_agent": "alice-web",
      "key_serial": 2,
      "public_key": null
    },
    "sig": "…"
  }
  ```

  Its signed text is four lines of UTF-8, each ended by a line feed:
  `agent-grange key removal v1`, then the group, the lead agent id, and the
  serial, each written as R4.10 writes it. The first line is the removal's
  own, so the signature of a removal is the signature of no entry with a key,
  and the signature of an entry is that of no removal. For the removal above
  the text is 48 bytes, and the removal is 3344 bytes as compact JSON:

  ```
  agent-grange key removal v1
  default
  alice-web
  2
  ```

  In everything else a removal is a key entry. It is well formed and verified
  as one (R4.11, R4.12). A grange remembers it as the newest entry of its lead
  agent (R4.14). It is carried in `key_entries`, and its serial is the one
  `lead_agent_digest` gives for the lead agent (R5.40). It counts as one lead
  agent under the cap of R5.17. A grange takes a removal when its serial is
  higher than that of the entry it remembers for the lead agent, or when it
  remembers none, whether the removal is put to it (R5.43) or comes by gossip.
  Taking it drops the statement held of that lead agent, moves the cursor when
  there was one, and pushes the removal to all neighbours except the one it
  came from, as taking a newer key does (R4.14). From then on the lead agent
  has no key on that grange. No statement of it is verified (R4.17): one put
  to the grange is refused (R5.1), and one that comes by gossip is passed over
  (R5.41). The entry that was removed still verifies, and for as long as the
  grange remembers the removal it is refused when put and passed over from
  gossip, as any entry with a lower serial is. A removal bans nothing (Don,
  2026-12-26): the super user gives the lead agent a key again, the same key
  or another, by signing an entry with a serial higher still, and every grange
  takes it in the removal's place. An entry with a key and the serial of the
  removal does not take its place (Don, 2026-12-27). Put, it is refused with
  409 and the code `key_serial_not_higher` (R5.29). From gossip it is passed
  over, as any entry whose serial is not higher is. So a grange that remembers
  a removal keeps it until an entry with a higher serial comes, and the tool
  of R8.16 never makes such an entry. Example: Alice's lead agent `alice-web` has
  the entry of 4.4, serial 1, and her machine is lost. Don signs a removal
  with serial 2 and sends it to his own grange. Within the 5 seconds of R6.14
  every grange remembers it, `alice-web` is on no board, and `/v1/mesh` lists
  it with `key_serial` 2 and a `public_key_hash` of `null`. Whoever has the
  machine puts a statement signed with the old key, in a call signed with it:
  401, `key_removed`, before the statement is looked at (R5.46). They put the
  entry of serial 1 again: 401 as well, since the call is signed with a
  removed key whatever it carries. A device with the grange tag that sends
  either in a gossip message has both passed over (R5.41). An entry for a key
  with serial 2, the removal's own, put in a call the super user signs, is
  refused too: 409, `key_serial_not_higher`. A week later Alice
  has a new machine. Don makes her a new key, which the tool signs with serial
  3, and every grange takes it; her lead agent signs with key serial 3 and is
  back on the boards.
- **R4.24** A read-only agent's entry (Don, 2026-12-27, for the key and for
  what it may do). A group's super user signs a read-only agent's key as it
  signs a lead agent's. The entry has `read_only_agent` where a lead agent's
  has `lead_agent`:

  ```json
  {
    "signed": {
      "format_version": 1,
      "group": "default",
      "read_only_agent": "alice-frolic",
      "key_serial": 1,
      "public_key": "ml-dsa-44:…"
    },
    "sig": "…"
  }
  ```

  Its signed text is the five lines of R4.10 with a first line of its own,
  `agent-grange read-only key v1`. So the signature of a read-only agent's
  entry is the signature of no lead agent's entry. Nobody can turn a key that
  was signed for reading into one that puts agents on a board, by renaming a
  field or in any other way, and a lead agent's entry cannot be passed off as a
  read-only agent's. For the entry above the text is 1816 bytes, and the entry
  is 5112 bytes as compact JSON:

  ```
  agent-grange read-only key v1
  default
  alice-frolic
  1
  ml-dsa-44:…
  ```

  A removal of a read-only agent's key is the same entry with `null` for its
  key and a higher serial (R4.23), and its text is four lines that begin
  `agent-grange read-only key removal v1`. For serial 2 of the entry above that
  text is 61 bytes, and the removal is 3352 bytes as compact JSON.

  The key is the same kind of key a lead agent has (R9.18), and the public key
  and the signature are written as R4.11 writes them. In everything else too a
  read-only agent's entry is a key entry, and what R4.11 to R4.14 and R4.23 say
  of a lead agent's entry holds for it, with these differences.
  - The names are apart. A grange remembers read-only agents' entries in a list
    of their own, by read-only agent id. An id means one thing among lead
    agents and another among read-only agents, each with its own serials, and
    an entry of one kind never replaces, removes, or outranks an entry of the
    other. The tool of R8.16 gives an id to one kind only, so that no person
    has to tell two things of one name apart.
  - There is no statement. A read-only agent signs calls and nothing else
    (R5.44), so taking a newer entry or a removal for one drops nothing and
    moves no cursor. From then on the grange checks its calls against the newer
    key, or, after a removal, refuses them (R5.46).
  - It is carried by gossip as a lead agent's is: in `key_entries`, with its
    serial in `read_only_agent_digest` (R5.40), and pushed on when it is taken
    with a higher serial (R6.23). Every grange of the group comes to remember
    it, so a read-only agent can call any of them, and a removal reaches them
    all.
  - It has a cap of its own: a grange remembers entries for at most 1000
    read-only agents in a group (R5.17).

  Example: Don signs a key for Alice's frolic as `alice-frolic`, serial 1, and
  puts the entry to his own grange. Within the 5 seconds of R6.14 every grange
  of `default` remembers it, and `/v1/mesh` on each lists `alice-frolic` under
  `read_only_agents`. No board changes. Change `read_only_agent` to
  `lead_agent` in the entry and it no longer verifies, since the first line of
  its text is then another.

### 4.5 Statement

```json
{
  "signed": {
    "format_version": 1,
    "group": "default",
    "lead_agent": "alice-web",
    "key_serial": 1,
    "statement_serial": 12,
    "expires_at": 1798034700000,
    "agents": [
      {
        "github_account": "alice",
        "agent_name": "acme-web-pr-98 fix tests",
        "state": "busy"
      },
      {
        "github_account": "alice",
        "agent_name": "acme-web-pr-102 review",
        "state": "waiting"
      }
    ]
  },
  "sig": "tt0WaE8o2vlSRtfqDbCAM5rA…"
}
```

As compact JSON this statement is 3551 bytes, of which the signature is 3228.
With ten agents named as these are it is 4214, and with none 3387.

| field | meaning |
|---|---|
| `signed` | everything the signature covers, and nothing else |
| `signed.format_version` | which form of signed text this is; 1 |
| `signed.group` | the group the statement is for (R4.18) |
| `signed.lead_agent` | the lead agent that speaks |
| `signed.key_serial` | the serial of the key entry whose key signed it (4.4) |
| `signed.statement_serial` | which of the lead agent's statements this is, a later one having a higher number (R4.19) |
| `signed.expires_at` | when the statement stops standing: milliseconds since the start of 1970, UTC, by the lead agent's clock (R4.20). The one above is 14:05:00 UTC on 2026-12-23 |
| `signed.agents` | the lead agent's agents, the full list, each with `github_account`, `agent_name`, and `state` (R4.1) |
| `sig` | the lead agent's ML-DSA-44 signature over the signed text (R4.15): 2420 bytes in base64 |
- **R4.15** The signed text. The signature is over lines of UTF-8, each ended
  by a line feed. The first six are `agent-grange statement v1`, the group, the
  lead agent id, `key_serial`, `statement_serial`, and `expires_at`. The
  numbers are written in decimal digits, with no sign and no leading zero. One
  line for each agent follows, in the order of the list: its `github_account`,
  `agent_name`, and `state`, each written in base64 as R4.11 writes it, with
  one space between them. Base64 is used because the three may hold any
  character (R4.1, R9.16), a line feed included, and one agent must not be able
  to pass for two. Grange builds the text from the fields, as it does for an
  entry (R4.10). A field that is not in the text is not signed, and grange
  drops it (R4.4, R9.10). The signature is ML-DSA-44 in its pure form with an
  empty context string, as R4.10 says, made with the private key of the lead
  agent's entry. For the statement above the text is 169 bytes:

  ```
  agent-grange statement v1
  default
  alice-web
  1
  12
  1798034700000
  YWxpY2U= YWNtZS13ZWItcHItOTggZml4IHRlc3Rz YnVzeQ==
  YWxpY2U= YWNtZS13ZWItcHItMTAyIHJldmlldw== d2FpdGluZw==
  ```
- **R4.16** A well-formed statement. `signed` and `sig` are present.
  `format_version` is the integer 1. `group` follows the rule for a group's
  name (R5.39). `lead_agent` follows the rule for a lead agent id.
  `key_serial`, `statement_serial`, and `expires_at` are integers from 1 to
  9007199254740991 (R4.11). `agents` is a list of at most 200 agents, each with
  `github_account`, `agent_name`, and `state` as strings within the cap of R4.3
  (R4.1). `sig` is the 3228 characters of base64 that 2420 bytes make. Any
  other field is dropped (R9.10). Being well formed says nothing about who
  signed the statement.
- **R4.17** A verified statement. A statement is verified when it is well
  formed, the grange remembers, in the statement's group, an entry for its
  `lead_agent` whose `key_serial` equals the statement's, and the signature
  checks against that entry's `public_key` over the text of R4.15. A removal
  has no key, so no statement is verified against one (R4.23). `key_serial`
  is in the statement so that a grange can tell a statement it cannot check
  yet, because the entry has not reached it, from one that fails. Example: the
  statement above verifies against the entry of 4.4. Change `busy` to `idle`,
  `alice` to `bob`, `alice-web` to `bob-docs`, `default` to `staging`, or 12 to
  13, or leave out the second agent, and it no longer does.
- **R4.18** The group in a statement (Don, 2026-12-23). A statement names its
  group, in the signed text, as a key entry does. It is there so that a
  statement cannot be carried from one group into another. Each group has its
  own super user (R5.39), and a public key is no secret, so a second group's
  super user could sign a lead agent's key into that group without asking. A
  statement that named no group, which for a while this draft had, would then
  be good there too, and any grange that carries both groups could carry it
  across: true, but put where its lead agent never put it. With the group in
  the text, a statement made for `default` checks in `default` and nowhere
  else, whoever has signed what. A lead agent has to know the name of the group
  it speaks in, which is the group its key was signed for.
- **R4.19** The newer statement, and the one a grange holds. Of two statements
  of one lead agent the newer is the one with the higher `key_serial`, and of
  two with one `key_serial` the one with the higher `statement_serial`. The
  lead agent gives each statement a higher `statement_serial` than the one
  before. One more than the last is enough, and a lead agent that has lost
  count reads the serial a grange holds from its board (R5.5) or from the
  refusal of R5.1. A grange holds at most one statement of a lead agent. While
  it runs it also keeps the two serials of the newest statement of that lead
  agent it has taken, after that statement has expired as well. It takes a
  statement when the statement is verified, has not expired and does not expire
  too far ahead (R4.20), and is newer than the newest it has taken. The
  statement taken replaces the one held, whole: an agent disappears when its
  lead agent stops listing it, and there are no per-agent tombstones. The same
  statement arriving again changes nothing. Only a verified statement is taken,
  so only the lead agent can raise the serial. A grange that has just started
  has taken nothing, and takes whichever verified statement reaches it first,
  if that has not expired; repair then brings it the newest (R5.40).
- **R4.20** When a statement expires (Don, 2026-12-23). `expires_at` is the
  moment a statement stops standing, set by the lead agent and covered by its
  signature: milliseconds since the start of 1970, UTC. A lead agent has no
  heartbeat that a grange could keep for it, since only the lead agent can
  sign, so this is how one that has stopped is noticed. It stays on the boards
  by signing again before its statement expires, with the same agents if
  nothing has changed. A grange holds a statement while its own clock reads
  earlier than `expires_at`. When its clock reaches that time it drops the
  statement, moves the cursor, and does not send it again. No view shows a
  statement from that time on; the drop itself, and with it the cursor, comes
  with the grange's next tick or the next thing it takes, within a second. A statement that has
  already expired by this grange's clock is not taken. Neither is one whose
  `expires_at` is more than 72 hours ahead of it, which is 259,200 seconds
  (Don, 2026-12-23): that is the longest a lead agent that stops can have left
  a statement standing. Nothing unsigned travels with a statement, so no device
  without the key can make one last longer or end it sooner. A lead agent that
  signs again when a third of the time has passed leaves room for the new
  statement to cross the mesh by repair (R5.40). A short time takes a stopped
  lead agent off the boards sooner and means signing more often, and each
  signing is traffic for every grange (R6.15). A lead agent that is stopping
  signs an empty list, and it shows with no agents until that expires.
- **R4.21** Clocks. `expires_at` is one of two places where a grange holds a
  time from another machine against its own clock, and the time a call was
  signed is the other (R5.46); everywhere else the rule stands
  that no clocks are compared across machines (R4.5, R4.7, and the opening of
  section 5). Lead agents and granges are taken to keep their clocks within a
  few seconds of the true time, as a machine that sets its clock from the
  network does. A clock that is off moves an expiry by as much, on that machine
  alone. A grange whose clock is slow shows a statement for that much longer,
  and one whose clock is fast drops it that much sooner. A lead agent whose
  clock is slow by more than the time it gives its statements signs ones that
  have already expired everywhere else. If the grange it puts to runs on the
  same slow clock, that grange takes them and no other does: the lead agent is
  on its own machine's board and on no one else's, and nothing is refused. If
  that grange's clock is right, the put is refused, and the refusal gives both
  times: the call itself is refused when the two clocks are more than 60
  seconds apart (R5.46), and the statement when they are closer than that
  (R5.1).

### 4.6 Worked example: statements

Don is the super user of `default`, and every `.env` has his public key for it.
Alice has two machines, with the granges `alice` and `alice-desk`. Bob has one,
`bob`, and Carol's, `carol`, starts during step 9. Alice's lead agent is
`alice-web`, and it holds its own private key. Every clock is right until step
10. The times are UTC on 2026-12-23.

1. **A key for the lead agent.** Don signs the lead agent's public key for
   `alice-web` in `default` with key serial 1, and puts the entry to his own
   grange. It answers 204 and pushes the entry, and within the 5 seconds of
   R6.14 every grange remembers it. No board changes: a lead agent with a key
   and no statement is on no board.
2. **The first statement.** At 14:00:00 the lead agent signs statement 12, with
   two agents, to expire five minutes on, at 14:05:00, which is 1798034700000.
   It puts it to `alice`. 204. It is a change, so it is pushed, and within 5
   seconds every board lists `alice-web` with its two agents. The statement is
   3551 bytes, and the push that carries it 3779.
3. **A refresh.** At 14:01:40 nothing has changed, and a third of the five
   minutes has passed. The lead agent signs statement 13 with the same two
   agents, to expire at 14:06:40, and puts it to `alice`. 204. It is a refresh:
   nothing is pushed and no cursor moves. Within a few repair ticks every
   grange holds 13 in place of 12, and `expires_at` on every board moves from
   14:05:00 to 14:06:40.
4. **A change.** At 14:02:10 one agent finishes. The lead agent signs statement
   14 with the one agent left. It is a change, and every board shows it within
   5 seconds.
5. **Through another grange.** Alice goes to her desk. At 14:03:00 the lead
   agent, now running on that machine, puts statement 15 to `alice-desk`, with
   one agent's state changed. 204, and every board shows it as before: a lead
   agent has no grange of its own. Statement 14 put again to `alice` answers
   409, because `alice` holds 15. Had statement 15 listed the same agents as
   14, it would have been a refresh, which is not pushed (R5.3): the other
   granges would have had it from their next repairs, a few seconds later.
6. **A forgery.** A device with the tag and no key sends Bob's grange a
   statement for `alice-web` with key serial 1 and statement serial 16, listing
   an agent of its own and signed with a key of its own. Bob's grange remembers
   the entry of `alice-web` with key serial 1, and the signature does not check
   against it. The message is refused with 403, `rejected.statement` goes up by
   one, and no board changes. The device then sends the true statement 13
   again. It is passed over: 15 is newer.
7. **From the same machine.** A process on Bob's machine, with no key, asks
   Bob's grange for the board. 401, `call_not_signed`, where up to release
   1.2.0 it was answered. It puts a list of agents to `PUT /v1/farm`: 401
   again, since a call is refused for its signature before its path is looked
   at (R5.46). Bob's own lead agent, `bob-docs`, which has a key that Don
   signed and every grange remembers, then puts a statement for
   `alice-web` that it signed with its own key, in a call signed with that
   key. 403, `not_the_signers_statement`: a lead agent puts its own statement
   and no other (R5.47). Had the call been let through, the statement would
   have been refused all the same, since Alice's key did not sign it.
8. **A new key.** At 14:04:00 Alice learns that the lead agent's private key
   may have been copied. Don signs a new public key for `alice-web` with key
   serial 2 and puts the entry to his own grange. Within 5 seconds every grange
   has taken it and dropped statement 15, which the first key signed.
   `alice-web` is off every board, and from then on a statement with key serial
   1 is passed over. At 14:05:00 the lead agent signs with the new private key,
   key serial 2 and statement serial 1, to expire at 14:10:00, and puts the
   statement to `alice-desk`. That is newer than anything the first key signed,
   whatever its statement serial, and the boards show `alice-web` again.
9. **Gone quiet.** Alice closes both machines at 14:05:30, and the lead agent
   signs nothing more. Its last statement expires at 14:10:00, and at that
   moment by its own clock each grange drops it and `alice-web` leaves its
   board. At 14:11:00 the device of step 6 sends that statement again. Every
   grange passes it over, Carol's too, which started at 14:10:30 and never held
   it: the time is signed, and it has passed.
10. **A clock that is wrong.** Had Bob's machine been 20 seconds slow in step
    9, his board would have shown `alice-web` for 20 seconds longer than the
    others, and that is all. The next morning Alice's desk machine starts with
    its clock 10 minutes slow. The lead agent signs a statement to expire five
    minutes on by that clock, which is five minutes ago by every other. It puts
    it to `alice-desk`, which runs on the same clock and takes it: 204, and
    Alice's own board shows her agents. Every other grange passes the statement
    over, so `alice-web` is on no board but her own until the clock is set
    right.

11. **A second group.** Alice wants a place to try things beside the mesh
    everyone uses. She makes a super user key of her own and names a group
    `staging`. She and Don write `GRANGE_GROUPS` in their `.env` with two
    groups in it, `default` with Don's public key and `staging` with hers, and
    Bob's `.env` stays as it is. Alice signs a second key for `alice-web`, this
    one in `staging`, and puts the entry to her own grange. The lead agent
    signs a statement for `staging` with that key and puts it to `alice`, which
    takes it into `staging`. A statement it signed for `default` would not
    check there, whichever key it used. Don's board for `staging`, asked for with a
    key signed into `staging`, lists `alice-web`, as his board for `default`
    does (R5.5). Bob's grange carries `default` alone.
    It sends and takes that group's messages only, and would answer 409 to one
    about `staging`, so nothing of `staging` reaches him. Don's key signs
    nothing there.

## 5. Interfaces

All bodies are JSON. All timing fields are relative ages in seconds computed by
the grange that serves the response, never absolute timestamps from another
machine. The two exceptions are `expires_at`, the time a lead agent signs into a
statement (R4.20, R4.21), and the time a caller signs into a call (R5.46).

### 5.1 Lead agent to grange, local API

`PUT /v1/statement`

The body is one statement (4.5), for the group the call is signed for: the
caller's own when a lead agent calls, and any lead agent's when the group's
super user does (R5.47). It takes the place of `PUT /v1/farm`, which is gone:
nothing unsigned puts an agent on a board.

- **R5.1** What is taken. Grange takes the statement only when all of these
  hold, and checks them in this order. The body is at most 1 MiB, or it is
  refused with 413 before it is read. It is a well-formed statement (R4.16), or
  400. Its group is the group the call is signed for, and its lead agent is the
  signer when a lead agent's key signed the call, or 403 (R5.47). It remembers,
  in that group, an entry for the lead agent with the
  statement's `key_serial`, or 409: the refusal says which serial it remembers,
  or that it remembers none, so that the lead agent knows whether the entry has
  to be put first or it has to sign with the newer key. When what it remembers
  for the lead agent is a removal (R4.23), that is 409 as well, with a code of
  its own, whatever key serial the statement names: the lead agent has no key
  until its super user signs one. The statement is
  verified (R4.17), or 403. It has not expired, and does not expire more than
  72 hours ahead (R4.20), or 409, and the refusal gives the statement's time
  and this grange's clock. It is newer than the newest this grange has taken
  (R4.19), or 409, and the refusal gives the serials on both sides. Which
  grange the statement is put to does not matter. A refusal says which of these
  failed, in words and as a code (R5.42), and changes nothing. The call is signed, by a
  lead agent's key or the super user's (R5.44, R5.47), and the route answers
  503 while the image is stale (R5.16).
- **R5.42** What a refusal says (Don, 2026-12-23, for the names as well). A refusal of a call's signature (R5.46), of what its key may do (R5.47), or of
  what `PUT /v1/statement`, `PUT /v1/key`, or `DELETE /v1/key` was given is a
  JSON object. `error` says in words
  what failed, for a person. `refusal_reason` says it as a code, for a program,
  and each number the refusal speaks of is a field of its own, so no program
  has to read one out of the words. The words may change from one release to
  the next. The codes and the fields do not, short of a new `proto`. A program
  that meets a code it does not know shows the words.

  Of the call's signature, on every route, in the order of R5.46:

  | status | `refusal_reason` | what failed | fields beside it |
  |---|---|---|---|
  | 401 | `call_not_signed` | a header of R5.44 is missing, is there twice, or is not well formed | |
  | 401 | `group_not_carried` | this grange does not carry the group the call names | |
  | 401 | `group_without_superuser_key` | it carries that group with no super user key, so it can check no call for it | |
  | 401 | `no_key_entry` | it remembers no key entry for the signer | |
  | 401 | `key_removed` | what it remembers for the signer is a removal (R4.23) | `key_serial_remembered`: the removal's serial |
  | 401 | `key_serial_mismatch` | it remembers an entry for the signer with another serial | `key_serial_remembered` |
  | 401 | `signature_invalid` | the call's signature does not check against the signer's key | |
  | 401 | `signed_too_long_ago` | the call was signed more than 60 seconds before this grange's clock | `signed_at`, the call's own; `grange_clock`, this grange's clock when it refused, in the same milliseconds |
  | 401 | `signed_too_far_ahead` | it was signed more than 60 seconds ahead of this grange's clock | `signed_at`, `grange_clock` |

  Of what the signer's key may do (R5.47):

  | status | `refusal_reason` | what failed | fields beside it |
  |---|---|---|---|
  | 403 | `key_kind_not_allowed` | a key of this kind may not make this call: a read-only agent's on a call that writes, a lead agent's on `PUT /v1/key` or `DELETE /v1/key` | `signer_kind`; `signer_kinds_allowed`, the kinds that may |
  | 403 | `not_the_signers_group` | the call is about another group than the one it is signed for: in `group=`, or in the statement, entry, or removal it carries | `group`: the one the call is signed for |
  | 403 | `not_the_signers_statement` | a lead agent's key put a statement that names another lead agent | |

  Of what was put, in the order of R5.1, R5.29, and R5.43:

  | status | `refusal_reason` | what failed | fields beside it |
  |---|---|---|---|
  | 413 | `body_too_large` | the body is over 1 MiB, and was not read (R5.46); or it is over the lower limit of the route it was sent to | |
  | 400 | `malformed` | the body is not JSON, comes with no length, or is not a well-formed statement or entry; or it is a removal put with `PUT /v1/key`, or an entry with a key sent with `DELETE /v1/key` | |
  | 409 | `no_key_entry` | statement: it remembers no key entry for the lead agent | |
  | 409 | `key_removed` | statement: what it remembers for the lead agent is a removal (R4.23) | `key_serial_remembered`: the removal's serial |
  | 409 | `key_serial_mismatch` | statement: it remembers an entry with another serial | `key_serial_remembered` |
  | 403 | `signature_invalid` | the signature does not check: a statement's against the lead agent's key, an entry's against the group's super user key | |
  | 409 | `expired` | statement: its time has passed by this grange's clock | `expires_at`, the statement's own; `grange_clock`, this grange's clock when it refused, in the same milliseconds |
  | 409 | `expires_too_far_ahead` | statement: it expires more than 72 hours ahead of this grange's clock | `expires_at`, `grange_clock` |
  | 409 | `not_newer` | statement: this grange has taken one as new or newer | `key_serial_taken`, `statement_serial_taken`: those of the newest it has taken |
  | 409 | `key_serial_lower` | entry: its serial is lower than the one remembered | `key_serial_remembered` |
  | 409 | `key_serial_not_higher` | entry or removal: a removal's serial is not higher than the one remembered, and it is not the removal remembered; an entry has the serial of the removal remembered | `key_serial_remembered` |
  | 409 | `too_many_lead_agents` | entry or removal of a lead agent: it would be one lead agent more than the cap of R5.17 | `lead_agents_remembered` |
  | 409 | `too_many_read_only_agents` | entry or removal of a read-only agent: it would be one read-only agent more than the cap of R5.17 | `read_only_agents_remembered` |

  The checks come in the order of the three tables, so a refusal names the
  first that failed, with one exception: whether what was put is the signer's
  to put, by its group and its lead agent, is looked at once it has been found
  well formed (R5.1, R5.29, R5.43). A code that stands in two tables is the same failure of
  two things, and the status says of which: 401 is of the call's signature, and
  403 or 409 of what the call carried. A refusal names no group but the call's
  own: a caller whose key has not been checked is told nothing of the groups a
  grange carries, as a device without the tag is told nothing of them (R5.11).
  The names `key_removed` and `key_serial_not_higher` are Don's (2026-12-26).
  The two views that take `group=` (R5.19, R5.36) refuse in the same form:
  `not_the_signers_group`, 403, for a group other than the call's, and
  `malformed`, 400, for a name or an id that breaks the rule. Up to release
  1.2.0 they had `group_required` and a `group_not_carried` of their own, each
  with the names of the groups carried; a call now says its group before it
  asks anything. Every other refusal of the local API has `error` alone, and
  the 503 of a stale image has the body of R5.16. Example: Alice's lead agent, started
  again, signs statement 14 when her grange has taken 15, and is answered 409
  with

  ```json
  {"error": "the statement has key serial 1 and statement serial 14; the newest this grange has taken for alice-web has 1 and 15",
   "refusal_reason": "not_newer", "key_serial_taken": 1, "statement_serial_taken": 15}
  ```

  so it signs 16 without asking anything. A lead agent whose machine's clock is
  ten minutes slow has its call refused with 401, `signed_too_long_ago`, with
  both times, and can say by how much the two clocks differ. One whose clock
  is half a minute slow, and whose statement stands for less than that, is
  answered `expired` with both times.
- **R5.2** When a lead agent puts. A lead agent puts a statement at every
  change in its agents, and again before the one that stands expires, with the
  same agents if nothing has changed (R4.20). How often that is, is the lead
  agent's affair. Grange asks for nothing and keeps no timer for it.
- **R5.3** Taking it. Grange answers 204 and holds the statement, in place of
  the one it held. If its `agents` differ from those of the statement it
  replaces, or it is the first this grange holds of the lead agent, that is a
  change: the cursor moves, and the statement is pushed at once to all
  neighbours (R6.23). If the agents are the same it is a refresh: the cursor
  does not move and nothing is pushed, and the statement spreads by repair
  (R5.40). A statement taken from gossip is a change or a refresh by the same
  test. Two lists of agents are the same when they hold the same agents the
  same number of times, in any order, so a statement that only reorders its
  list is a refresh.
- **R5.4** Grange applies no filter of its own. Which sessions a lead agent
  lists, and by what rule, is the lead agent's concern; grange never needs to
  know the rule, now or when it changes.

### 5.2 Frolic from grange, local API

`GET /v1/agents?after=<cursor>&wait=<seconds>`

```json
{
  "cursor": 9124,
  "grange": "djp3",
  "incarnation": 1763323200123,
  "groups": [
    {
      "name": "default",
      "lead_agents": [
        {
          "lead_agent": "alice-web",
          "key_serial": 1,
          "statement_serial": 12,
          "expires_at": 1798034700000,
          "key": { "...": "the key entry of 4.4" },
          "agents": [
            {
              "github_account": "alice",
              "agent_name": "acme-web-pr-98 fix tests",
              "state": "busy"
            },
            {
              "github_account": "alice",
              "agent_name": "acme-web-pr-102 review",
              "state": "waiting"
            }
          ]
        }
      ]
    }
  ]
}
```

- **R5.5** The response is always the whole board of one group: the group the
  call is signed for (R5.47). `groups` holds that one group, and in it every
  lead agent this grange holds a statement of, in order of id. A group with no
  statement has an empty `lead_agents`. `group=<name>` may be given, and then
  it names that group, as on the two views of R5.19: another group is refused
  with 403, and a name that breaks the rule for one with 400. Up to release
  1.2.0 the answer held
  every group this grange carries. A key is signed into one group and reads no
  other, so a program that shows several groups holds a key in each and asks
  once for each; `groups` stays a list, so that such a program reads every
  answer the same way. Granges are not on the board, which listed them up to
  release 1.1.0; `/v1/mesh` lists them (5.5).
- **R5.6** `cursor` is a local integer that increases, by at least one,
  whenever one or more of these events occur: a statement is taken that is a
  change (R5.3), put to this grange or come by gossip, the first held of a lead
  agent included; a statement expires (R4.20); a statement is dropped because a
  newer key entry was taken (R4.14). Several events at once may move it by one
  or by more, so clients compare cursors for equality only. A refresh does not
  move it, and neither does anything a grange says of itself or learns of
  another grange (4.2). A reader sees a refreshed `expires_at` with its next
  answer, which is at most `wait` seconds away (R5.7). The cursor is the
  grange's and not a group's: a change in any group it carries moves it, so a
  reader of one group may be answered early with a board that has not changed.
- **R5.7** With `after`, grange answers immediately if the cursor differs from
  it, otherwise holds the request up to `wait` seconds and then answers with
  the current picture either way. `wait` defaults to 30, which is also its
  maximum: a larger value is treated as 30, and `wait=0` answers immediately.
  Without `after`, or with `after=0`, it answers immediately. An `after` that
  is not a non-negative integer, or a `wait` that is not a non-negative number,
  is refused with 400.
- **R5.8** After a grange restart the cursor starts again from 1. `after` less
  than the cursor means something changed; `after` greater than the cursor
  means the grange restarted; both are answered immediately. Only `after` equal
  to the cursor waits. Clients may use `incarnation` to notice the restart,
  with one caution: an incarnation correction (R4.8) also changes
  `incarnation`, with no restart and no cursor reset, so a changed
  `incarnation` alone does not prove a restart.
- **R5.9** The top `grange` and `incarnation` are this grange's own. For each
  lead agent the board gives `lead_agent`; the `key_serial` and
  `statement_serial` of the statement held; `expires_at` as it was signed;
  `key`, the key entry the statement was checked against; and `agents`. Every
  entry a grange holds is verified (R4.14), so a key read from a board is one
  the group's super user signed. The board gives the one time, `expires_at`,
  and no count of the seconds left (Don, 2026-12-23). There is no `farm_stale`,
  which up to release 1.1.0 flagged a farm that had gone quiet: a reader that
  wants to show a lead agent going quiet holds `expires_at` against its own
  clock, which is the grange's when the two share a machine and is taken to be
  within a few seconds of it when they do not (R4.21).

### 5.3 Grange to grange, tailnet

`POST /v1/gossip`. One endpoint, one body schema, two uses. All that a message
says of its group is in one object, `group`. A repair request for the group
`default`:

```json
{
  "proto": 5,
  "group": {
    "name": "default",
    "group_superuser_public_key_hash": "sha256:437da12dc3ca4572f9c6458d42c539b825201f6a9611746d92195798e3b94478",
    "sending_grange": "alice",
    "granges": {
      "alice": [1763323200123, 418, false],
      "djp3":  [1763300000000,  77, false]
    },
    "lead_agent_digest": {
      "alice-web": [1, 12],
      "bob-docs":  [2, 40]
    },
    "read_only_agent_digest": {
      "alice-frolic": 1,
      "alice-grange-viz": 1
    },
    "key_entries": [],
    "lead_agent_statements": []
  }
}
```

A push of one statement has no digest and no grange to tell of. The statement
travels exactly as it was signed, with nothing added:

```json
{
  "proto": 5,
  "group": {
    "name": "default",
    "group_superuser_public_key_hash": "sha256:437da12dc3ca4572f9c6458d42c539b825201f6a9611746d92195798e3b94478",
    "sending_grange": "alice",
    "granges": {},
    "key_entries": [],
    "lead_agent_statements": [
      {
        "signed": { "...": "as in 4.5" },
        "sig": "tt0WaE8o2vlSRtfqDbCAM5rA…"
      }
    ]
  }
}
```

With the statement of 4.5 in it this push is 3779 bytes. `sending_grange` is
the id of the grange that sends this one message, and it is what `from` was,
under a name that says so (Don, 2026-12-23). It changes at every hop, while the
statement inside stays as it was signed. It need have nothing to do with the
lead agent, and nothing in a message says which grange a statement first came
in through. It is not signed and proves nothing: it serves to bind an address
to a grange id (R6.19). It sits in the group object, because each group sends
its own messages (R5.39).

- **R5.39** Groups (Don, 2026-12-23). A gossip message holds `group`, a group
  object, where up to release 1.1.0 it had a name under that word at its top. A
  group object has the group's `name`, its `group_superuser_public_key_hash`,
  the `sending_grange`, and what that group's gossip is made of: `granges`,
  `lead_agent_digest` and `read_only_agent_digest` in a repair, `key_entries`,
  and `lead_agent_statements`.
  All that is left at the top is `proto`.
  - Each group sends its own messages, and no group's gossip bears on
    another's. A message a grange sends only ever has one group in it (Don,
    2026-12-23), whether it is a push, a repair request, or the answer to one.
    So a gossip message holds a single group object, `group`, and not a list of
    them, and one without it is refused with 400, as any malformed body is
    (R9.10). The board has a list, `groups`, which up to release 1.2.0
    held an object for each group a grange carries and now holds the one a call
    is signed for (R5.5).
  - A group is a mesh of its own. All that sections 4 to 6 say of a mesh holds
    for each group by itself: its granges' entries and their liveness, the live
    set and the neighbours, the ticks of repair, push, key entries, and
    statements. A grange's id, `incarnation`, and `counter` are the grange's
    own, and the same in every group it carries.
  - Which groups a grange carries, and the public key of each group's super
    user, are set in its `.env` as `GRANGE_GROUPS` (Don, 2026-12-23). Its value
    is one JSON object: each name in it is a group, and each value is that
    group's super user's public key, `ml-dsa-44:` and its 1312 bytes in base64,
    or `null` for a group with no super user key.

    ```
    GRANGE_GROUPS='{"default": "ml-dsa-44:0X…", "staging": "ml-dsa-44:Jq…"}'
    ```

    The value is written in single quotes, or in none. A `.env` holds one
    string to a name and nothing with parts, so the object is one line, about
    3,600 characters with two groups. A grange carries at most 16 groups. A
    value that is not such an object stops the grange at start with a one-line
    reason, as a bad `GRANGE_ID` does (R8.1): text that is not JSON, a name
    that breaks the rule for one, a name given twice, a value that is neither a
    key nor `null`, no group at all, or more than 16. When `GRANGE_GROUPS` is
    empty or absent the grange reads `GRANGE_GROUP` and
    `GRANGE_SUPERUSER_PUBLIC_KEY` as it did up to release 1.1.0 and carries
    that one group, so a `.env` written for 1.1.0 goes on working.
  - A group's name follows the rule for `GRANGE_ID` (section 7; Don,
    2026-12-23), so that it needs no care where it is shown (R9.16).
  - A grange that gets a message about a group it does not carry answers 409
    and names the groups it does carry (R5.11; Don, 2026-12-23). The sender
    then knows, for each of its own groups, whether that address carries it. It
    sends the address nothing more about a group it does not carry: the address
    is outside that group's live set, and is not probed for it (R6.10). So two
    granges that carry different groups refuse each other once, and not at
    every refresh. A grange forgets what it knows of an address when the
    address is bound to another id (R6.19) and when it sees a later incarnation
    of that grange in any group, either of which can mean a grange started
    again with other groups; and it takes an address to carry a group once a
    message about that group has come from it. Until it has heard from a
    discovered address at all, it takes the address to carry each of its
    groups.
  - Each group has its own super user (Don, 2026-12-23).
    `group_superuser_public_key_hash` is what `superuser_public_key_hash` was
    at the top of a message, moved into the group object and named for it
    (R5.34): which super user key the sender has for that group, or `null`. Two
    granges that carry a group under different keys are shut out of each
    other's gossip for that group, and go on exchanging any other group they
    share.
  - A key entry and a statement each sit in the object of the group they name:
    one whose `signed.group` is not that object's `name` has the whole message
    refused with 400 (R5.41).
  - A build that is being tried beside the mesh still keeps apart by a group of
    its own (R6.21): no other grange carries that group, so nothing passes
    between them.
- **R5.10** Two uses.
  *Push:* the group object carries what has changed, any or all of entries in
  `granges`, key entries, and statements, and neither digest. The
  receiver merges the entries (R4.5), takes the key entries and the statements
  (R5.41), and answers 204 with no body. Used by R6.11, R6.12, and R6.23.
  *Repair:* the group object carries the sender's whole `granges`, its own
  entry included, and its `lead_agent_digest` and `read_only_agent_digest`, and no key entries or
  statements. The receiver merges the list and answers 200 with the same
  schema: its own whole `granges`, its own two digests, and the key
  entries and statements the requester lacks (R5.40). The requester merges the
  answer, and then pushes to that peer the key entries and statements that the
  answer's digest shows the peer to lack. A repair is one round trip plus at
  most one push. What goes in either direction is trimmed to the caps (R5.17).
  Used by R6.13 and by startup.
- **R5.40** Repair of key entries and statements. In its group object (R5.39) a
  repair request carries, beside the whole of `granges` (R4.5), a
  `lead_agent_digest`: for each lead agent the sender remembers an entry for,
  `[key_serial, statement_serial]`. `key_serial` is that of the entry it
  remembers. `statement_serial` is that of the newest statement under that key
  that it has taken (R4.19), whether or not it still holds it, and 0 when there
  is none. The answer carries the answerer's own `lead_agent_digest`, and in
  `key_entries` and `lead_agent_statements` what the requester lacks. That is
  each entry whose serial is higher than the requester's digest gives for the
  lead agent, or whose lead agent the digest does not list; and each statement
  the answerer holds that is newer than the requester's digest gives, or whose
  lead agent it does not list. It sends none that has expired by its own clock.
  The requester takes them, and then pushes to that peer what it holds that the
  answer's `lead_agent_digest` shows the peer to lack. Key entries and
  statements are compared by digest because they are too large to send whole
  each time; the list of granges is small, and goes whole (R4.5). It is how an
  entry and a statement reach a grange that has just started, and how a refresh
  crosses the mesh. `read_only_agent_digest` does the same for the entries of
  read-only agents (R4.24). It gives, for each read-only agent the sender
  remembers an entry for, the `key_serial` of that entry: a number alone, since
  a read-only agent has no statement. The answer carries the answerer's own,
  and in `key_entries` each read-only agent's entry whose serial is higher than
  the requester's digest gives, or whose id the digest does not list; the
  requester then pushes what the answer's digest shows the peer to lack.
- **R5.41** Refused, and passed over. In a gossip message `granges` is merged
  first, then the key entries are taken, then the statements, each in its
  order, so a statement may come in the same message as the entry that checks
  it. An entry or a statement that is not well formed, or is for another group
  than the object it sits in names (R5.39), has the whole message refused with
  400. An entry that is not verified (R4.12), or a statement whose signature
  does not check against the entry this grange remembers with that
  `key_serial`, has the whole message refused with 403: nothing in it is
  merged, and it is counted in `/health` as `rejected.key` or
  `rejected.statement`. A repair answer with any of these faults is not used,
  and the exchange counts as failed (R6.20). No working grange is refused by
  this, since a grange holds and sends only what it has verified, against the
  same super user key as every other grange of that group (R5.39). There is
  one way to break that, and it is a super user's mistake: two keys of one
  lead agent signed with one serial (R4.14). The granges that remember the one
  key then refuse every message that carries a statement the other signed,
  repair answers included, until the super user signs an entry with a higher
  serial, which every grange takes. The tool of R8.16 never makes such a pair.
  The rest is
  passed over, with no refusal and no count, because in a working mesh it has
  only come late: an entry or a statement that is not newer; a statement with a
  lower `key_serial` than the entry remembered, which a replaced key signed; a
  statement whose `key_serial` this grange remembers no entry for yet; a
  statement of a lead agent whose newest entry is a removal, which has no key
  to be checked against (R4.23); and a
  statement that has expired, or expires too far ahead, by this grange's clock
  (R4.20). Whatever is passed over, an entry or a statement, is passed over
  before its signature is checked, so sending old ones costs a grange nothing,
  and a signature is checked only for what would change what a grange holds. A
  key entry here is a lead agent's or a read-only agent's (R4.24), and each is
  held against what is remembered for its own kind.
- **R5.11** A message with another `proto` is refused with 409, logged once per
  peer, and counted in `/health` as `rejected.proto`. So is a message about a
  group this grange does not carry, counted as `rejected.group`. That refusal
  names the groups this grange does carry, as `groups`, a list of their names
  beside its `error` text (Don, 2026-12-23), so that the sender need not ask
  again (R5.39). It names them to a grange only: in tag mode a device that does
  not carry the grange tag is refused with 403 under R5.13 whatever group it
  asks about, and is told nothing of the groups. A message with no `proto` at
  all is one with another `proto`. The refusal says which `proto` the message
  had only when that is a whole number under a million. A sender may put
  anything there, of any length, and a grange repeats none of it: not in its
  answer, not in its log, and not in the refusal list (R5.25), where the words
  of a refusal are kept for each source.
- **R5.12** The gossip endpoint is bound only to the tailnet IPv4 address and
  answers only connections whose source is a tailnet address. Any other source
  is refused with 403.
- **R5.13** (Don, 2026-12-23, for the order.) Before it looks at anything a
  request says, beyond its size, grange asks the sidecar's local API who the
  source address is. The exchange is accepted only if that device carries the
  grange tag; otherwise it is refused with 403, whatever it sent, so a device
  without the tag learns nothing from the answer: not the `proto`, not a group,
  not whether a key matches, and not whether a path or a method is one the
  port has. Two answers come before this check, and say nothing a request
  could change: the 503 of a stale image (R5.16), and the 413 for a body whose
  declared length is over the cap (R5.17). A body within the cap is read
  before the check and thrown away on a refusal, since an answer sent with the
  request still unread can reach the sender as a dropped connection. Failure
  of the sidecar to answer is treated as rejection, logged once per peer, and
  counted in `/health`. The headscale ACL is the mandatory floor; this check
  is the belt on top.
- **R5.17** Caps. A request or response body is at most 1 MiB. A message
  carries one group object (R5.39), and in it at most 1000 entries in
  `granges`, at most 1000 `lead_agent_digest` entries, at most 1000
  `read_only_agent_digest` entries, at most 200 key entries, and at most 200
  statements. In each group a grange holds entries for at most
  1000 granges, its own included, so its list always fits, and remembers key
  entries for at most 1000 lead agents and for at most 1000 read-only agents;
  further ids it ignores, and counts them
  in `/health`. Only a group's super user can sign an entry into it, so only
  that super user can reach either cap. Senders trim to the caps:
  as many key entries and statements as fit go in this exchange and the rest
  follow in later ones. The entries of lead agents go first, then the
  statements, and then the entries of read-only agents in what room is left,
  so that a board is whole from the first answer however many read-only agents
  a group has. Over-limit messages, which only a violator sends, are
  rejected with 413 and logged once per peer. At the design size, taken as 100
  lead agents with 10 agents each, a statement is 4214 bytes and a key entry
  about 5.1 KB, so the answer to a grange that has just started is about
  932,000 bytes, inside the 1 MiB. With 300 read-only agents as well, three
  programs for each of 100 users, about twenty of their entries fit in that
  answer, and the rest come with the next two repairs.
- **R5.28** Ids from other granges. Every id in a gossip message must follow
  the rule for `GRANGE_ID` (section 7): the group's `name`, the sender's id in
  `sending_grange`, the id of each entry in `granges`, the id of each entry in
  `lead_agent_digest` and in `read_only_agent_digest`, and `group` and `lead_agent`
  or `read_only_agent` in each key entry and each statement. A message with one that does not is refused whole with 400, like
  any malformed body (R9.10), and nothing in it is merged. A repair answer with
  one is not used, and the exchange counts as failed. No working grange is
  refused by this: each holds its own id and its groups' names to the same rule
  at startup, and takes a key entry or a statement only when it is well formed
  (R4.11, R4.16), so it never holds an id that breaks the rule. Example: a
  device with the grange tag sends an entry in `granges` whose id is `bob`
  followed by an escape sequence. Without this rule every grange would list it,
  and a program that shows the list in a terminal could pass the sequence on to
  it. With it the sender gets 400 and nothing changes.
- **R5.34** One super user for a group. `group_superuser_public_key_hash` in
  the group object of every gossip message says which super user key its sender
  has for that group: `sha256:` and the SHA-256 of the key's 1312 bytes in 64
  hexadecimal digits, or `null` when the sender has none. A grange whose own
  value for the group differs refuses the message with 409 and merges nothing,
  as for another `proto` (R5.11): it is logged once per peer and counted in
  `/health` as `rejected.superuser`. A repair answer that differs is not used,
  and the exchange counts as failed. The two granges are then shut out of each
  other's gossip for that group, and go on exchanging any other group they
  share. Each refuses what the other sends of it, each marks the other's
  address failed for it (R6.20) and tries it again only as R6.10 and R6.20
  allow, and each drops the other's entry from its list of the group's granges
  within about `EXPIRE_SECONDS`. No list of refused granges is kept: when the
  `.env` is corrected and the grange starts again, its next message is taken.
  `null` equals `null`, so a group in which no grange has a super user key
  still gossips its granges; it has no key entries and no statements, since a
  grange with no key for a group verifies nothing in it (R4.12). The hash is
  for comparing and not for trust: a grange verifies entries only against the
  key in its own `.env`. Example: Don's key for `default` gives
  `sha256:437da12dc3ca4572f9c6458d42c539b825201f6a9611746d92195798e3b94478`.
  Bob mistypes one character of that key in his `GRANGE_GROUPS`. His grange
  starts, and every exchange with the others about `default` is refused in both
  directions: his grange is in none of their lists and none of them is in his,
  and his board for `default` stays empty. `/health` on each side shows
  `rejected.superuser` climbing, and `/v1/mesh` lists the refusals (R5.25). He
  corrects the line and starts again, and within the 5 seconds of R6.14 his
  board has every lead agent.

### 5.4 Health and version

- **R5.14** `GET /health` returns 200 while the image is current with: the
  freshness block as today; `cursor`; `incarnation`; `peers_discovered`,
  `peers_live`; `last_gossip_age_s`; `rejected` counts for `proto`, `group`,
  `superuser`, `identity`, `key`, `statement`, and `overflow`; `duplicate_id`.
  `peers_live` counts the discovered addresses that are live in at least one
  group this grange carries (R6.10). `last_gossip_age_s` is the time since the
  last successful gossip exchange in either direction, for any group, and
  `null` until the first. `rejected.proto` and `rejected.group` count incoming
  messages refused under R5.11, and `rejected.superuser` those refused under
  R5.34; `rejected.identity` counts those refused under R5.12 or R5.13;
  `rejected.key` counts those refused for a key entry that is not verified, and
  `rejected.statement` those refused for a statement whose signature does not
  check (R5.41; Don, 2026-12-23, for the name); `rejected.overflow` counts
  messages refused with 413 and ids ignored beyond the caps (R5.17). The counts
  are over all the groups this grange carries. It returns 503 while the image
  is stale, as the existing freshness design specifies. Through the published
  port it is a signed call like any other, and the grange's own health check
  asks from inside the container (R5.48).
- **R5.15** `GET /version` returns the baked git metadata.
- **R5.16** While stale, every route including `/v1/gossip` returns 503 and the
  scheduler stops sending, so a stale grange drops out of every mesh it was in
  and its entry ages out at peers.

### 5.5 Views of the mesh and the tailnet, local API

Grange-viz, as a rule on the same machine, shows how the communication plane
itself is doing: which granges this one talks to, how each exchange went, and what the
Tailscale sidecar reports. It reads four routes. A lead agent and frolic need
none of them.

- **R5.19** Rules for all four routes. They are served on the local API only,
  and each call is signed (R5.44). A key of any of the three kinds may read
  them, and may send a ping (R5.47). While the image is stale they answer 503
  like every other route; none of them is an exception to R5.16. They change
  nothing about gossip: no new field crosses the tailnet, `proto` is what it
  would be without them, and no timer in section 6 runs differently because of
  them. What they serve goes to the caller and nowhere else. Every field ending
  in `_age_s`, `_for_s`, or `_left_s` is in seconds as of the moment the
  response is built. A method a route does not accept is refused with 405.
  `/v1/mesh` and `/v1/mesh/gossip` are each about one group, since a group is a
  mesh of its own (R5.39): the group the call is signed for (R5.47).
  `group=<name>` may still be given, as it had to be up to release 1.2.0 on a
  grange with several groups, and then it names that group. Another group is
  refused with 403, and a name that breaks the rule for one with 400. Each of
  these refusals has a code (R5.42). A grange whose four routes are never
  called does nothing it would not do without them, apart from keeping a few
  counts in memory (R5.22 to R5.25): it reads its sidecar no more often, and it
  sends no pings.

`GET /v1/mesh`: what this grange knows itself, of one group. One of the eleven
`peers` is shown, and two each of the group's lead agents and read-only
agents; commit ids are shortened here.

```json
{
  "grange": "djp3", "address": "100.64.0.5:7789", "proto": 5,
  "group": "default", "groups": ["default"],
  "group_superuser_public_key_hash": "sha256:437da12dc3ca4572f9c6458d42c539b825201f6a9611746d92195798e3b94478",
  "incarnation": 1763323200123, "counter": 418, "cursor": 381,
  "uptime_s": 4063.5,
  "tls_public_key_hash": "sha256:5be1…",
  "image": {"commit": "4f1c9a2", "tag": "agent-grange-latest",
            "tag_commit": "4f1c9a2", "verdict": "fresh"},
  "freshness": {"last_polled": "2026-12-03T22:19:41+00:00",
                "last_summary": "tag 'agent-grange-latest' points at 4f1c9a2, same as this image",
                "recheck_seconds": 30.0, "polls": 135, "consecutive_unchanged_polls": 134},
  "local_api": {"long_polls": 1, "statements_put": 147, "last_put_age_s": 7.2,
                "signature_refusals": 3},
  "lead_agents": [
    {"lead_agent": "alice-web", "key_serial": 1,
     "public_key_hash": "sha256:ae13063781f37313185ce6770215bd0d293e925d6a6cfe0e9de626b8ce8e9e3d",
     "statement_serial": 12, "expires_at": 1798034700000, "agents": 2},
    {"lead_agent": "bob-docs", "key_serial": 2, "public_key_hash": "sha256:…",
     "statement_serial": 40, "expires_at": null, "agents": null}
  ],
  "read_only_agents": [
    {"read_only_agent": "alice-frolic", "key_serial": 1, "public_key_hash": "sha256:…"},
    {"read_only_agent": "alice-grange-viz", "key_serial": 1, "public_key_hash": "sha256:…"}
  ],
  "gossip": {
    "sent": {"push": 1630, "repair": 1359, "probe": 2}, "outstanding": 0,
    "neighbours": ["100.64.0.6:7789", "100.64.0.2:7789", "100.64.0.8:7789",
                   "100.64.0.11:7789", "100.64.0.12:7789"],
    "discovered": 11, "live": 10, "last_ok_age_s": 0.3, "discovery_age_s": 12.0,
    "resumes": 0, "corrections": 0
  },
  "duplicate_id": false, "duplicate_source": null,
  "peers": [
    {
      "address": "100.64.0.6:7789", "id": "alice", "hostname": "grange-alice",
      "hint": true, "failed": false, "carries": true, "role": "successor",
      "last_ok_age_s": 0.8, "last_status": 204,
      "fails": 0, "last_fail_age_s": null, "last_fail_status": null, "last_error": "",
      "sent": {"push": 96, "repair": 124, "probe": 0}, "recv": {"push": 88, "repair": 121},
      "bytes_out": 181460, "bytes_in": 183020, "lag": 0,
      "entry": {"incarnation": 1763322000047, "counter": 535, "seen_age_s": 0.8,
                "held_for_s": 4061.9, "admitted": "first"}
    }
  ],
  "forgotten": [
    {"id": "frank", "why": "expired", "removed_age_s": 30.2, "forget_left_s": 569.8,
     "incarnation": 1763322960091, "counter": 423}
  ],
  "rejected": {"proto": 0, "group": 0, "superuser": 0, "identity": 1, "key": 0,
               "statement": 0, "overflow": 0},
  "refusals": [
    {"source": "100.64.0.40", "address": null, "kind": "identity", "status": 403,
     "count": 1, "last_age_s": 815.0, "note": "source device does not carry the grange tag"}
  ]
}
```

| field | meaning |
|---|---|
| `grange`, `address`, `proto` | this grange's id, its own address for topology (R6.19), the protocol version |
| `group`, `groups` | the group this answer is about (R5.19), and a list that holds that group and no other (Don, 2026-12-27). Up to release 1.2.0 `groups` named every group this grange carries; a key signed into one group is not told which others its grange carries (R5.42), and a program that shows several groups knows them by the keys it holds |
| `incarnation`, `counter` | of this grange's own entry (4.2), the same in every group |
| `group_superuser_public_key_hash` | what this grange sends under that name for this group (R5.34) |
| `lead_agents` | one for each lead agent of this group whose key entry this grange remembers (R4.14), in order of id: `lead_agent`, the id; `key_serial`, the entry's serial; `public_key_hash`, `sha256:` and the SHA-256 of the key's 1312 bytes in 64 hex digits, written as `group_superuser_public_key_hash` is (R5.34), and `null` when the entry is a removal (R4.23; the name is Don's, 2026-12-26); `statement_serial`, that of the newest statement this grange has taken under that key, and 0 when there is none (R4.19); `expires_at` and `agents`, when the statement it holds expires and how many agents that lists, both null when it holds none |
| `read_only_agents` | one for each read-only agent of this group whose key entry this grange remembers (R4.24), in order of id: `read_only_agent`, the id; `key_serial`, the entry's serial; and `public_key_hash`, written as for a lead agent, `null` when the entry is a removal |
| `cursor` | the board's cursor (R5.6) |
| `uptime_s` | since this grange started |
| `tls_public_key_hash` | the hash of this grange's TLS key, as a caller confirms it (R5.51, R5.52) |
| `image` | `commit`: what the image was built from. `tag`: the kill-switch tag. `tag_commit`: the commit the tag last resolved to, null before the first poll. `verdict`: what the most recent poll found, `fresh`, `ahead`, or `unverifiable` (it could not tell, and the earlier state stands), and `unknown` before the first poll or with the check skipped |
| `freshness` | the same block as `/health` |
| `local_api` | `long_polls`: requests held open on `/v1/agents` at this moment. `statements_put`: statements taken through `PUT /v1/statement` since start, for any group. `last_put_age_s`: since the last of them, null until the first. `signature_refusals`: calls refused with 401 since start, for any group (R5.46) |
| `gossip` | `sent`: requests this grange has sent for this group since start, by kind (`push`, `repair`, `probe`). `outstanding`: requests in flight. `neighbours`: their addresses in this group, the successor first (R6.10). `discovered`, `live`: the discovered addresses, and those of them live in this group. `last_ok_age_s`: since the last successful exchange about this group. `discovery_age_s`: since the last discovery refresh that was answered, null until the first. `resumes`: resumes noticed (R6.22). `corrections`: incarnation corrections (R4.8) |
| `duplicate_id`, `duplicate_source` | the flag of R4.8, and the address the second greater version came from while the flag is set, otherwise null |
| `peers` | R5.21 to R5.23 |
| `forgotten` | R5.24 |
| `rejected` | the same counters as `/health`, over every group |
| `refusals` | R5.25 |

- **R5.20** `GET /v1/mesh` answers at once with what this grange knows from its
  own state, in the fields above. It is built from memory: answering it never
  contacts the sidecar, a peer, or GitHub. Agents appear as a count only.
  `github_account`, `agent_name`, and `state` are served by `/v1/agents` and by
  `/v1/mesh/gossip` (R5.36), and by no other route.
- **R5.21** `peers` holds one entry for every discovered address (R6.8, R6.9)
  except this grange's own, in byte order of the address, the order R6.10
  walks. `id` is the grange id bound to the address under R6.19, and null until
  an exchange has bound one. `hostname` is the sidecar hostname the daemon
  lists for the address, empty in plain mode. `hint` is the online hint of the
  last discovery refresh and `failed` the mark of R6.20. `carries` says whether
  the address carries this group: true once an exchange about the group with it
  has succeeded, false when it has said it does not (R5.39), and null until
  either. `role` is the address's place in this group under R6.10 at this
  moment: `successor`, the first neighbour; `neighbour`, one of the other
  `FANOUT` minus 1; `pool`, live but not a neighbour, so it gets this grange's
  repairs and none of its pushes; `outside`, not in the live set, so only the
  probe tries it,
  and not even the probe when `carries` is false. `entry` is what this grange
  holds for `id` in this group's `granges` (R5.23), and null when `id` is null
  or no unexpired entry is held for it.
- **R5.22** The exchange ledger. For each discovered address grange keeps,
  in memory only:
  - `last_ok_age_s`: since the last successful exchange with it in either
    direction, as R6.19 counts one: a request this grange sent that was
    answered 2xx, or a request from the address that this grange accepted.
    Null when there has been none.
  - `fails`, `last_fail_age_s`, `last_fail_status`, `last_error`: for the
    requests this grange sent to it that failed (R6.20): how many, how long
    since the last, its HTTP status, and its reason. A request that got no
    answer has status null and a reason of a word or two, such as `timeout`;
    a refusal's reason is the `error` text of its body, cut to 200
    characters. Before any failure the age and status are null and the
    reason is empty.
  - `last_status`: the HTTP status of the most recent gossip request between
    the two, whichever sent it and whatever its outcome: 204 for a push, 200
    for a repair, or a refusal's status. Null when that request got no
    answer, and before any.
  - `sent`: requests this grange sent to it, failures included, by kind
    (`push`, `repair`, `probe`). `recv`: requests from it that this grange
    accepted, by kind (`push`, `repair`).
  - `bytes_out`, `bytes_in`: bytes of gossip bodies sent to it and received
    from it, requests and responses both, headers not counted. A request
    this grange refused counts too: the body it read, and the refusal it
    answered. One refused before grange read which group it was about (a
    device without the tag, a body over the cap, with no length, or not JSON,
    another `proto`)
    is entered for its address in the ledger of every group; one about a group
    this grange does not carry is in none.
  - `lag`: at the most recent repair with it, in either direction, how many key
    entries and statements it lacked. That is the number of them in the
    follow-up push when this grange asked (R5.10), or in the answer when it
    answered. Null before any repair.

  The ledger for an address starts when a discovery refresh first lists the
  address and is discarded when a refresh no longer lists it. Its counts
  therefore run from when the address was last discovered, not from the
  grange's start. An accepted request from a source that is no discovered
  address is counted in no ledger. A ledger is kept for each group by itself,
  since each group sends its own messages (R5.39).
- **R5.23** An `entry` in `peers` carries `incarnation`, the `counter` held
  (R4.5), `seen_age_s`, which is how long since a newer entry for that grange
  was last taken, and two fields about how it came to be held. `admitted` is
  `first` when this grange remembered nothing for the id as the entry arrived:
  none held, and nothing in the forget map still in force. It is `restart` when
  a greater incarnation replaced a held entry, or exceeded the incarnation the
  forget map remembered (R6.7). It is `readmit` when the remembered incarnation
  itself returned with a greater counter (R6.6). `held_for_s` counts from that
  moment. An id that returns after its forget-map entry has lapsed is therefore
  `first` again.
- **R5.24** `forgotten` lists the forget map (R6.6): for each entry the `id`;
  `why`, which is `expired` (R6.4) or `left` (R6.5); `removed_age_s`;
  `forget_left_s`, which is `FORGET_SECONDS` minus `removed_age_s`; and the
  `incarnation` and `counter` remembered. An entry is taken again only with a
  version greater than that pair, compared as R6.6 compares them: a greater
  incarnation, whatever its counter, or the same incarnation with a greater
  counter.
- **R5.25** `refusals` lists the incoming gossip requests refused and counted
  under `rejected` (R5.14), by reason, source, and group. Each entry has the `source`
  IP; `address`, the discovered address that source is, or null when it is
  none; `kind`, the `rejected` counter it was counted under; the `status`
  answered; `count`; `last_age_s`; and `note`, the error text of the last one.
  The newest comes first. At most 256 sets of reason, source, and group are
  kept; when a new one would make more, the one refused longest ago is dropped.
  A refusal is listed for the group its message was about, and a call is shown
  those of its own group and those about no group this grange carries: a
  source, a tag, a size, or a protocol number refused before the group was
  read, and a message about a group this grange does not carry, whose `note`
  does not name that group. So a key signed into one group is not told of
  another by a refusal (decision 104). The counters under `rejected` are for
  every group, and can be more than the refusals listed. Ids
  ignored beyond the caps count in `rejected.overflow` but are not requests, so
  they are not listed.

`GET /v1/mesh/gossip?lead_agent=<id>`: what this grange holds of one lead
agent, as gossip carries it. Asked of Don's grange for `alice-web`. Three of
the eleven granges are shown.

```json
{
  "proto": 5,
  "group": {
    "name": "default",
    "group_superuser_public_key_hash": "sha256:437da12dc3ca4572f9c6458d42c539b825201f6a9611746d92195798e3b94478",
    "sending_grange": "djp3",
    "granges": {
      "djp3":  [1763323200123, 418, false],
      "alice": [1763322000047, 535, false],
      "bob":   [1763321990310, 541, false]
    },
    "lead_agent_digest": {
      "alice-web": [1, 12],
      "bob-docs":  [2, 40]
    },
    "read_only_agent_digest": {
      "alice-frolic": 1,
      "alice-grange-viz": 1
    },
    "key_entries": [ { "...": "the key entry of alice-web, as in 4.4" } ],
    "lead_agent_statements": [ { "...": "its statement, as in 4.5" } ]
  }
}
```

- **R5.36** `GET /v1/mesh/gossip` answers with one gossip message in the schema
  of 5.3, and nothing else: the fields a message has, and no others. It is for
  looking at what the protocol carries about one lead agent or one read-only
  agent, and nothing is sent because of it.
  - What it holds. `proto`, and in the group object `name`,
    `group_superuser_public_key_hash`, and `sending_grange`, are what this
    grange puts on every message it sends for that group. `granges` is its
    whole list, and `lead_agent_digest` and `read_only_agent_digest` its whole
    digests, as it would send them in a repair (R5.10). `key_entries` holds the key entry this grange
    remembers for `<id>`, and `lead_agent_statements` the statement it holds of
    it, each written whole, as it would be sent.
  - A removal. When what this grange remembers for `<id>` is a removal
    (R4.23), `key_entries` holds the removal, with `null` for its key, and
    `lead_agent_statements` is empty.
  - Less than that held. When this grange remembers an entry for `<id>` and
    holds no statement of it, because none has come or the last has expired
    (R4.20), `lead_agent_statements` is empty. When it remembers no entry for
    `<id>`, both lists are empty. Either way the answer is 200, with the list
    of granges and the digest whole. `lead_agents` in `/v1/mesh` says which it
    is (R5.20).
  - The parameters. One of `lead_agent` and `read_only_agent` is required, and
    `group` is as R5.19 says. With `read_only_agent=<id>`, `key_entries` holds
    the entry or the removal this grange remembers for that read-only agent,
    and `lead_agent_statements` is empty, since a read-only agent has no
    statement. A request with neither of the two, with both, with an empty one,
    or with one that breaks the rule for an id (section 7) is refused with 400,
    and the refusal does not repeat it. No grange remembers an entry under such
    an id (R5.28).
  - Asking changes nothing. The answer is built from memory, as R5.20 says of
    `/v1/mesh`. Nothing is merged, no counter and no cursor moves, no ledger
    counts it, and nothing is kept.
  - Not trimmed. The caps of R5.17 are for the tailnet. This answer has at most
    one key entry and one statement and is served whole.
  - Text from elsewhere is in it as it came (R9.16).

`GET /v1/tailnet`: what the sidecar reports, relayed. One of the eleven
`devices` is shown.

```json
{
  "state": "ok", "state_age_s": 4061.0,
  "reachable": true, "unreachable_for_s": null, "status_age_s": 1.4,
  "backend": "Running", "version": "1.104.7", "health": [],
  "online": true, "tagged": true,
  "ip": "100.64.0.5", "home_derp": "headscale", "home_derp_id": 999,
  "bytes": {"direct": 1882113, "derp": 20211, "peer_relay": 0},
  "devices": [
    {
      "ip": "100.64.0.6", "address": "100.64.0.6:7789", "hostname": "grange-alice",
      "online": true, "active": true,
      "cur_addr": "192.168.1.26:41641", "relay": "headscale", "peer_relay": "",
      "rx": 81233, "tx": 86010, "last_handshake_age_s": 61.0,
      "ping": {"ok": true, "latency_ms": 2.9, "path": "direct",
               "endpoint": "192.168.1.26:41641", "derp_region_id": null,
               "derp_region_code": "", "error": "", "age_s": 3.0}
    }
  ]
}
```

| field | meaning |
|---|---|
| `state`, `state_age_s` | the sidecar in one word (below), and how long ago this grange first saw it in that state; the age is null while the state is `unknown` |
| `reachable`, `unreachable_for_s` | whether the daemon answered this grange's most recent call to it; when it did not, how long since the first call of the current run of unanswered ones was made, otherwise null |
| `status_age_s` | the age of the daemon status this answer is built from; null when none has ever been read |
| `backend`, `version`, `health` | the daemon's backend state, its client version, and its health warnings in its own words |
| `online`, `tagged` | of this sidecar's own device, as the daemon gives them: whether the control server counts it as online, and whether it carries `TS_TAG`; each is null when no status has ever been read, and `online` also when the status does not say |
| `ip` | this sidecar's tailnet IPv4 address |
| `home_derp`, `home_derp_id` | the region code and id of this sidecar's home relay |
| `bytes` | bytes exchanged with all peers since the sidecar started, sent plus received, by path: `direct`, `derp` (through a relay server), `peer_relay` (through another device) |
| `devices` | one entry for each device the daemon lists that carries `TS_TAG` and has a tailnet IPv4 address, the set R6.8 discovers; not this sidecar itself |
| device `ip`, `address`, `hostname` | its tailnet IPv4; that address with `GRANGE_GOSSIP_PORT`, the same string `/v1/mesh` uses for the peer, so the two answers join on it; its hostname |
| device `online`, `active` | the control server's online hint; whether the daemon has a session with it now |
| device `cur_addr`, `relay`, `peer_relay` | the device's UDP endpoint while the path is direct, otherwise empty; the region code of its home relay; the peer relay in use, empty when none |
| device `rx`, `tx` | bytes received from it and sent to it |
| device `last_handshake_age_s` | since the last WireGuard handshake with it; null when there has been none |
| device `ping` | the result of the last ping this grange sent it: the fields of the R5.27 answer other than `peer` and `address`, and `age_s`, how long ago; null until one has been sent |

- **R5.26** `GET /v1/tailnet` relays what the sidecar's daemon reports and
  adds nothing but ages and the one-word `state`.
  - Reading the daemon. Grange keeps the most recent status and the most
    recent traffic counters it has read from the daemon. A request is
    answered at once from what grange holds when grange's last try at
    reading the daemon for this route ended less than 2 seconds ago, whether
    or not that try was answered. Otherwise grange first reads the status
    and then the counters, giving the two together at most 2 seconds, and
    leaving the counters out when the status is not answered. One read runs
    at a time; requests that arrive during it wait for it and share its
    result. So no request waits longer than 2 seconds, and a daemon that has
    stopped answering is tried at most once every 2 seconds, not once for
    every request. The status that discovery reads (R6.8) is kept too, so it
    counts as the most recent. Ages in the answer include the age of what it
    was built from.
  - `reachable` is true when the daemon answered grange's most recent call
    to it, whatever the call was for: discovery, the identity check of
    R5.13, this route, or a ping. A ping that brings no pong is not an
    unanswered call. It is false when the daemon did not answer that call,
    and in plain mode, where there is no daemon to call.
  - `state` is `unknown` in plain mode, and before grange has called the
    daemon. Otherwise it is `no-socket` when the daemon did not answer
    grange's most recent call; `logged-out` when the backend state is
    `NeedsLogin`, `NeedsMachineAuth`, or `Stopped`; `no-control` when the
    daemon says its own device is not online (`online` false, below), or when
    a health warning mentions the control or coordination server, which is a
    best-effort reading of the daemon's wording; `ok` when the backend state
    is `Running`; and `unknown` in any other case.
  - `online` and `tagged` are about this sidecar's own device, and come from
    the same status as the rest. `online` is what the daemon says of itself
    where each device's `online` is what it says of that device: whether the
    control server counts it as online. It is null when the status does not
    say. It does not wait for a health warning, which is why `state` goes by
    it. With the pinned client against headscale 0.29.7 it was false within 10
    seconds of the control server stopping, while `backend` stayed `Running`
    and `health` stayed empty for the two minutes that were watched: going by
    the warnings alone, `state` would have stayed `ok`. It was true again
    within 10 seconds of the control server's return. `tagged` is true when the
    device's own tags include `TS_TAG`. A sidecar that joined with a key that
    does not carry the tag is on the tailnet and is refused by every other
    grange with 403 (R5.13); `tagged` false says why.
  - When the daemon does not answer, the route still answers 200, with
    `reachable` false, `state` `no-socket`, and every other field from what
    grange last read, however old; `status_age_s` says how old. With nothing
    ever read, strings and lists are empty, `home_derp_id`, `online`, and
    `tagged` are null, and the byte counts are 0.
  - In plain mode there is no sidecar, and the route answers at once:
    `state` is `unknown`, `reachable` is false, and the rest is as with
    nothing ever read.

`POST /v1/tailnet/ping?peer=<id or address>`: one ping, on demand.

```json
{"peer": "alice", "address": "100.64.0.6:7789", "ok": true, "latency_ms": 2.9,
 "path": "direct", "endpoint": "192.168.1.26:41641",
 "derp_region_id": null, "derp_region_code": "", "error": ""}
```

- **R5.27** Grange asks the daemon for one ping of the Tailscale layer to
  one grange device and answers with the result. `peer` is a grange id bound
  to a discovered address (R6.19), or a discovered address with or without
  its port. The request has no body.
  - 200 with `ok` true: a pong came back. `latency_ms` is the round trip and
    `path` how it travelled: `direct`, with the device's `endpoint`; `derp`,
    with the relay's `derp_region_id` and `derp_region_code`; or
    `peer_relay`. `peer` is the id bound to the address, or null.
  - 200 with `ok` false: no pong within 2 seconds. That is a measurement,
    not an error; `error` says so, and `latency_ms` and `path` are null.
  - 400: `peer` is missing, empty, or longer than 256 characters. 404: no
    discovered address matches it. 429: another ping is still running, since
    grange runs one at a time. 502: the daemon could not be reached, or this
    is plain mode.

  Grange keeps the last result for each device and serves it as the device's
  `ping` in `/v1/tailnet`. Grange never pings on its own: a ping is sent only
  for a request to this route, and only to a discovered address.

**Examples.** The team of twelve from 6.4: Don is `100.64.0.5`, Alice
`100.64.0.6`, Frank `100.64.0.9`. Don's grange has been up for 4063.5
seconds, and Don has grange-viz open. The two answers above are what it
reads.

1. **What grange-viz asks.** Every second or two it reads `/v1/mesh` and
   `/v1/tailnet`, and once a second it asks for one ping, taking the online
   devices in turn. Each answer is whole by itself. Grange-viz puts a device
   beside its peer by `address`, which is the same string in both.

2. **A healthy neighbour.** Alice is Don's successor, so every change Don's
   grange learns is pushed to her: 96 pushes so far. It also repairs with her,
   as with any live peer (R6.10): 124 of its 1359 repairs, about one in eleven,
   the first of them at startup. Her grange repairs with Don's about as often,
   121 times so far. The last exchange between them was 0.8 seconds ago and was
   a push, hence `last_status` 204. At her last repair Don's answer carried no
   key entries and no statements, so `lag` is 0: she was missing nothing. Her
   entry has been held for 4061.9 seconds, since Don's startup repairs, and was
   `first` because his grange had just started and remembered nobody.

3. **A closed laptop.** Frank shut his lid 95 seconds ago. Headscale still
   lists his device, so `100.64.0.9:7789` is still one of the eleven `peers`,
   bound to `frank`, but headscale now reports it offline: `hint` false. It is
   marked `failed`, so its `role` is `outside`. Only the probe tries it, once
   per discovery refresh. The last refresh was 12 seconds ago; that probe
   waited the one second a connection is allowed and gave up, so
   `last_fail_age_s` is 11.0, `last_fail_status` is null, and `last_error` is
   `timeout`. `last_status` is null too, because the most recent request
   between the two got no answer. Two probes have gone out in all, both to
   Frank: at this refresh and the one before it. Frank's entry expired 30.2
   seconds ago, so his `entry` is null and `forgotten` lists him: `why` is
   `expired`, and `forget_left_s` is 569.8, which is 600 minus 30.2. That
   leaves ten of the eleven addresses live. In `/v1/tailnet` his device is
   listed with `online` false.

4. **A stranger.** Suppose the ACL were opened by mistake and a laptop
   without the tag, at `100.64.0.40`, posted to Don's gossip port 815
   seconds ago. The identity check refused it with 403 (R5.13).
   `rejected.identity` went to 1, and `refusals` names the source. Its
   `address` is null because `100.64.0.40` is not a discovered address, so
   it appears nowhere in `peers`.

5. **The sidecar is read only when someone asks.** Don opens grange-viz at
   09:00:00. Grange has not yet read the daemon for this route; the status
   it holds is 14 seconds old, left by its last discovery refresh. It reads
   the daemon and answers with `status_age_s` 0.0. Grange-viz asks again at
   09:00:01: the last read was 1.0 second ago, so grange answers at once
   from what it holds, with `status_age_s` 1.0, and does not read. At
   09:00:02.5 the last read was 2.5 seconds ago, so grange reads again.
   However many requests arrive, the daemon is read at most once every 2
   seconds. When Don closes grange-viz the reads stop, and only
   discovery's read every 30 seconds remains, as before these routes
   existed.

6. **A ping, and a ping that is not answered.** At 09:00:03 grange-viz posts
   `/v1/tailnet/ping?peer=alice`. Her pong comes straight back from her
   endpoint in 2.9 milliseconds, and the answer is the one shown above. At
   09:00:06 grange-viz reads `/v1/tailnet`, and Alice's `ping` has `age_s`
   3.0. Ivan's device is listed online, but his laptop has just lost its
   network. Grange-viz pings him at 09:00:10.0. No pong comes, and at
   09:00:12.0 grange stops waiting and answers 200 with `ok` false. A second
   ping posted at 09:00:11, while that one was still waiting, is answered
   429.

7. **The daemon stops answering.** At 10:00:00 the daemon inside Don's
   sidecar hangs. The container is still up, so the local API still works.
   Grange-viz's read at 10:00:01 is the first call the daemon does not
   answer: grange waits the 2 seconds a read is allowed and answers at
   10:00:03. From then on a request within 2 seconds of a try is answered
   at once, and the first one after that makes grange try again. At
   10:00:15 `/v1/tailnet` still answers 200: `reachable` is false, `state`
   is `no-socket`, and `unreachable_for_s` is 14.0, counted from the call
   made at 10:00:01. `state_age_s` is 12.0, because grange learned that the
   daemon was not answering at 10:00:03. The
   devices are those of the last read that worked, at 09:59:59, so
   `status_age_s` is 16.0. A ping is answered 502. `/v1/mesh` keeps
   answering, and shows the damage: incoming gossip requests begin to fail
   the identity check, which needs the daemon, so `rejected.identity`
   climbs.

8. **What gossip carries about one lead agent.** Grange-viz asks Don's grange
   for `/v1/mesh/gossip?lead_agent=alice-web` and gets the answer shown above:
   her lead agent's key entry and its statement whole, with its two agents,
   beside the list of eleven granges and the digest of the lead agents. It asks
   for `lead_agent=bob-docs`, whose last statement has expired: 200, the same
   list and digest, his key entry, and `"lead_agent_statements": []`. It asks
   for `lead_agent=carol-api`, for which Don's grange remembers no key entry:
   200 again, with both lists empty. A request with no `lead_agent`, or with
   `lead_agent=Not%20An%20Id`, is answered 400.

9. **The image goes stale.** Don moves the tag. Within about 30 seconds
   every grange built from the older commit answers 503 on all four routes,
   exactly as on `/health`, and grange-viz shows that the image is out of
   date and nothing else. After `make update` the routes answer again. The
   grange is a new process, so its counts and ledgers start from zero.

10. **The control server stops.** Headscale goes down at 11:00:00. Don's
    sidecar is still running, and its daemon still answers. Grange-viz reads
    `/v1/tailnet` at 11:00:10: `online` is false, so `state` is `no-control`,
    and `state_age_s` counts from the read that first showed it. `reachable` is
    true, `backend` is still `Running`, `health` is still empty, and `tagged`
    is still true. Every device keeps the `online` it last had, because nothing
    is telling the sidecar otherwise. Headscale comes back at 11:05:00, and by
    11:05:10 `online` is true and `state` is `ok` again.

### 5.6 Key entry to grange, local API

`PUT /v1/key`

The body is one key entry (4.4), a lead agent's or a read-only agent's (R4.24),
for the group the call is signed for. A group's super user puts every entry to
one grange, their own, and gossip takes each to every grange of the group. The
call is signed with that super user's key, and with no other (R5.47), and the
route answers 503 while the image is stale (R5.16).

- **R5.29** What is taken. Grange takes the entry only when all of these hold,
  and checks them in this order. The body is at most 8 KiB, or it is refused
  with 413. It is a well-formed entry (R4.11), or 400. Its
  group is the group the call is signed for, or 403 (R5.47). It is verified
  (R4.12), or 403. Its serial is not lower than that of the entry this
  grange remembers for the same lead agent (R4.14), or 409, and higher when
  that entry is a removal (R4.23), or 409. It is for a lead
  agent this grange remembers an entry for, or there is room for one more
  under the cap of R5.17, or 409, which is counted as R5.17 says. Which lead agent the entry is for does not
  matter. A read-only agent's entry is taken by the same checks, held against
  what this grange remembers for that read-only agent and under the cap for
  read-only agents (R4.24). A removal (R4.23) is not put here: it is refused with 400, and the
  words name `DELETE /v1/key` (R5.43). A refusal says which of these failed, in words and as a code (R5.42),
  and changes nothing.
- **R5.30** Taking it. Grange answers 204 and remembers the entry (R4.14). If
  its serial is higher than that of the entry remembered, or none was
  remembered, the statement held under the older key is dropped and the entry
  is pushed at once to all neighbours (R6.23). The same entry put again changes
  nothing here and is pushed again all the same, which is how the super user
  tries once more when a push may have been lost. A grange remembers one entry
  for a lead agent, and a newer one replaces it. A key is taken away by a
  removal, which has a route of its own (R5.43).
- **R5.31** Not kept, and brought back. Entries are held in memory, like
  everything else a grange knows (R6.17). After a restart a grange remembers
  none. It asks for none by name: the digest in its first repair lists no lead
  agent, so the answer brings every entry and every statement the other grange
  has (R5.40), as a rule within a second of its first exchange. If no grange of
  the group remembers an entry, because every one of them has restarted since,
  the super user puts it again, to any grange.
- **R5.33** Where an entry shows. `/v1/agents` gives each lead agent on the
  board its `key`, the key entry its statement was checked against (R5.9). A
  lead agent with a key entry and no statement is not on the board. `/v1/mesh`
  lists every lead agent this grange remembers an entry for, with the entry's
  serial and the hash of its key, which is `null` when the entry is a removal
  (R5.20), and `/v1/mesh/gossip` gives one entry whole (R5.36), a removal
  included. A read-only agent's entry shows in `/v1/mesh`, under
  `read_only_agents`, and whole in `/v1/mesh/gossip`; it is never on a board.
- **R5.43** Removing a key (Don, 2026-12-26).

  `DELETE /v1/key`

  The body is one removal (R4.23), of a lead agent's key or a read-only agent's
  (R4.24), for the group the call is signed for. The call is signed with that
  group's super user's key (R5.47), and the route answers 503 while the image
  is stale (R5.16). Grange takes the removal
  only when all of these hold, and checks them in this order. The body is at
  most 8 KiB, or it is refused with 413. It is a well-formed
  entry (R4.11) whose `public_key` is `null`, or 400: an entry with a key is
  put with `PUT /v1/key`. Its group is the group the call is signed for, or 403
  (R5.47). It is verified (R4.12), or 403. Its serial is higher
  than that of the entry this grange remembers for the lead agent, or it is the
  removal this grange already remembers, or 409 with the serial remembered. It
  is for a lead agent this grange remembers an entry for, or there is room for
  one more under the cap of R5.17, or 409, which is counted as R5.17 says.
  Grange then answers 204. A removal
  with a higher serial, or the first thing remembered for its lead agent,
  takes the place of the entry: the statement held of that lead agent is
  dropped, the cursor moves when there was one, and the removal is pushed at
  once to all neighbours (R6.23). The removal already remembered changes
  nothing and is pushed again all the same, as R5.30 says of an entry. A
  grange that remembers nothing for the lead agent takes the removal too: it
  cannot know that no other grange has the entry, and remembering the removal
  is what keeps the entry out when it comes. A refusal says which check
  failed, in words and as a code (R5.42), and changes nothing. Nothing that a
  program on the machine can send takes a key away but what the group's super
  user signed, and forgetting an entry on one grange would last only until
  the next grange handed it back (R5.40). The removal is not kept across a
  restart, and is brought back as an entry is (R5.31, R9.17).

Example. Don is the super user of `default`, and every teammate's `.env` has
his public key for it. He holds the entries and puts them all to his own
grange, each in a call signed with his key (R5.47).

1. Don puts the entry for `alice-web`, which he signed for `default` with
   serial 1, to his own grange. It answers 204 and pushes the entry, and within
   the 5 seconds of R6.14 every grange remembers it. No board changes yet,
   because the lead agent has put no statement. `/v1/mesh` on each grange lists
   `alice-web` with `key_serial` 1.
2. Carol's laptop is closed. When she opens it, her grange's first repair
   brings it every entry it lacks, this one included (R5.40).
3. Don has put an entry for Bob's lead agent `bob-docs` as well, with serial
   1, and every grange remembers it. Bob signs an entry for `bob-docs` himself,
   with a key of his own and serial 2, and puts it to his own grange in a call
   signed with his lead agent's key. 403, `key_kind_not_allowed`: the super
   user's key alone puts an entry (R5.47). Had the call been let through, the
   entry would have been refused with 403 all the same, since Don's key did
   not sign it. What every grange remembers for `bob-docs` is still Don's
   entry, serial 1. Before Don had put that entry, Bob's call would have been
   answered 401, `no_key_entry`, since a grange could not have checked it.
4. A device with the grange tag sends Don's grange a message with Bob's entry,
   serial 2, in `key_entries`. Its serial is higher than the one remembered,
   so its signature is checked: the message is refused with 403 and nothing in
   it is merged, `rejected.key` on Don's grange goes up by one, and nothing
   changes. With serial 1 it would have been passed over as no newer, and not
   counted (R5.41).
5. Alice's lead agent has put a statement since step 1, and every grange holds
   it. Alice runs `make update`. Her grange starts with nothing remembered. It
   sends its first repair request to Bob's grange, and the digest in it lists
   no lead agent, so Bob's answer carries every entry and every statement he
   has. Her board is whole again within a second of her grange serving.
6. `alice-web` gets a new key. Don signs it with serial 2 and puts the entry to
   his own grange: 204, and within the 5 seconds every grange has taken it and
   dropped the statement the first key signed. He puts the first entry, serial
   1, again: 409, and nothing changes.
7. A device with the grange tag sends Don's grange the first entry, serial 1,
   in a message. It is passed over: it is older, and that is all (R5.41).
8. Erin's grange started a moment ago and has not yet repaired, so it remembers
   nothing for `alice-web`. The same message sent to it is taken, and with it a
   statement that the first key signed, if the device has one that has not
   expired. Erin's board shows that statement until her grange's first repair
   brings entry 2, which drops it (R9.17).
9. Alice's lead agent has put a statement signed with key 2, and every grange
   holds it. Her machine is lost. Don signs a removal for `alice-web` with
   serial 3 and sends it to his own grange with `DELETE /v1/key` (R5.43): 204,
   and within the 5 seconds every grange remembers the removal and has dropped
   the statement. `/v1/mesh` on each lists `alice-web` with `key_serial` 3 and
   a `public_key_hash` of `null`. A statement signed with key 2 is put to
   Bob's grange, in a call signed with that key: 401, `key_removed`, before
   the statement is looked at (R5.46). Don puts entry 2 to his own grange
   again: 409, `key_serial_lower`. Sent in a gossip message, the statement and
   the entry are both passed over.
10. Alice has a new machine. Don signs a new key for `alice-web` with serial 4
    and puts the entry to his own grange: 204, and within the 5 seconds every
    grange has taken it in the removal's place. Her lead agent's first
    statement under it, with key serial 4, is on every board within 5 seconds
    of being put (R4.23).

### 5.7 A signed call, local API

Every call to the local API carries a signature, whatever it asks and wherever
it comes from (R3.13). The caller says in six headers which key signed the call
and when, and the signature covers those and the call itself. Alice's frolic, a
read-only agent, asks her grange for the board:

```
GET /v1/agents?after=9124&wait=30 HTTP/1.1
Host: 127.0.0.1:7788
Grange-Group: default
Grange-Signer-Kind: read_only_agent
Grange-Signer-Id: alice-frolic
Grange-Key-Serial: 1
Grange-Signed-At: 1798362000000
Grange-Signature: …
```

| header | meaning |
|---|---|
| `Grange-Group` | the group the call is signed for, and the one it is answered for (R5.47) |
| `Grange-Signer-Kind` | which kind of key signed: `lead_agent`, `read_only_agent`, or `superuser` |
| `Grange-Signer-Id` | the lead agent id or the read-only agent id the key is for. Left out when the kind is `superuser`, since a group has one |
| `Grange-Key-Serial` | the `key_serial` of the signer's key entry (R4.14). Left out when the kind is `superuser` |
| `Grange-Signed-At` | when the call was signed, by the caller's clock: milliseconds since the start of 1970, UTC, as `expires_at` is written (R4.20) |
| `Grange-Signature` | the ML-DSA-44 signature over the signed text (R5.45): 2420 bytes in base64, 3228 characters |

With their line ends the six headers of this call are 3395 bytes, of which the
signature's is 3248.

- **R5.44** The headers. A call has each of the six headers once, or, for a
  super user's key, each of the four that such a call has. `Grange-Group`
  follows the rule for a group's name (R5.39). `Grange-Signer-Kind` is one of
  the three words, in lowercase. `Grange-Signer-Id` follows the rule for a lead
  agent id (section 7), and `Grange-Key-Serial` is an integer from 1 to
  9007199254740991 in decimal digits, with no sign and no leading zero (R4.11);
  both are there for a lead agent's key and for a read-only agent's, and
  neither for a super user's. `Grange-Signed-At` is such an integer as well.
  `Grange-Signature` is the 3228 characters of base64 that 2420 bytes make, in
  the spelling of R4.11. The names of the headers are read without regard to
  case, as HTTP has it, and the values exactly. A call is not refused for any
  other header it has. The key serial is in a call for the reason it is in a
  statement (R4.17): so that a grange can tell a call it cannot check, because
  it remembers another entry or none, from one whose signature fails. The key
  and the signature are of the one kind used everywhere here (R9.18), so a lead
  agent signs its calls with the key it signs its statements with.
- **R5.45** The signed text. The signature is over lines of UTF-8, each ended
  by a line feed: `agent-grange call v1`; the group; the kind of key; for a
  lead agent's key or a read-only agent's, the id and then the key serial, and
  for a super user's neither line; the time of signing; the method, in
  capitals; the request target, which is the path and the query exactly as the
  request line has them, byte for byte, with nothing decoded and no slash taken
  away; and the SHA-256 of the body, in 64 hexadecimal digits
  in lowercase, which for a call with no body is the SHA-256 of nothing. Grange
  builds this text from the headers and from the request as it arrived, and the
  caller builds it from what it is about to send. Each line is there so that a
  signature made for one call serves no other: not for another group, under
  another key, at another time, with another method, on another path or with
  other parameters, or with another body. The body is hashed so that the text
  stays short however long the body is. The signature is ML-DSA-44 over the
  text itself, with an empty context string, as R4.10 has it. The first line is
  the call's own, so the signature of a call is the signature of no statement
  and of no key entry, and the other way round. For the call above the text is
  173 bytes:

  ```
  agent-grange call v1
  default
  read_only_agent
  alice-frolic
  1
  1798362000000
  GET
  /v1/agents?after=9124&wait=30
  e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
  ```

  A super user's call that puts a key entry has seven lines: the first two,
  then `superuser`, the time, `PUT`, `/v1/key`, and the hash of the entry's
  bytes as they are sent.
- **R5.46** What is checked, and in what order. Before it looks at anything
  else a call says, beyond its size, grange checks the call's signature, as it
  checks a device's tag before anything a gossip message says (R5.13). Two
  answers come before the check and say nothing a call could change: the 503 of
  a stale image (R5.16), and the 413 for a body whose declared length is over 1
  MiB, the most any route takes. A body within that is read, since the
  signature covers it, and thrown away on a refusal; a route that takes less
  (R5.29, R5.43) holds a body to its own limit once the signature has checked.
  Then come these, in this order, each refused with 401 and a code (R5.42):
  1. The headers are there and well formed (R5.44).
  2. This grange carries the group, with a super user key for it.
  3. For a lead agent's key or a read-only agent's: this grange remembers, in
     that group and for that kind, an entry for the id; the entry is not a
     removal (R4.23); and its serial is the call's. The refusal gives the
     serial remembered when there is one, so that the caller knows whether its
     entry has yet to reach this grange or it has to sign under a newer key.
  4. The signature checks, over the text of R5.45, against that entry's key, or
     against the group's super user key when the kind is `superuser`.
  5. The time of signing is within 60 seconds of this grange's clock, behind it
     or ahead of it. The refusal gives both times.

  A 401 has the header `WWW-Authenticate: Grange-Signature`, as HTTP asks of
  one. Only then does grange look at the path and the method, and answer 404 or
  405 as before; then at what the signer's key may do (R5.47); and then at what
  the route itself asks (R5.1, R5.29, R5.43, and section 5.5). So a caller with
  no key that this grange can check is answered 401 whatever it sends, and
  learns nothing of what the port has (R9.24). The time is checked after the
  signature, so that only a caller with a key is told this grange's clock. A
  refusal changes nothing, and is counted as `signature_refusals` in
  `/v1/mesh`. The 60 seconds are for clocks that differ and for a call on its
  way, and they bound how long a call that someone has seen can be sent again
  (R9.22); callers and granges are taken to keep their clocks within a few
  seconds of the true time (R4.21). A long poll is checked when it arrives and
  answered when it is due, up to 30 seconds later (R5.7). A signature is
  checked for every call, and nothing is remembered from one call to the next:
  no session, and no token, which a grange would have to make (R3.11). One
  check takes under a tenth of a millisecond.
- **R5.47** What a key may ask. A call is answered for the group it is signed
  for, and for no other; and what it may ask depends on the kind of key that
  signed it (Don, 2026-12-27, for a read-only agent's key: every read and the
  ping, and nothing that writes).

  | call | read-only agent's key | lead agent's key | super user's key |
  |---|---|---|---|
  | `GET /health`, `GET /version` | yes | yes | yes |
  | `GET /v1/agents` | yes | yes | yes |
  | `GET /v1/mesh`, `GET /v1/mesh/gossip`, `GET /v1/tailnet` | yes | yes | yes |
  | `POST /v1/tailnet/ping` | yes | yes | yes |
  | `PUT /v1/statement` | no | its own statement | any statement of the group |
  | `PUT /v1/key`, `DELETE /v1/key` | no | no | yes |

  A call that its key may not make is refused with 403, `key_kind_not_allowed`,
  and the refusal names the kinds that may. The signature of what is put is
  checked as before, and the call's does not stand in for it: a statement is
  taken when its lead agent signed it (R5.1), whoever signed the call, and an
  entry when the group's super user signed it (R5.29).
  - The group. `/v1/agents`, `/v1/mesh`, and `/v1/mesh/gossip` answer for the
    call's group (R5.5, R5.19). A statement, an entry, or a removal that names
    another group than the call's, and a `group=` that does, is refused with
    403, `not_the_signers_group`. A key is signed into one group by that
    group's super user (R4.18), so it reads and writes there and nowhere else,
    on a grange that carries several groups as on any other. `/health`,
    `/version`, `/v1/tailnet`, and the ping are about the grange and its
    sidecar and not about a group, and any key this grange can check may ask
    them.
  - A lead agent's own statement. A call signed with a lead agent's key puts a
    statement that names that lead agent, and another's is refused with 403,
    `not_the_signers_statement`. Nothing on a board would break if one lead
    agent carried another's statement, since the statement's own signature
    decides what it is; the rule is there so that a put can be laid at the door
    of the key that made it. The super user's key puts any statement of the
    group, since its holder could sign the lead agent a new key in any case
    (R9.17).
  - A ping under a read-only agent's key is allowed (Don, 2026-12-27). It makes
    the sidecar send one ping to a discovered grange address and changes
    nothing a grange holds (R5.27), and grange-viz, which sends it, is a
    read-only agent.
- **R5.48** The grange's own health check. Compose asks the grange's container
  for its health every few seconds (R8.1), with `GET /health` from inside that
  container, and nothing there holds a key a call could be signed with. The
  check connects encrypted, as every caller does, and holds the grange to the
  TLS key in the volume the two share inside the container, so it asks nobody
  (R5.50, R5.51). So a `GET /health` that arrives on
  the container's loopback address is answered without a signature. Nothing
  outside the pair of containers reaches that address: the published port leads
  to the container's other address (6.1 step 4), and there `/health` is a
  signed call like any other. This is the one call a grange answers unsigned.
  `/version`, and every other route, is refused unsigned on loopback as
  anywhere.
- **R5.49** The time for a request (Don, 2026-12-27, for the 60 seconds). A
  caller has 60 seconds, from when a grange takes its connection, to send a
  request whole: the request line, the headers, and the body. Since release
  1.5.0 the handshake that comes first is counted in them, and on a connection
  kept open (R5.53) each later request has 60 seconds of its own, from its
  first byte: the wait before it is not sending. A grange that
  has not read all of it by then hangs up with no answer, as it does on a
  caller that sends nothing for 40 seconds, which is the most one read waits.
  The two differ. The 40 seconds end a silence, and a caller that sent a byte
  now and then never fell silent, so up to release 1.3.0 it held its
  connection for as long as it liked (R9.24). The 60 seconds are for sending
  and for nothing else: once a request has been read they are over, so a long
  poll is held for as long as `wait` says (R5.7), and the answer is written
  however long after the connection was made. Being hung up on is no refusal:
  nothing is counted and nothing changes. The limit is the local API's. The
  gossip listener, which only a device with the grange tag reaches (R5.13),
  keeps the 40 seconds alone. Example: a caller sends its headers at once and
  then one byte of a 400-byte body every ten seconds, the first of them ten
  seconds after the headers. Each read ends well inside 40 seconds. At 60
  seconds the grange hangs up, having read five bytes of the body, and the put
  is not taken.

**Example.** Don is the super user of `default`. Alice runs frolic on her
laptop, where her grange `alice` runs, and later on a second laptop that has no
grange. Her grange also carries `staging` (4.6, step 11).

1. **A key for frolic.** Don runs `make new-key ID=alice-frolic READ_ONLY=1`
   (R8.16). The tool signs the entry of R4.24 with serial 1 and puts it to his
   grange, in a call signed with his super user key. Within the 5 seconds of
   R6.14 every grange of `default` remembers it. He gets the private key, its
   passphrase, and the entry file to Alice.
2. **A read.** At 09:00:00 UTC on 2026-12-27, which is 1798362000000, Alice's
   frolic sends the call at the head of this section to her grange. The grange
   carries `default`, remembers `alice-frolic` with serial 1 among its
   read-only agents, checks the signature over the 173 bytes of R5.45, and
   finds the time within 60 seconds of its own. A read-only agent's key may
   read, so the call is held as a long poll and answered with the board of
   `default` (R5.5).
3. **No signature.** A script on Alice's laptop asks for `/v1/agents` with
   `curl`, as it did up to release 1.2.0. 401, `call_not_signed`. It asks for
   `/v1/nothing`: 401 again, and not 404.
4. **A write.** Someone who has frolic's key signs a statement for
   `alice-frolic` with it and puts it, in a call signed with that key. 403,
   `key_kind_not_allowed`: a read-only agent's key puts nothing. They send the
   call again with `lead_agent` in `Grange-Signer-Kind`: 401, `no_key_entry`,
   since no lead agent of that name has an entry. Had there been one with that
   serial, its key would be another, and the answer 401, `signature_invalid`.
5. **Another group.** Frolic, whose key is signed into `default`, asks Alice's
   grange for `/v1/mesh?group=staging`: 403, `not_the_signers_group`. It sends
   `staging` in `Grange-Group` instead: 401, `no_key_entry`, since `staging`
   has no read-only agent of that name.
6. **From another machine.** Alice sets `GRANGE_PUBLISH_ADDRESS=0.0.0.0` in her
   `.env` and runs `make up` (R8.18). Frolic on her second laptop, with the
   same key, sends its calls to the first laptop's address and is answered as
   before: the grange does not ask where a call comes from. Another machine on
   that network, with no key, is answered 401 whatever it sends. It can still
   read each board as it passes on the network, which a signature does nothing
   about (R9.22).
7. **A clock that is wrong.** The second laptop's clock is five minutes slow.
   Its calls are refused with 401, `signed_too_long_ago`, and the refusal gives
   `signed_at` and `grange_clock`, 300,000 apart, so frolic can say by how much
   the clock is off.
8. **A grange that has just started.** Alice runs `make update`. For a moment
   her grange remembers no entry, and frolic's call is answered 401,
   `no_key_entry`. The grange's first repair brings every entry (R5.40), as a
   rule within a second, and frolic's next call is answered.
9. **A key taken away.** The second laptop is lost. Don runs `make remove-key
   ID=alice-frolic READ_ONLY=1`, and within the 5 seconds every grange
   remembers the removal, serial 2. A call signed with that key is answered
   401, `key_removed`, by every grange. Don makes Alice's frolic a new key,
   which the tool signs with serial 3.

### 5.8 The encrypted port, local API

Since release 1.5.0 every connection to a grange's port is encrypted, and the
caller holds the grange to a key it confirmed once (R3.15). The routes, the
bodies, and the signed headers of 5.1 to 5.7 are as they were. What changes is
the connection they travel on.

- **R5.50** The connection (Don, 2026-12-27). The port speaks TLS 1.3 and no
  older version. Its key exchange is X25519MLKEM768, which joins the classical
  X25519 with ML-KEM-768 (FIPS 203), so the secrets of a connection hold for as
  long as either does. It offers no other: a caller that cannot make that
  exchange is refused in the handshake, and nothing falls back to a classical
  one. The grange's certificate carries its TLS key, ML-DSA-44 (R5.51), and
  the grange signs each handshake with that key and no other, so the port is
  post-quantum both in its encryption and in the grange's proof of its key
  (R9.18). The same holds on the container's loopback, where the health check
  asks (R5.48). A connection that does not begin with a TLS handshake is
  closed with no answer (Don, 2026-12-27): nothing is ever answered in plain
  text.
- **R5.51** The TLS key (Don, 2026-12-27). A grange makes its TLS key, an
  ML-DSA-44 key pair, at its first start (6.1 step 4), with the OpenSSL of its
  image (R8.2), and keeps the private key in a volume of its own,
  `grange-tls`, readable by the grange's user alone (R8.1). It is the one thing
  a grange keeps from one start to the next, and the one thing it writes
  (R8.12): a restart, `make update`, and a new image keep it. A grange whose
  volume is gone makes a new key at its next start. `make new-tls-key` makes a
  new one on purpose, as when a key may have been taken: it puts a new key in
  the volume and starts the grange again. It works whether the grange is
  running or not, since a grange whose key others can read, is of another
  kind, or has lost its public half refuses to start and says to run it. Either way every caller that
  confirmed the old key refuses the grange until a person confirms the new one
  (R5.52). The certificate is made again at every start from the key kept:
  signed with that key, naming the grange id, and good for a year. Its dates
  and its name matter to no caller, since a caller holds a grange to its key
  alone. The key's hash is `sha256:` and the SHA-256 of the key's 1312 bytes in
  64 hexadecimal digits, as `group_superuser_public_key_hash` is written
  (R5.34), 71 characters in all. The grange logs it in the line that says it
  is serving, `make up` and `make info` print it, and `/v1/mesh` gives it as
  `tls_public_key_hash` (R5.20). It is no secret. What matters is that a caller
  gets it from the grange's user by a way that nobody in the network's path can
  change: in person, by voice, or in a message the two already trust.
- **R5.52** Confirming a grange's key (Don, 2026-12-27). Every program that
  calls a grange holds each address it calls to one TLS key, as `ssh` holds a
  host to its key: farm, frolic, grange-viz, and the tools of R8.16, R8.17, and
  R8.19, on the grange's own machine as on another. An address is the host and
  the port as the program was given them. When the handshake is done, and
  before it sends anything on the connection, the program works out the hash of
  the key in the grange's certificate, as R5.51 writes it.
  - With no key confirmed for the address, it shows a person the hash and asks
    them to compare it with the one the grange's user sent. It closes the
    connection first, since a person may take longer than the 40 seconds a
    grange waits for a call (R5.53). Confirmed, it keeps the hash for that
    address, connects again, holds that connection to the key confirmed, and
    sends its call, signed after the person has answered (R5.46). Not confirmed, it sends
    nothing.
  - With that key confirmed, it sends its call and asks nobody.
  - With another key confirmed, it closes the connection, sends nothing, and
    says so with both hashes. Either the grange has a new key or something else
    answers at that address, and the program cannot tell which. A person who
    learns from the grange's user that the key is new removes the old one, and
    the next connection asks as the first did. No program takes a changed key
    in silence.

  A program that runs with no person there, as a lead agent does (R9.21),
  confirms no key itself. It holds the grange to a key a person confirmed
  beforehand, or to one it was given in its settings, and with neither it stops
  at its first connection and says the hash it was shown and how to confirm
  it. A program checks the key and nothing else of the certificate: not its
  dates, not its name, not what signed it. How a program asks, and where it
  keeps what was confirmed, is its own. The three tools of this repo keep
  theirs in one file (R8.20).

  No program falls back to plain HTTP (Don, 2026-12-27). One that cannot make
  the encrypted connection says so and sends nothing, and one given an
  `http://` address refuses it and says to give `https://`.
- **R5.53** A connection kept open (Don, 2026-12-27). A connection serves one
  call after another, as HTTP/1.1 keeps one open, so that a program that calls
  often, as grange-viz does every second or two, makes the handshake once and
  not at every call. Each call on it is signed and checked on its own (R5.46):
  the connection proves the grange to the caller, and only a call's signature
  proves the caller to the grange. Once a call whose signature checked has been
  taken on a connection, the connection may wait up to 300 seconds for the
  next (Don, 2026-12-27), and the grange closes it after that. Until then a
  connection that sends nothing is closed after 40 seconds, so that a caller
  with no key, which can finish a handshake, cannot hold a connection longer
  than it could before. The handshake, and each call once begun, are held to
  the times of R5.49. A long poll (R5.5) is a call for as long as it is held.

**Example.** Alice's grange `alice` runs on her laptop, with
`GRANGE_PUBLISH_ADDRESS=0.0.0.0` (R8.18, release 1.4.0) and the port at its
default, 7788.
Alice runs frolic and farm there. Don runs grange-viz on his own laptop.

1. **The first start.** Alice runs `make update`, which brings release 1.5.0.
   Her grange finds no key in `grange-tls`, makes one, and logs that it is
   serving with TLS key `sha256:5be1…`, 71 characters in full; `make up`
   prints the same line. She sends the hash to Don in a message the two
   already trust.
2. **Alice's frolic.** At its first connection to `127.0.0.1:7788` it shows her
   the hash. She compares it with the line `make up` printed, and confirms it.
   From then on frolic connects and asks nothing, and its long polls of
   `/v1/agents` follow one another on one connection.
3. **Alice's farm.** Farm is a lead agent and runs with nobody there. At its
   first connection it stops and says the hash it was shown, and Alice confirms
   the key in the way farm tells her. Farm then puts its statements as before.
4. **Don's grange-viz.** Don adds `192.168.1.20:7788`. At the first connection
   grange-viz shows him the hash. He compares it with Alice's message and
   confirms it. Its calls follow on that connection, one every second or two,
   each signed with its read-only agent's key (R5.44), and the handshake is not
   made again until the connection has gone 300 seconds with no call.
5. **A classical program.** A program built on OpenSSL 3.0, which has no
   ML-KEM, is refused in the handshake and sends nothing (R5.50).
6. **A program of release 1.4.0.** Bob has not updated frolic. It sends its
   call in plain HTTP, and the grange closes the connection without answering,
   so all Bob's frolic can say is that the connection closed (R5.50).
7. **Something else at the address.** Alice's laptop is away, and a device on
   her network answers at `192.168.1.20:7788` with a key of its own. Don's
   grange-viz refuses it with both hashes before it sends anything, so the
   device sees no call.
8. **A lost volume.** Alice resets Docker Desktop and runs `make up`. Her
   grange makes a new key and logs its hash. Her frolic and farm, and Don's
   grange-viz, each refuse the grange with both hashes. She sends Don the new
   hash, and each of them removes the old key and confirms the new one at the
   next connection.

## 6. Behaviour

### 6.1 Startup

1. Freshness check against the kill-switch tag, exactly as built. A stale or
   unverifiable image refuses to start.
2. Read configuration (section 7). A missing or invalid `GRANGE_ID` refuses to
   start, and so does a `GRANGE_GROUPS` that is not what R5.39 asks. Compose
   also runs this check on its own, before the sidecar starts (R8.1).
3. Wait for the sidecar to report a tailnet IPv4 address, up to 60 seconds,
   then refuse to start. Plain mode skips this step (R6.9).
4. Load the TLS key from its volume, or make one there when there is none, and
   make the certificate (R5.51). Bind the local API, encrypted (R5.50), to
   loopback and the container's bridge address. Bind the
   gossip listener to the tailnet address. Never bind either to all interfaces.
   The published port leads to the bridge address, whatever address of the
   machine it is published on (R8.18). Loopback is reached from inside the
   pair of containers alone, and is where the health check asks (R5.48).
5. Run discovery once, then, for each group this grange carries, repair
   exchanges with up to `FANOUT` peers in parallel, bounded to 5 seconds in
   total. Peers that do not answer are simply not live yet. There is no
   separate first push: the list each of these repairs sends has this grange's
   first entry in it (R5.10), and forward-once spreads it (R6.12).
6. Serve. The picture fills in over the next repair ticks.
- **R6.1** Steps 3 to 6 complete within 10 seconds of the sidecar being ready
  under normal conditions. The compose healthcheck's start period covers the
  60-second tailnet wait plus this (R8.1).

### 6.2 Heartbeat and liveness of this grange

- **R6.2** Grange increases its own `counter` every `HEARTBEAT_SECONDS`
  (default 10) whatever its lead agents do. The heartbeat travels only in the
  lists of granges that repair exchanges carry. It is never pushed and never
  forwarded.
- **R6.22** Resume. The ticker records the monotonic time of each run. When a
  run finds a gap longer than 5 seconds, the process was paused or the machine
  slept: grange increases its `counter` and runs one repair exchange at once in
  each group it carries, instead of waiting for the next tick. The list that
  repair sends has its own entry with the new counter, which readmits it at the
  peer (R6.6) and spreads by forward-once (R6.12). Without this, a grange that
  resumes while peers still remember its version, which they do until
  `FORGET_SECONDS` after expiring it (R6.6), would wait for the next heartbeat
  and the next repair tick to be readmitted. Once they have forgotten it, the
  next repair readmits it whatever its counter. Statements do not wait on any
  of this: each expires by the wall clock (R4.20), so those that expired while
  the process was paused are dropped as soon as it runs again.

### 6.3 Liveness of peers

- **R6.4** A grange whose seen age, the time since a newer entry for it was
  last taken (R4.5), exceeds `EXPIRE_SECONDS` (default 60) is removed from the
  group's list of granges. No board changes for that: a board lists lead
  agents, and a statement stands until it expires (R4.20), whichever granges
  are up.
- **R6.5** An entry that says `leaving` and is taken under R4.5 removes the
  grange immediately. One that R4.5 ignores, such as one from an older
  incarnation, removes nothing.
- **R6.6** Flapping guard: the `(incarnation, counter)` of a removed grange is
  remembered for `FORGET_SECONDS` (default 600). An entry for that grange is
  taken again only if its `(incarnation, counter)` is greater than the
  remembered one, so a lagging neighbour cannot resurrect it. A grange that
  returns after expiry is readmitted by whichever peer first receives a copy of
  its entry with a later counter, not only by direct contact. A grange
  remembers at most 1000 removed granges in a group, as many as its list holds
  (R5.17). One that was in its list is always remembered when it expires or
  leaves, in place of the one remembered longest when there are 1000. A
  `leaving` entry for an id that was never in its list is remembered and pushed
  on (R6.12) only while there is room; beyond that it is passed over and
  counted in `/health` with the ids ignored beyond the caps. Without that
  limit a device with the tag could fill every grange's memory with ids it
  made up.
- **R6.7** A peer that restarts arrives with a greater incarnation and replaces
  its old entry under R4.5 without waiting for expiry.

### 6.4 Peer discovery and topology

- **R6.8** Discovered set: grange reads the sidecar's peer list through the
  local API and keeps every device carrying `TS_TAG` (default `tag:grange`)
  with a tailnet IPv4 address, together with the daemon's online hint. The list
  is refreshed every `DISCOVERY_SECONDS` (default 30). New teammates appear
  with no configuration change anywhere.
- **R6.9** Plain mode, for testing only. When `GRANGE_PEERS` is set (a list
  of `host:port` for the other granges, never including this one), no tailnet
  is involved. The list replaces tag discovery entirely and every listed
  address counts as online. Startup does not wait for a sidecar (step 3). The
  gossip listener binds to the container's bridge address and answers only
  sources on that network, in place of R5.12. The identity check of R5.13 is
  not run. This grange's own address is its container hostname with the
  gossip port, which must equal what the other granges list. An incoming
  request is matched to the listed peer whose host resolves to its source
  address (R6.19). A mesh that carries real status never runs in plain mode.
- **R6.10** Live set and neighbours. A live set is built for each group a
  grange carries, from the discovered addresses, which are the same for all of
  them. An address is live in a group when either (a) it is bound (R6.19) to an
  id whose entry in that group is unexpired, or (b) no unexpired entry is held
  for it there and the daemon's online hint says it is online. Case (b) applies
  to every address at all times, not only before the first entry is held, so
  two halves of a mesh that expired each other still find each other, and a
  discovered address is tried for each group until it says which groups it
  carries. An address known not to carry a group is outside that group's live
  set whatever its hint, and the probe does not try it for that group (R5.39).
  An address marked failed for the group under R6.20 is outside its live set in
  either case. Until discovery has answered, the live set is empty. Probe:
  every `DISCOVERY_SECONDS`, and on every repair tick while the live set is
  empty, grange makes one repair attempt, in each group, to a random discovered
  address outside that group's live set, whatever its hint and failed mark say.
  Neighbours are drawn from the live set: the successor of this grange's own
  address in sorted order, which keeps the ring connected, plus the `FANOUT -
  1` (default 4) other live addresses with the lowest `hashlib.sha256` digest
  of this grange's id joined to the address, so the choice is stable, differs
  per grange, and one peer joining or leaving changes at most one neighbour.
  Sorted order means comparing addresses as `host:port` strings, byte by byte;
  every grange uses this same order, which is what makes the successor edges
  form one ring. Python's built-in `hash()` is salted per process and must not
  be used. Neighbours are recomputed only when the live set changes. The repair
  peer is drawn uniformly from the whole live set, neighbours included.
  Heartbeats and refreshed statements travel by repair alone (R6.13), so
  repairs must be able to reach every live grange. Under the first rule, which
  kept repairs away from neighbours, a group with exactly `FANOUT` + 2 granges
  live could fall into two sides that never exchanged a heartbeat, with every
  grange up and reachable: each grange then has one live address that is not a
  neighbour, every repair goes to it, and those pairs need not join up. With
  seven granges that happened in 3,028 of 20,000 random arrangements of ids
  and addresses; each side expired the other after `EXPIRE_SECONDS` and
  nothing healed it (decision 83).
- **R6.19** Address and id. An address is bound to a grange id by
  `sending_grange` in the most recent successful exchange with it, about any
  group, in either direction: a request this grange sent there, or an accepted
  request whose source is that address. A binding that changes is logged once.
  In tag mode the sidecar hostname `grange-<id>` is a hint only; a disagreement
  is logged once. Topology (sorting, successor) uses addresses; lists of
  granges use ids.
- **R6.20** Timeouts and failed addresses. Connecting to a peer times out after
  `CONNECT_TIMEOUT_SECONDS` (default 1) and a whole exchange after
  `EXCHANGE_TIMEOUT_SECONDS` (default 3). Exchanges run on a worker pool of `2
  x FANOUT`. A gossip request, push or repair, that does not get a 2xx answer
  has failed, whether it timed out, was refused, or was answered with an error
  such as 403, 409, 413, or 503. A failed request marks the address failed; the
  mark clears on a later successful request to it, on an accepted request from
  it, or when the next discovery refresh reports it online. A failed address is
  outside the live set (R6.10), so closed laptops do not fill the pool or
  become neighbours. A mark is for the group the request was about. An address
  that answers 409 because it does not carry the group is not marked failed,
  since no refresh should bring it back: it is known not to carry the group,
  for as long as R5.39 says, and it stays live in the groups the two share.

**Examples.** A team of twelve, each with one grange. Tailnet addresses are
`100.64.0.1` to `100.64.0.12`; Don is `100.64.0.5` and Alice `100.64.0.6`.
Defaults apply: `FANOUT` 5, discovery every 30 seconds, repair every 3
seconds, expiry at 60 seconds.

1. **A new teammate joins.** Carol clones the repo, fills in `GRANGE_ID`, the
   pre-auth key, and the headscale address, and runs `make up`. Her sidecar
   registers with headscale under `tag:grange` as `grange-carol` and gets
   `100.64.0.13`. Within 30 seconds every other grange's discovery refresh
   lists a new tagged device, online. Nobody edits anything. Her address has no
   entry yet, so the online hint alone makes it live everywhere (case b). Her
   own grange discovers the twelve at startup, repairs with five of them in
   parallel, and has the full board within a few seconds. Neighbours recompute:
   Carol becomes the successor of `100.64.0.12`, and on any grange whose
   ranking puts her in its top four she displaces exactly one existing
   neighbour; the rest keep theirs. The team is now thirteen.

2. **Binding an address to a name.** Don's grange first talks to `100.64.0.13`
   in a repair; the answer says `sending_grange: carol`, so that address is
   Carol for topology and `carol` is the id of her entry. The latest successful
   exchange with an address always decides, in either direction. The sidecar
   hostname `grange-carol` agrees. If Bob had set `GRANGE_ID=bob` but renamed
   his sidecar `grange-robert`, grange would log the disagreement once and go
   by `bob`, which is what his messages say.

3. **How Don's neighbours are chosen.** Sorted by address, Don's successor is
   Alice at `100.64.0.6`; she is always a neighbour while she is live, and
   every grange's successor edge together makes one ring through the whole
   live set, so nobody is unreachable. For the other four, Don's grange
   computes the SHA-256 of `djp3` joined to each other live address and takes
   the four smallest. Alice ranks the same addresses with `alice` in front,
   so her four are different, and the mesh does not collapse onto the same
   few machines. The choice is stable: tomorrow, with the same twelve peers
   live, Don has the same five. If Frank's laptop leaves the live set and he
   was one of Don's four, the fifth-ranked address moves up and the other
   three stay; if he was Don's successor, the next address in order takes
   over.

4. **Who gets the repairs.** Every 3 seconds Don's grange picks one peer at
   random from the twelve live ones, his five neighbours among them. Pushes
   carry changes to the neighbours; repairs are how heartbeats, refreshed
   statements, and anything a push missed reach everyone, a neighbour as much
   as anyone else.

5. **A laptop closes.** At 17:30 Frank shuts his lid. Don's next push to him
   waits one second for a connection, gives up, and marks the address failed;
   it drops out of Don's live set, his neighbours recompute without it, and
   repairs stop choosing it. Headscale still reports Frank online for a few
   minutes, so at Don's next discovery refresh the mark clears, Frank re-enters
   the live set, the next attempt fails again, and he is marked again: at most
   one wasted second per 30 seconds. After 60 seconds without a heartbeat
   Frank's entry expires and the granges drop him from their lists. His lead
   agent's agents leave the boards when its statement expires (R4.20). Once
   headscale notices his sidecar is gone, the hint turns offline and his
   address leaves the live set until he returns. The probe still tries one
   outside address every 30 seconds, so a hint that is simply wrong cannot hide
   a reachable peer for good.

6. **The team splits in two.** Frank's laptop is still closed, so twelve
   granges are running. A relay outage leaves the six in the office able to
   reach each other but not the six at home, and the reverse, while both halves
   can still reach headscale. After 60 seconds each half has expired the other;
   every list shows six granges, and each half's boards keep the other half's
   lead agents until their statements expire. The hints still say the far half
   is online, so far addresses stay in each live set, fail, get marked, and
   re-enter at each refresh. When the path heals, the next attempt to a far
   address simply works: one repair's answer lists all six missing granges and
   brings the statements that side lacks, and forward-once pushes carry them
   around the half within a second or two. Both halves have the full picture
   within 30 plus 15 seconds at worst. If one half had also lost headscale, so
   its hints went stale and offline, the probe to a random outside address
   would find the far half instead.

7. **Cut off, then back.** Don's grange keeps running but his network drops for
   ten minutes. Every attempt fails and marks its address, and after 60 seconds
   everyone in his list expires. Each discovery refresh clears the marks on
   addresses still hinted online, so there is usually something left in the
   live set to try; if the live set does empty, the probe takes over and tries
   a random discovered address on every repair tick. Either way one attempt
   goes out every 3 seconds. The first one to reach a running peer after the
   network returns succeeds, the answer lists the eleven others still running
   and brings the statements he lacks, and his list and his board refill within
   a few seconds. The lid-closed case is different and is step 8 of the example
   in 4.3: nothing runs while the machine sleeps, so on wake the addresses are
   unmarked and still hinted online, and the first repair brings the list and
   the board up to date at once.

8. **A device that is not a grange.** A teammate's second laptop is joined to
   the same headscale without `tag:grange`. No grange ever discovers it: it
   is not in the tagged peer list. If something on it tried to connect to a
   gossip port anyway, the headscale ACL would refuse the connection, and if
   the ACL were misconfigured, the identity check (R5.13) would reject the
   exchange because the device carries no grange tag.

9. **Local testing without a tailnet.** In the plain-network harness there is
   no sidecar and no hint. `GRANGE_PEERS` lists the other containers'
   `host:port`, and every listed address counts as online. The same rules then
   apply: a killed container's address fails and is marked, re-enters at the
   next refresh, fails again, and its entry expires after 60 seconds.

### 6.5 Propagation

- **R6.11** When a grange sets `leaving` (R6.16) or corrects its incarnation
  (R4.8), it pushes its own entry to all neighbours, in every group it carries,
  within one second, driven by the event, not by a scheduler tick.
- **R6.12** On taking an entry in `granges` that makes a grange known, brings a
  later incarnation, brings back one that was removed (R6.6), or says it is
  leaving, from any source, grange pushes it once to all neighbours except the
  one it came from, again event-driven. An entry it takes for a later counter
  alone is a heartbeat, and is not pushed on.
- **R6.23** On taking a key entry with a higher serial than the one remembered,
  or the first for a lead agent or a read-only agent (R4.14, R4.24), or a
  statement that is a change
  (R5.3), whether it was put to this grange or came by gossip, grange pushes it
  once to all neighbours except the one it came from, again event-driven and
  within one second. A refresh is not pushed: it spreads by repair (R5.40). A
  key entry that is put again is pushed again (R5.30). So a key entry, and a
  change in a lead agent's agents, cross the mesh in the hops of R6.14, and a
  refresh within a few repair ticks.
- **R6.13** Every `REPAIR_SECONDS` (default 3), for each group it carries,
  grange runs one repair exchange with one random live peer of that group
  (R5.10). This is how heartbeats and refreshed statements spread.
- **R6.14** Target: a change in a lead agent's agents is on every board of its
  group within 5 seconds at 100 granges. With a successor plus four
  pseudo-random neighbours and forward-once, a change crosses the mesh in about
  three to four hops; the repair exchange covers anything missed within a few
  ticks. The simulation in R10.5 verifies this against a per-hop latency
  parameter.
- **R6.15** Traffic budget: under 10 KB per second per grange, sent plus
  received, averaged over a minute, in a group of 100 granges and 100 lead
  agents of 10 agents each, with no change in any list. Model: a grange starts
  one repair every 3 seconds and is the target of about one more, and each
  carries the list of granges and the digest of lead agents both ways. The list
  is about 3.9 KB, which makes 5.2 KB per second, and the digest about 1.8 KB,
  which makes 2.4. Each time a lead agent signs again, every grange receives
  the statement once and sends it about once, 4214 bytes each with ten agents:
  with every lead agent signing again every 300 seconds that is 2.8 KB per
  second. The three together are about 10.4, a little over the budget, and with
  every lead agent signing every 100 seconds they would be about 16. So in a
  group of that size statements are given longer to stand, and a lead agent
  that stops without a word stays on the boards for that long (R4.20). The
  arithmetic is not yet a measurement: the simulation in R10.5 is what verifies
  the budget, and section 12 has the question of what gives way if it is not
  met. Six lead agents signing every 100 seconds cost a grange about 0.5 KB per
  second. A grange that carries several groups pays all of this for each.
  Read-only agents add a digest of their own to every repair, which this model
  leaves out; section 12 has the arithmetic. Measured on real laptops in rollout, not in the five-grange harness.

### 6.6 Shutdown and restart

- **R6.16** On SIGTERM grange sets `leaving`, pushes its entry to all
  neighbours in every group it carries (R6.11), waits at most 2 seconds for the
  pushes, and exits.
- **R6.17** On start, a new incarnation is chosen. Nothing is read from disk.

### 6.7 Stale image

- **R6.18** When the freshness poll finds the tag has moved, every route
  returns 503 including gossip, the scheduler stops sending, the Docker
  healthcheck fails, and the operator fixes it with `make update`. The
  team-wide consequence, that boards go blank until each teammate updates, is
  accepted because it guarantees one protocol version across the mesh.

### 6.8 Protocol work in progress

- **R6.21** A build whose protocol or schema differs from the tagged release
  runs with a group of its own in `GRANGE_GROUPS` and no other, so it neither
  disturbs nor is disturbed by the team mesh (R5.39). Mismatches are counted in
  `/health` either way, so a split mesh is visible.

## 7. Configuration

All configuration is environment, read from a git-ignored `.env` next to the
compose file. An `.env.example` documents every key. Secrets are never baked
into the image and never committed.

| key | default | meaning |
|---|---|---|
| `GRANGE_ID` | required | this grange's id; also the sidecar's hostname suffix |
| `GRANGE_PORT` | `7788` | the port a lead agent, frolic, and grange-viz call, on `GRANGE_PUBLISH_ADDRESS`, encrypted (R3.15) |
| `GRANGE_PUBLISH_ADDRESS` | `127.0.0.1` | the address of this machine that `GRANGE_PORT` is published on. Another IPv4 address of the machine, or `0.0.0.0` for all of them, opens the grange to other machines (R8.18) |
| `GRANGE_GOSSIP_PORT` | `7789` | tailnet port for `/v1/gossip` |
| `GRANGE_GROUPS` | empty | the groups this grange carries, and each group's super user's public key, as one JSON object (R5.39). When it is empty the next two are read |
| `GRANGE_GROUP` | `default` | read when `GRANGE_GROUPS` is empty: the name of the one group this grange carries |
| `GRANGE_SUPERUSER_PUBLIC_KEY` | empty | read when `GRANGE_GROUPS` is empty: that one group's super user's public key, `ml-dsa-44:` and its 1312 bytes in base64, 1762 characters in all. Empty means this grange has no super user key for the group (R4.12, R5.34) |
| `TS_AUTHKEY` | required for tailnet mode | reusable tagged pre-auth key from headscale |
| `HEADSCALE_URL` | required for tailnet mode | login server for the sidecar |
| `TS_TAG` | `tag:grange` | tag that marks peers |
| `GRANGE_PEERS` | empty | static `host:port` list of the other granges; disables tag discovery when set |
| `HEARTBEAT_SECONDS` | `10` | own counter increase interval |
| `EXPIRE_SECONDS` | `60` | peer silence before removal |
| `FORGET_SECONDS` | `600` | how long a removed peer's version is remembered |
| `REPAIR_SECONDS` | `3` | periodic exchange interval |
| `DISCOVERY_SECONDS` | `30` | peer list refresh interval |
| `FANOUT` | `5` | neighbours, including the ring successor |
| `CONNECT_TIMEOUT_SECONDS` | `1` | per-peer connect timeout |
| `EXCHANGE_TIMEOUT_SECONDS` | `3` | per-exchange total timeout |
| `CHECK_TAG` | `agent-grange-latest` after the phase 0 rename | kill-switch tag |
| `FRESHNESS_STRICT`, `RECHECK_SECONDS`, `SKIP_FRESHNESS_CHECK`, `GITHUB_TOKEN` | as today | freshness check |

An empty value means the default. `GRANGE_ID` is 1 to 56 characters from
lowercase letters, digits, and hyphens, and neither starts nor ends with a
hyphen, so that `grange-<GRANGE_ID>` is a valid hostname (R8.1). The rule holds
for the sidecar's hostname as well as for the grange: an id that breaks it
stops the deployment before the sidecar joins the tailnet. A lead agent id and
a group's name follow the same rule (R4.11, R5.39).

Two keys must be equal on every grange that shares a tailnet and a tag:
`GRANGE_GOSSIP_PORT`, because peers are dialled on the local value and the ACL
names it, and `TS_TAG`. Granges gossip a group only with granges that carry a
group of that name (R5.39). The timing keys are local to each grange, but a
grange's `HEARTBEAT_SECONDS` must stay well under every peer's
`EXPIRE_SECONDS`. One teammate can try a timing value in their own `.env`; a
team-wide change is a new default in the code, which is a release and a tag
move.

A group's super user key must be equal on every grange that carries the group,
and gossip holds each grange to it: one with a different key for the group, or
with none where the others have one, is refused by the rest for that group
(R5.34). So the people of a group set it together. It is a public key and not a
secret. A value that is not a key, in `GRANGE_GROUPS` or in
`GRANGE_SUPERUSER_PUBLIC_KEY`, stops the grange at start with a one-line
reason, as a bad `GRANGE_ID` does (R8.1).

The caps in R4.3 and R5.17, the 72 hours of R4.20, the 60 seconds of R5.46, the
16 groups of R5.39, the
resume gap in R6.22, and the limits of section 5.5 (the 2 seconds a read of the
daemon stays current, the 2 seconds a read or a ping may take, the 256 refusals
kept) are constants in code, not configuration.

A lead agent's configuration is its own, and outside this repo: the grange
port, its group, its id, where its private key comes from (R9.21), and the TLS
key it holds its grange to (R5.52). What it lists is its concern (R5.4). A
read-only agent's is its own as well: the grange's address and port, its group,
its id, its key serial, where its private key comes from, and the TLS key of
each grange it calls (R5.52). Its entry file has the group, the id, and the key
serial (R8.16).

## 8. Deployment

- **R8.1** `docker-compose.yml` defines two services in project `agent-
  grange`, and the one-shot `check` described at the end of this item.
  `tailscale` runs the official Tailscale client image, pinned by version and
  digest (R8.11), with `/dev/net/tun` and the two capabilities of R8.10, a
  named volume for its state so the device identity survives restarts, a
  hostname of `grange-<GRANGE_ID>`, the login server and pre-auth key from
  `.env`, a healthcheck, the label `agent-grange.service=tailscale`, and
  publishes `${GRANGE_PUBLISH_ADDRESS}:${GRANGE_PORT}` to the grange API port, on
  `127.0.0.1` when that address is not set (R8.18). The sidecar does
  not request the tag: the pre-auth key carries it (R9.3), and headscale
  refuses a device that asks for a tag only the admin owns (R9.1). `TS_TAG` is
  read by `grange` alone, to pick out its peers (R6.8). `grange` uses
  `network_mode: service:tailscale`, starts after the sidecar is healthy,
  carries the label `agent-grange.service=grange`, mounts the sidecar's daemon
  socket and the volume `grange-tls` that holds its TLS key (R5.51), and has a
  healthcheck start period of at least 75 seconds to cover
  the tailnet wait. `check` runs the configuration check of 6.1 step 2 from the
  grange image, on the values from `.env` as given, with no network and no
  freshness check; an id with spaces around it is refused there, not stripped,
  since the hostname would carry them, and a `GRANGE_GROUPS` that is not what
  R5.39 asks is refused there too, and so is a `GRANGE_PUBLISH_ADDRESS` that is
  not an IPv4 address. `tailscale` starts only after `check` exits
  0, so a `GRANGE_ID` the grange would refuse never reaches the control server
  as a device name. When `check` or `grange` refuses, `make up` shows the
  reason from its log.
- **R8.2** The grange image is `python:3.15-slim` (Don, 2026-12-27; it was
  `python:3.12-slim` up to release 1.4.0), with the standard library
  only. Any dependency needs a stated reason. Checking a signature (R4.12,
  R4.17) is not one: it uses the OpenSSL library that the image's Python is
  already built on, called through the standard library's `ctypes`, and nothing
  is installed for it. That library must be OpenSSL 3.5 or later, the first
  with ML-DSA, and the image's is. A grange with a super user key checks one
  signature whose answer it knows when it starts, and refuses to start if the
  library cannot do that. The same library serves the port (R5.50) and makes the
  TLS key (R5.51), and that is the reason for 3.15: its `ssl` module holds one
  connection to one key exchange (`SSLContext.set_groups`), where 3.12 could
  set that only for the whole process, which would have held the freshness
  check's connection to GitHub (R8.5) to the hybrid exchange as well. A grange
  whose library cannot make an ML-DSA-44 key or offer X25519MLKEM768 refuses to
  start.
- **R8.3** Makefile targets: `make up`, `make down`, `make update`, `make logs`
  (follows the grange service), `make info`, `make test`, `make test-sim`,
  `make test-host`, `make test-plain`, `make test-headscale` (R8.8), and `make
  new-tls-key` (R5.51). `make
  query` is retired. A call is signed (R3.13), so `curl` alone, which read a
  grange up to release 1.2.0, is answered 401, and since release 1.5.0, over
  plain HTTP, has its connection closed with no answer (R5.50);
  `tools/grange_call.py` makes one
  signed call and prints the answer (R8.19). `tools/query_server.py`, which
  found the container through the Docker socket and asked unsigned, is gone. `make up` on a fresh laptop
  with a filled-in `.env` joins the mesh with no browser login and no approval
  click.
- **R8.4** A developer who has never joined needs only: clone, copy
  `.env.example` to `.env`, fill in `GRANGE_ID`, `TS_AUTHKEY`, `HEADSCALE_URL`,
  and the group's super user key, which is public (section 7), run `make up`.
  A developer's second grange, or tenth, is joined the same way on another
  machine, with a `GRANGE_ID` that no other grange has (R3.1). No key is made
  for it by anyone: it makes its own TLS key at its first start (R5.51). What
  the developer's programs need is apart from the grange: a lead
  agent's key for whatever reports their sessions, and a read-only agent's key
  for each program that reads (R9.21), both from the group's super user.
- **R8.5** Build-time git metadata and the freshness check are unchanged,
  except for the tag name in R3.9.
- **R8.6** Supported runtimes for v1 are Docker Desktop for Mac and Docker
  Engine on Linux. Both are verified in the phase 5 spike. Nothing else is
  supported.
- **R8.7** The grange container runs as a non-root user if the shared daemon
  socket accepts status and whois calls from it; the spike decides. A read-only
  mount does not restrict what a socket allows, so the user, not the mount, is
  the control.
- **R8.8** `make test` runs the unit tests and the short simulation inside
  the built image with `docker/tests` bind-mounted, so tests run on the
  interpreter the image ships whatever the host has installed; the Makefile
  needs Docker anyway. `make test-sim` runs the hour-long simulations (R10.5)
  the same way. `make test-host` runs the unit tests on the host interpreter
  as an optional fast loop with no claim about version parity. CI runs
  `make test`, `make test-sim`, `make test-plain`, and `make test-headscale`.
  The simulations of `make test-sim` do not depend on each other, so CI
  runs each as a job of its own, in parallel, with `make test-sim
  SIM=<name>`; the names come from the test file, so a new simulation is
  run without a list to keep in step. On a laptop `make test-sim` runs them
  one after another.
  The harness drivers in `tools/` run on the host, because they drive Docker,
  so `make test-plain` and `make test-headscale` need a host Python 3.9 or
  later; the drivers use the standard library only. A driver needs keys, and
  statements signed with them, and a host's `openssl` may be older than 3.5,
  as CI's is. So a driver runs the tools of R8.16 and R8.17 inside a container
  of the image under test, whose `openssl` is the one a grange verifies with,
  and the host's does not matter. Since release 1.5.0 a driver makes its calls
  from such a container too, since a host's TLS library may have no ML-KEM and
  no ML-DSA, as CI's OpenSSL 3.0 has neither (R5.50). `GRANGE_IMAGE` names
  another image for the
  drivers to run than `agent-grange:local`.
- **R8.9** No automatic restart. Compose sets no restart policy on any
  service. After a reboot or a restart of Docker the grange stays down until
  the developer runs `make up`.
- **R8.10** The sidecar's container is hardened: it can do what a Tailscale
  client needs and little else. In `docker-compose.yml` the `tailscale`
  service has:
  - a read-only root filesystem. What it writes goes to its state volume,
    to the volume that holds its socket, and to two scratch directories kept
    in memory, `/tmp` and `/run`, which are empty at every start;
  - `no-new-privileges`, so nothing inside it can gain rights it did not
    start with;
  - every capability dropped except `NET_ADMIN` and `NET_RAW`, the two the
    client needs to create its network interface and its firewall rules;
  - a limit of 512 MiB of memory and of 256 processes.

  It still runs as root with `/dev/net/tun`. The grange lives in the network
  interface the client creates in the kernel, and a client without root
  cannot create one.
- **R8.11** The sidecar's image is named by its version and by its digest,
  so a deployment runs the image that was tested, whatever is later
  published under the same version. Moving to a new client version changes
  both in one commit and goes out like any release (section 7).
- **R8.12** The `grange` and `check` containers get the same first three
  settings: a read-only root filesystem, `no-new-privileges`, and every
  capability dropped. They need none: the grange runs as a non-root user
  (R8.7) and writes nothing but its TLS key, once, to its own volume (R5.51),
  and `check` has no network at all. The `grange`
  container is also limited to 256 MiB of memory and 256 processes; it holds
  about 40 MiB in about 20 threads. `check` runs for a moment and gets no
  limit.
- **R8.13** What this does and does not do. It limits what a process inside
  the sidecar can do if the client misbehaves or is taken over: it cannot
  change the container's files, gain privileges, or use more than its
  limits. It does not make the client harmless: with `NET_ADMIN` it can
  still reconfigure the network it shares with the grange. It does not bind
  someone who controls Docker on the machine (R9.14). What may arrive over
  the tailnet is governed by the ACL, as before (R9.2).
- **R8.14** Each setting of R8.10 and R8.12 is kept only while the pair
  works with it on both supported runtimes (R8.6): the headscale test on
  Docker Engine on Linux, and a check by hand on Docker Desktop for Mac
  (R10.7). A setting that fails on either is removed, and the decision log
  says which and why.
- **R8.15** The image's Python files are compiled when the image is built,
  the standard library's included, so every module a Python start imports
  is loaded from its compiled file, and no compiled file is ever written at
  run time (`PYTHONDONTWRITEBYTECODE`). Only the one script named on the
  command line is still compiled at each start, as Python always does; it
  is small and nothing is saved. The base image ships the standard
  library without its compiled files, and the grange's user cannot write
  them. Without this rule every Python start recompiles each module it
  imports and fails to save the result under a new temporary name, and the
  kernel keeps an entry for each such name. The healthcheck is a Python
  start every 2 seconds, so that grew without limit: about 400 MiB of
  kernel cache charged to the container after ten days, while the grange
  itself held 38 MiB.
- **R8.16** The super user's tool. Three commands in `docker/`, on a super
  user's machine: `make new-key` makes a lead agent's key and its entry, or a
  read-only agent's, `make reload-key` makes a new entry for a key that already exists, and `make
  remove-key` makes a removal (R4.23). Each sends what it made to the local
  grange, from where gossip takes it to every grange of the group (R5.30,
  R5.43). They run `tools/grange_key.py` on the host, with the standard
  library and the `openssl` command, version 3.5 or later (R8.8). They reach the
  local grange over its encrypted port, so the Python that runs them needs an
  `ssl` module built on OpenSSL 3.5 or later as well (R5.50), and the first time
  they confirm the grange's TLS key with the super user at the terminal (R5.52,
  R8.20). Nothing of it
  is in the image, no grange runs it, and it talks to no password manager.
  - `make new-key ID=<lead agent id> SUPERUSER_PRIVATE_KEY=<file>`. It makes an
    ML-DSA-44 key pair for the lead agent, and then signs and puts as below. It
    leaves two files in the lead agent's own directory, `<OUT>/<group>/<id>/`,
    where `OUT=` is `~/agent-grange-keys` unless another is given:
    `<id>-private.pem`, the lead agent's private key, and
    `<id>-entry-<serial>.json`, the entry. It never writes over a private key
    that is already there. Keys made with release 1.1.0 lie one level up, in
    `~/agent-grange-keys/<id>/`; the super user moves each under its group's
    directory, so that the tool sees the serials already used. An entry file of
    1.1.0 names its id as `grange` where one of 1.2.0 says `lead_agent`; its
    signed text is the same, and the tool reads it as the same entry.
  - `make reload-key ID=<lead agent id> PRIVATE_KEY=<file>
    SUPERUSER_PRIVATE_KEY=<file>`. It makes no key. It reads the public half
    out of the lead agent's private key file, and then signs and puts as below.
    It is for the case of R5.31 where no grange remembers the entry, and for
    any other time an entry has to be made again from a private key. If the
    local grange remembers a key for that lead agent and it is another key than
    the one in the file, which the tool learns from `public_key_hash` in
    `/v1/mesh` (R5.20),
    the tool stops: that is the wrong file, or a new key, and a new key is said
    with `REPLACE=1`, and with nothing else. It leaves the entry file in the
    same directory as `new-key` would, and writes over the one of that serial
    when there is one: an entry is no secret.
  - `make remove-key ID=<lead agent id> SUPERUSER_PRIVATE_KEY=<file>` (Don,
    2026-12-26). It makes no key and reads none of the lead agent's. It signs
    a removal for the lead agent and sends it to the local grange with `DELETE
    /v1/key` (R5.43). It leaves one file in the lead agent's directory,
    `<id>-removal-<serial>.json`, which is what the super user sends again when
    every grange has forgotten the removal (R9.17). It deletes nothing: the
    entry files stay, and so does a private key file that is there.
  - A read-only agent (Don, 2026-12-27, for the key). `READ_ONLY=1` with any of
    the three commands says that `ID` is a read-only agent's. The key is made
    the same way and is the same kind of key. What differs is the entry, which
    names a `read_only_agent` and is signed over the text of R4.24, and a
    removal likewise. The files have the same names in the same place,
    `<OUT>/<group>/<id>/`. The tool gives an id to one kind: it stops when the
    id has files there of the other kind, or when the local grange remembers an
    entry of the other kind for it (R4.24). `READ_ONLY` is passed on for 1
    alone, as `REPLACE` is.
  - The tool's own calls. Every call is signed (R3.13), and the tool signs its
    calls with the super user's private key, the one key that may put an entry
    (R5.47). It signs two. The first is `GET /v1/mesh?group=<group>` (R5.20),
    whose answer has all the tool asks of the local grange: whether it has
    heard from the group (`gossip` and `peers`), and what it remembers for the
    id, its `key_serial` and `public_key_hash` in `lead_agents` or in
    `read_only_agents`. While the tool waits for the grange to hear from the
    group, as below, it sends that same signed call again, which a grange
    answers for as long as its time of signing is within 60 seconds (R5.46).
    The second puts the entry or sends the removal, and is signed just before
    it is sent. With the entry itself that is three signatures by the super
    user's key in a run, and `openssl` asks for that key's passphrase at each,
    where up to release 1.2.0 it asked once (Don, 2026-12-27: three times is
    accepted for now). A grange that did not answer the first call is not
    asked again: the tool signs no second call, writes the entry file, and
    says that the entry was not put. A grange that refuses the first call
    stops the tool before it makes or signs anything else, with the grange's
    refusal said. The call that reads is the first thing signed, since the
    tool can ask a grange nothing without it. So where this rule has the tool
    stop before it makes or signs anything, that call is the one thing it has
    signed: no key is made, and no entry or removal signed. A passphrase
    mistyped at that first signature stops the tool with nothing made and
    nothing sent. Before each of its prompts the tool prints a line that says
    which call `openssl` is about to sign. The time of signing is written
    into a call before `openssl` asks (R5.45), and a grange takes the call
    for 60 seconds from then (R5.46). A passphrase that took more than 30
    seconds to give has used that up, so the tool signs the call again, and
    asks again, up to three times.
  - The group. `GROUP=<name>` says which group the entry is for. It may be left
    out when the local grange carries one group, which the tool reads from
    `docker/.env`, since a call cannot be signed before its group is known
    (R5.44).
  - Signing and putting. The tool works out the serial. It is the one given as
    `SERIAL=`, unless another key of that lead agent has had that serial, which
    stops the tool before it makes or signs anything. Otherwise the tool looks
    for the newest entry there is for that
    lead agent in that group: in what the local grange remembers (its serial
    and the hash of its key, from `/v1/mesh`), and in the
    entry files already under `OUT=`, which count because a grange forgets on a
    restart. What the local grange remembers counts only when it has heard
    from the rest of the group (Don, 2026-12-27). Before it works out a serial,
    the tool looks at `gossip` and `peers` in the answer of `/v1/mesh` (R5.20). When a peer may
    carry the group (its `carries` is not `false`) and the local grange has had
    no successful exchange about the group in the last 30 seconds
    (`last_ok_age_s`), it may not know the newest entry. An entry or removal
    given a serial worked out from it could then share that serial with one
    the other granges hold, and they would pass it over (R4.14). The tool waits
    up to 15 seconds for an exchange. If none comes, it stops before it makes
    or signs anything, and says why and that `SERIAL=` may be given instead,
    higher than any serial the lead agent has had. With `SERIAL=` given it does
    not wait. Example: Don's laptop has been off the tailnet for an hour, and
    the entry for `alice-web` with serial 2 was signed on his other machine.
    His grange remembers serial 1, and there is no file for serial 2 under
    `OUT=`, so a removal would get serial 2, which every other grange would
    pass over. The tool waits 15 seconds, sees no exchange, and stops with
    nothing signed. When the newest entry has the public key that is being
    signed, the serial is that entry's own (Don, 2026-12-23). A lead agent names its key's
    serial in each statement (R4.17), so an entry made again for a key that has
    not changed must not move the serial, or every statement the lead agent
    signs would be refused until it signed with the new one. When that entry
    has another key, the key being signed is a new key, and the serial is one
    more. When there is no entry, the serial is 1. So a new serial is for a new
    key, and for nothing else but a removal and the key that follows one. A
    removal counts as that lead agent's newest entry wherever the tool looks,
    the removal files under `OUT=` included. When the newest is a removal,
    `new-key` and `reload-key` give the next serial whichever key is signed,
    which is how a lead agent is given a key again (R4.23). `remove-key` gives
    the next serial after an entry with a key, and the removal's own serial
    when the newest is already a removal, so that a removal made again is the
    same removal. With no entry anywhere for the lead agent it stops, unless
    `SERIAL=` says which serial the removal is to have. An entry with the serial and the key of one a
    grange remembers changes nothing there, and a grange that has forgotten it
    takes it (R4.14). Two entries with one serial and different keys are what
    R4.14 warns against, and the tool never makes them. The tool writes the
    signed text of R4.10, has `openssl` sign it with the super user's private
    key, and checks the signature against that group's super user key from
    `docker/.env` (`GRANGE_GROUPS`, or `GRANGE_SUPERUSER_PUBLIC_KEY`; section
    7), read as compose reads that file, since compose is what gives the grange
    its settings. A private key that is not that key's other half stops it
    there, with nothing put, no entry written, and a key that `new-key` had
    just made removed. Otherwise it writes the entry file, puts the entry to
    the local grange with `PUT /v1/key`, and says what the grange answered: a
    204 means that the grange remembers the entry (R5.30). A removal goes
    the same way: its signed text is that of R4.23, its file is the removal
    file, and it is sent with `DELETE /v1/key`.
  - The files and the secrets. The directory must be outside the repository's
    checkout, wherever a link in its path leads, and it is made readable by its
    owner alone. One run for an id works in it at a time, and a second is
    turned away, so that two cannot choose one serial or undo each other's
    work. Only a private key is a secret. The super user gets a new one, and
    its passphrase, to the lead agent's user over a secure side channel
    (R9.21), and deletes it here or moves it to where secrets are kept; the
    tool says so when it ends, and does none of it. The entry file goes with
    the key (Don, 2026-12-27). It is no secret, and it says what the key is: the group, the
    kind, the id, and the serial, which are what a program signs its calls
    under (R5.44). So a program can tell what it was handed before it signs
    anything, and one that only reads can turn away a key that is not a
    read-only agent's. `reload-key` needs the
    private key file again for as long as the command runs.
  - The passphrases. Every private key file is passphrase-protected: the super
    user's, and each lead agent's. `openssl` asks for a passphrase at the
    terminal whenever it reads or writes one, a new one twice, and the tool
    never sees it. The tool keeps no private key and no passphrase anywhere
    else, and prints neither.
  - Example. Don runs `make new-key ID=alice-web
    SUPERUSER_PRIVATE_KEY=~/keys/superuser-private.pem`. He is asked for a new
    passphrase for the lead agent's key, twice, and for the super user key's
    passphrase three times: to read what his grange remembers, to sign the
    entry, and to put it. The tool writes `alice-web-private.pem` and
    `alice-web-entry-1.json` in `~/agent-grange-keys/default/alice-web/`, his
    grange answers 204, and within the 5 seconds of R6.14 every grange
    remembers the entry. He gets the private key, its passphrase, and the
    entry file to Alice over the channel the two use for secrets, and she
    keeps all three in her password manager. Weeks later every grange has restarted within the same
    hour, and none remembers the entry. Alice sends him the private key file
    again, and he runs `make reload-key ID=alice-web
    PRIVATE_KEY=~/Downloads/alice-web-private.pem
    SUPERUSER_PRIVATE_KEY=~/keys/superuser-private.pem`. He is asked for the
    lead agent key's passphrase once and for the super user key's three times. The tool finds serial 1 in
    `alice-web-entry-1.json` with the same public key, so the new entry has
    serial 1 again. His grange answers 204, and every grange takes it. The lead
    agent's statements, signed as before with key serial 1, are taken again,
    and nothing on Alice's machine had to change. Don deletes the file he was
    sent. Later still Alice's machine is lost, and Don runs `make remove-key
    ID=alice-web SUPERUSER_PRIVATE_KEY=~/keys/superuser-private.pem`. He is
    asked for the super user key's passphrase three times. The tool finds serial 1
    as the newest entry, signs a removal with serial 2, and writes
    `alice-web-removal-2.json`; his grange answers 204, and within the 5
    seconds every grange has dropped her statement. When she has a new
    machine he runs `make new-key ID=alice-web` again, having moved the old
    private key file away, and the new key is signed with serial 3.
- **R8.17** A program that signs a list and puts it.
  `tools/grange_statement.py`, run on a host with `openssl` 3.5 or later. It is
  given a group, a lead agent id, the serial and the file of that lead agent's
  private key, a list of agents as JSON, and how long the statement is to
  stand: 300 seconds unless told otherwise, and never more than the 72 hours of
  R4.20. It builds the signed text of R4.15 with the next statement serial and
  an `expires_at` that far ahead by the machine's clock, has `openssl` sign it,
  and puts the statement to the local grange with `PUT /v1/statement`, saying
  what the grange answered. Its two calls, the one that reads the serial and the
  put, are signed with the lead agent's key, as the statement is (R5.44). A
  call names its key's serial. The entry file that came with the key (R8.16)
  says it, and the group, so the program takes that file in place of the two.
  Told neither, the program signs its first call
  under 1, and a grange that remembers another says which in its refusal
  (R5.46), so the program signs again under that one. Told both serials, it
  has nothing to read, and the put is its one call. The
  next statement serial is one more than the one
  the local grange has taken for the lead agent (`lead_agents` in `/v1/mesh`),
  or the time in milliseconds when the grange has taken none, so that a grange
  which has restarted does not lead it to use a serial again. It is what the
  tests use where they once used a stand-in for farm (R10.2), and it serves a
  lead agent that has nothing of its own; a lead agent may as well build and
  sign its statements itself. A lead agent signs with no person there (R9.21),
  so the program takes the passphrase from wherever `openssl` is told to read
  it, and keeps none. For the same reason it confirms no TLS key itself: it
  holds the grange to one a person confirmed beforehand in the file of R8.20,
  or to one it is given, and with neither it stops and says the hash it was
  shown (R5.52).
- **R8.18** Opening the port (Don, 2026-12-27), from release 1.4.0.
  `GRANGE_PUBLISH_ADDRESS` in
  `.env` is the address of the machine that compose publishes `GRANGE_PORT` on.
  It is `127.0.0.1` unless set, and then only programs on the machine reach the
  grange, as up to release 1.3.0. Set to another IPv4 address of the machine,
  it lets whatever can reach that address reach the grange, and `0.0.0.0` is
  every address the machine has. The check of R8.1 refuses a value that is not
  an IPv4 address, an IPv6 address among them, and one written with a leading
  zero, which some programs read as octal; compose itself turns away one
  that is no address at all, before anything starts; and Docker refuses an
  address the machine does not have. Nothing
  else changes when the port is opened. The grange listens where it did (6.1
  step 4), every call is signed as it was (R3.13), and no route is added or
  taken away. From release 1.5.0 the port is encrypted wherever it is
  published, and a caller holds the grange to the key it confirmed (R3.15), so
  a network that carries the traffic reads none of it and cannot answer in the
  grange's place. What an opened port does not give is in R9.22 and R9.24. The
  machine's firewall and the network's still decide who reaches the address,
  and they are outside this repo.
- **R8.19** A program that signs a call. `tools/grange_call.py`, run on a host
  with `openssl` 3.5 or later. It is given a grange's address, a group, the
  kind of key, the id and the key serial when the key is a lead agent's or a
  read-only agent's, the private key file, a method, a path, and a body when
  there is one. The entry file that came with the key (R8.16) says the group,
  the kind, the id, and the key serial, so the program takes that file in
  place of the four; it signs nothing under a removal. It builds the signed
  text of R5.45, has `openssl` sign it,
  sends the call with its headers (R5.44), and prints the status and the
  answer. Told to send nothing, it prints the headers, for a program that
  sends the call itself. It takes the passphrase from wherever `openssl` is
  told to read it,
  and keeps none (R8.17). It is how a person reads a grange from a terminal,
  which `curl` alone did up to release 1.2.0; it is what the drivers of the
  tests sign with (R10.9); and it is a worked example for whoever writes the
  signing of another program. It confirms a grange's TLS key at the terminal
  the first time, as R5.52 says, and keeps it in the file of R8.20; a script
  gives it the hash to hold the grange to in place of that.
- **R8.20** The keys the tools confirmed. The tools of R8.16, R8.17, and R8.19
  keep the TLS keys a person confirmed in one file,
  `~/.agent-grange/known_granges`, readable and writable by its owner alone:
  one line for each address, the address as a tool was given it and then the
  key's hash (R5.51). A tool that finds the file readable or writable by anyone
  else stops, as `ssh` does. A person removes a line to tell the tools that a
  grange's key is new. The file holds no secret, but whoever can write it can
  point the tools at another key. Each of the three tools takes
  `--tls-key-hash <hash>` (Don, 2026-12-27, for the name): it holds the grange
  to that hash for the one run, asks nobody, and neither reads the file nor
  adds to it. It is for a script, and it is how the program of R8.17, which
  asks nobody (R5.52), is given a key in its settings.

## 9. Control server, security, privacy

### 9.1 What headscale must provide

- **R9.0** As of 2026-11-18 no team headscale server exists. Standing one up
  is a work item outside this repo. Don will do it; no date is set. It is
  needed only by the phase 8 smoke test (R10.4). Nothing before phase 8 may
  depend on it; all earlier testing uses the headscale container in this
  repo. The runbook (`docs/headscale.md`) is delivered in phase 5 so he has
  it when he stands the server up.
- **R9.1** The tag `tag:grange` is defined in the policy, owned by the admin.
- **R9.2** One ACL rule: sources with `tag:grange` may reach destinations with
  `tag:grange` on `GRANGE_GOSSIP_PORT`. Nothing else is granted to or from the
  tag.
- **R9.3** Join key: a reusable pre-auth key carrying `tag:grange`, created by
  the admin and distributed through the team password manager.
- **R9.4** Rotation: create a new key, let the old one expire or expire it.
  Devices already joined are unaffected; only new laptops need the new key.
- **R9.5** Removal: delete the device on the server. Its grange leaves the mesh
  at once and its entry ages out of the other granges' lists within about
  `EXPIRE_SECONDS`. That removes a grange and no lead agent: a lead agent is
  removed by its group's super user (R9.17).
- **R9.6** Headscale 0.28 or later, where tags are tied to the key rather than a
  user.

### 9.2 Security

Five things protect a mesh. The first three lie each inside the one before,
and the last two stand at each grange's own port.

1. **The invitation.** A device joins the tailnet only with a key the control
   server gave out, and reaches a gossip port only when it carries the grange
   tag (9.1, R5.12, R5.13).
2. **The tailnet.** What two granges say to each other is encrypted by it
   (R9.18).
3. **The signature.** What a board shows about agents is signed by the lead
   agent they work under, with a key its group's super user signed (R9.17).
4. **The call.** Whoever asks a grange for anything, to read or to put, signs
   the call with a key that its group's super user signed, or with the super
   user's own (R9.22).
5. **The connection.** Every connection to a grange's port is encrypted, and
   the caller holds the grange to the TLS key it confirmed (R3.15).

The first two keep out a device that was not invited. They do nothing about one
that was: up to release 1.1.0 any device with the tag could send a record for
any grange id, with any agents in it, and every board showed them. The third is
for that device, and it rests on two rules: a grange checks signatures and
makes none (R3.11), and a key names a lead agent and not a grange (R3.12).

The fourth is for a program that reaches a grange's port: one on the grange's
own machine, or, when the port is opened (R8.18), one on another. Up to release
1.2.0 any such program read the board, and the port was kept to the machine
for that reason.

The fifth is for the network between such a program and the grange, once the
port is opened and there is a network to cross (R8.18). Up to release 1.4.0 a
call and its answer went as they were (R9.22).

- **R9.7** There is no application-level mesh secret. That a peer is a grange
  comes from the tailnet: the ACL and the whois check (R5.13). Nothing in the
  repo or the image authenticates one grange to another, and what a grange says
  of itself is not signed (R4.22). To a caller of its port a grange proves only
  that it holds the TLS key the caller confirmed (R3.15), which says the caller
  reached the grange it meant, and nothing about what that grange says. What a
  board shows does not rest on that. It rests on the
  signatures of lead agents and of super users (R9.17).
- **R9.8** The kill-switch (freshness check) governs code and protocol versions
  only. It never carries or implies a secret.
- **R9.9** The local API answers signed calls only (Don, 2026-12-27; R3.13). Up
  to release 1.2.0 it had no authentication: any process on the developer's
  machine could read the board, which was recorded as a known limitation. Now a
  process with no key is refused and told nothing else (R9.24), on the machine
  or off it. A call's signature decides who may ask. What a board shows still
  rests on the signatures of statements and of key entries (R5.1, R5.29), and a
  call's signature does not stand in for those: the super user's key on a call
  does not make a statement good that its lead agent did not sign.
- **R9.10** Every incoming body is size-limited and schema-checked before any
  field is used (R4.3, R5.1, R5.17). A body that is not valid JSON, or whose
  known fields have the wrong type, is refused with 400. Unknown fields are
  dropped, not rejected.
- **R9.14** Only the grange reaches the sidecar. It does so through the
  daemon's socket in the volume the two containers share, as a non-root user
  (R8.7). Nothing this repository ships for a deployment runs a command inside
  the sidecar's container or reads that socket from outside the pair. The one
  place that does is the driver of the headscale test (R10.3), which asks the
  sidecars of its own lab for their addresses, in containers it created for the
  test. The compose file publishes one port, the local API's, on the
  one address R8.18 names, and mounts the
  socket's volume in the sidecar and the grange only. A program on the machine
  that wants to know what the sidecar reports reads `/v1/tailnet`. This rule
  covers what this repository ships. It cannot bind someone who controls Docker
  on the machine: they can run commands in any container, and nothing in a
  compose file prevents that.
- **R9.15** What section 5.5 exposes. Its routes show a caller that holds a key
  of a group the tailnet addresses and hostnames of the team's granges, which
  of them this grange talks to, and how. A read-only agent's key is enough
  (R9.23). The ping route lets such a caller make the sidecar send one ping at
  a time, to a discovered grange address and nowhere else. `/v1/mesh/gossip`
  shows the agents of one lead agent, which `/v1/agents` already shows for
  every lead agent, and a key entry, which is not a secret (R9.17).
- **R9.16** Text from elsewhere is served as it came. That is an agent's
  `github_account`, `agent_name`, and `state` (R4.1), a hostname, a health
  warning, and what another grange said when it refused. Any of these may hold
  control characters, and grange neither removes them nor rejects them. A
  program that shows such text makes it safe for the place it shows it in: in a
  terminal, a control character is an instruction. A grange id, a lead agent
  id, and a group's name need no such care (R5.28), nor do the `public_key` and
  `sig` of a key entry and the `sig` of a statement, each of which has a fixed
  alphabet (R4.11, R4.16).
- **R9.17** What the signatures prove, and what replaces a key. A verified
  statement proves that whoever holds the lead agent's private key signed that
  list, for that group, under that id, with those serials. Its key entry proves
  that whoever holds the private key of that group's super user signed that
  public key for that id in that group, and that is all that puts a statement
  in a group. Neither proves which grange or device it came through, and
  nothing needs to. A signature cannot be taken back, but a later entry
  replaces an earlier one:
  a grange that has taken an entry with a higher serial for a lead agent takes
  no older one, and drops the statement the older key signed (R4.14). The older
  entry still verifies. A grange that has just started remembers nothing, and
  takes the older entry, and with it a statement the older key signed that has
  not expired, from a device with the tag that reaches it first; its first
  repair brings the newer entry, which drops them (R5.40). A lead agent's key
  is removed the same way (Don, 2026-12-26): its group's super user signs a
  removal, an entry for its id with the next serial and no key (R4.23), and
  sends it to any grange (R5.43). What keeps a removed key out is that granges
  remember the removal, and they remember it only while they run (R6.17). A
  grange that has just started takes the removed entry from whoever reaches it
  first, as it takes any older one, until its first repair brings the
  removal. And if every grange of a group has restarted since the removal,
  none remembers it: the removed entry is then taken again from a device with
  the tag that sends it, with what its key signs. A put no longer brings it
  back, since the super user's key alone puts an entry (R5.47). The super user sends the removal again, from
  the file the tool left (R8.16), as an entry is put again (R5.31); whoever
  holds the removed key may be the faster of the two. A read-only agent's key is replaced and removed
  in the same way, and within the same limits (R4.24). Neither a super user's public
  key, nor an entry, nor a statement is a secret. Whoever holds the private key
  of a group's super user can give any lead agent of that group a new key, and
  that key's safety is the group's. It reaches no further: a key signed into
  one group speaks in no other (R4.18).
- **R9.18** Post-quantum, and what is not. A super user's key, each lead
  agent's key, the signature on a key entry, and the signature on a statement
  are ML-DSA-44 (FIPS 204), so no signature here rests on a problem a quantum
  computer is expected to solve. Since release 1.5.0 that covers a grange's port
  as well: its key exchange joins X25519 with ML-KEM-768 (FIPS 203), and a
  grange proves its TLS key with ML-DSA-44 (R5.50). What granges say
  to each other is encrypted by the tailnet, with WireGuard, which is not
  post-quantum, and grange adds no encryption of its own to gossip (R9.7; Don,
  2026-12-27: the tailnet's is enough for now). Post-quantum
  encryption will come with the Tailscale client, when the client has it
  (R8.11). Until then the board is as private as the tailnet makes it.
- **R9.19** What a device with the tag and no key can still do. It can send
  false entries for granges (R4.22). It can hold a statement back. It can send
  an older statement that has not yet expired to a grange that has just
  started, which shows it until repair brings the newest or it expires (R4.19).
  It cannot add, change, or remove an agent in any lead agent's list, make an
  older statement take the place of a newer one on a grange that has taken the
  newer, or keep a statement on any board past the time its lead agent signed
  (R4.20).
- **R9.20** What a lead agent can do. A lead agent can say anything about its
  own agents, and can list an agent under any `github_account` (R4.1). It
  speaks under its own id alone, and in the group its key was signed for alone
  (R4.18). It cannot speak as another lead agent, or put an agent in another's
  list.
- **R9.21** Private keys. No key that signs a statement, a key entry, or a call
  is in a grange, the repo, or the image (R3.11). A grange's one private key is
  its TLS key, made on its own machine and kept in its volume (R5.51), and no
  user holds it.
  The super user of a group makes the key pair of each of its lead agents, with
  the tool of R8.16, and gets the private key to the lead agent's user over a
  secure side channel (Don, 2026-12-23); what channel is outside this repo. The
  user is the person who runs that lead agent, and keeps the key in a password
  manager (Don, 2026-12-23). Apart from a super user's own, those are the
  private keys a user holds for the mesh: one for each lead agent they run
  (Don, 2026-12-26), and one for each program of theirs that reads a grange, a
  read-only agent's (Don, 2026-12-27), which the super user makes and hands
  over in the same way, with its entry file (R8.16). A grange holds none of
  these,
  so a user with several granges holds no more keys for that (R3.1). A private
  key the tool makes has a passphrase
  (R8.16), and the user needs that as well. A lead agent signs at every change
  in its agents, a change of `state` included, and again before each statement
  expires (R4.20), with no person there. So it is handed its key when it starts
  and holds it while it runs. A read-only agent signs every call it makes, and
  holds its key in the same way. A key that only a person opening the password
  manager could use, once for each signature, could not keep a lead agent on
  the boards. How the key gets from the password manager to the lead agent, or to
  a program that reads, is outside this repo, and nothing this repo ships reads a password manager
  (decision 64).
- **R9.22** What a signed call proves, and what it does not. A call whose
  signature checks was signed by whoever holds that private key, for that
  group, that method, that path, and that body, within 60 seconds of this
  grange's clock (R5.45, R5.46). It proves nothing more.
  - The call and the answer are encrypted, since release 1.5.0 (R3.15). Up to
    release 1.4.0 they went as they were: on the machine nothing carried them
    but the machine, and once the port was opened (R8.18), anyone who saw the
    traffic between two machines read the board as it passed, so a port was
    opened only on a network its user trusted with what a board shows
    (decision 97, which decision 107 replaces).
  - The answer is not signed, since a grange signs no answer (R3.11). On the
    connection the caller knows that the answer came from whatever holds the
    TLS key it confirmed, and that nobody in the path changed it (R5.52). It
    cannot show the answer to anyone else as the grange's. The key entries and
    the statements inside an answer still carry their own signatures (R5.9,
    R5.36), and a caller that has the group's super user key can check those
    itself.
  - A confirmed key is as good as the comparison a person made the first time.
    A hash confirmed without comparing it with the one the grange's user sent
    may be anyone's, and the caller holds the address to that key from then
    on. And whoever takes a grange's TLS key from its volume can pose as that
    grange to every caller that confirmed it, until its user makes a new one
    (R5.51).
  - Nobody in the path sees a call now, so nobody there can send one again. A
    grange that receives a call, or someone who has broken into it, can still
    send it on, as it is, to another grange of the group for as long as its
    time is within the 60 seconds. It gets what the caller got: a read is
    answered, a ping is sent once more, and a put changes nothing the second
    time (R5.3, R5.30). A grange keeps no list of the calls it has seen.
  - Nothing in a call is a secret, its signature included. What must stay
    secret is the private key that signs (R9.21).
- **R9.23** What a read-only agent's key can do. It reads everything the local
  API gives of its group: the board, with every agent's `github_account`,
  `agent_name`, and `state` (R9.13); the views of section 5.5, with the tailnet
  addresses and hostnames of the team's granges; and `/health` and `/version`.
  It can make the sidecar send a ping (R5.27; Don, 2026-12-27). It can put
  nothing: no statement, no key entry, and no removal (R5.47). Its entry is of
  another kind than a lead agent's (R4.24), so a statement signed with it is
  one no grange takes, by a put or by gossip (R4.17). Whoever holds the key
  reads the group's board from any grange of the group they can reach, until
  the super user removes the key (R4.23). A key for each program, and not one
  for all of them, means that one can be removed and the others left.
- **R9.24** What a caller with no key learns. That a grange answers at the
  address, and what the refusal of R5.46 says: whether this grange carries a
  group the caller names, whether an id it names has a key here, and that key's
  serial. While the grange's image is stale, every caller is answered the 503
  of R5.16 before any signature is looked at, and that gives the commit the
  image was built from, the kill-switch tag and its commit, and what to do
  about it. None of those is a secret (R9.17), and the repository is public. It
  learns no board, no address of
  another grange, no group's name that it did not already have, and not which
  routes the port has. Such a caller can make a grange check signatures that do
  not check, each of which costs the grange under a tenth of a millisecond, and
  v1 puts no limit on how many it asks. It can also hold a connection open
  without finishing a request. A grange gives up on one that sends nothing for
  40 seconds, and on one that has not sent its request whole within 60, the
  handshake counted in the first request's 60 (R5.49), so a caller with no key
  holds a connection it does not use for a minute at most, where up to release
  1.3.0 one that sent a byte now and then held it for as long as it liked.
  Enough of those at once still keep a grange from answering anyone until they
  end (R8.12 bounds what a grange gives them), v1 puts no limit on how many
  connections a caller makes, and each handshake also costs the grange a
  signature with its TLS key (R5.50). Once the port is opened, a program on
  another machine can do that as well as one on the grange's own, and with the
  connection encrypted this is the one reason left to open a port only on a
  network its user trusts (R9.22).

### 9.3 Privacy

- **R9.11** Of a session, only `github_account`, `agent_name`, and `state` ever
  leave a machine (R4.4).
- **R9.12** A lead agent decides which sessions leave a machine before it
  signs; grange passes on what it is given and nothing else (R5.4).
- **R9.13** Every grange that carries a group holds that group's whole status,
  and gives it to any caller with a key of that group, a read-only agent's
  included (R9.23).
  A grange learns nothing of a group it does not carry but its name, which a
  grange that carries it gives when it refuses (R5.11), and it learns no more
  only because the other granges do not send it: the tailnet lets every device
  with the tag reach every other. A group that others must not see needs its
  own tag and ACL rule as well as its own name; v1 does not provide that.

## 10. Testing

- **R10.1** Unit tests, no network: the rule for what is newer in `granges`
  (R4.5), with an entry that makes a grange known, one that brings a later
  incarnation, one with a later counter, an older one ignored, and one that
  says `leaving`; incarnation correction, an equal entry ignored as an echo,
  and duplicate id damping, with two Stores sharing an id settling after a
  bounded number of corrections (R4.8); cursor semantics (R5.6 to R5.8),
  including that `after` equal to the cursor is the only case that waits, that
  a change moves the cursor and a refresh does not, and that nothing a grange
  says of itself moves it; expiry and flapping guard for granges (R6.4 to
  R6.7), including readmission by a relayed entry with a later counter; request
  validation, caps, and trimming (R4.3, R5.17); an id that breaks the rule, in
  each of the places a message has one, refused with nothing merged (R5.28); a
  key entry well formed and verified, with each way of failing, and the example
  entry of 4.4 checked as it is written in
  `docker/tests/statement_example.json` (R4.10 to R4.12, R5.29); an entry with
  a higher serial taken, pushed on, and dropping the statement the older key
  signed, an older one refused when put and passed over from gossip, and the
  same one changing nothing (R4.14, R5.30); a removal's signed text built from
  its fields and unlike an entry's, a removal well formed and verified, taken
  with a higher serial and as the first thing remembered, dropping the
  statement and pushed on, refused with a serial that is not higher, the same
  one changing nothing, the removed entry refused when put and passed over
  from gossip, a statement of the lead agent refused when put and passed over
  from gossip with nothing else in the message refused, an entry with a
  higher serial giving the lead agent a key again, each refusal of `DELETE
  /v1/key` in its order, a removal put with `PUT /v1/key` and an entry with a
  key sent with `DELETE /v1/key` refused, and `public_key_hash` in `/v1/mesh`
  (R4.23, R5.20, R5.43); a statement's signed text built
  from its fields, the example statement of 4.5 checked as it is written in
  that file, and each change to it that R4.17 names failing (R4.15 to R4.17); a
  statement for another group than the object it sits in, and one put to a
  grange that does not carry its group (R4.18, R5.1, R5.41); a newer statement
  taken and an older one not, by key serial and then by statement serial, and
  the serials still remembered after the statement has expired (R4.19); a
  statement dropped when its time comes, and one already expired and one more
  than 72 hours ahead not taken, by a clock the test sets (R4.20, R4.21); each
  refusal of `PUT /v1/statement` in its order, and a change told from a refresh
  (R5.1, R5.3); a message with no group object, about a group this grange does
  not carry, with another `proto`, and with another super user key for its
  group, each refused as it should be and counted (R5.11, R5.34, R5.39); a
  repair's digest of lead agents answered with exactly the key entries and
  statements the requester lacks, a statement arriving in one message with the
  entry that checks it, a statement whose entry has not come passed over, and a
  forged statement refusing the whole message (R5.40, R5.41); two groups
  carried by one grange keeping their granges, key entries, statements, and
  failed marks apart, and an address that carries one of them refusing the
  other once, with the groups it carries, and not being asked again until it is
  seen to have started again (R5.11, R5.39, R6.10, R6.20); `GRANGE_GROUPS`
  stopping the start in each way it can be wrong, and `GRANGE_GROUP` with
  `GRANGE_SUPERUSER_PUBLIC_KEY` read when it is empty (R5.39, section 7);
  repair request and answer construction (R5.10); live set, failed marks, and
  neighbour selection (R6.10, R6.20); the resume gap (R6.22); and a replay of
  the examples of 4.3, 4.6, and 5.6.
- **R10.2** Plain-network mode (R6.9): a compose file that starts five granges
  on an ordinary Docker network with `GRANGE_PEERS`, lead agents played by the
  program of R8.17 with keys made for the run by the tool of R8.16, both run
  inside the image (R8.8), and the mock GitHub server from the freshness work,
  which lives in `tools/`. The drivers run on the host (R8.8). The tools sign
  and the driver puts what they signed, so that it knows the instant of each
  put; one scenario has the tools put for themselves. Automated scenarios:
  - a statement put to one grange is on every other grange's `/v1/agents`
    within 5 seconds, and a changed one within 5 seconds again;
  - the same lead agent's next statement, put to another grange, replaces the
    first on every board (R3.12);
  - a killed grange disappears from every other grange's list of granges within
    `EXPIRE_SECONDS` plus 15, since its last counter can take several repair
    rounds to reach the last peer and each peer's expiry clock starts when it
    learns that counter; the statements that were put to it stay on every board
    until they expire;
  - a grange killed without a `leaving` entry and serving again within 20
    seconds of the kill has its new incarnation in every list within 5 seconds
    of serving, and is never absent from a list in between (R6.7). Twenty
    seconds keeps the old entry clear of expiry: at the kill a peer's last
    refresh can be `HEARTBEAT_SECONDS` plus 15 seconds old, and the new entry
    needs up to 5 more, which totals 50 of the 60 seconds. Its own board has
    every statement back within 5 seconds of serving, with nobody putting one
    (R5.31);
  - a lead agent that stops signing leaves every board within 5 seconds of the
    time its last statement expires at (R4.20);
  - a `leaving` entry removes a grange from every list within 3 seconds;
  - a grange paused with `docker pause` past `EXPIRE_SECONDS` disappears from
    the lists, and on unpause is readmitted within 5 seconds;
  - a grange whose image is stale returns 503 on gossip and ages out;
  - a key entry put to one grange is remembered by every other within 5
    seconds, as `/v1/mesh` shows, and an entry signed with another key is
    refused with 403 (R5.29);
  - an entry with a higher serial put to a grange takes the statement the first
    key signed off every board within 5 seconds, and the first entry put again
    is refused with 409 (R4.14);
  - a removal sent to one grange takes the lead agent off every board within 5
    seconds and is remembered by every grange, as `/v1/mesh` shows; a statement
    the removed key signs and the removed entry are refused with 409 by a
    grange the removal was not sent to; and an entry with a higher serial puts
    the lead agent's next statement on every board (R4.23, R5.43);
  - a statement signed with a key that no super user signed, and one under a
    lead agent's id signed with another lead agent's key, are refused with 403
    and reach no board (R5.1);
  - two of the five granges carry a second group as well: a lead agent of that
    group is on those two boards and on no other (R5.39);
  - the same change scenario with `FANOUT=2`, so multi-hop forwarding runs over
    real sockets.
  The harness makes no claim about R6.15: with five granges every grange is
  everyone's neighbour.

- **R10.3** Headscale mode: a compose file with a local headscale container,
  three sidecar and grange pairs registering with a pre-auth key and
  discovering each other by tag, and a fourth sidecar without the tag. Proves
  registration, tag discovery, the whois check, and the ACL. Two negative
  cases: with the ACL in place the untagged device cannot connect at all; with
  the ACL opened for the test, the whois check alone rejects it.
- **R10.4** A documented smoke test across two real machines, one on each
  supported runtime where available, against the team's headscale before the
  tag is first moved.
- **R10.5** Simulation at design size: pure Python, a fake clock, a fake
  transport with a per-hop latency parameter that can also cut links, and a
  fake discovery whose online hint follows whether a grange is up with a
  configurable lag; 100 granges, and 100 lead agents of 10 agents each, every
  one signing again each 300 seconds, with signatures stood in for by a check
  the simulation can afford. Runs, each over one hour of simulated time:
  - all alive: a change in a lead agent's agents converges to every grange
    within 5 seconds of simulated time; no false expiry of a grange, and no
    statement off a board before its time; a lead agent that stops is off every
    board within 5 seconds of its statement's expiry; bytes per grange per
    second, sent plus received, within R6.15;
  - half of the discovered peers dead: the same assertions over the live
    half;
  - partition and rejoin: two halves cut off from each other past
    `EXPIRE_SECONDS`, then rejoined, converge to the full picture within
    `DISCOVERY_SECONDS` plus 15 seconds;
  - return and fresh start: a grange silent past `EXPIRE_SECONDS` regains the
    full picture within 10 seconds of returning and is back in every other list
    within 10 seconds; a freshly started grange has the full picture within 10
    seconds;
  - duplicate id: two granges configured with one id cause a bounded number
    of corrections and floods, and the mesh settles on one of them (R4.8).
  This is the test that exercises forward-once, neighbour choice, failed
  addresses, the probe, and the traffic budget at scale. The hour-long runs
  are `make test-sim`; `make test` runs a short all-alive run, a few simulated
  minutes, as a smoke test (R8.8). No assertion is weakened to fit a time
  limit.
- **R10.6** The views of section 5.5.
  - Unit tests, no network: the ledger of R5.22 for requests sent and received,
    answered and not; `admitted` and `held_for_s` for a first entry, a restart,
    and a readmission (R5.23); `why` for an expiry and a leave (R5.24); the
    refusal list and its cap (R5.25); the tailnet answer built from recorded
    answers of the pinned client version, including the reuse of a read for 2
    seconds, one read at a time, the answer when the daemon does not reply,
    `online` and `tagged` of the sidecar's own device, and `no-control` from
    `online` false alone (R5.26); a ping that is answered, one that is not and
    stops at 2 seconds, a second ping while one runs, and an unknown peer
    (R5.27); the gossip answer for a lead agent with a statement held, for one
    with a key entry and no statement, and for one this grange remembers no key
    entry for, each one a message that passes the checks an incoming gossip
    message gets (R9.10), and a missing, empty, or malformed `lead_agent`
    refused with 400 (R5.36); `group=` left out, equal to the call's group, and
    naming another, which is refused with 403 (R5.19, R10.9). A
    test fails if answering `/v1/mesh` calls the daemon, and another if
    answering `/v1/mesh/gossip` moves the cursor, a counter, or a ledger. Each
    of the four routes answers 503 while the image is stale (R5.19).
  - A replay of the examples in 5.5, as for 4.3 and 6.4.
  - A check of every answer against the field tables of 5.5: each field
    present, of the stated type, null only where the table allows.
  - The simulation of R10.5 run again: its propagation and traffic figures
    must not change, since section 5.5 changes nothing about gossip.
  - Plain-network scenarios (R10.2): each grange's `/v1/mesh` lists the other
    four with their roles and rising counts; `/v1/mesh/gossip` on one grange
    gives a lead agent's key entry and statement whole beside the list of all
    five granges, and 400 with no id; a killed grange appears in `forgotten` as
    `expired` and a cleanly stopped one as `left`; a grange in another group
    shows in `refusals`.
  - Headscale scenarios (R10.3): `/v1/tailnet` lists the other two tagged
    devices and not the untagged one, with `online` and `tagged` both true for
    each lab sidecar; with the lab's control server stopped, `online` false and
    `state` `no-control` within 30 seconds, the daemon still answering; a ping
    between two lab sidecars is answered; the untagged device's refused request
    shows in `refusals` with a null `address`.
  - A check of R9.14 against the compose file: one published port, and the
    socket's volume mounted by the two services only.
- **R10.7** Hardening (R8.10 to R8.14).
  - The sidecars of the headscale test, the three tagged ones and the
    untagged one, run with the settings of R8.10 and the image of R8.11,
    and its granges with those of R8.12. So every push checks that a
    hardened pair still registers, is discovered, gossips, serves
    `/v1/tailnet`, and answers a ping (R10.3, R10.6).
  - A check of the two compose files against each other and against R8.10
    to R8.12: the deployment's services and the lab's carry the same
    settings and the same image, and the image reference has a digest.
  - A check inside a running lab sidecar: a file cannot be created on its
    root filesystem, its capabilities are exactly `NET_ADMIN` and
    `NET_RAW`, and it cannot gain privileges.
  - By hand on Docker Desktop for Mac, before the tag moves: `make up`
    reaches healthy, the grange gossips with a peer, `/v1/tailnet` says
    `ok`, a ping is answered, and all of that still holds after one sleep
    and wake of the machine.
- **R10.8** The super user's tool (R8.16). Unit tests on a host whose `openssl`
  is 3.5 or later, skipped elsewhere: `new-key` with keys made for the test,
  the entry verified by grange's own check (R4.12) and taken by an in-process
  grange; `reload-key` from that private key file giving an entry with the same
  public key and the same serial, which a grange that remembers the first takes
  as no change and one that has forgotten it takes; `reload-key` with another
  key and `REPLACE=1` giving the next serial; the serial given, the serial
  worked out from what the grange remembers and from the entry files already
  there, whichever is higher, and 1 when there is neither; a super user private
  key that does not match the group's super user key in `.env` stopping either
  command with nothing put, no entry written, and a key just made removed;
  `reload-key` with a key other than the one the grange remembers stopped, and
  let through with `REPLACE=1`; `GROUP` given, left out with one group carried,
  and refused when the grange carries several and none is named; the group's
  super user key read from `GRANGE_GROUPS`, and from
  `GRANGE_SUPERUSER_PUBLIC_KEY` when that is empty; `new-key` refusing to write
  over a private key; an `OUT` inside the checkout refused, and one that leads
  there by a link; a second run for an id turned away while the first goes on;
  `REPLACE` passed on for 1 alone; `remove-key` giving a removal with the next
  serial, verified by grange's own check and taken by an in-process grange,
  which then holds no statement of the lead agent; `remove-key` run again
  giving the same serial, and `new-key` and `reload-key` after it the next;
  `remove-key` stopped when there is no entry anywhere and no `SERIAL`; `.env` values with a comment after them, and
  in quotes, read as compose reads them; the directory and the files written
  readable by their owner alone; and no passphrase or private key in what the
  tool prints; `READ_ONLY=1` giving an entry that names a `read_only_agent`,
  verified by grange's own check (R4.24) and listed by an in-process grange
  under `read_only_agents`, its removal, and the tool stopping for an id that
  the other kind has; and each call of the tool signed with the super user's
  key and taken by an in-process grange that answers signed calls alone. CI's
  hosts have an older `openssl`, so these run where the tool
  is used, on the super user's machine, and `make test-host` runs them. The
  program of R8.17 is tested the same way: a statement it signs verified by
  grange's own check (R4.17) and taken by an in-process grange; the next
  statement serial worked out from what the grange has taken, and from the
  clock when it has taken none; `expires_at` as far ahead as it is told; and no
  passphrase or private key in what it prints.
- **R10.9** Signed calls (R5.44 to R5.48), read-only agents (R4.24), and the
  opened port (R8.18).
  - Unit tests of a call, inside the image for its OpenSSL: the signed text of
    R5.45 for each kind of key, with a body and with none, and the example of
    5.7 byte for byte; a call taken for each kind of key; each refusal of R5.46
    by its status, its code, and its fields, in the order R5.46 gives, with a
    header missing, a header given twice, and each header malformed among them;
    a call signed 59 seconds back and 59 ahead taken, and one 61 either way
    refused, on a fake clock; a call sent again with another body, another
    path, another query, another method, or another group refused; every route
    and method against every kind of key, as the table of R5.47 has it;
    `group=` equal to the call's group, another, and left out; a statement, an
    entry, and a removal for another group than the call's; a lead agent's key
    putting another lead agent's statement, and the super user's putting it;
    `/v1/agents` holding the call's group alone on a grange with two; no route
    answered unsigned on the bridge address, and `GET /health` alone answered
    unsigned on loopback; the 503 of a stale image and the 413 of an oversized
    body before the signature is looked at, and 404 and 405 after it; and
    `signature_refusals` counting each 401.
  - Unit tests of read-only agents: an entry and its removal well formed,
    verified, and remembered apart from lead agents'; an entry with both names,
    and one with neither, refused; an entry of each kind failing to verify when
    its name is changed for the other's; the cap; the digest, and a repair that
    brings an entry and a removal; a push on a higher serial; a call under a
    newer key taken and under the older refused; and a call under a removed key
    refused.
  - The replay of the example of 5.7, step by step, and of 4.6 and 5.6 as they
    now stand.
  - The plain driver (R10.2) signs every call it makes, with the super user key
    it made for the run, and has two more scenarios. In one a read-only agent's
    key is made, its call is answered by every grange within the 5 seconds of
    R6.14, its put is refused, and after its removal its call is refused by
    every grange. In the other an unsigned call is refused by every grange
    whatever it asks, `/health` through the published port included, while
    each container's own health check still finds its grange healthy (R5.48).
    The driver of R10.3 signs its calls the same way, and makes the same check
    of an unsigned call through a port that a sidecar publishes. A driver has
    `tools/grange_call.py` sign inside the image and sends the call itself,
    and sends one signed call again for up to 30 seconds, to any grange of the
    group, which R5.46 allows.
  - The compose file is checked for one published port, on the address
    `GRANGE_PUBLISH_ADDRESS` gives and on `127.0.0.1` when that is unset
    (R9.14), and the check of R8.1 for refusing a value that is not an IPv4
    address.
  - `tools/grange_call.py` (R8.19), on a host whose `openssl` is 3.5 or later,
    as R10.8 has it for the other tools: a call it signs for each kind of key
    taken by an in-process grange, and no passphrase or private key in what it
    prints.
  - The time for a request (R5.49), on an in-process local API with real
    sockets and the times made short: a request sent a byte at a time, by its
    request line, its headers, or its body, hung up on once the time for the
    whole has passed, with nothing taken and nothing counted; the same caller
    still connected to a listener with no such limit; a caller that sends
    nothing hung up on after the silence, as before; a request sent whole
    answered; and a long poll held past the limit answered.
  - A check by hand before the tag moves, on Docker Desktop for Mac and on
    Docker Engine on Linux. With the port opened, a signed call from a second
    machine is answered and an unsigned one refused. With it closed, the second
    machine cannot connect. What address a call arrives from is written down
    for each runtime (R3.13). Don did it on Docker Desktop for Mac on
    2026-12-27, with `GRANGE_PUBLISH_ADDRESS=0.0.0.0`, and all three came out
    so; the address the calls arrived from was not noted. Docker Engine on
    Linux is still to be checked.
- **R10.10** The encrypted port (R3.15, R5.50 to R5.53, R8.20).
  - Unit tests inside the image, for its OpenSSL: a client offering
    X25519MLKEM768 connects with TLS 1.3; one offering only X25519, one
    offering TLS 1.2 alone, and one that cannot check an ML-DSA-44 signature
    are each refused in the handshake; a request in plain HTTP gets no answer
    and its connection is closed; the certificate carries the key in the volume,
    and the hash `/v1/mesh` gives is that key's; a key is made at the first
    start and the same one used at the next; `make new-tls-key` gives a new
    hash; calls follow one another on one connection, each checked on its own,
    an unsigned call after a signed one refused; a connection that has taken
    a signed call is closed after 300 seconds with no other, and one that has
    taken none and sends nothing, or whose handshake does not finish, after
    40; and the time for a request (R5.49) counts the handshake in the first
    and starts again with each later one.
  - Unit tests of the tools on a host whose Python is built on OpenSSL 3.5 or
    later, as R10.8 has it: a first connection asks and keeps the hash, a
    second asks nothing, a changed key is refused with both hashes and nothing
    sent, a key not confirmed sends nothing, the program of R8.17 with no key
    confirmed stops and with one given goes on, and a file of R8.20 that others
    can read stops each tool.
  - The plain driver (R10.2) and the driver of R10.3 make every call over the
    encrypted port, from a container of the image under test (R8.8), holding
    each grange to the key its log gives, and check that each container's own
    health check finds its grange healthy over it (R5.48). The plain driver
    has two more scenarios: a client of a kind refused above is refused by
    every grange, and a call in plain HTTP gets no answer from any.
  - The compose file is checked for the volume `grange-tls`, mounted by the
    grange alone.
  - A check by hand before the tag moves, on Docker Desktop for Mac and on
    Docker Engine on Linux: frolic and grange-viz each ask on first use, on
    the grange's machine and from a second one with the port opened (R8.18),
    and after the volume is removed each refuses the grange with both hashes
    until the new key is confirmed.

## 11. Decision log

| # | decision | chosen | alternatives considered |
|---|---|---|---|
| 1 | status unit | owner, name, state triple from farm | name:state only; richer record with repo and branch (v2) |
| 2 | state vocabulary | farm's raw states, unchanged | grange normalizes; free-form |
| 3 | language and transport | Python, HTTP and JSON gossip | Python with a framework; Go with memberlist |
| 4 | stale image | refuse everything | serve local board only; serve with flag |
| 5 | grange id | configured in `.env` | tailnet hostname; random per start |
| 6 | control server | headscale, operated separately | Tailscale hosted (paid plan, tagged device limits) |
| 7 | join | reusable tagged pre-auth key in `.env` | interactive login; OAuth client (Tailscale hosted only) |
| 8 | peer discovery | by tag | static seeds; both |
| 9 | local port | fixed, in `.env` | Docker-assigned with label discovery |
| 10 | propagation target | under 5 seconds | under 30 seconds; minutes |
| 11 | peer expiry | about 60 seconds | 15 seconds; 2 to 3 minutes |
| 12 | privacy filter | farm filters before pushing; grange has no filter | all sessions; grange filters |
| 13 | headscale in repo | separate; local test container only | full deployment in repo |
| 14 | farm silent | keep last agents, flag stale | empty list after timeout; rewrite state to unknown |
| 15 | groups | single group, name reserved in protocol | multiple groups in v1 |
| 16 | local testing | plain-network mode and headscale mode | one or the other |
| 17 | visibility | JSON only | `make status`; HTML page |
| 18 | mesh secret | none; tailnet identity | shared token; key list via gossip; key id via kill-switch |
| 19 | version split (review D1) | `rev` for content, `counter` for liveness, both in the digest | one counter for both |
| 20 | contract handoff (D2) | phase 8, as planned | earlier handoff |
| 21 | team control server (D3; owner settled 2026-11-18) | outside this repo; needed only by phase 8; Don stands it up, date open | deployment in repo |
| 22 | how work lands (D4; landing rule spelled out 2026-11-18, moved to `develop` the same day) | plain commits on `develop` once tests pass; no pull requests, no merge commits; `main` is fast-forwarded to `develop` on Don's word; either branch is pushed only on his word | pull requests; landing directly on `main`, the rule until `develop` was made |
| 23 | moving the tag (D5) | by hand | GitHub Actions on merge |
| 24 | runtimes (D6) | Docker Desktop for Mac and Docker Engine on Linux | Mac only |
| 25 | names (D7) | `agent-grange` for tag, project, label; renamed in phase 0 | keep `agentic-grange` |
| 26 | owner placement (D8) | on every agent entry | lifted to the record |
| 27 | label and organization names | `agent-grange.service`; no organization name anywhere in the repo | keep the prefixed label |
| 28 | test runner (review pass 2) | the built image with tests bind-mounted; host run optional | host interpreter |
| 29 | incarnation healing after expiry (pass 2; confirmed by Don 2026-11-18) | claim narrowed: heals while a peer still holds the old record, otherwise absent until `FORGET_SECONDS` pass | list remembered versions in digests, which needs a marker so they are not merged as live |
| 30 | restart after a reboot (review pass 3, Don) | no automatic restart; `make up` brings the grange back | restart policy on the containers |
| 31 | comparing farm pushes (pass 3; confirmed by Don 2026-11-18) | the same entries in any order are the same list | exact ordered comparison, with farm required to keep a stable order |
| 32 | long-poll `wait` (pass 3; confirmed by Don 2026-11-18) | defaults to 30 seconds, its maximum | no default; answer immediately when `wait` is absent |
| 33 | resume detection, R6.22 (Don, 2026-11-18) | kept; it looks for a jump in the monotonic clock only, and ages follow that clock whatever it does | strike it; also watch the wall clock |
| 34 | `GRANGE_ID` rule (pass 3; confirmed by Don 2026-11-18) | 1 to 56 characters from lowercase letters, digits, and hyphens, no leading or trailing hyphen | any string, refusing only a missing id |
| 35 | where grange-viz gets its data (Don, 2026-12-03) | everything it shows comes through the grange's local API, and it uses no Docker access | grange-viz runs commands in the sidecar through Docker; grange serves only what it alone knows and grange-viz reads the sidecar itself |
| 36 | shape of the views (Don, 2026-12-03) | three routes, split by whose knowledge it is: `/v1/mesh`, `/v1/tailnet`, `/v1/tailnet/ping` | one answer carrying everything |
| 37 | the views while the image is stale (Don, 2026-12-03) | 503, like every route | the tailnet routes keep answering, since they relay the sidecar only |
| 38 | reading the sidecar for grange-viz (2026-12-03) | when asked, with a read reused for 2 seconds; a ping only when one is requested | a reader on a 5-second timer in every grange; grange pinging each peer in turn |
| 39 | access to the sidecar (Don, 2026-12-03) | only the grange reaches it; a rule on what this repository ships (R9.14), checked by a test | no rule |
| 40 | hardening the sidecar's container (Don, 2026-12-03) | done as a separate branch built on the work of section 5.5, with its own requirement text | part of the same change; not done |
| 41 | what hardening the sidecar includes (Don, 2026-12-03) | read-only root filesystem, `no-new-privileges`, only `NET_ADMIN` and `NET_RAW`, limits of 512 MiB and 256 processes, the image pinned by digest; still root with the tun device | userspace networking, so the client needs no root: the grange could not then share its interface; an image of our own without a shell: the stock image's start-up uses its own tools; `NET_ADMIN` alone: the client's firewall rules need `NET_RAW` too |
| 42 | the other two containers (Don, 2026-12-03) | `grange` and `check` get the read-only filesystem, `no-new-privileges`, and no capabilities; the grange is also limited to 256 MiB and 256 processes, added the same day once R8.15 had explained its container's memory | leave them as they are; no limit on the grange, the first choice while its memory use was not understood |
| 43 | compiled Python files (2026-12-03) | compiled when the image is built, the standard library's included, and never written at run time | leave the base image as it comes, which recompiled on every start and filled the kernel's cache with failed saves; only tell Python not to save, which stops the cache growing but still recompiles on every healthcheck; a longer healthcheck interval, which only slows the growth |
| 44 | ids from other granges (2026-12-16) | held to the rule for `GRANGE_ID`, the whole message refused with 400 | any text, as before, leaving each program that shows an id to clean it; drop only the entry or record with the bad id, which hides from its sender that it was refused; the same for `owner`, `name`, and `state`, which R4.1 passes through as they come |
| 45 | where a grange's signed key travels (2026-12-17) | in that grange's own record, as a content field, put to the grange it is for | a list of every grange's entry in each gossip message, which at 100 granges is about 500 KB a message against the budget of R6.15 and needs a merge rule of its own; the super user's key in each message, which any device with the tag could replace, so it is in `.env` |
| 46 | an entry from another grange that is not verified (Don, 2026-12-17) | the whole message refused with 403, and nothing in it merged | store and relay it and show no key, the first draft, which fitted only while granges could differ in their super user key; drop the entry and keep the record, which breaks R4.9 |
| 47 | a key entry across a restart (2026-12-17) | not kept; put again | a volume for the grange, which stores nothing on disk; the entry in `.env` as well |
| 48 | the protocol version (2026-12-17) | `proto` becomes 2: a record and a message each have a new field | stay at 1 with the fields optional, where a grange built before the change relays a record without its entry under the same version |
| 49 | checking a signature (2026-12-17) | the OpenSSL library already in the image, through `ctypes` | install a cryptography package, which would be the image's first dependency; ML-DSA written in Python in this repo |
| 50 | one super user key for a mesh (Don, 2026-12-17) | a hash of the key in the top section of every gossip message; a grange with a different one is refused with 409, as with another group | not enforced, each grange showing only the keys its own super user signed, the first draft; a kept list of refused granges, which would go on refusing a grange after its `.env` was corrected |
| 51 | the signature scheme (Don, 2026-12-17) | ML-DSA-44 (FIPS 204) for the super user's key and for each grange's, so that the mesh's signatures are post-quantum | Ed25519, the first draft, with 32-byte keys and 64-byte signatures against 1312 and 2420, and not post-quantum; both schemes at once, which is two things to keep right; ML-DSA-65 or 87, which are larger still |
| 52 | telling a grange's newer key from its older (Don, 2026-12-22) | a serial in the signed fields; each grange remembers the highest it has taken for each id and takes none lower | nothing, the first form, where a replaced key could be put back on every board; an expiry time in the entry, which needs clocks that agree and a new entry before each one runs out; a signed list of withdrawn keys, which is a second thing to gossip and to merge; refusing an equal serial with another key, which splits the mesh by which entry reached each grange first |
| 53 | an older entry in a body (2026-12-22) | the whole message refused with 403 when the body would otherwise be taken; a late body passed over as before | refuse every message that holds an older entry, which refuses the late bodies of a working mesh; skip the body and say nothing, which hides from its sender why its record is on no board, as in decision 44 |
| 54 | the form of the signed text (2026-12-22) | the serial is a fifth line, and `format_version` stays 1 and `proto` 2 | `format_version` 2 and `proto` 3, which would mark a change from a form that no release has carried |
| 55 | the names of the signed fields (Don, 2026-12-22) | `format_version`, `group`, `grange`, `key_serial`, `public_key`; `group` and `grange` as a record names them, since they must equal the record's | `v`, `serial`, and `key`, the first form, where a record's entry read `key.signed.key`; `grange_id` and `mesh_group`, which would differ from the record's names for the same things |
| 56 | showing what gossip carries about a grange (Don, 2026-12-22) | a fourth local route, `GET /v1/mesh/gossip?grange=<id>`, which answers with one gossip message: the full digest and that grange's record whole | the viewer building it from `/v1/mesh` and `/v1/agents`, which shows the viewer's own reading and misses any field the protocol gains later; a capture of messages sent and received, which is traffic to keep and a history to bound; the record alone, without the top section and the digest that travel with it; every record at once, which is `/v1/agents` again in another shape |
| 57 | how a sidecar stands with the control server (Don, 2026-12-22) | two more fields in `/v1/tailnet`, `online` and `tagged`, both of the sidecar's own device and both already in the status the route reads; and `state` is `no-control` when `online` is false | a new route, for two values the existing answer has room for; `state` from health warnings alone, as before, which would have stayed `ok` for the two minutes watched after the control server stopped; `last_seen_age_s` for each device, which the daemon does not give: with the pinned client against headscale 0.29.7 a device's `LastSeen` was the zero time while it was online and 70 seconds after it went offline, though headscale itself held the time; the sidecar's key expiry, which tagged devices do not have |
| 58 | how an entry reaches its grange (Don, 2026-12-23) | put to any grange and carried there by gossip, beside the records; the grange it is for takes it under the rules of `PUT /v1/key`, whichever grange it came through | put only to the grange it is for, decision 45, which has every teammate hold an entry file and put it after each restart; a list of every grange's entry in every message, which decision 45 already turned down for its size |
| 59 | a key entry across a restart (Don, 2026-12-23) | every grange remembers the newest entry it has taken for each grange id, and sends a grange its own when that grange's record does not show it; a restart heals itself | not kept and put again by hand, decision 47; a volume for the grange, which stores nothing on disk; the restarted grange asking for its entry, which is one more kind of message where the answer to its first repair request already serves |
| 60 | an older entry beside the records (2026-12-23) | passed over, with no refusal and no count | refused with 403 as an older entry in a record is (decision 53), which would refuse the late offers of a working mesh; taken when its serial is equal, which would pass two entries with one serial back and forth between granges |
| 61 | the name of the list beside the records (2026-12-23) | `key_entries`, in the gossip message and in `/v1/mesh` | `keys`, which says less; one entry in a field of its own, which leaves no room to hand on entries for other granges |
| 62 | what a record's entry is held against (2026-12-23) | the highest serial that grange's own record has shown | the newest entry remembered, the first form of this change: a grange learns of a new entry before the grange it is for has taken it, and would refuse that grange's current record in between; leaving bodies with an older entry out of what is sent, which helps only a sender that already knows of the newer one |
| 63 | a hand-on that is lost (2026-12-23) | the entry is pushed to its grange again at each discovery refresh while it is owed, and handed on again when it is put again | nothing more, the first form of this change, where two neighbours in a quiet mesh may not exchange again for a long time and putting the entry a second time did nothing; every entry still owed in every repair, which is 5 KB every three seconds for each one while its grange is away |
| 64 | who makes a grange's key, and with what (Don, 2026-12-23) | the super user makes every grange's key pair and keeps the private keys, each with its own passphrase, in a password manager; a tool on the super user's machine makes the pair, signs the entry, and puts it to the local grange, and makes an entry again from a private key file | each owner making their own pair and sending the public key to be signed, where the super user never holds another's private key; signing by hand with `openssl`, which means building the signed text and the JSON exactly right each time; a tool that reads or writes the password manager itself, which ties it to one product and gives it the reach of the whole vault; keeping the entry files to put again, where the private key is what the super user keeps anyway; private keys with no passphrase, which a backup can copy in the minutes before the file is deleted |
| 65 | what a board rests on (Don, 2026-12-23) | signatures: a lead agent signs its list of agents as a statement, with a key its group's super user signed, and a grange checks signatures and makes none (R3.11) | the tailnet's word alone, decision 18, where any device with the tag could put any agents on every board; each grange signing its own record, which puts a private key in every grange |
| 66 | what a key names (Don, 2026-12-23) | a lead agent, which puts its statements to any grange of its group (R3.12); every grange of the group remembers every lead agent's key entry | a grange, as up to 1.1.0, with the delivery of an entry to the grange it is for (decisions 45, 47, 53, and 58 to 63), all of which goes with the need for it |
| 67 | what a grange says of itself (Don, 2026-12-23) | one entry in `granges`, its id with `[incarnation, counter, leaving]`, under one rule for what is newer | a record with a digest entry beside it and `rev` for content, decision 19, which made sense while a record held agents and a key; objects with named fields, about twice the size in a list that goes out every 3 seconds; `proto` and the group repeated in every record |
| 68 | the shape of a gossip message (Don, 2026-12-23) | `proto`, and one group object with the group's `name`, its `group_superuser_public_key_hash`, the `sending_grange`, and that group's gossip | the group as a name at the top, with the super user key's hash and the sender beside it, decision 50; a list of group objects in one message; granges listed once for every group, which says each grange's liveness once but lets every grange hear of every other and no longer keeps a trial build apart |
| 69 | groups (Don, 2026-12-23) | a grange may carry several, each a mesh of its own with its own super user, and each sending its own messages | one group with the name reserved, decision 15; one super user for every group a grange carries |
| 70 | how a grange is told its groups (Don, 2026-12-23) | `GRANGE_GROUPS` in `.env`, one JSON object of group names and super user keys, with `GRANGE_GROUP` and `GRANGE_SUPERUSER_PUBLIC_KEY` read when it is empty | two lists kept in the same order by hand; `name=key` pairs with commas between them; a line for each group, which compose cannot pass on without passing the whole `.env` |
| 71 | when a statement expires (Don, 2026-12-23) | at `expires_at`, a time in milliseconds since 1970 that the lead agent signs, at most 72 hours ahead; a grange drops what has expired and takes nothing already expired | a length of time with an unsigned age passed from grange to grange, which compared no clocks but let a device with the tag give a dying statement one more term; a statement that stands until replaced, with an unsigned count, where such a device could keep a lead agent that has gone on every board; `farm_stale`, decision 14, which a grange set for its own farm; a ceiling of one hour |
| 72 | the group in a statement (Don, 2026-12-23) | in the signed text, as in a key entry | left out, as it was for a few hours so that a lead agent need not know its group: with a super user for each group, a statement could then be carried into a second group whose super user had signed the same key |
| 73 | an agent's fields (Don, 2026-12-23) | `github_account`, `agent_name`, and `state`; a lead agent may write any account | `owner` and `name`, decisions 1 and 26; `lead_agent` repeated in every agent, which the signed statement already gives; the accounts a lead agent may use named in its key entry |
| 74 | names (Don, 2026-12-23) | `sending_grange`, `granges`, `lead_agent`, `key_serial`, `statement_serial`, `expires_at`, `lead_agent_digest`, `lead_agent_statements`, `lead_agents`, `group_superuser_public_key_hash`, `PUT /v1/statement`, `rejected.statement` | `from`, which had to be explained twice; `digest` and `grange_digest`; `team`; `stands_for_s`; `superuser_public_key_hash`; `grange` in a key entry, decision 55 |
| 75 | who makes a lead agent's key pair (Don, 2026-12-23) | its group's super user, as decision 64 has it, who gets the private key to the lead agent's user over a secure side channel; the user keeps it in a password manager | the user making the pair and sending only the public key to be signed, where the super user never holds a key that can speak for another's agents |
| 76 | the board (Don, 2026-12-23) | by group and by lead agent, with the one time `expires_at` | by grange, as up to 1.1.0; a count of the seconds left beside the time |
| 77 | the change-over (Don, 2026-12-23) | none planned: one release, 1.2.0, with `proto` 3, and everything breaks while it is rolled out | a mesh with no super user key keeping the unsigned records of 1.1.0, which is two paths to keep right |
| 78 | the views, with groups (2026-12-23) | `/v1/mesh` and `/v1/mesh/gossip` are each about one group, named by `group=`, and the second is asked by lead agent | one answer holding every group, which changes the shape of every field grange-viz reads; asking by grange, decision 56, when a grange's own entry is now three values |
| 79 | a program that signs a list (2026-12-23) | `tools/grange_statement.py`, for the tests and for a lead agent that has nothing of its own (R8.17) | none, with the tests keeping a stand-in that signs in their own code and every lead agent writing its own |
| 80 | a grange asked about a group it does not carry (Don, 2026-12-23) | answers 409 and names the groups it does carry; the sender does not ask that address about the group again until the grange is seen to have started again | 409 alone, with the address marked failed and tried again at every discovery refresh, so that two granges with different groups refuse each other every 30 seconds for good, and it shows in both counts and in the viewer as a fault |
| 81 | two things known and left as they are (Don, 2026-12-23) | a grange that has just started takes an old statement that has not yet expired, for as long as the 72 hours of decision 71 allow; and every change of an agent's state is a new signed statement to every grange | a lower ceiling, or the serials kept across a restart, which grange has no disk for; the changes of a second or so bundled into one statement by whatever signs |
| 82 | an entry made again for a key that has not changed (Don, 2026-12-23) | keeps its serial; a new serial is for a new key | the next serial every time, the first form of the tool, where a running lead agent's statements were refused until it signed with the new serial, since a statement names the serial of its key |
| 83 | which peer a repair goes to (Don, 2026-12-23; found by a test while 1.2.0 was built) | any live peer, drawn uniformly, neighbours included | a live peer that is not a neighbour, the rule of releases 1.0.0 to 1.1.0: with exactly `FANOUT` + 2 granges live each grange has one such peer, and about one arrangement in seven left two sides that never exchanged a heartbeat and expired each other for good (R6.10) |
| 84 | when the tag of a device is checked (Don, 2026-12-23) | before anything its request says is read, so a device without the tag gets the same 403 whatever it sends (R5.13) | after the `proto`, the group, the super user key, and the schema, as the code first had it, where the answers told such a device all four |
| 85 | what a refused put says (Don, 2026-12-23, and for the names) | the words as `error`, a code as `refusal_reason`, and each number as a field of its own (R5.42) | words alone, which the lead agent's program had to match to know what to do next |
| 86 | how many granges a user runs (Don, 2026-12-26) | one, or as many as they want, each with an id of its own and on a machine of its own; a grange has no key, and what a user holds is a lead agent's private key (R3.1, R9.21) | one grange for each user, as R3.1 had it from the first text, when a grange's id was also the name its agents went under |
| 87 | removing a lead agent's key (Don, 2026-12-26) | a removal: a key entry with no key and a higher serial, signed by the group's super user, carried by gossip, and remembered by every grange as that lead agent's newest entry. The removed entry is refused as older, and a later entry with a higher serial gives the lead agent a key again (R4.23) | forgetting the entry on one grange with no signature, which the next grange undoes within seconds and any program on the machine could ask for; retiring the id for good; remembering the removal for a set time and then taking the old entry again, or not remembering it at all; an entry with the next serial and a key that nobody holds, as R9.17 had it, which leaves the lead agent looking like any other |
| 88 | how a removal is sent and written (Don, 2026-12-26) | `DELETE /v1/key` with the removal as its body (R5.43); `"public_key": null` in the signed fields; and `make remove-key`, which signs one and sends it (R8.16) | `PUT /v1/key` taking a removal as one more entry, and `PUT /v1/key/removal`; a field `key_removed` or `removed` in place of `public_key`; the route alone, with the command left for later |
| 89 | the names a removal brings (Don, 2026-12-26) | `public_key_hash` for each lead agent in `/v1/mesh`, `null` after a removal (R5.20); the refusal codes `key_removed` for a statement and `key_serial_not_higher` for a removal (R5.42) | `key_removed` or `has_public_key` as a true or false field in `/v1/mesh`; `no_key_entry` and `key_serial_lower`, the codes there were, used for these too |
| 90 | the release and the protocol number (Don, 2026-12-26) | release 1.3.0, with `proto` 4, so that granges of two releases refuse each other with 409 and count it (R5.11); the number became 5 before the release went out, with signed calls in it (decisions 101, 105) | `proto` left at 3, where a grange of 1.2.0 refuses a message with a removal in it as malformed |
| 91 | when the key tool counts what the local grange remembers (Don, 2026-12-27; found in the review of the change) | only when the local grange has had a successful exchange about the group in the last 30 seconds, or no peer may carry the group; otherwise it waits up to 15 seconds and then stops before it makes or signs anything, unless `SERIAL=` is given (R8.16) | counting it always, as the change first had it, where a grange cut off from the group could lead the tool to give a removal a serial that the other granges already hold, so that they pass it over while the super user is told it is spreading; saying so and signing all the same; stopping only for a grange that remembers nothing for the lead agent |
| 92 | what an entry with a key and the serial of a removal does (Don, 2026-12-27; found in the review of the change) | it does not take the removal's place: put, it is refused with 409 and `key_serial_not_higher`, and from gossip it is passed over, so a removal gives way only to a higher serial (R4.14, R4.23, R5.29, R5.42) | taken in the removal's place as the one put last, as the change first had it, which gave the lead agent its key back on the grange it was put to while every other grange kept the removal; a refusal code of its own |
| 93 | who may call a grange's local API (Don, 2026-12-27) | every call is signed by a key the grange can check, a lead agent's, a read-only agent's, or its group's super user's, and always, whatever address the port is published on (R3.13, R5.44 to R5.46). The grange's own health check is the one call answered unsigned (R5.48) | no authentication, as up to release 1.2.0, where any process on the machine read the board (R9.9); a signature asked of calls from other machines alone, which a grange cannot tell from its own machine's on Docker Desktop for Mac, and which leaves two ways in to keep right |
| 94 | a key for a program that only reads (Don, 2026-12-27) | a read-only agent: a key for each such program, the same ML-DSA-44 key a lead agent has, signed by the same super user, in an entry of its own kind; a grange refuses it every call that writes (R3.14, R4.24, R5.47) | one key shared by every reader, which cannot be taken from one of them alone; a reader calling under its user's lead agent's key, which also puts statements; another kind of signature for readers |
| 95 | a ping under a read-only agent's key (Don, 2026-12-27) | allowed: it changes nothing a grange holds, and grange-viz sends it (R5.47) | refused as a call that is not a read, which leaves grange-viz needing a lead agent's key |
| 96 | reaching a grange from another machine (Don, 2026-12-27) | the port the grange already publishes, opened by `GRANGE_PUBLISH_ADDRESS` in `.env` and closed unless that is set (R8.18); it is release 1.4.0, after signed calls (decision 105) | a second listener on the tailnet with a rule of its own at the control server, which was the first plan and not what Don meant; grange-viz reaching another machine's grange through an SSH tunnel only, as decided on 2026-12-03 |
| 97 | what a signed call leaves unprotected (Don, 2026-12-27) | the answer is neither encrypted nor signed, and that is recorded as a limit: the port is opened only on a network its user trusts (R9.22) | TLS on the port, which puts a certificate's private key in a grange (R3.11) and still leaves a caller to tell one grange's certificate from another's |
| 98 | how a call is signed (approved by Don, 2026-12-27) | six headers and a signed text of nine lines with a first line of its own, checked for every call, with the time of signing held to 60 seconds either way (R5.44 to R5.46) | a sign-in answered with a token, which a grange would have to make and remember (R3.11); the signed fields as JSON in one header; a list of calls already seen, to refuse one sent twice |
| 99 | what a call is answered for (Don, 2026-12-27) | the group it is signed for and no other: `/v1/agents` gives that one group, `group=` may only repeat it, and a refusal names no other group (R5.5, R5.19, R5.47) | every group a grange carries to any key it can check, so that a key signed by one group's super user reads the board of another |
| 100 | read-only agents among the keys a grange remembers (approved by Don, 2026-12-27) | named apart from lead agents, each kind with its own ids, serials, and cap; a first line of its own in the signed text; carried by gossip in `key_entries`, with `read_only_agent_digest` beside the digest of lead agents (R4.24, R5.40) | one list of ids with a field that says the kind, where an entry of one kind could replace or remove the other's; entries of read-only agents kept by the one grange they were put to, where a removal reaches no other |
| 101 | the protocol number and the names (approved by Don, 2026-12-27) | `proto` 5, since a message carries `read_only_agent_digest`, and entries that a grange with `proto` 4 refuses as malformed. It was approved under the name of release 1.4.0, which became 1.3.0 (decision 105); and the names the revision brings: `read_only_agent`, `read_only_agents`, `read_only_agent_digest`, the six headers of R5.44, the refusal codes of R5.46 and R5.47, `signature_refusals`, `GRANGE_PUBLISH_ADDRESS`, `READ_ONLY=1`, and `tools/grange_call.py` | `proto` left at 4 |
| 102 | how often the tool of R8.16 asks for the super user key's passphrase (Don, 2026-12-27) | three times in a run, once at each signature by that key: the call that reads, the entry or removal, and the call that puts it. That is accepted for now | once in a run, which means the tool reading the passphrase itself and handing it to `openssl`, or a copy of the key with no passphrase kept for the run; R8.16 rules out both |
| 103 | what goes to a program's user with its private key (Don, 2026-12-27) | the entry file as well. It is no secret, and it says the group, the kind of key, the id, and the serial, which are what a call is signed under (R5.44), so a program reads them from it and can turn away a key of the wrong kind before it signs anything (R8.16, R9.21) | the private key alone, as Don had it on 2026-12-23 when nothing read the file: each user then types the four into each program, a slip shows only as a refused call, and a program that only reads cannot tell a super user's key from a read-only agent's |
| 104 | what `groups` in `/v1/mesh` names (Don, 2026-12-27) | the call's own group and no other, in a list as before (R5.20) | every group this grange carries, as up to release 1.2.0, which told a key signed into one group the names of the others; the field left out, which breaks a reader that expects a list |
| 105 | which release holds what (Don, 2026-12-27) | 1.3.0 is the removal of a key, signed calls, and read-only agents, with the port still on the machine's loopback; 1.4.0 opens the port to other machines (R8.18); 1.5.0 encrypts it. `proto` is 5 in 1.3.0: 4 was the number of the build with the removal alone, which was on `develop` and never tagged | 1.3.0 for the removal alone and 1.4.0 for signed calls together with the opened port, as each was first written; the opened port in the same release as signed calls, which would hold that release back for the check by hand of R10.9 |
| 106 | how long a caller has to send a request (Don, 2026-12-27) | 60 seconds for a request as a whole, the request line, the headers, and the body, on the local API; then the grange hangs up. The time a long poll is held does not count (R5.49) | no limit but the 40 seconds a read waits, as up to release 1.3.0, which a caller that sends a byte now and then never meets (found in the review of 1.3.0, R9.24); a limit that also counts the time a long poll is held, which would cut every long poll short; the same limit on the gossip listener, which only tagged devices reach and which nothing asked for |
| 107 | encrypting the port (Don, 2026-12-27) | release 1.5.0: TLS 1.3 on the one port there is, for calls from the grange's machine as from others, and nothing answered in plain text but one refusal (R3.15, R5.50) | decision 97's recorded limit, kept; HTTPS for other machines alone, on a second port, with loopback left on HTTP; encrypting gossip as well, which the tailnet's WireGuard does for now (R9.18) |
| 108 | how a caller tells one grange's key from another's (Don, 2026-12-27) | each grange makes its own TLS key at its first start and keeps it in a volume, and each caller confirms its hash once for each address, as `ssh` does, every program asking a person on first use (R5.51, R5.52) | the group's super user signing a certificate for each grange, so that a caller trusts one authority for its group; public names and a public authority, for granges that have a name; the programs on the grange's machine reading the hash from a file that `make up` writes, and asking nobody |
| 109 | post-quantum on the port (Don, 2026-12-27) | the hybrid key exchange X25519MLKEM768 and no other, and a TLS key that is ML-DSA-44 (R5.50) | X25519MLKEM768 offered first, with a classical exchange allowed after it; an ECDSA P-256 key, which more TLS libraries take, since a key that proves a grange at the moment of connecting is not open to a later quantum computer |
| 110 | a grange holding a key (Don, 2026-12-27) | R3.11 narrowed: a grange holds its own TLS key, which signs only the start of a connection, and still none that a statement, a key entry, or a call rests on | a proxy beside the grange that ends the encryption and holds the key, which keeps the letter of R3.11 and not its reason |
| 111 | connections kept open (Don, 2026-12-27) | one connection for one call after another, since programs call often in a session (R5.53) | a connection, and a handshake, for every call, as up to release 1.4.0 |
| 112 | the image's Python (Don, 2026-12-27) | `python:3.15-slim`, whose `ssl` module holds one connection to one key exchange (R8.2) | `python:3.12-slim` with the exchange set for the whole process in OpenSSL's configuration, which would have held the freshness check's connection to GitHub to it too |
| 113 | breaking every caller at once (Don, 2026-12-27) | accepted: a program of release 1.4.0 or earlier cannot call a grange of 1.5.0, so farm, frolic, grange-viz, every lead agent's own program, and the tools change with this release | a release that serves HTTP and HTTPS together for a while |
| 114 | the names and the numbers (put to Don as a draft, and settled by him, 2026-12-27) | `tls_public_key_hash`, the volume `grange-tls`, `make new-tls-key`, the file `~/.agent-grange/known_granges`, and `--tls-key-hash`, which gives a tool the hash to hold a grange to (R5.51, R8.20); a connection kept open for 300 seconds with no call, once a signed call has been taken on it, and closed after 40 seconds with no call until then (R5.53); a connection in plain HTTP closed with no answer (R5.50); a certificate made at every start and good for a year (R5.51); a program with no person there confirming no key itself (R5.52) | 60 seconds with no call, as the draft had it; the 300 seconds from the handshake on, which would let a caller with no key hold a connection for 300 where R9.24 holds it to 40; one `400` in plain text that says the port speaks HTTPS, as the draft had it; a certificate kept in the volume with the key, and renewed |

## 12. Open items

- When Don stands up the team headscale server. He owns it; no date is set.
  Needed before phase 8.
- Don's go-ahead, in the session doing the work, for the two pushes in the
  phase 0 rename: creating `agent-grange-latest` on origin and later deleting
  `agentic-grange-latest`.
- The exact local API paths and headers of the Tailscale daemon used for
  discovery and whois, settled by the phase 5 spike against the pinned client
  version.
- The check by hand of the hardened pair on Docker Desktop for Mac, with one
  sleep and wake (R10.7), on Don's machine before the tag moves.
- The idle traffic of R6.15 does not fit its budget at the design size. The
  arithmetic put it at about 10.4 KB per second against 10. The simulation of
  R10.5, in the all-alive hour with no change in any list, measured 11,084
  bytes per second for a grange on average and 18,739 for the worst grange in
  its worst minute, sent plus received, with 150 bytes of HTTP overhead for
  each request and each response; its ids are four characters, and real ones
  would add about 0.8 KB per second. The traffic assertions of the all-alive
  runs fail on this and are left as R6.15 has them. What gives way is Don's to
  say: the budget moves, or statements stand for longer at that size, or a
  repair carries less. At six granges the same traffic is about 0.6 KB per
  second. Read-only agents add to this, and no run measures it yet. Each is
  about 17 bytes in `read_only_agent_digest`, which every repair carries both
  ways, so 300 of them, three programs for each of 100 users, add about 5 KB to
  a repair message and about 7 KB per second to a grange. Their keys change
  seldom, so carrying that digest in one repair in ten would cut it to a tenth,
  at the price of a removal that a grange missed reaching it in 30 seconds and
  not in 3. With no read-only agent at all the digest is still sent, empty,
  and is 28 bytes in each repair request and each answer. That was enough to
  take a third run over the budget: in the hour with half the granges dead,
  the worst grange in its worst minute measured 9,994 bytes per second
  before the digest was added, six under, and 10,041 with it, forty-one over,
  so the
  traffic assertion of that run fails too (2026-12-27), and is left failing
  with the other two (Don, that day). Leaving the digest out of a repair when
  it is empty would undo that for a group with no read-only agent, and for no
  other.
- What a false entry in `granges` does to how fast statements spread (R4.22).
  No run of the simulation measures it yet.
- What program a lead agent is in the first rollout: farm with a key, or the
  program of R8.17 beside it, signing what farm reports. That is outside this
  repo, and it is needed before any board shows an agent.
- Whether Docker Desktop for Mac publishes the port on one address of the
  machine, as Docker Engine on Linux does. The check by hand of R10.9 was done
  on the Mac with `0.0.0.0`, which is every address, so it does not say. A
  check with one address of the machine settles it, before
  `GRANGE_PUBLISH_ADDRESS` is described for the Mac.
- What is left of the check by hand of the opened port (R10.9): all of it on
  Docker Engine on Linux, and on Docker Desktop for Mac the address a call
  arrives from.
- What the programs that call a grange need before the tag moves to 1.3.0: farm
  signs its calls; frolic, grange-viz, and HQ each get a read-only agent's key,
  a place to keep it, and code that signs with ML-DSA-44. That is outside this
  repo.

## 13. Revision history

- **2026-11-16** Accepted after the design interview. Farm-side filtering,
  default values, and farm heartbeat confirmed the same day.
- **2026-11-17** Revised after review. Content version `rev` split from the
  liveness `counter`; digest entry defined; push and repair uses of the gossip
  endpoint defined (R4.5, R4.9, R5.3, R5.6, R5.9, R5.10, R6.2, R6.12, R6.13).
  `farm_stale` made an origin-owned field, with the never-pushed case defined
  (R6.3). Long-poll wait condition corrected to `after` equal to the cursor
  (R5.8). Incarnation correction and duplicate id detection added (R4.8).
  Neighbours changed from consecutive ring entries to successor plus
  pseudo-random picks from the live set; live set, address-to-id binding, and
  timeouts defined (R6.10, R6.19, R6.20). Forwarding made event-driven (R6.11,
  R6.12). Startup exchange bounded (6.1, R6.1). Traffic budget stated as sent
  plus received and moved from the harness to the simulation (R6.15, R10.5).
  Gossip caps and `/health` counters added (R5.17, R5.14). Private group for
  protocol work (R6.21). Names changed to `agent-grange`, label to
  `agent-grange.service`, organization names removed (R3.9). Team control
  server status recorded (R9.0). Runtimes, non-root, host-run tests, retired
  `make query` (R8.6 to R8.8, R8.3). Pause and unpause, `FANOUT=2`, mock GitHub,
  and the ACL-open whois case added to tests (R10.2, R10.3). Owner placement
  closed (R4.2).
- **2026-11-18** Second review pass, fixes approved by Don. Incarnation
  correction triggers only on a strictly greater version, corrects once, then
  flags `duplicate_id` and stops; its healing claim narrowed to the case where
  a peer still holds the old record (R4.8, decision 29). Live set redefined so
  the online hint applies per address at all times, failed addresses are
  outside it, and a probe reaches addresses outside it (R6.10, R6.20, terms).
  Liveness refresh restricted to the stored body's incarnation, with the
  invariant stated (R4.5, R5.18). Bodies on the wire carry the sender's stored
  liveness; digest entries never readmit (4.2, R4.9, R5.10, R6.6). Resume
  detection added (R6.22, open item). Tests run inside the built image (R8.3,
  R8.8, decision 28). Simulation split into `make test-sim` hour-long runs
  with partition, return, fresh start, and duplicate id, plus a short run in
  `make test` (R10.5). Kill bound `EXPIRE_SECONDS` plus 15 and removal "about
  `EXPIRE_SECONDS`" (R10.2, R9.5). Clearing `farm_stale` is a content change
  even with an identical list (R5.3). Neighbour choice by `hashlib` ranking
  (R6.10). Senders trim to the caps (R5.17). Unit test list extended (R10.1).
- **2026-11-18, Don's manual pass.** Worked examples added for incarnation,
  `rev`, and `counter` (4.3) and for peer discovery and topology (6.4).
  Farm's filtering mechanism removed from grange's requirements, since grange
  need not know it (R5.1, R5.4, R9.12, section 7, decision 12). The 4.3
  example corrected after a trace against the rules: the counter in steps 4
  and 7, a crash instead of a clean restart in step 9, and the cursor note at
  the end.
- **2026-11-18, third review pass.** Points from the review of commit
  8083d15. Don confirmed R6.22 as written, watching the monotonic clock only
  (decision 33), and its open item is closed; step 8 of 4.3 now covers both
  a clock that runs on through sleep and one that stands still.
  Plain mode defined in one place (R6.9, 6.1 step 3). Sorted order and the
  choice of repair peer defined (R6.10). Binding by the most recent exchange
  in either direction (R6.19). A failed request defined (R6.20). First record
  delivered by the startup repairs (6.1 step 5). Farm push: reordering is not
  a change, 1 MiB cap, unknown fields dropped, 400 for malformed input (R5.1,
  R5.3, R4.4, R9.10, decision 31). Long-poll: default and cap for `wait`, 400
  for bad values, cursor moves by at least one, caution on `incarnation`
  (R5.6 to R5.8, decision 32). Board order (R5.5). `leaving` only when
  accepted (R6.5). Health fields and 403 defined (R5.12 to R5.14). Record cap
  includes the own record (R5.17). A correction is pushed like a content
  change (R6.11); the logged address may be a relay (R4.8). `GRANGE_ID` rule,
  empty means default, keys that must match across a mesh (section 7, 6.1
  step 2). Host Python for the harness drivers (R8.8, R10.2). No automatic
  restart (R8.9, decision 30). Restart scenario given a bound (R10.2).
  Landing rule spelled out (decision 22). Examples corrected to match (4.3
  steps 1 and 7 to 10; 6.4 examples 1 to 4, 6, 7).
- **2026-11-18, after the third pass.** Don confirmed the three choices made
  in that pass: farm pushes compared without regard to order (decision 31),
  the 30-second default `wait` (decision 32), and the `GRANGE_ID` rule
  (decision 34). He also took on standing up the team headscale server, with
  no date yet (R9.0, decision 21, open items), and confirmed the narrowed
  healing claim of R4.8 (decision 29). No decision in the log is left
  unconfirmed.
- **2026-11-18, approval.** Don approved this document and the plan as they
  stood at commit bb67d00. Only the status lines changed after that.
- **2026-11-18, corrections after phases 0 to 7.** Three corrections found
  while building, each agreed by Don. 4.3 step 7: the first copy of the new
  incarnation a peer receives is "counter 1, rev 1", from the startup
  repair, before farm's first push. 4.3 step 8: a 45-minute sleep outlasts
  `FORGET_SECONDS`, so the returning body is accepted whatever its counter;
  the refusal and the 13-second wait belong to a sleep under ten minutes,
  now described on its own. R8.1: the sidecar does not request the tag,
  which comes from the pre-auth key; `TS_TAG` is the grange's discovery
  filter only. No rule of the protocol changed.
- **2026-11-18, landing on `develop`.** Don made `develop` the working
  branch after phases 0 to 7. Work lands there as plain commits, `main` is
  fast-forwarded to it on his word, and either branch is pushed only on his
  word (decision 22, and the plan's ground rules). With his agreement,
  R6.22's closing sentence now says when the wait for the next heartbeat
  applies: only while peers still remember the grange's version. CI runs
  `make test-headscale` as a fourth required job (R8.8): Don approved that
  once it had passed on the hosted runner twice.
- **2026-11-23, the id checked before the sidecar joins.** A teammate's first
  `.env` set a `GRANGE_ID` with a capital letter. The grange refused it, as
  section 7 says, but the sidecar had already joined the tailnet with that
  id in its hostname: it starts first, and nothing checked the id for it. At
  Don's request the rule now holds for both. R8.1 adds the one-shot `check`
  service, which the sidecar waits for; 6.1 step 2 and section 7 say so. The
  rule itself is unchanged.
- **2026-11-23, sample agent names.** At Don's request the agent names in
  the examples use the form frolic now matches on,
  `<owner>-<repo>-pr-<number>` (`acme-web-pr-98 fix tests`), in place of the
  earlier ticket form. The tests and the fake farm's usage text follow.
  Grange carries a name as farm sends it and does no matching (section 1), so
  no requirement changed.
- **2026-12-03, views for grange-viz, and approval.** Don decided that
  grange-viz gets everything it shows through the grange's local API and
  that only the grange reaches the sidecar (decisions 35 to 39), and that
  the sidecar's container is hardened afterwards on a branch of its own
  (decision 40). New section 5.5 with R5.19 to R5.27 and its examples:
  `/v1/mesh`, `/v1/tailnet`, and `/v1/tailnet/ping`. New R9.14 and R9.15 in
  security, new R10.6 in testing, and one sentence in section 7 on the new
  constants. Don edited the document himself the same day: the purpose names
  grange-viz as the third program grange serves and agent-hq as one it is
  evolving to support, R3.3 names grange-viz, and the non-goal about a user
  interface is gone. The rest was brought into line with that: the diagram
  in section 3, new R3.10, `GRANGE_PORT` in section 7, and the name
  grange-viz wherever section 5.5 and the decision log spoke of a viewer.
  Don approved section 5.5, R9.14, R9.15, and R10.6 that day and set the
  status line to it; the changes that bring the rest into line were made
  after, at his request. Nothing about gossip, the board, or farm's push
  changed.
- **2026-12-03, four clarifications in section 5.5.** Found when grange-viz's
  description of the routes was compared with this text field by field; no
  rule changed. A device's `ping` is the R5.27 answer without `peer` and
  `address`, as the example already showed. `bytes_out` and `bytes_in`
  count a refused request too. The 2 seconds a read stays current run from
  when the try ended, so a silent daemon is tried at most once every 2
  seconds. Example 7 gives `state_age_s` as well as `unreachable_for_s`.
  One more, from a review of grange-viz's description: R5.24 now says that
  the remembered pair is exceeded by a greater incarnation whatever its
  counter, or by the same incarnation with a greater counter, so that it
  cannot be read as "both numbers greater".
- **2026-12-03, hardening.** Approved by Don the day it was drafted. On the
  branch `sidecar-hardening`, built on the views. New R8.10 to R8.14 and
  R10.7: the sidecar's container gets a read-only root filesystem, no gain of
  privilege, two capabilities, limits on memory and processes, and an image
  pinned by digest; the grange and check containers get the first three. R8.1
  refers to them. Decisions 41 and 42. A trial on Docker Desktop for Mac
  showed the client starts with all of these together, given scratch
  directories at `/tmp` and `/run`, and that it needs `NET_RAW` beside
  `NET_ADMIN`; the trial did not log the client in.
- **2026-12-03, the grange's memory.** Docker reported about 400 MiB for
  the grange's container on Don's machine after ten days. The grange
  process held 38 MiB, which was also its peak; 377 MiB was kernel cache
  charged to the container. Measured cause: the healthcheck, a Python start
  every 2 seconds, recompiled 118 standard-library modules each time and
  failed to save each one, leaving the kernel about 18 KB of cache entries
  per run. New R8.15 and decision 43: the image's Python files are compiled
  when it is built and nothing is written at run time. Measured after: 0.2
  KB per run, and a healthcheck takes 28 ms where it took 125. A reviewer
  pointed out that the script a start is given is still compiled each time;
  R8.15 says so. With the growth explained, Don had the grange's container
  limited to 256 MiB and 256 processes (R8.12, decision 42).
- **2026-12-16, ids from other granges.** Approved by Don the day it was
  drafted. A grange held its own id to the rule of section 7 and took any text
  as another's. Such an id reached every board, and agent-grange-viz 0.1.8 drew
  it in a terminal with the control characters still in it. New R5.28, which
  refuses it, and R9.16, which says what is still served as it came. Decision
  44, and one more unit test in R10.1. The shape of a message does not change,
  so `proto` stays 1.
- **2026-12-17, a super user's key and signed keys for granges.** Approved by
  Don the day it was drafted, with four changes of his: the name of the key in
  `.env`; a hash of it in every gossip message, so that a grange with another
  key is shut out (R5.34); a message refused when an entry in it is not
  verified (R5.32); and ML-DSA-44 in place of Ed25519, so that the signatures
  are post-quantum (R9.18). A mesh has a super user, whose public key each
  grange reads from `.env` as `GRANGE_SUPERUSER_PUBLIC_KEY`. A grange can be
  given its own public key with the super user's signature over it, and carries
  it in its record. New section 4.4 (R4.10 to R4.13), section 5.6 with `PUT
  /v1/key` (R5.29 to R5.33), and R5.34; `key` in the record, in `/v1/agents`,
  and in `/v1/mesh`; `superuser_public_key_hash` in every gossip message;
  R9.17, which says what an entry proves, and R9.18, which says what is
  post-quantum and what is not; additions to R4.3, R5.6, R5.9, R5.14, R8.2,
  R9.16, R10.1, and R10.2; decisions 45 to 51. A record and a message each have
  a new field, so `proto` becomes 2.
- **2026-12-22, a serial in a key entry.** Approved by Don the day it was
  drafted, with the names of the signed fields his. A replaced key could be put
  back: the older entry still verifies, and nothing said which was the later.
  The signed fields gain a serial, the signed text a fifth line, and each
  grange remembers the highest serial it has taken for each id and takes none
  lower. New R4.14 and R5.35; changes to 4.4, R4.10, R4.11, R5.14, R5.29,
  R5.31, R9.17, R10.1, and R10.2; three more steps in the example of 5.6;
  decisions 52 to 55. Three signed fields are renamed to say what they hold:
  `v` to `format_version`, `key` to `public_key`, and the new `serial` to
  `key_serial`. Names are not in the signed text, so no signature depends on
  them. The example entry is made again with new keys, so the keys, the
  signature, and the hash quoted from it change, and it is 35 bytes longer.
  R4.13 gave sizes for a record it did not pin down. They are measured again,
  for ten agents named as in 4.2: 830 bytes, 5921 with an entry, and 176 such
  bodies to a message, counted as the sender trims. No release has carried a
  key entry or `proto` 2, so `format_version` stays 1 and `proto` stays 2.
- **2026-12-22, what gossip carries about one grange.** Approved by Don the day
  it was drafted. He asked for the route. Grange-viz is to show, for one
  grange, the gossip data as the protocol carries it, and `/v1/mesh` gives a
  record only as a summary. New R5.36, a fourth route in section 5.5: `GET
  /v1/mesh/gossip?grange=<id>` answers with one gossip message, the full digest
  and that grange's record whole. R5.19 speaks of four routes, R5.20 names the
  second route that serves agent names, R9.15 says what the route exposes, and
  R10.6 gains its tests. One more example in 5.5, and decision 56. Nothing
  crosses the tailnet because of it, so `proto` stays 2.
- **2026-12-22, how a sidecar stands with the control server.** Approved by Don
  the day it was drafted, on a branch of its own, and the change to `state` is
  his. Grange-viz is to say, for the control server, what concerns the control
  server. `/v1/tailnet` gains `online` and `tagged`, both of the sidecar's own
  device and both from the status the route already reads, and `state` is
  `no-control` when `online` is false, where before it took a health warning
  (R5.26, its example, and its table). One more example in 5.5, and the tests
  of R10.6. Decision 57, which also records why a third field, each device's
  last-seen time, is not served: the daemon does not give it. Looked at with
  the pinned client against headscale 0.29.7 in a lab of four sidecars. Nothing
  crosses the tailnet because of it.
- **2026-12-23, an entry put anywhere and carried to its grange.** Approved by
  Don the day it was drafted. He asked for it, and took a tool for making keys
  out of it, for a branch of its own. As built, an entry could be put only to
  the grange it was for, and a restart lost it until someone put it again
  there. Now any grange takes a verified entry for any grange of its group
  (R5.29, R5.30); every grange remembers the newest entry it has taken for each
  id (R4.14); a gossip message carries entries beside its records, in
  `key_entries` (R5.37), handed on once (R6.23); and a message to a grange
  carries that grange's own entry while its record does not show it (R5.38), so
  a restart heals itself (R5.31). The grange an entry is for takes it under the
  rules of `PUT /v1/key`. `/v1/mesh` lists what a grange remembers, and the
  answer of `/v1/mesh/gossip` has the new field (R5.33, R5.36). Changes to 4.4,
  R4.13, R5.10, R5.17, R5.35, R9.17, R10.1, and R10.2; the example of 5.6
  written again; decisions 58 to 63, the first two in place of decisions 45 and
  47. Review of the code found three things the first text had wrong, and it is
  as corrected here: a record is held against what that grange's record has
  shown, not against an entry only on offer; an entry still owed is offered
  again at each discovery refresh; and each message of a split push carries it.
  The gossip message has a new field. No release has carried `proto` 2, so
  `proto` stays 2.
- **2026-12-23, a tool for the super user.** Approved by Don the day it was
  drafted, with the two commands and their names his. He asked for a script
  that makes a key from the command line and does not touch his password
  manager. `make new-key` makes a grange's key pair, works out the serial,
  signs the entry with the super user's private key, checks it against `.env`,
  and puts the entry to the local grange. `make reload-key` does the same from
  a private key file that already exists, so that the private key is all the
  super user has to keep. Every private key has a passphrase. New R8.16 and
  R10.8, and decision 64. Nothing in the image changes.
- **2026-12-23, lead agents and signed statements.** For release 1.2.0; it
  awaits Don's approval as a text, and every choice in it is his, made that day
  (decisions 65 to 77). What a board shows is now signed. A key names a lead
  agent and not a grange (R3.12); a lead agent signs its list of agents as a
  statement (4.5) and puts it to any grange with `PUT /v1/statement` (5.1),
  which takes the place of `PUT /v1/farm`; and a grange checks signatures and
  makes none (R3.11). A grange's record and its digest entry become one entry
  in `granges` (4.2), under one rule for what is newer, and `rev`,
  `farm_age_s`, and `farm_stale` go. A gossip message holds `proto` and one
  group object (R5.39). A grange may carry several groups, set in
  `GRANGE_GROUPS`, each a mesh of its own with its own super user. The board
  lists lead agents by group (5.2), and `/v1/mesh` and `/v1/mesh/gossip` are
  each about one group (5.5). An agent's fields are `github_account`,
  `agent_name`, and `state`. A statement expires at a time its lead agent signs
  (R4.20), the one place where a grange holds another machine's time against
  its own clock (R4.21). `proto` becomes 3. New R3.11, R3.12, R4.15 to R4.22,
  R5.39 to R5.41, R8.17, and R9.19 to R9.21. Written again: sections 1 and 2,
  R3.1, R3.3, R3.6, R4.1 to R4.5, R4.8 to R4.12, R4.14, R5.1 to R5.6, R5.9 to
  R5.11, R5.14, R5.17, R5.19 to R5.25, R5.28 to R5.31, R5.33, R5.34, R5.36,
  R6.2, R6.4 to R6.7, R6.10 to R6.16, R6.19 to R6.23, section 7, R8.16, R9.5,
  R9.7, R9.9, R9.11 to R9.13, R9.15 to R9.18, R10.1, R10.2, R10.5, R10.6, and
  R10.8. Gone: R4.6, R4.13, R5.18, R5.32, R5.35, R5.37, R5.38, and R6.3. The
  examples of 4.3, 5.5, 5.6, and 6.4 are written again, and 4.6 is new.
  Decisions 65 to 79 take the place of decisions 1, 14, 15, 18, 19, 26, 45, 47,
  50, 53, 55, 56, and 58 to 63. Decisions 80 and 81 came of reading the whole
  text through: a grange asked about a group it does not carry names the ones
  it does (R5.11), two concerns are left as they are, and `make reload-key`
  keeps the serial of a key that has not changed (R8.16, decision 82).
- **2026-12-23** While 1.2.0 was built. Tests written from this text found what
  the text had wrong or unsaid: a repair goes to any live peer, since the first
  rule let seven granges split (R6.10, decision 83); the
  tag is checked before a request is read (R5.13, decision 84); a refused put
  has a code and its numbers as fields (R5.42, decision 85); the worked
  examples of 4.3, 4.6, 5.5, and 5.6 corrected where their replays differed;
  what is passed over is passed over unchecked (R5.41); two keys with one
  serial (R4.14); the cap on lead agents said to the one who puts (R5.29);
  which ledger a request refused early is in (R5.22); the harness drivers sign
  inside the image (R8.8, R10.2); and the measured traffic set against the
  budget of R6.15 as an open item.
- **2026-12-26, any number of granges for a user.** Don, that day: "each
  developer can run as many granges as they want, but only has a key for a lead
  agent." R3.1 said one grange for each user, which held while a grange's id
  was the name its agents went under. Since 1.2.0 a key names a lead agent and
  a grange speaks for no one (R3.12), so the count of a user's granges decides
  nothing. R3.1 is written again, with the terms `grange` and `grange id`; R8.4
  says how another grange is joined, with no key; and R9.21 says which private
  key a user holds. Section 1 and the term `agent` say that farm reports Codex
  sessions as well as Claude Code's. Decision 86. No requirement is new, and
  nothing in the code changes.
- **2026-12-26, removing a lead agent's key.** For release 1.3.0. Don asked
  for a way to remove a signed key, and each choice is his, made that day in
  answer to questions (decisions 87 to 90). A removal is a key entry with
  `null` for its key and a higher serial, signed by the group's super user,
  with a signed text of its own (R4.23). It is sent with `DELETE /v1/key`
  (R5.43), spreads and is remembered as any entry is, drops the lead agent's
  statement, and bans nothing: a later entry with a higher serial gives the
  lead agent a key again. `/v1/mesh` gives `public_key_hash` for each lead
  agent, `null` for a removed one (R5.20). Two refusal codes are new,
  `key_removed` and `key_serial_not_higher` (R5.42). `make remove-key` signs a
  removal and sends it (R8.16). `proto` becomes 4. New R4.23 and R5.43. Changed
  R4.11, R4.12, R4.14, R4.17, R5.1, R5.29, R5.30, R5.33, R5.36, R5.41, R5.42,
  R8.16, R9.17, R10.1, R10.2, and R10.8, and the term `removal`. R9.17 no
  longer says that an entry cannot be withdrawn, and says what a removal does
  not survive: every grange of the group restarting. From the review of the
  change, on 2026-12-27: the tool of R8.16 counts what the local grange
  remembers only when that grange has heard from the rest of the group in the
  last 30 seconds, waits up to 15 seconds for it otherwise, and then stops
  with nothing signed, so that a grange cut off from the group cannot lead it
  to give a serial the other granges already hold (decision 91). And a
  removal gives way only to a higher serial: an entry with a key and the
  removal's serial is refused when put, 409 `key_serial_not_higher`, where it
  had taken the removal's place as the one put last (R4.14, R4.23, R5.29,
  R5.42; decision 92).
- **2026-12-27, signed calls, read-only agents, and the opened port.** Written
  as one release, 1.4.0. The same day Don made signed calls and read-only
  agents part of release 1.3.0 and the opened port release 1.4.0 (decision
  105): release 1.3.0 went out with the port on the machine's loopback alone,
  and R8.18, with `GRANGE_PUBLISH_ADDRESS`, step 6 of the example of 5.7, and
  the check by hand of R10.9, is what 1.4.0 adds. Don asked for a grange that
  takes calls
  from other machines, with every call signed by a key the grange can check,
  and for keys of a second kind, a read-only agent's, for the programs that
  only read. His, that day: remote means the port the container publishes,
  opened beyond the machine, and not the tailnet; calls are signed always, with
  the port open or closed; the keys are the same ML-DSA-44 keys farm signs
  with, and a grange refuses them every call that writes; a read-only agent's
  key may send a ping; and unencrypted answers are a recorded limit (decisions
  93 to 97). Put to him as a draft and approved the same day: how a call is
  signed, that a call is answered for its own group alone, how read-only
  agents' entries are kept and carried, the names, and the release number
  (decisions 98 to 101); the tool of R8.16 asking for the super user key's
  passphrase three times in a run (decision 102); and the entry file going to
  a program's user with its private key (decision 103). The tool reads the
  local grange once, from `/v1/mesh`, where up to release 1.2.0 it also read
  `/v1/mesh/gossip`, so that the three signatures are all it needs. New R3.13, R3.14, R4.24, R5.44 to R5.48 with section 5.7 and its
  example, R8.18, R8.19, R9.22 to R9.24, and R10.9. Changed: sections 1 and 2,
  R3.3, R3.7, R3.10, R4.11, R4.12, R4.14, R4.21, R4.23, the example of 4.6,
  R5.1, R5.5, R5.6, R5.9, R5.10, R5.14, R5.17, R5.19, R5.28, R5.29, R5.33,
  R5.36, R5.39 to R5.43, the fields of `/v1/mesh`, the example of 5.6, 6.1,
  R6.15, R6.23, section 7, R8.1, R8.3, R8.4, R8.16, R8.17, R9.9, R9.13 to
  R9.15, R9.17, R9.21, and R10.8. `proto` becomes 5. R9.9 no longer says that
  the local API has no authentication, and the refusals `group_required` and,
  for a view, `group_not_carried` are gone. Three things work differently for
  whoever calls: `/v1/agents` gives one group; a put under a removed key is
  refused with 401 before the statement is looked at; and
  `tools/query_server.py` gives way to `tools/grange_call.py`. From the build,
  the same day: the tool of R8.16 signs its read first, prints a line before
  each prompt, and signs a call again when its passphrase took more than 30
  seconds; the program of R8.17 learns its key serial from a refusal when it is
  told none; the program of R8.19 takes the entry file in place of the group,
  the kind, the id, and the serial, and can print the headers and send nothing;
  the request target is signed and matched byte for byte (R5.45); `group=` on
  `/v1/agents` is held to the call's group as on the two views (R5.5); in a
  trimmed answer the statements go before read-only agents' entries (R5.17);
  and R8.18 says what compose itself refuses. The examples of 4.6 and 5.6 now
  say that Bob's lead agent has an entry, which their steps 7 and 3 need, and
  R4.21 and the example of R5.42 that a clock more than a minute off has the
  call itself refused. R9.24 records that a caller with no key can hold
  connections open. And `groups` in `/v1/mesh` holds the call's own group
  alone (decision 104), where it named every group a grange carries.
- **2026-12-27, the time for a request.** For release 1.4.0. The review of
  release 1.3.0 found that a caller could hold a connection for as long as it
  liked by sending a byte now and then, and left a limit for the release that
  opens the port. Don set it at 60 seconds (decision 106). New R5.49. Changed
  R9.24, which no longer says that v1 has no such limit, and R10.9.
- **2026-12-27, the encrypted port.** Release 1.5.0. Don asked what it would
  take for a grange to answer HTTPS alone, since release 1.4.0 is to let other
  machines reach its port. His, that day: the one port is encrypted for every
  caller, the programs on the grange's own machine among them; each grange
  makes its own TLS key at its first start and keeps it, and each caller
  confirms the key's hash once for each address, as `ssh` does, every program
  asking a person on first use; the key exchange is the hybrid post-quantum
  X25519MLKEM768 and the TLS key is ML-DSA-44; a connection is kept open
  between calls; R3.11 is narrowed to let a grange hold its TLS key; the image
  moves to Python 3.15; every caller breaking at once is accepted; and gossip
  stays as it is, with the tailnet's encryption (decisions 107 to 113). Put to
  him as a draft and settled the same day: the names; a connection kept open
  for 300 seconds with no call, where the draft had 60, once a signed call has
  been taken on it; a connection in plain HTTP closed with no answer, where the
  draft had one `400`; the certificate made at every start; and how a program
  with no person there confirms a key (decision 114). New
  R3.15, R5.50 to R5.53 with section 5.8 and its example, R8.20, and R10.10.
  Changed: sections 1 and 2, R3.3, R3.11, R3.13, the fields of `/v1/mesh`,
  R5.48, 6.1, section 7, R8.1 to R8.4, R8.8, R8.12, R8.16 to R8.19, 9.2, R9.7,
  R9.18, R9.21, R9.22, and R9.24. `proto` stays 5, since nothing in gossip
  changes. Written beside release 1.4.0 and brought onto it once it merged:
  R3.3, R8.18, R9.22, R9.24, and R10.10 now say what each does with the port
  opened. The limit on a request as a whole, 60 seconds (R5.49, decision 106),
  merged while this was open, and R5.49 now says how it is counted on a
  connection that begins with a handshake and serves more than one call.
