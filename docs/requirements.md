# agent-grange v1 requirements

Status: approved by Don Patterson on 2026-12-03. Revised on 2026-12-23 for
release 1.2.0, in which lead agents sign what a board shows; that revision
awaits his approval.

## 1. Purpose

agent-grange ("grange") is the communication plane. Initially it serves three
existing programs:

- **agent-farm** ("farm") runs on each developer's machine and watches that
  machine's Claude Code sessions.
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

### Non-goals for v1

- Matching agents to pull requests. Frolic does that from the agent name.
- Normalizing states. Grange passes a lead agent's vocabulary through
  unchanged.
- Persistence. State is disposable and rebuilt from the mesh within a few
  repair exchanges.
- Keeping one group's status from the granges of another by anything but the
  group's name. A group that others must not see needs its own tag (R9.13).
- Holding or using a private key. Grange checks signatures and makes none
  (R3.11), and how a lead agent comes by its key is outside this repo (R9.21).
- Carrying repo, branch, or folder per agent. Planned for v2.
- Standing up the team's control server. That is outside this repo (R9.0).

## 2. Terms

| term | meaning |
|---|---|
| grange | one instance of this service; one per user, on that user's machine |
| grange id | a short name set in that machine's `.env`; stable across restarts |
| group | a mesh by name: the granges that carry it, its super user, and the lead agents whose key entries name it (R5.39). A grange may carry several |
| lead agent | the agent that speaks for a set of agents: it holds a private key and signs the list of them. Grange cannot tell what kind of program holds the key, and does not need to |
| lead agent id | the name of a lead agent, under the rule for `GRANGE_ID` (section 7) |
| agent | one Claude Code session as its lead agent reports it |
| statement | a lead agent's list of its agents, with its signature over it (4.5) |
| statement serial | the number in a statement that says which of a lead agent's statements is the later (R4.19) |
| incarnation | a number chosen once per grange start; separates restarts |
| counter | the liveness version of a grange; moves on every heartbeat |
| entry in `granges` | all a grange says of itself: its incarnation, its counter, and whether it is leaving (4.2) |
| super user | the person whose key signs each lead agent's key; one for a group |
| key entry | a lead agent's public key together with the signature of its group's super user over it (4.4) |
| key serial | the number in a key entry that says which of a lead agent's key entries is the later (R4.14) |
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

- **R3.1** One grange per user, running on that user's machine. The design size
  is 100 granges carrying 100 lead agents in one group. Typical load is up to
  about 10 agents per lead agent.
- **R3.2** A grange is one docker compose project with two containers: a
  Tailscale client sidecar and the grange itself. The grange container shares
  the sidecar's network namespace. A one-shot configuration check runs before
  either starts (R8.1).
- **R3.3** A lead agent, frolic, and grange-viz reach grange only on localhost,
  on a fixed port that compose publishes to `127.0.0.1` and that is set in
  `.env`.
- **R3.4** Granges reach each other only over the tailnet, through the sidecar.
  The gossip port is never published to the host and never reachable from the
  LAN.
- **R3.5** The control server is headscale, operated outside this repo. This
  repo documents what it must provide (section 9) and ships a headscale
  container for local testing only.
- **R3.6** A lead agent puts its statements to a grange (5.1). Grange never
  asks a lead agent for anything.
- **R3.7** Frolic long-polls its local grange and always receives the whole
  merged picture, never a difference.
- **R3.8** Granges gossip with peers to spread the full status of each group
  they carry. There is no central hub.
- **R3.9** Names. The kill-switch tag is `agent-grange-latest`, the compose
  project is `agent-grange`, the container label is
  `agent-grange.service=grange`. The current `agentic-grange` names are renamed
  in plan phase 0. The new tag is created on GitHub before the default changes,
  because a strict start refuses until its tag exists. No organization name
  appears anywhere in the repo, the documents, or the implementation.
- **R3.10** Grange-viz reads its local grange: the views of section 5.5. It
  reaches the sidecar through grange only, never by itself (R9.14).
- **R3.11** A grange checks signatures and makes none (Don, 2026-12-23). It
  holds no private key, the super user's, a lead agent's, or one of its own. So
  a grange that is broken into can hold a statement back, and cannot make one.
- **R3.12** A key names a lead agent, and not a grange (Don, 2026-12-23). A
  lead agent signs what it has to say about its agents and puts it to any
  grange that carries its group. Every grange of the group takes it and hands
  it on, on the signature alone. Which grange it came through decides nothing,
  and a lead agent has no grange of its own.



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
  incarnation listed by the mesh and the other flagged.
- **R4.9** Within one incarnation `counter` starts at 1 and never decreases.
  Two entries for one grange with equal `(incarnation, counter)` are the same
  entry.
- **R4.22** An entry is not signed, because a grange signs nothing (R3.11). A
  device with the tag can therefore send a false one, as it could send a false
  record before. A false entry cannot add, change, or remove an agent on any
  board, since no entry holds an agent (R9.19). What it can do to how fast
  statements spread is for the simulation to measure (R10.5).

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
   he slept drop off within 60 seconds.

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

What frolic notices in all of this, on Alice's machine: nothing. A board lists
lead agents and their agents (5.2), and no step here changed a statement, so
her cursor does not move. Grange-viz sees every step, in `/v1/mesh` (5.5).

### 4.4 Key entry

A lead agent has a public key that its group's super user has signed. The super
user is a person. The signing is done somewhere else, and grange never holds a
private key, the super user's, a lead agent's, or one of its own (R3.11). What
grange carries is the result, a key entry. The super user puts an entry to any
grange that carries the group, and every grange of the group comes to remember
it (5.6). Keys and signatures are ML-DSA-44, the post-quantum signature scheme
of FIPS 204 (R9.18), and they are long, so the two long strings are cut short
here:

```json
{
  "signed": {
    "format_version": 1,
    "group": "default",
    "lead_agent": "alice-web",
    "key_serial": 1,
    "public_key": "ml-dsa-44:9kM4bjxrOTVlPRR06dLijtYQ…"
  },
  "sig": "/wWyyiyQQs8JO1lD6FNHS8GD…"
}
```

The whole entry, with the super user key it verifies against, is in
`docker/tests/statement_example.json`. As compact JSON it is 5104 bytes.

| field | meaning |
|---|---|
| `signed` | everything the signature covers, and nothing else |
| `signed.format_version` | which form of signed text this is; 1 |
| `signed.group` | the group the key is for |
| `signed.lead_agent` | the lead agent the key is for (Don, 2026-12-23; `grange` up to release 1.1.0, when a key named a grange) |
| `signed.key_serial` | the entry's serial: which of this lead agent's entries this is, a later one having a higher number (R4.14) |
| `signed.public_key` | the lead agent's public key: `ml-dsa-44:` and the key's 1312 bytes in base64 |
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
  ml-dsa-44:9kM4bjxrOTVlPRR06dLijtYQ…
  ```

- **R4.11** A well-formed entry. `signed` and `sig` are present.
  `format_version` is the integer 1. `group` follows the rule for a group's
  name (R5.39). `lead_agent` follows the rule for a lead agent id, which is the
  rule for `GRANGE_ID` (section 7). `key_serial` is an integer from 1 to
  9007199254740991, the largest that every JSON reader keeps exact.
  `public_key` is `ml-dsa-44:` followed by the 1752 characters of base64 that
  1312 bytes make. `sig` is the 3228 characters of base64 that 2420 bytes make.
  Base64 here uses the standard alphabet with padding, in the one spelling that
  decoding and encoding again gives back. Any other field is dropped (R9.10).
  Being well formed says nothing about who signed the entry.
- **R4.12** A verified entry. An entry is verified when it is well formed and
  its signature checks, over the text of R4.10, against the public key this
  grange has for the super user of the entry's group (`GRANGE_GROUPS`, section
  7). Every grange that carries a group has the same key for it (R5.34), so
  every one of them reaches the same answer. A grange with no super user key
  for a group verifies nothing in it. Example: the entry in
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
  (R5.40). The same entry arriving again changes nothing, and two different
  entries with one serial are equally current, which the super user avoids by
  never using a serial twice for one lead agent. Only a verified entry is
  remembered, so only the group's super user can raise the serial. At the
  design size that is 100 entries of about 5 KB each, half a megabyte. A grange
  that has just started remembers nothing and takes whichever entry reaches it
  first (R9.17); repair then brings it the newest (R5.40). Example: Don signs a
  second key for `alice-web` with serial 2 and puts it to his own grange.
  Within the 5 seconds of R6.14 every grange has taken it, and from then on
  each answers 409 to her first entry, serial 1, when it is put, and passes it
  over when it comes by gossip.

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
  "sig": "a8R2yqwT9vcWiIFiWjvHaANs…"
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
  checks against that entry's `public_key` over the text of R4.15. `key_serial`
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
  statement taken replaces the one held. The same statement arriving again
  changes nothing. Only a verified statement is taken, so only the lead agent
  can raise the serial. A grange that has just started has taken nothing, and
  takes whichever verified statement reaches it first, if that has not expired;
  repair then brings it the newest (R5.40).
- **R4.20** When a statement expires (Don, 2026-12-23). `expires_at` is the
  moment a statement stops standing, set by the lead agent and covered by its
  signature: milliseconds since the start of 1970, UTC. A lead agent has no
  heartbeat that a grange could keep for it, since only the lead agent can
  sign, so this is how one that has stopped is noticed. It stays on the boards
  by signing again before its statement expires, with the same agents if
  nothing has changed. A grange holds a statement while its own clock reads
  earlier than `expires_at`. When its clock reaches that time it drops the
  statement, moves the cursor, and does not send it again. A statement that has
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
- **R4.21** Clocks. `expires_at` is the one place where a grange holds a time
  from another machine against its own clock; everywhere else the rule stands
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
  times (R5.1).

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
   agent, now running on that machine, puts statement 15 to `alice-desk`. 204,
   and every board shows it as before: a lead agent has no grange of its own.
   Statement 14 put again to `alice` answers 409, because `alice` holds 15.
6. **A forgery.** A device with the tag and no key sends Bob's grange a
   statement for `alice-web` with key serial 1 and statement serial 16, listing
   an agent of its own and signed with a key of its own. Bob's grange remembers
   the entry of `alice-web` with key serial 1, and the signature does not check
   against it. The message is refused with 403, `rejected.statement` goes up by
   one, and no board changes. The device then sends the true statement 13
   again. It is passed over: 15 is newer.
7. **From the same machine.** A process on Bob's machine, with no key, puts a
   list of agents to `PUT /v1/farm`. There is no such route. It puts a
   statement for `alice-web` that it signed with the key of Bob's own lead
   agent. 403.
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
    check there, whichever key it used. Don's board lists `alice-web` under
    `staging` as well as under `default`. Bob's grange carries `default` alone.
    It sends and takes that group's messages only, and would answer 409 to one
    about `staging`, so nothing of `staging` reaches him. Don's key signs
    nothing there.

## 5. Interfaces

All bodies are JSON. All timing fields are relative ages in seconds computed by
the grange that serves the response, never absolute timestamps from another
machine. The one exception is `expires_at`, the time a lead agent signs into a
statement (R4.20, R4.21).

### 5.1 Lead agent to grange, localhost

`PUT /v1/statement`

The body is one statement (4.5), of any lead agent, for a group this grange
carries. It takes the place of `PUT /v1/farm`, which is gone: nothing unsigned
puts an agent on a board.

- **R5.1** What is taken. Grange takes the statement only when all of these
  hold, and checks them in this order. The body is at most 1 MiB, or it is
  refused with 413 before it is read. It is a well-formed statement (R4.16), or
  400. This grange carries the statement's group, with a super user key for it,
  or 409. It remembers, in that group, an entry for the lead agent with the
  statement's `key_serial`, or 409: the refusal says which serial it remembers,
  or that it remembers none, so that the lead agent knows whether the entry has
  to be put first or it has to sign with the newer key. The statement is
  verified (R4.17), or 403. It has not expired, and does not expire more than
  72 hours ahead (R4.20), or 409, and the refusal gives the statement's time
  and this grange's clock. It is newer than the newest this grange has taken
  (R4.19), or 409, and the refusal gives the serials on both sides. Which
  grange the statement is put to does not matter. A refusal says which of these
  failed and changes nothing. The route is on the local API, with no
  authentication (R9.9), and answers 503 while the image is stale (R5.16).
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

### 5.2 Frolic from grange, localhost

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

- **R5.5** The response is always the whole merged picture: every group this
  grange carries, in order of name, and in each every lead agent this grange
  holds a statement of, in order of id. A group with no statement is listed
  with an empty `lead_agents`. Granges are not on the board, which listed them
  up to release 1.1.0; `/v1/mesh` lists them (5.5).
- **R5.6** `cursor` is a local integer that increases, by at least one,
  whenever one or more of these events occur: a statement is taken that is a
  change (R5.3), put to this grange or come by gossip, the first held of a lead
  agent included; a statement expires (R4.20); a statement is dropped because a
  newer key entry was taken (R4.14). Several events at once may move it by one
  or by more, so clients compare cursors for equality only. A refresh does not
  move it, and neither does anything a grange says of itself or learns of
  another grange (4.2). A reader sees a refreshed `expires_at` with its next
  answer, which is at most `wait` seconds away (R5.7).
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
  wants to show a lead agent going quiet holds `expires_at` against the clock
  of the machine it shares with the grange.

### 5.3 Grange to grange, tailnet

`POST /v1/gossip`. One endpoint, one body schema, two uses. All that a message
says of its group is in one object, `group`. A repair request for the group
`default`:

```json
{
  "proto": 3,
  "group": {
    "name": "default",
    "group_superuser_public_key_hash": "sha256:4eeccbb6c7d3b14688137238b9287aa342c4993b2f5136ec0a763900c3fb5152",
    "sending_grange": "alice",
    "granges": {
      "alice": [1763323200123, 418, false],
      "djp3":  [1763300000000,  77, false]
    },
    "lead_agent_digest": {
      "alice-web": [1, 12],
      "bob-docs":  [2, 40]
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
  "proto": 3,
  "group": {
    "name": "default",
    "group_superuser_public_key_hash": "sha256:4eeccbb6c7d3b14688137238b9287aa342c4993b2f5136ec0a763900c3fb5152",
    "sending_grange": "alice",
    "granges": {},
    "key_entries": [],
    "lead_agent_statements": [
      {
        "signed": { "...": "as in 4.5" },
        "sig": "a8R2yqwT9vcWiIFiWjvHaANs…"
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
  `lead_agent_digest` in a repair, `key_entries`, and `lead_agent_statements`.
  All that is left at the top is `proto`.
  - Each group sends its own messages, and no group's gossip bears on
    another's. A message a grange sends only ever has one group in it (Don,
    2026-12-23), whether it is a push, a repair request, or the answer to one.
    So a gossip message holds a single group object, `group`, and not a list of
    them, and one without it is refused with 400, as any malformed body is
    (R9.10). The board is where a grange shows every group it carries, and
    there `groups` is a list of one object for each (R5.5).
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
  - A grange that gets a message about a group it does not carry answers 409,
    as R5.11 says, and the sender marks that address failed for that group
    alone (R6.20). That is how a grange learns which of its groups a discovered
    peer carries: it tries the peer for each, and what comes back says.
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
  `granges`, key entries, and statements, and no `lead_agent_digest`. The
  receiver merges the entries (R4.5), takes the key entries and the statements
  (R5.41), and answers 204 with no body. Used by R6.11, R6.12, and R6.23.
  *Repair:* the group object carries the sender's whole `granges`, its own
  entry included, and its `lead_agent_digest`, and no key entries or
  statements. The receiver merges the list and answers 200 with the same
  schema: its own whole `granges`, its own `lead_agent_digest`, and the key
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
  crosses the mesh.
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
  same super user key as every other grange of that group (R5.39). The rest is
  passed over, with no refusal and no count, because in a working mesh it has
  only come late: an entry or a statement that is not newer; a statement with a
  lower `key_serial` than the entry remembered, which a replaced key signed; a
  statement whose `key_serial` this grange remembers no entry for yet; and a
  statement that has expired, or expires too far ahead, by this grange's clock
  (R4.20). A statement that is not newer is passed over before its signature is
  checked, so sending old ones costs a grange nothing.
- **R5.11** A message with another `proto` is refused with 409, logged once per
  peer, and counted in `/health` as `rejected.proto`. So is a message about a
  group this grange does not carry, counted as `rejected.group` (R5.39).
- **R5.12** The gossip endpoint is bound only to the tailnet IPv4 address and
  answers only connections whose source is a tailnet address. Any other source
  is refused with 403.
- **R5.13** Before merging, grange asks the sidecar's local API who the source
  address is. The exchange is accepted only if that device carries the grange
  tag; otherwise it is refused with 403. Failure to answer is treated as
  rejection, logged once per peer, and counted in `/health`. The headscale ACL
  is the mandatory floor; this check is the belt on top.
- **R5.17** Caps. A request or response body is at most 1 MiB. A message
  carries one group object (R5.39), and in it at most 1000 entries in
  `granges`, at most 1000 `lead_agent_digest` entries, at most 200 key entries,
  and at most 200 statements. In each group a grange holds entries for at most
  1000 granges, its own included, so its list always fits, and remembers key
  entries for at most 1000 lead agents; further ids it ignores, and counts them
  in `/health`. Only a group's super user can sign an entry into it, so only
  that super user can reach the cap on lead agents. Senders trim to the caps:
  as many key entries and statements as fit go in this exchange and the rest
  follow in later ones. Over-limit messages, which only a violator sends, are
  rejected with 413 and logged once per peer. At the design size, taken as 100
  lead agents with 10 agents each, a statement is 4214 bytes and a key entry
  about 5.1 KB, so the answer to a grange that has just started is about
  932,000 bytes, inside the 1 MiB.
- **R5.28** Ids from other granges. Every id in a gossip message must follow
  the rule for `GRANGE_ID` (section 7): the group's `name`, the sender's id in
  `sending_grange`, the id of each entry in `granges`, the id of each entry in
  `lead_agent_digest`, and `group` and `lead_agent` in each key entry and each
  statement. A message with one that does not is refused whole with 400, like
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
  `sha256:4eeccbb6c7d3b14688137238b9287aa342c4993b2f5136ec0a763900c3fb5152`.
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
  is stale, as the existing freshness design specifies.
- **R5.15** `GET /version` returns the baked git metadata.
- **R5.16** While stale, every route including `/v1/gossip` returns 503 and the
  scheduler stops sending, so a stale grange drops out of every mesh it was in
  and its entry ages out at peers.

### 5.5 Views of the mesh and the tailnet, localhost

Grange-viz, on the same machine, shows how the communication plane itself is
doing: which granges this one talks to, how each exchange went, and what the
Tailscale sidecar reports. It reads four routes. A lead agent and frolic need
none of them.

- **R5.19** Rules for all four routes. They are served on the local API only,
  with no authentication (R3.3, R9.9). While the image is stale they answer 503
  like every other route; none of them is an exception to R5.16. They change
  nothing about gossip: no new field crosses the tailnet, `proto` is what it
  would be without them, and no timer in section 6 runs differently because of
  them. Nothing they serve leaves the machine. Every field ending in `_age_s`,
  `_for_s`, or `_left_s` is in seconds as of the moment the response is built.
  A method a route does not accept is refused with 405. `/v1/mesh` and
  `/v1/mesh/gossip` are each about one group, since a group is a mesh of its
  own (R5.39), and take its name as `group=<name>`. A grange that carries one
  group takes that one when the parameter is left out. Leaving it out when the
  grange carries several is refused with 400, and the refusal lists the groups
  carried; so is a name that breaks the rule for one. A group this grange does
  not carry is answered 404. A grange whose four routes are never called does
  nothing it would not do without them, apart from keeping a few counts in
  memory (R5.22 to R5.25): it reads its sidecar no more often, and it sends no
  pings.

`GET /v1/mesh`: what this grange knows itself, of one group. One of the eleven
`peers` is shown; commit ids are shortened here.

```json
{
  "grange": "djp3", "address": "100.64.0.5:7789", "proto": 3,
  "group": "default", "groups": ["default"],
  "group_superuser_public_key_hash": "sha256:4eeccbb6c7d3b14688137238b9287aa342c4993b2f5136ec0a763900c3fb5152",
  "incarnation": 1763323200123, "counter": 418, "cursor": 381,
  "uptime_s": 4063.5,
  "image": {"commit": "4f1c9a2", "tag": "agent-grange-latest",
            "tag_commit": "4f1c9a2", "verdict": "fresh"},
  "freshness": {"last_polled": "2026-12-03T22:19:41+00:00",
                "last_summary": "tag 'agent-grange-latest' points at 4f1c9a2, same as this image",
                "recheck_seconds": 30.0, "polls": 135, "consecutive_unchanged_polls": 134},
  "local_api": {"long_polls": 1, "statements_put": 147, "last_put_age_s": 7.2},
  "lead_agents": [
    {"lead_agent": "alice-web", "key_serial": 1, "statement_serial": 12,
     "expires_at": 1798034700000, "agents": 2},
    {"lead_agent": "bob-docs", "key_serial": 2, "statement_serial": 40,
     "expires_at": null, "agents": null}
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
      "hint": true, "failed": false, "role": "successor",
      "last_ok_age_s": 0.8, "last_status": 204,
      "fails": 0, "last_fail_age_s": null, "last_fail_status": null, "last_error": "",
      "sent": {"push": 96, "repair": 1, "probe": 0}, "recv": {"push": 88, "repair": 204},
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
| `group`, `groups` | the group this answer is about (R5.19), and every group this grange carries, in the order `GRANGE_GROUPS` gives them |
| `incarnation`, `counter` | of this grange's own entry (4.2), the same in every group |
| `group_superuser_public_key_hash` | what this grange sends under that name for this group (R5.34) |
| `lead_agents` | one for each lead agent of this group whose key entry this grange remembers (R4.14), in order of id: `lead_agent`, the id; `key_serial`, the entry's serial; `statement_serial`, that of the newest statement this grange has taken under that key, and 0 when there is none (R4.19); `expires_at` and `agents`, when the statement it holds expires and how many agents that lists, both null when it holds none |
| `cursor` | the board's cursor (R5.6) |
| `uptime_s` | since this grange started |
| `image` | `commit`: what the image was built from. `tag`: the kill-switch tag. `tag_commit`: the commit the tag last resolved to, null before the first poll. `verdict`: what the most recent poll found, `fresh`, `ahead`, or `unverifiable` (it could not tell, and the earlier state stands), and `unknown` before the first poll or with the check skipped |
| `freshness` | the same block as `/health` |
| `local_api` | `long_polls`: requests held open on `/v1/agents` at this moment. `statements_put`: statements taken through `PUT /v1/statement` since start, for any group. `last_put_age_s`: since the last of them, null until the first |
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
  last discovery refresh and `failed` the mark of R6.20. `role` is the
  address's place in this group under R6.10 at this moment: `successor`, the
  first neighbour; `neighbour`, one of the other `FANOUT` minus 1; `pool`, live
  but not a neighbour, so a candidate for the periodic repair; `outside`, not
  in the live set, so only the probe tries it. `entry` is what this grange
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
    answered.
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
  under `rejected` (R5.14), by reason and source. Each entry has the `source`
  IP; `address`, the discovered address that source is, or null when it is
  none; `kind`, the `rejected` counter it was counted under; the `status`
  answered; `count`; `last_age_s`; and `note`, the error text of the last one.
  The newest comes first. At most 256 pairs of reason and source are kept; when
  a new pair would make more, the pair refused longest ago is dropped. Ids
  ignored beyond the caps count in `rejected.overflow` but are not requests, so
  they are not listed.

`GET /v1/mesh/gossip?lead_agent=<id>`: what this grange holds of one lead
agent, as gossip carries it. Asked of Don's grange for `alice-web`. Three of
the eleven granges are shown.

```json
{
  "proto": 3,
  "group": {
    "name": "default",
    "group_superuser_public_key_hash": "sha256:4eeccbb6c7d3b14688137238b9287aa342c4993b2f5136ec0a763900c3fb5152",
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
    "key_entries": [ { "...": "the key entry of alice-web, as in 4.4" } ],
    "lead_agent_statements": [ { "...": "its statement, as in 4.5" } ]
  }
}
```

- **R5.36** `GET /v1/mesh/gossip` answers with one gossip message in the schema
  of 5.3, and nothing else: the fields a message has, and no others. It is for
  looking at what the protocol carries about one lead agent, and nothing is
  sent because of it.
  - What it holds. `proto`, and in the group object `name`,
    `group_superuser_public_key_hash`, and `sending_grange`, are what this
    grange puts on every message it sends for that group. `granges` is its
    whole list and `lead_agent_digest` its whole digest, as it would send them
    in a repair (R5.10). `key_entries` holds the key entry this grange
    remembers for `<id>`, and `lead_agent_statements` the statement it holds of
    it, each written whole, as it would be sent.
  - Less than that held. When this grange remembers an entry for `<id>` and
    holds no statement of it, because none has come or the last has expired
    (R4.20), `lead_agent_statements` is empty. When it remembers no entry for
    `<id>`, both lists are empty. Either way the answer is 200, with the list
    of granges and the digest whole. `lead_agents` in `/v1/mesh` says which it
    is (R5.20).
  - The parameters. `lead_agent` is required, and `group` is as R5.19 says. A
    request without `lead_agent`, with an empty one, or with one that breaks
    the rule for a lead agent id (section 7) is refused with 400, and the
    refusal does not repeat it. No grange remembers an entry under such an id
    (R5.28).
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
   grange learns is pushed to her: 96 pushes so far. Its one repair to her was
   at startup; repairs go to the granges that are not neighbours. Alice does
   repair with Don's grange, 204 times so far, because he is not one of her
   neighbours. The last exchange between them was 0.8 seconds ago and was a
   push, hence `last_status` 204. At her last repair Don's answer carried no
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

### 5.6 Key entry to grange, localhost

`PUT /v1/key`

The body is one key entry (4.4), for any lead agent of a group this grange
carries. A group's super user puts every entry to one grange, their own, and
gossip takes each to every grange of the group. The route is served on the
local API only, with no authentication (R9.9), and answers 503 while the image
is stale (R5.16).

- **R5.29** What is taken. Grange takes the entry only when all of these hold,
  and checks them in this order. The body is at most 8 KiB, or it is refused
  with 413 before it is read. It is a well-formed entry (R4.11), or 400. This
  grange carries the entry's group, with a super user key for it, or 409. It is
  verified (R4.12), or 403. Its serial is not lower than that of the entry this
  grange remembers for the same lead agent (R4.14), or 409. Which lead agent
  the entry is for does not matter. A refusal says which of these failed and
  changes nothing.
- **R5.30** Taking it. Grange answers 204 and remembers the entry (R4.14). If
  its serial is higher than that of the entry remembered, or none was
  remembered, the statement held under the older key is dropped and the entry
  is pushed at once to all neighbours (R6.23). The same entry put again changes
  nothing here and is pushed again all the same, which is how the super user
  tries once more when a push may have been lost. A grange remembers one entry
  for a lead agent, and a newer one replaces it. No route removes an entry
  (R9.17).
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
  serial (R5.20), and `/v1/mesh/gossip` gives one entry whole (R5.36).

Example. Don is the super user of `default`, and every teammate's `.env` has
his public key for it. He holds the entries and puts them all to his own
grange.

1. Don puts the entry for `alice-web`, which he signed for `default` with
   serial 1, to his own grange. It answers 204 and pushes the entry, and within
   the 5 seconds of R6.14 every grange remembers it. No board changes yet,
   because the lead agent has put no statement. `/v1/mesh` on each grange lists
   `alice-web` with `key_serial` 1.
2. Carol's laptop is closed. When she opens it, her grange's first repair
   brings it every entry it lacks, this one included (R5.40).
3. Bob puts an entry for `bob-docs` that he signed with a key of his own, to
   his own grange. 403, and nothing is remembered.
4. A device with the grange tag sends Don's grange a message with that entry in
   `key_entries`. The message is refused with 403 and nothing in it is merged,
   `rejected.key` on Don's grange goes up by one, and nothing changes.
5. Alice runs `make update`. Her grange starts with nothing remembered. It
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

## 6. Behaviour

### 6.1 Startup

1. Freshness check against the kill-switch tag, exactly as built. A stale or
   unverifiable image refuses to start.
2. Read configuration (section 7). A missing or invalid `GRANGE_ID` refuses to
   start, and so does a `GRANGE_GROUPS` that is not what R5.39 asks. Compose
   also runs this check on its own, before the sidecar starts (R8.1).
3. Wait for the sidecar to report a tailnet IPv4 address, up to 60 seconds,
   then refuse to start. Plain mode skips this step (R6.9).
4. Bind the local API to loopback and the container's bridge address. Bind the
   gossip listener to the tailnet address. Never bind either to all interfaces.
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
  its entry with a later counter, not only by direct contact.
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
  discovered address is tried for each group until it says it does not carry
  one (R5.39). An address marked failed for the group under R6.20 is outside
  its live set in either case. Until discovery has answered, the live set is
  empty. Probe: every `DISCOVERY_SECONDS`, and on every repair tick while the
  live set is empty, grange makes one repair attempt, in each group, to a
  random discovered address outside that group's live set, whatever its hint
  and failed mark say. Neighbours are drawn from the live set: the successor of
  this grange's own address in sorted order, which keeps the ring connected,
  plus the `FANOUT - 1` (default 4) other live addresses with the lowest
  `hashlib.sha256` digest of this grange's id joined to the address, so the
  choice is stable, differs per grange, and one peer joining or leaving changes
  at most one neighbour. Sorted order means comparing addresses as `host:port`
  strings, byte by byte; every grange uses this same order, which is what makes
  the successor edges form one ring. Python's built-in `hash()` is salted per
  process and must not be used. Neighbours are recomputed only when the live
  set changes. The repair peer is drawn uniformly from the live addresses that
  are not neighbours, or from the whole live set when every live address is a
  neighbour.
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
  become neighbours. A mark is for the group the request was about: an address
  that answers 409 for a group it does not carry is marked for that group and
  stays live in the ones it shares (R5.39).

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
   random from the seven live ones that are not his neighbours. His
   pushes already reach the five neighbours, so repairs are how his
   heartbeats, and anything a push missed, reach the rest of the team.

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
  or the first for a lead agent (R4.14), or a statement that is a change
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
  Measured on real laptops in rollout, not in the five-grange harness.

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
| `GRANGE_PORT` | `7788` | localhost port a lead agent, frolic, and grange-viz use |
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

The caps in R4.3 and R5.17, the 72 hours of R4.20, the 16 groups of R5.39, the
resume gap in R6.22, and the limits of section 5.5 (the 2 seconds a read of the
daemon stays current, the 2 seconds a read or a ping may take, the 256 refusals
kept) are constants in code, not configuration.

A lead agent's configuration is its own, and outside this repo: the grange
port, its group, its id, and where its private key comes from (R9.21). What it
lists is its concern (R5.4).


## 8. Deployment

- **R8.1** `docker-compose.yml` defines two services in project `agent-
  grange`, and the one-shot `check` described at the end of this item.
  `tailscale` runs the official Tailscale client image, pinned by version and
  digest (R8.11), with `/dev/net/tun` and the two capabilities of R8.10, a
  named volume for its state so the device identity survives restarts, a
  hostname of `grange-<GRANGE_ID>`, the login server and pre-auth key from
  `.env`, a healthcheck, the label `agent-grange.service=tailscale`, and
  publishes `127.0.0.1:${GRANGE_PORT}` to the grange API port. The sidecar does
  not request the tag: the pre-auth key carries it (R9.3), and headscale
  refuses a device that asks for a tag only the admin owns (R9.1). `TS_TAG` is
  read by `grange` alone, to pick out its peers (R6.8). `grange` uses
  `network_mode: service:tailscale`, starts after the sidecar is healthy,
  carries the label `agent-grange.service=grange`, mounts the sidecar's daemon
  socket, and has a healthcheck start period of at least 75 seconds to cover
  the tailnet wait. `check` runs the configuration check of 6.1 step 2 from the
  grange image, on the values from `.env` as given, with no network and no
  freshness check; an id with spaces around it is refused there, not stripped,
  since the hostname would carry them, and a `GRANGE_GROUPS` that is not what
  R5.39 asks is refused there too. `tailscale` starts only after `check` exits
  0, so a `GRANGE_ID` the grange would refuse never reaches the control server
  as a device name. When `check` or `grange` refuses, `make up` shows the
  reason from its log.
- **R8.2** The grange image stays `python:3.12-slim` with the standard library
  only. Any dependency needs a stated reason. Checking a signature (R4.12,
  R4.17) is not one: it uses the OpenSSL library that the image's Python is
  already built on, called through the standard library's `ctypes`, and nothing
  is installed for it. That library must be OpenSSL 3.5 or later, the first
  with ML-DSA, and the image's is. A grange with a super user key checks one
  signature whose answer it knows when it starts, and refuses to start if the
  library cannot do that.
- **R8.3** Makefile targets: `make up`, `make down`, `make update`, `make logs`
  (follows the grange service), `make info`, `make test`, `make test-sim`,
  `make test-host`, `make test-plain`, `make test-headscale` (R8.8). `make
  query` is retired; with a fixed port, `curl`
  against `127.0.0.1:${GRANGE_PORT}` replaces it. `tools/query_server.py` is
  kept as a fallback that discovers the container by label through the Docker
  socket; it is not part of the supported flow. `make up` on a fresh laptop
  with a filled-in `.env` joins the mesh with no browser login and no approval
  click.
- **R8.4** A developer who has never joined needs only: clone, copy
  `.env.example` to `.env`, fill in `GRANGE_ID`, `TS_AUTHKEY`, `HEADSCALE_URL`,
  and the group's super user key, which is public (section 7), run `make up`.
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
  later; the drivers use the standard library only.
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
  (R8.7) and writes nothing, and `check` has no network at all. The `grange`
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
- **R8.16** The super user's tool. Two commands in `docker/`, on a super user's
  machine: `make new-key` makes a lead agent's key and its entry, and `make
  reload-key` makes a new entry for a key that already exists. Each puts the
  entry to the local grange, from where gossip takes it to every grange of the
  group (R5.30). They run `tools/grange_key.py` on the host, with the standard
  library and the `openssl` command, version 3.5 or later (R8.8). Nothing of it
  is in the image, no grange runs it, and it talks to no password manager.
  - `make new-key ID=<lead agent id> SUPERUSER_PRIVATE_KEY=<file>`. It makes an
    ML-DSA-44 key pair for the lead agent, and then signs and puts as below. It
    leaves two files in a directory of the id's own under the one given as
    `OUT=`, by default `~/agent-grange-keys/<group>/<id>/`: `<id>-private.pem`,
    the lead agent's private key, and `<id>-entry-<serial>.json`, the entry. It
    never writes over a private key that is already there. Keys made with
    release 1.1.0 lie one level up, in `~/agent-grange-keys/<id>/`; the super
    user moves each under its group's directory, so that the tool sees the
    serials already used.
  - `make reload-key ID=<lead agent id> PRIVATE_KEY=<file>
    SUPERUSER_PRIVATE_KEY=<file>`. It makes no key. It reads the public half
    out of the lead agent's private key file, and then signs and puts as below.
    It is for the case of R5.31 where no grange remembers the entry, and for
    any other time an entry has to be made again from a private key. If the
    local grange remembers a key for that lead agent and it is another key than
    the one in the file, which the tool learns from `/v1/mesh/gossip` (R5.36),
    the tool stops: that is the wrong file, or a new key, and a new key is said
    with `REPLACE=1`, and with nothing else. It leaves the entry file in the
    same directory as `new-key` would.
  - The group. `GROUP=<name>` says which group the entry is for. It may be left
    out when the local grange carries one group.
  - Signing and putting. The tool works out the serial: the one given as
    `SERIAL=`, or one more than the highest it can find for that lead agent in
    that group, looking at what the local grange remembers (`lead_agents` in
    `/v1/mesh`) and at the entry files already under `OUT=`, or 1 when it finds
    none. The files count because a grange forgets on a restart, and two
    entries with one serial are what R4.14 warns against. So an entry made
    again has a higher serial than the one before, and every grange takes it as
    the newer. A lead agent names its key's serial in each statement (R4.17),
    so after `reload-key` it signs with the new serial, which the refusal of
    R5.1 tells it. The tool writes the signed text of R4.10, has `openssl` sign
    it with the super user's private key, and checks the signature against that
    group's super user key from `docker/.env` (`GRANGE_GROUPS`, or
    `GRANGE_SUPERUSER_PUBLIC_KEY`; section 7), read as compose reads that file,
    since compose is what gives the grange its settings. A private key that is
    not that key's other half stops it there, with nothing put, no entry
    written, and a key that `new-key` had just made removed. Otherwise it
    writes the entry file, puts the entry to the local grange with `PUT
    /v1/key`, and says what the grange answered and which serial the grange now
    remembers for the lead agent.
  - The files and the secrets. The directory must be outside the repository's
    checkout, wherever a link in its path leads, and it is made readable by its
    owner alone. One run for an id works in it at a time, and a second is
    turned away, so that two cannot choose one serial or undo each other's
    work. Only a private key is a secret. The super user gets a new one, and
    its passphrase, to the lead agent's user over a secure side channel
    (R9.21), and deletes it here or moves it to where secrets are kept; the
    tool says so when it ends, and does none of it. `reload-key` needs the
    private key file again for as long as the command runs.
  - The passphrases. Every private key file is passphrase-protected: the super
    user's, and each lead agent's. `openssl` asks for a passphrase at the
    terminal whenever it reads or writes one, a new one twice, and the tool
    never sees it. The tool keeps no private key and no passphrase anywhere
    else, and prints neither.
  - Example. Don runs `make new-key ID=alice-web
    SUPERUSER_PRIVATE_KEY=~/keys/superuser-private.pem`. He is asked for a new
    passphrase for the lead agent's key, twice, and for the super user key's
    passphrase, once. The tool writes `alice-web-private.pem` and
    `alice-web-entry-1.json` in `~/agent-grange-keys/default/alice-web/`, his
    grange answers 204, and within the 5 seconds of R6.14 every grange
    remembers the entry. He gets the private key and its passphrase to Alice
    over the channel the two use for secrets, and she keeps both in her
    password manager. Weeks later every grange has restarted within the same
    hour, and none remembers the entry. Alice sends him the private key file
    again, and he runs `make reload-key ID=alice-web
    PRIVATE_KEY=~/Downloads/alice-web-private.pem
    SUPERUSER_PRIVATE_KEY=~/keys/superuser-private.pem`. He is asked for the
    passphrase of each key, once. The new entry has the same public key and
    serial 2, his grange answers 204, and every grange takes it. The lead
    agent's next statement, signed as before with key serial 1, is refused with
    409, and the refusal names serial 2; it signs with that and is taken. Don
    deletes the file he was sent.
- **R8.17** A program that signs a list and puts it.
  `tools/grange_statement.py`, run on a host with `openssl` 3.5 or later. It is
  given a group, a lead agent id, the serial and the file of that lead agent's
  private key, a list of agents as JSON, and how long the statement is to
  stand. It builds the signed text of R4.15 with the next statement serial and
  an `expires_at` that far ahead by the machine's clock, has `openssl` sign it,
  and puts the statement to the local grange with `PUT /v1/statement`, saying
  what the grange answered. The next statement serial is one more than the one
  the local grange has taken for the lead agent (`lead_agents` in `/v1/mesh`),
  or the time in milliseconds when the grange has taken none, so that a grange
  which has restarted does not lead it to use a serial again. It is what the
  tests use where they once used a stand-in for farm (R10.2), and it serves a
  lead agent that has nothing of its own; a lead agent may as well build and
  sign its statements itself. A lead agent signs with no person there (R9.21),
  so the program takes the passphrase from wherever `openssl` is told to read
  it, and keeps none.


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

Three things protect a mesh, each inside the one before.

1. **The invitation.** A device joins the tailnet only with a key the control
   server gave out, and reaches a gossip port only when it carries the grange
   tag (9.1, R5.12, R5.13).
2. **The tailnet.** What two granges say to each other is encrypted by it
   (R9.18).
3. **The signature.** What a board shows about agents is signed by the lead
   agent they work under, with a key its group's super user signed (R9.17).

The first two keep out a device that was not invited. They do nothing about one
that was: up to release 1.1.0 any device with the tag could send a record for
any grange id, with any agents in it, and every board showed them. The third is
for that device, and it rests on two rules: a grange checks signatures and
makes none (R3.11), and a key names a lead agent and not a grange (R3.12).

- **R9.7** There is no application-level mesh secret. That a peer is a grange
  comes from the tailnet: the ACL and the whois check (R5.13). Nothing in the
  repo or the image authenticates a grange, and what a grange says of itself is
  not signed (R4.22). What a board shows does not rest on that. It rests on the
  signatures of lead agents and of super users (R9.17).
- **R9.8** The kill-switch (freshness check) governs code and protocol versions
  only. It never carries or implies a secret.
- **R9.9** The local API has no authentication. Any process on the developer's
  machine can read the board, and can put a statement or a key entry, but only
  a signed one is taken (R5.1, R5.29). So a process with no key cannot change a
  board, which up to release 1.1.0 it could. Reading without a key is accepted
  for single-user laptops, and recorded as a known limitation.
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
  test. The compose file publishes one port, the local API's, and mounts the
  socket's volume in the sidecar and the grange only. A program on the machine
  that wants to know what the sidecar reports reads `/v1/tailnet`. This rule
  covers what this repository ships. It cannot bind someone who controls Docker
  on the machine: they can run commands in any container, and nothing in a
  compose file prevents that.
- **R9.15** What section 5.5 exposes. Its routes show any process on the
  machine the tailnet addresses and hostnames of the team's granges, which of
  them this grange talks to, and how. That is the trust level R9.9 already
  accepts. The ping route lets any process on the machine make the sidecar send
  one ping at a time, to a discovered grange address and nowhere else.
  `/v1/mesh/gossip` shows the agents of one lead agent, which `/v1/agents`
  already shows for every lead agent, and a key entry, which is not a secret
  (R9.17).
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
  nothing needs to. An entry cannot be withdrawn, but a later one replaces it:
  a grange that has taken an entry with a higher serial for a lead agent takes
  no older one, and drops the statement the older key signed (R4.14). The older
  entry still verifies. A grange that has just started remembers nothing, and
  takes the older entry, and with it a statement the older key signed that has
  not expired, from a device with the tag that reaches it first; its first
  repair brings the newer entry, which drops them (R5.40). A lead agent is
  removed the same way: its group's super user signs an entry for its id with
  the next serial and a key that nobody holds. Neither a super user's public
  key, nor an entry, nor a statement is a secret. Whoever holds the private key
  of a group's super user can give any lead agent of that group a new key, and
  that key's safety is the group's. It reaches no further: a key signed into
  one group speaks in no other (R4.18).
- **R9.18** Post-quantum, and what is not. A super user's key, each lead
  agent's key, the signature on a key entry, and the signature on a statement
  are ML-DSA-44 (FIPS 204), so no signature here rests on a problem a quantum
  computer is expected to solve. That covers signatures only. What granges say
  to each other is encrypted by the tailnet, with WireGuard, which is not
  post-quantum, and grange adds no encryption of its own (R9.7). Post-quantum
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
- **R9.21** Private keys. None is in a grange, the repo, or the image (R3.11).
  The super user of a group makes the key pair of each of its lead agents, with
  the tool of R8.16, and gets the private key to the lead agent's user over a
  secure side channel (Don, 2026-12-23); what channel is outside this repo. The
  user is the person who runs that lead agent, and keeps the key in a password
  manager (Don, 2026-12-23). A private key the tool makes has a passphrase
  (R8.16), and the user needs that as well. A lead agent signs at every change
  in its agents, a change of `state` included, and again before each statement
  expires (R4.20), with no person there. So it is handed its key when it starts
  and holds it while it runs. A key that only a person opening the password
  manager could use, once for each signature, could not keep a lead agent on
  the boards. How the key gets from the password manager to the lead agent is
  outside this repo, and nothing this repo ships reads a password manager
  (decision 64).

### 9.3 Privacy

- **R9.11** Of a session, only `github_account`, `agent_name`, and `state` ever
  leave a machine (R4.4).
- **R9.12** A lead agent decides which sessions leave a machine before it
  signs; grange passes on what it is given and nothing else (R5.4).
- **R9.13** Every grange that carries a group holds that group's whole status.
  A grange learns nothing of a group it does not carry, but only because the
  other granges do not send it: the tailnet lets every device with the tag
  reach every other. A group that others must not see needs its own tag and ACL
  rule as well as its own name; v1 does not provide that.

## 10. Testing

- **R10.1** Unit tests, no network: merge rule for content and liveness (R4.5),
  including that a digest entry with a greater incarnation refreshes nothing
  and that the stored body and liveness always share one incarnation;
  incarnation correction, an equal version ignored as an echo, and duplicate id
  damping, with two Stores sharing an id settling after a bounded number of
  corrections (R4.8); cursor semantics (R5.6 to R5.8), including that `after`
  equal to the cursor is the only case that waits; expiry and flapping guard
  (R6.4 to R6.7), including readmission by a relayed body that carries the
  relayer's later counter and never by a digest entry; `farm_stale` transitions
  including the never-pushed case and the push that clears it with an identical
  list (R5.3, R6.3); request validation, caps, and trimming (R4.3, R5.17); an
  id that breaks the rule, in each of the three places a message has one,
  refused with nothing merged (R5.28); a key entry well formed, for its record,
  and verified, with each way of failing, and the example entry of 4.4 checked
  as it is written in `docker/tests/key_example.json` (R4.10 to R4.13, R5.29 to
  R5.33); an entry with a lower serial than one already taken, put to its own
  grange and in a body from another, with a late body, a `null` key, and a
  restart each leaving things as R5.35 says, and a message refused with nothing
  in it merged, whatever its other bodies would have done (R4.14, R5.35); an
  entry for another grange put to a grange, remembered, handed on once, taken
  by its owner from beside the records under the rules of `PUT /v1/key`, and
  passed over when it is older or the same; an entry beside the records that is
  not well formed or not verified refusing the whole message; a restarted
  grange given its entry back in the answer to its first repair request, and a
  grange given an older entry given the newest; what a message to a grange
  carries for it, in each of the three cases and in none, the last push of a
  leaving grange and every message of a split push included; a record with an
  older entry taken while a newer one is only on offer, and refused once that
  grange's record has shown the newer; an entry put again handed on again, and
  one still owed pushed to its grange at a discovery refresh; an entry put to
  one of 30 simulated granges reaching its own grange more than one hop away,
  and coming back after that grange restarts (R4.14, R5.29 to R5.31, R5.37,
  R5.38, R6.23); a message from a grange with another super user key, or with
  none, refused in both directions (R5.34); repair request and response
  construction with sender liveness in bodies (R5.10, 4.2); live set, failed
  marks, and neighbour selection (R6.10, R6.20); the resume gap (R6.22).
- **R10.2** Plain-network mode (R6.9): a compose file that starts five granges
  on an ordinary Docker network with `GRANGE_PEERS`, a fake farm that pushes
  scripted changes, and the mock GitHub server from the freshness work, which
  lives in `tools/`. The drivers run on the host (R8.8). Automated scenarios:
  - a change on one grange is visible from every other grange's `/v1/agents`
    within 5 seconds;
  - a killed grange disappears from all boards within `EXPIRE_SECONDS` plus 15,
    since its last counter can take several repair rounds to reach the last
    peer and each peer's expiry clock starts when it learns that counter;
  - a grange killed without a `leaving` body and serving again within 20
    seconds of the kill has its new incarnation's record on every board
    within 5 seconds of serving, and is never absent from a board in between
    (R6.7). Twenty seconds keeps the old record clear of expiry: at the kill a
    peer's last refresh can be `HEARTBEAT_SECONDS` plus 15 seconds old, and
    the new record needs up to 5 more, which totals 50 of the 60 seconds;
  - a grange whose fake farm stops pushing shows `farm_stale` within
    `FARM_STALE_SECONDS` plus 5 and keeps its agents;
  - a `leaving` body removes a grange within 3 seconds;
  - a grange paused with `docker pause` past `EXPIRE_SECONDS` disappears, and
    on unpause is readmitted within 5 seconds;
  - a grange whose image is stale returns 503 on gossip and ages out;
  - a key entry put to one grange shows as its `key` on every other grange's
    `/v1/agents` within 5 seconds, and an entry signed with another key is
    refused with 403 (R5.29, R5.33);
  - an entry with a higher serial put to that grange replaces the first on
    every board within 5 seconds, and the first put again is refused with 409
    (R4.14);
  - an entry for one grange put to another shows as the first one's `key` on
    every board within 5 seconds; that grange, killed and serving again, has
    its `key` back on every board within 5 seconds of serving, with nobody
    putting it (R5.30, R5.31, R5.38);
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
  configurable lag; 100 granges of 10 agents. Runs, each over one hour of
  simulated time:
  - all alive: a change converges to every grange within 5 seconds of
    simulated time; no false expiry; bytes per grange per second, sent plus
    received, within R6.15;
  - half of the discovered peers dead: the same three assertions over the
    live half;
  - partition and rejoin: two halves cut off from each other past
    `EXPIRE_SECONDS`, then rejoined, converge to the full picture within
    `DISCOVERY_SECONDS` plus 15 seconds;
  - return and fresh start: a grange silent past `EXPIRE_SECONDS` regains the
    full picture within 10 seconds of returning and is back on every other
    board within 10 seconds; a freshly started grange has the full picture
    within 10 seconds;
  - duplicate id: two granges configured with one id cause a bounded number
    of corrections and floods, and the mesh settles on one of them (R4.8).
  This is the test that exercises forward-once, neighbour choice, failed
  addresses, the probe, and the traffic budget at scale. The hour-long runs
  are `make test-sim`; `make test` runs a short all-alive run, a few simulated
  minutes, as a smoke test (R8.8). No assertion is weakened to fit a time
  limit.
- **R10.6** The views of section 5.5.
  - Unit tests, no network: the ledger of R5.22 for requests sent and received,
    answered and not; `admitted` and `held_for_s` for a first body, a restart,
    and a readmission (R5.23); `why` for an expiry and a leave (R5.24); the
    refusal list and its cap (R5.25); the tailnet answer built from recorded
    answers of the pinned client version, including the reuse of a read for 2
    seconds, one read at a time, the answer when the daemon does not reply,
    `online` and `tagged` of the sidecar's own device, and `no-control` from
    `online` false alone (R5.26); a ping that is answered, one that is not and
    stops at 2 seconds, a second ping while one runs, and an unknown peer
    (R5.27); the gossip answer for another grange, for this grange's own id,
    and for an id with no record held, each one a message that passes the
    checks an incoming gossip message gets (R9.10), with the digest's entry
    equal to the body's versions, and a missing, empty, or malformed `grange`
    refused with 400 (R5.36). A test fails if answering `/v1/mesh` calls the
    daemon, and another if answering `/v1/mesh/gossip` moves the cursor, a
    counter, or a ledger. Each of the four routes answers 503 while the image
    is stale (R5.19).
  - A replay of the examples in 5.5, as for 4.3 and 6.4.
  - A check of every answer against the field tables of 5.5: each field
    present, of the stated type, null only where the table allows.
  - The simulation of R10.5 run again: its propagation and traffic figures
    must not change, since section 5.5 changes nothing about gossip.
  - Plain-network scenarios (R10.2): each grange's `/v1/mesh` lists the other
    four with their roles and rising counts; `/v1/mesh/gossip` on one grange
    gives another's record whole beside a digest of all five, and 400 with no
    id; a killed grange appears in `forgotten` as `expired` and a cleanly
    stopped one as `left`; a grange in another group shows in `refusals`.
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
  public key and the next serial; the serial given, the serial worked out from
  what the grange remembers and from the entry files already there, whichever
  is higher, and 1 when there is neither; a super user private key that does
  not match `GRANGE_SUPERUSER_PUBLIC_KEY` stopping either command with nothing
  put, no entry written, and a key just made removed; `reload-key` with a key
  other than the one the board shows stopped, and let through with `REPLACE=1`;
  `new-key` refusing to write over a private key; an `OUT` inside the checkout
  refused, and one that leads there by a link; a second run for an id turned
  away while the first goes on; `REPLACE` passed on for 1 alone; `.env` values
  with a comment after them, and in quotes, read as compose reads them; the
  directory and the files written readable by their owner alone; and no
  passphrase or private key in what the tool prints. CI's hosts have an older
  `openssl`, so these run where the tool is used, on the super user's machine,
  and `make test-host` runs them.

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

## 14. Proposed: lead agents and signed statements

Status: draft of 2026-12-23, not approved as a text. Until it is, sections 1 to
13 stand, and they describe what release v1.1.0 does. 14.10 lists what in them
this section would replace, and 14.11 the choices it rests on, each of which
Don settled on 2026-12-23. The JSON is from a real entry and a real statement
made with throwaway keys, their long strings cut short; the files join
`docker/tests/` with the code.

### 14.1 The model

Three things protect a mesh, each inside the one before.

1. **The invitation.** A device joins the tailnet only with a key the control
   server gave out, and reaches a gossip port only when it carries the grange
   tag (section 9.1, R5.12, R5.13).
2. **The tailnet.** What two granges say to each other is encrypted by it
   (R9.18).
3. **The signature.** What a board shows about agents is signed by the lead
   agent they work under, with a key its group's super user signed.

The first two keep out a device that was not invited. They do nothing about one
that was: today any device with the tag can send a record for any grange id,
with any agents in it, and every board shows them (R9.7, R9.17). The third is
for that device. It rests on two rules.

- **R14.1** A grange checks signatures and makes none (Don, 2026-12-23). It
  holds no private key, as now (4.4). So a grange that is broken into can hold
  a statement back, and cannot make one.
- **R14.2** A key names a lead agent, and not a grange (Don, 2026-12-23). A
  lead agent signs what it has to say about its agents and puts it to any
  grange. Every grange takes it and hands it on, on the signature alone. Which
  grange it came through decides nothing.

| term | meaning |
|---|---|
| lead agent | the agent that speaks for a set of agents: it holds a private key and signs the list of them. `lead_agent` in a field name. Grange cannot tell what kind of program holds the key, and does not need to |
| lead agent id | the name of a lead agent, under the rule for `GRANGE_ID` (section 7) |
| statement | a lead agent's list of its agents, with its signature over it (14.4) |
| key entry | a lead agent's public key, with the signature of its group's super user over it (14.3) |
| grange | as now, one instance of this service. It carries statements, and says of itself only that it is up (14.2) |
| group | a mesh by name: the granges that carry it, its super user, and the lead agents whose key entries name it. A grange may carry several (R14.26) |
| super user | as now, the person whose key signs each key entry; one for a group (R14.26) |

### 14.2 What a grange says of itself

A grange no longer has a record and a digest entry beside it. It has one entry
in one list, and the entry holds no agents and no key.

```json
"granges": {
  "alice": [1763323200123, 418, false],
  "djp3":  [1763300000000,  77, false]
}
```

- **R14.3** One list of granges (Don, 2026-12-23). `granges` in a gossip
  message takes the place of the digest and `records` together. It has one
  entry for each grange: the id, and `[incarnation, counter, leaving]`. That is
  all a grange says of itself, so nothing is left for a digest to be a digest
  of. An entry is 33 bytes for `alice`, and the list is about 3.9 KB for 100
  granges. The shape is the compact one the digest had (Don, 2026-12-23):
  written as objects with named fields the list would be about 8.2 KB, and it
  goes out in every repair.
  - `rev` goes (Don, 2026-12-23). It was the version of a record's content, the
    content is `leaving` alone, and a grange raises its `counter` when it sets
    that (4.2). `proto` and `group` go too (Don, 2026-12-23): `proto` is at the
    top of every gossip message, and the group is the `name` of the group
    object the list sits in (R14.26). A group is then named in two places only:
    a group object, and a key entry (R14.4).
  - One rule for what is newer. Of two entries for one grange the newer is the
    one with the greater `(incarnation, counter)`, and the newer takes the
    older's place. That stands where R4.5 had two rules, one for content and
    one for liveness. `incarnation` and `counter` are still compared only with
    the same grange's earlier values (R4.7).
  - An entry can do everything. It makes a grange known, replaces it after a
    restart, keeps it alive, and says it is leaving, where a digest entry could
    only keep alive a grange that was already known (R5.18).
  - What stays. A grange raises its `counter` every `HEARTBEAT_SECONDS` (R6.2).
    A grange whose entry has not been made newer for `EXPIRE_SECONDS` is
    removed (R6.4), and so at once is one whose entry says `leaving` (R6.5).
    The `(incarnation, counter)` of a removed grange is remembered for
    `FORGET_SECONDS`, and only a greater one brings it back, so that a lagging
    neighbour cannot (R6.6). A grange that gets a greater entry for its own id
    corrects its incarnation (R4.8). Discovery stays as it is (6.4).
  - In a repair each side sends its whole list and merges the other's. The
    bodies that R5.10 sent after the digests were compared, and the push that
    followed for them, are not needed for granges.
  - A push holds an entry only when the entry makes a grange known, brings a
    later incarnation, brings back one that was removed, or says it is leaving.
    A grange that takes such an entry pushes it once to all neighbours except
    the one it came from (R6.12), and a grange that is stopping pushes its own
    (R6.16). A heartbeat is not pushed.
  - An entry is not signed, because a grange signs nothing (R14.1). A device
    with the tag can therefore still send a false one, as it can send a false
    record today. A false entry cannot add, change, or remove an agent on any
    board, since no entry holds an agent. What it can do to how fast statements
    spread is for the simulation to measure (R10.5).

### 14.3 Key entry

```json
{
  "signed": {
    "format_version": 1,
    "group": "default",
    "lead_agent": "alice-web",
    "key_serial": 1,
    "public_key": "ml-dsa-44:9kM4bjxrOTVlPRR06dLijtYQ…"
  },
  "sig": "/wWyyiyQQs8JO1lD6FNHS8GD…"
}
```

- **R14.4** An entry names a lead agent. It is the entry of 4.4 with
  `signed.lead_agent` where `signed.grange` was, under the same rule for the
  id. The signed text of R4.10 does not change: its third line is the lead
  agent id. So an entry that was signed for a grange id under v1.1.0 is, as it
  stands, the entry of the lead agent of that name. Well formed and verified
  mean what R4.11 and R4.12 say, the key it is verified against being the one
  this grange has for the super user of the entry's group (R14.26). `PUT
  /v1/key` takes an entry under the checks of R5.29. A key entry travels by
  itself: nothing a grange says of itself carries one. The entry above is 5104
  bytes. The entry is where a lead agent is tied to a mesh: a group's super
  user signs its key for that group, and a grange remembers an entry only for a
  group it carries (R14.26).
- **R14.5** The entry a grange remembers. For each lead agent id a grange
  remembers the newest entry it has taken, the one with the highest
  `key_serial`, while it runs (R6.17). It takes an entry that is put to it when
  the serial is not lower than the one remembered, and one that comes by gossip
  when the serial is higher, or when none is remembered. When it takes an entry
  with a higher serial it does two things at once. It pushes the entry to all
  neighbours except the one it came from (R14.14). And it drops the statement
  it holds of that lead agent, which the older key signed: the cursor moves,
  and the lead agent is off this board until it signs with the new key. No
  entry is for a grange, so none has to be delivered to one. Every grange comes
  to remember every lead agent's entry, by that push and by repair (R14.13).

### 14.4 Statement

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
  "sig": "a8R2yqwT9vcWiIFiWjvHaANs…"
}
```

As compact JSON this statement is 3551 bytes, of which the signature is 3228.
With ten agents named as these are it is 4214, and with none 3387.

| field | meaning |
|---|---|
| `signed` | everything the signature covers, and nothing else |
| `signed.format_version` | which form of signed text this is; 1 |
| `signed.group` | the group the statement is for (R14.23) |
| `signed.lead_agent` | the lead agent that speaks |
| `signed.key_serial` | the serial of the key entry whose key signed it (14.3) |
| `signed.statement_serial` | which of the lead agent's statements this is, a later one having a higher number (R14.9) |
| `signed.expires_at` | when the statement stops standing: milliseconds since the start of 1970, UTC, by the lead agent's clock (R14.10). The one above is 14:05:00 UTC on 2026-12-23 |
| `signed.agents` | the lead agent's agents, the full list, each with `github_account`, `agent_name`, and `state` (R14.27) |
| `sig` | the lead agent's ML-DSA-44 signature over the signed text (R14.6): 2420 bytes in base64 |

- **R14.6** The signed text. The signature is over lines of UTF-8, each ended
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

- **R14.7** A well-formed statement. `signed` and `sig` are present.
  `format_version` is the integer 1. `group` follows the rule for a group's
  name (R14.26). `lead_agent` follows the rule for a lead agent id.
  `key_serial`, `statement_serial`, and `expires_at` are integers from 1 to
  9007199254740991 (R4.11). `agents` is a list of at most 200 agents, each with
  `github_account`, `agent_name`, and `state` as strings within the cap of R4.3
  (R14.27). `sig` is the 3228 characters of base64 that 2420 bytes make. Any
  other field is dropped (R9.10). Being well formed says nothing about who
  signed the statement.
- **R14.8** A verified statement. A statement is verified when it is well
  formed, the grange remembers, in the statement's group, an entry for its
  `lead_agent` whose `key_serial` equals the statement's, and the signature
  checks against that entry's `public_key` over the text of R14.6. `key_serial`
  is in the statement so that a grange can tell a statement it cannot check
  yet, because the entry has not reached it, from one that fails. Example: the
  statement above verifies against the entry of 14.3. Change `busy` to `idle`,
  `alice` to `bob`, `alice-web` to `bob-docs`, `default` to `staging`, or 12 to
  13, or leave out the second agent, and it no longer does.
- **R14.27** An agent (Don, 2026-12-23). An agent in a statement has three
  fields. `github_account` is the GitHub login of the person who operates the
  session, and is what `owner` was (4.1). `agent_name` is what `name` was.
  `state` is as it was. An agent does not name its lead agent: that is the
  statement's own `lead_agent`, which the signature covers, and it holds for
  every agent in the list. All three stay strings that grange passes through as
  they come (R4.1), agents stay a list in which two may be alike (R4.2), and
  any other field on an agent is dropped (R4.4). Grange does not check
  `github_account` against anything (Don, 2026-12-23): a lead agent may write
  any account, and what stands behind it is that lead agent's signature and no
  more.
- **R14.23** The group in a statement (Don, 2026-12-23). A statement names its
  group, in the signed text, as a key entry does. It is there so that a
  statement cannot be carried from one group into another. Each group has its
  own super user (R14.26), and a public key is no secret, so a second group's
  super user could sign a lead agent's key into that group without asking. A
  statement that named no group, which for a while this draft had, would then
  be good there too, and any grange that carries both groups could carry it
  across: true, but put where its lead agent never put it. With the group in
  the text, a statement made for `default` checks in `default` and nowhere
  else, whoever has signed what. A lead agent has to know the name of the group
  it speaks in, which is the group its key was signed for.
- **R14.9** The newer statement, and the one a grange holds. Of two statements
  of one lead agent the newer is the one with the higher `key_serial`, and of
  two with one `key_serial` the one with the higher `statement_serial`. The
  lead agent gives each statement a higher `statement_serial` than the one
  before. One more than the last is enough, and a lead agent that has lost
  count reads the serial a grange holds from its board (R14.17) or from the
  refusal of R14.11. A grange holds at most one statement of a lead agent.
  While it runs it also keeps the two serials of the newest statement of that
  lead agent it has taken, after that statement has expired as well. It takes a
  statement when the statement is verified, has not expired and does not expire
  too far ahead (R14.10), and is newer than the newest it has taken. The
  statement taken replaces the one held. The same statement arriving again
  changes nothing. Only a verified statement is taken, so only the lead agent
  can raise the serial. A grange that has just started has taken nothing, and
  takes whichever verified statement reaches it first, if that has not expired;
  repair then brings it the newest (R14.13).
- **R14.10** When a statement expires (Don, 2026-12-23). `expires_at` is the
  moment a statement stops standing, set by the lead agent and covered by its
  signature: milliseconds since the start of 1970, UTC. A lead agent has no
  heartbeat that a grange could keep for it, since only the lead agent can
  sign, so this is how one that has stopped is noticed. It stays on the boards
  by signing again before its statement expires, with the same agents if
  nothing has changed. A grange holds a statement while its own clock reads
  earlier than `expires_at`. When its clock reaches that time it drops the
  statement, moves the cursor, and does not send it again. A statement that has
  already expired by this grange's clock is not taken. Neither is one whose
  `expires_at` is more than 72 hours ahead of it, which is 259,200 seconds
  (Don, 2026-12-23): that is the longest a lead agent that stops can have left
  a statement standing. Nothing unsigned travels with a statement, so no device
  without the key can make one last longer or end it sooner. A lead agent that
  signs again when a third of the time has passed leaves room for the new
  statement to cross the mesh by repair (R14.14). A short time takes a stopped
  lead agent off the boards sooner and means signing more often, and each
  signing is traffic for every grange (R14.24). A lead agent that is stopping
  signs an empty list, and it shows with no agents until that expires.
- **R14.25** Clocks. `expires_at` is the one place where a grange holds a time
  from another machine against its own clock; everywhere else the rule stands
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
  times (R14.11).
- **R14.24** What signing again costs. Each signing brings every grange one
  statement and has it send about one, 4214 bytes each with ten agents. By that
  arithmetic, which the simulation has still to confirm (R10.5), six lead
  agents signing every 100 seconds cost a grange about 0.5 KB per second. At
  the design size, 100 lead agents signing every 300 seconds cost 2.8, their
  digests 2.4, and the list of granges 5.2: about 10.4 KB per second, a little
  over the 10 of R6.15. Signing every 100 seconds there would be about 16. So
  in a large mesh statements are given longer, and a lead agent that stops
  without a word stays on the boards for that long. A grange that carries
  several groups pays this for each of them.

### 14.5 Statement to grange, localhost

`PUT /v1/statement`

The body is one statement (14.4), of any lead agent, for a group this grange
carries. `PUT /v1/farm` is gone: nothing unsigned puts an agent on a board.

- **R14.11** What is taken. Grange takes the statement only when all of these
  hold, and checks them in this order. The body is at most 1 MiB, or it is
  refused with 413 before it is read. It is a well-formed statement (R14.7), or
  400. This grange carries the statement's group, with a super user key for it,
  or 409. It remembers, in that group, an entry for the lead agent with the
  statement's `key_serial`, or 409: the refusal says which serial it remembers,
  or that it remembers none, so that the lead agent knows whether the entry has
  to be put first or it has to sign with the newer key. The statement is
  verified (R14.8), or 403. It has not expired, and does not expire more than
  72 hours ahead (R14.10), or 409, and the refusal gives the statement's time
  and this grange's clock. It is newer than the newest this grange has taken
  (R14.9), or 409, and the refusal gives the serials on both sides. Which
  grange the statement is put to does not matter. A refusal says which of these
  failed and changes nothing. The route is on the local API, with no
  authentication (R9.9), and answers 503 while the image is stale (R5.16).
- **R14.12** Taking it. Grange answers 204 and holds the statement, in place of
  the one it held. If its `agents` differ from those of the statement it
  replaces (R5.3 says when two lists are the same), or it is the first this
  grange holds of the lead agent, that is a change: the cursor moves, and the
  statement is pushed at once to all neighbours (R14.14). If the agents are the
  same it is a refresh: the cursor does not move and nothing is pushed, and the
  statement spreads by repair (R14.13). A statement taken from gossip is a
  change or a refresh by the same test.

### 14.6 Grange to grange, tailnet

`POST /v1/gossip`, as now, with all that a message says of its group in one
object, `group`. A repair request for the group `default`:

```json
{
  "proto": 3,
  "group": {
    "name": "default",
    "group_superuser_public_key_hash": "sha256:4eeccbb6c7d3b14688137238b9287aa342c4993b2f5136ec0a763900c3fb5152",
    "sending_grange": "alice",
    "granges": {
      "alice": [1763323200123, 418, false],
      "djp3":  [1763300000000,  77, false]
    },
    "lead_agent_digest": {
      "alice-web": [1, 12],
      "bob-docs":  [2, 40]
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
  "proto": 3,
  "group": {
    "name": "default",
    "group_superuser_public_key_hash": "sha256:4eeccbb6c7d3b14688137238b9287aa342c4993b2f5136ec0a763900c3fb5152",
    "sending_grange": "alice",
    "granges": {},
    "key_entries": [],
    "lead_agent_statements": [
      {
        "signed": { "...": "as in 14.4" },
        "sig": "a8R2yqwT9vcWiIFiWjvHaANs…"
      }
    ]
  }
}
```

With the statement of 14.4 in it this push is 3779 bytes. `sending_grange` is
the id of the grange that sends this one message, and it is `from` under a name
that says so (Don, 2026-12-23). It changes at every hop, while the statement
inside stays as it was signed. It need have nothing to do with the lead agent,
and nothing in a message says which grange a statement first came in through.
It is not signed and proves nothing: it serves to bind an address to a grange
id (R6.19), as `from` does now. It sits in the group object, because each group
sends its own messages (R14.26).

- **R14.26** Groups (Don, 2026-12-23). A gossip message holds `group`, a group
  object, where it had a name under that word at its top. A group object has
  the group's `name`, its `group_superuser_public_key_hash`, the
  `sending_grange`, and what that group's gossip is made of: `granges`,
  `lead_agent_digest` in a repair, `key_entries`, and `lead_agent_statements`.
  All that is left at the top is `proto`.
  - Each group sends its own messages, and no group's gossip bears on
    another's. A message a grange sends only ever has one group in it (Don,
    2026-12-23), whether it is a push, a repair request, or the answer to one.
    So a gossip message holds a single group object, `group`, and not a list of
    them, and one without it is refused with 400, as any malformed body is
    (R9.10). The board is where a grange shows every group it carries, and
    there `groups` is a list of one object for each (R14.17).
  - A group is a mesh of its own. All that sections 4 to 6 say of a mesh holds
    for each group by itself: its granges' entries and their liveness, the live
    set and the neighbours, the ticks of repair, push, key entries, and
    statements. A grange's id, `incarnation`, and `counter` are the grange's
    own, and the same in every group it carries.
  - Which groups a grange carries, and the public key of each group's super
    user, are set in its `.env` as `GRANGE_GROUPS` (Don, 2026-12-23). Its value
    is one JSON object: each name in it is a group, and each value is that
    group's super user's public key, written as `GRANGE_SUPERUSER_PUBLIC_KEY`
    is now, or `null` for a group with no super user key.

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
    `GRANGE_SUPERUSER_PUBLIC_KEY` as it does now and carries that one group, so
    a `.env` written for v1.1.0 goes on working.
  - A group's name follows the rule for `GRANGE_ID` (section 7; Don,
    2026-12-23), so that it needs no care where it is shown (R9.16).
  - A grange that gets a message about a group it does not carry answers 409,
    as R5.11 does now for another group, and the sender marks that address
    failed for that group alone (R6.20). That is how a grange learns which of
    its groups a discovered peer carries: it tries the peer for each, and what
    comes back says.
  - Each group has its own super user (Don, 2026-12-23).
    `group_superuser_public_key_hash` is the `superuser_public_key_hash` of
    R5.34, moved into the group object and named for it: which super user key
    the sender has for that group, or `null`. Two granges that carry a group
    under different keys are shut out of each other's gossip for that group, as
    R5.34 shuts them out of a mesh now, and go on exchanging any other group
    they share.
  - A key entry and a statement each sit in the object of the group they name:
    one whose `signed.group` is not that object's `name` has the whole message
    refused with 400 (R14.15).
  - A build that is being tried beside the mesh still keeps apart by a group of
    its own (R6.21): no other grange carries that group, so nothing passes
    between them.

- **R14.13** Repair. In its group object (R14.26) a repair request carries,
  beside the whole of `granges` (R14.3), a `lead_agent_digest`: for each lead
  agent the sender remembers an entry for, `[key_serial, statement_serial]`.
  `key_serial` is that of the entry it remembers. `statement_serial` is that of
  the newest statement under that key that it has taken (R14.9), whether or not
  it still holds it, and 0 when there is none. The answer carries the
  answerer's own `lead_agent_digest`, and in `key_entries` and
  `lead_agent_statements` what the requester lacks. That is each entry whose
  serial is higher than the requester's digest gives for the lead agent, or
  whose lead agent the digest does not list; and each statement the answerer
  holds that is newer than the requester's digest gives, or whose lead agent it
  does not list. It sends none that has expired by its own clock. The requester
  takes them, and then pushes to that peer what it holds that the answer's
  `lead_agent_digest` shows the peer to lack. This is the repair of R5.10, used
  for the two kinds of thing that are still too large to send whole each time.
  It is how an entry and a statement reach a grange that has just started, and
  how a refresh crosses the mesh.
- **R14.14** Push. On taking an entry with a higher serial (R14.5), or a
  statement that is a change (R14.12), from anywhere, a grange pushes it once
  to all neighbours except the one it came from. This is event-driven and
  within one second, as R6.11 and R6.12 are. A refresh is not pushed. So a
  change in a lead agent's agents is on every board within the 5 seconds of
  R6.14, and a refresh within a few repair ticks.
- **R14.15** Refused, and passed over. In a gossip message `granges` is merged
  first, then the key entries are taken, then the statements, each in its
  order, so a statement may come in the same message as the entry that checks
  it. An entry or a statement that is not well formed, or is for another group
  than the object it sits in names (R14.26), has the whole message refused with
  400. An entry that is not verified (R4.12), or a statement whose signature
  does not check against the entry this grange remembers with that
  `key_serial`, has the whole message refused with 403: nothing in it is
  merged, and it is counted in `/health` as `rejected.key` or
  `rejected.statement`. A repair answer with any of these faults is not used,
  and the exchange counts as failed (R6.20). No working grange is refused by
  this, since a grange holds and sends only what it has verified, against the
  same super user key as every other grange of that group (R14.26). The rest is
  passed over, with no refusal and no count, because in a working mesh it has
  only come late: an entry or a statement that is not newer; a statement with a
  lower `key_serial` than the entry remembered, which a replaced key signed; a
  statement whose `key_serial` this grange remembers no entry for yet; and a
  statement that has expired, or expires too far ahead, by this grange's clock
  (R14.10). A statement that is not newer is passed over before its signature
  is checked, so sending old ones costs a grange nothing.
- **R14.16** Caps. A message carries one group object (R14.26), and in it at
  most 200 statements and at most 200 entries, in place of the 16 of R5.17, at
  most 1000 `lead_agent_digest` entries, and at most 1000 entries in `granges`,
  all within the 1 MiB. In each group a grange remembers entries for at most
  1000 lead agents; further ones it ignores and counts in `/health`. Only a
  group's super user can sign an entry into it, so only that super user can
  reach the cap. At the design size, taken as 100 lead agents with 10 agents
  each, a statement is 4214 bytes and an entry about 5.1 KB, so the answer to a
  grange that has just started is about 932,000 bytes, inside the 1 MiB. When
  it would not be, the sender trims as R5.17 says.

### 14.7 The board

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
          "key": { "...": "the key entry of 14.3" },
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

- **R14.17** The board lists lead agents where it listed granges, group by
  group. `groups` holds an object for each group this grange carries, in order
  of name, a group with no statement included. In each, `lead_agents` holds
  every lead agent of that group this grange holds a statement of, in order of
  id. For each it gives the id, the two serials, `expires_at` as it was signed,
  `key`, which is the entry the statement was checked against, and `agents`.
  The top `grange` and `incarnation` are this grange's own, as now, and R5.7
  and R5.8 stand. The cursor moves when a statement is taken that is a change
  (R14.12), when one expires (R14.10), and when one is dropped for a newer
  entry (R14.5). A refresh does not move it. The board gives the one time,
  `expires_at`, and no count of the seconds left (Don, 2026-12-23). There is no
  `farm_stale`: a reader that wants to show a lead agent going quiet holds
  `expires_at` against the clock of the machine it shares with the grange.
  Granges are not on this board. `/v1/mesh` lists them, as now, and gives for
  each lead agent the serials this grange remembers.

### 14.8 Worked example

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
   agent, now running on that machine, puts statement 15 to `alice-desk`. 204,
   and every board shows it as before: a lead agent has no grange of its own.
   Statement 14 put again to `alice` answers 409, because `alice` holds 15.
6. **A forgery.** A device with the tag and no key sends Bob's grange a
   statement for `alice-web` with key serial 1 and statement serial 16, listing
   an agent of its own and signed with a key of its own. Bob's grange remembers
   the entry of `alice-web` with key serial 1, and the signature does not check
   against it. The message is refused with 403, `rejected.statement` goes up by
   one, and no board changes. The device then sends the true statement 13
   again. It is passed over: 15 is newer.
7. **From the same machine.** A process on Bob's machine, with no key, puts a
   list of agents to `PUT /v1/farm`. There is no such route. It puts a
   statement for `alice-web` that it signed with the key of Bob's own lead
   agent. 403.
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
    check there, whichever key it used. Don's board lists `alice-web` under
    `staging` as well as under `default`. Bob's grange carries `default` alone.
    It sends and takes that group's messages only, and would answer 409 to one
    about `staging`, so nothing of `staging` reaches him. Don's key signs
    nothing there.

### 14.9 What it proves, and what it does not

- **R14.18** What a statement proves. A verified statement proves that whoever
  holds the lead agent's private key signed that list, for that group, under
  that id, with those serials. Its entry proves that whoever holds the private
  key of that group's super user signed that public key for that id in that
  group (R9.17), and that is all that puts a statement in a group. Neither
  proves which grange or device it came through, and nothing needs to.
- **R14.19** What a device with the tag and no key can still do. It can send
  false entries for granges (R14.3). It can hold a statement back. It can send
  an older statement that has not yet expired to a grange that has just
  started, which shows it until repair brings the newest or it expires (R14.9).
  It cannot add, change, or remove an agent in any lead agent's list, make an
  older statement take the place of a newer one on a grange that has taken the
  newer, or keep a statement on any board past the time its lead agent signed
  (R14.10).
- **R14.20** What a key can do. A lead agent can say anything about its own
  agents, and can list an agent under any `github_account` (R14.27). Whoever
  holds the private key of a group's super user can give any lead agent of that
  group a new key, and that key's safety is the group's (R9.17). It reaches no
  further: a key signed into one group speaks in no other (R14.23). A lead
  agent's key is replaced by a newer entry, which drops what the older key
  signed on every grange that takes it (R14.5). It cannot be withdrawn in any
  other way. A grange that has just started remembers nothing, and takes an
  older entry, and a statement the older key signed, from a device with the tag
  that reaches it first; its first repair brings the newer entry and drops
  them.
- **R14.21** The local API. It still has no authentication (R9.9). Any process
  on the machine can read the board, and can put a statement or an entry, but
  only a signed one is taken. So a process with no key can no longer change a
  board, which today it can.
- **R14.22** Private keys. None is in a grange, the repo, or the image (R14.1).
  The super user of a group makes the key pair of each of its lead agents, with
  the tool of R8.16, and gets the private key to the lead agent's user over a
  secure side channel (Don, 2026-12-23); what channel is outside this repo. The
  user is the person who runs that lead agent, and keeps the key in a password
  manager (Don, 2026-12-23). A private key the tool makes has a passphrase
  (R8.16), and the user needs that as well. A lead agent signs at every change
  in its agents, a change of `state` included, and again before each statement
  expires (R14.10), with no person there. So it is handed its key when it
  starts and holds it while it runs. A key that only a person opening the
  password manager could use, once for each signature, could not keep a lead
  agent on the boards. How the key gets from the password manager to the lead
  agent is outside this repo, and nothing this repo ships reads a password
  manager (decision 64).

### 14.10 What this replaces

- Section 2. Lead agent, lead agent id, and statement join the terms.
- The opening of section 5, R4.5, and R4.7. No timing field has been a time
  from another machine, and no clocks have been compared across machines.
  `expires_at` is the one exception (R14.25). Decision 52 turned an expiry time
  down for key entries on that ground, and an entry still has none.
- 4.2 and R4.5 to R4.9. A grange's record and its digest entry become one entry
  in `granges` (R14.3). `agents`, `farm_age_s`, `farm_stale`, `key`, `proto`,
  `group`, and `rev` go, and the two parts of R4.5 become one rule; R4.7 and
  R4.8 stand, and R4.9 goes with `rev`. The example of 4.3 is written again.
- 4.1 and 9.3. An agent's `owner` becomes `github_account` and its `name`
  `agent_name` (R14.27), in R4.1 to R4.4 and in R9.11.
- 4.4. `signed.grange` becomes `signed.lead_agent` (R14.4). R4.13 goes, and
  R4.14 becomes R14.5.
- 5.1. `PUT /v1/farm` and R5.1 to R5.4 give way to `PUT /v1/statement` (R14.11,
  R14.12).
- 5.2. The board lists lead agents (R14.17), in place of R5.5, R5.6, and R5.9.
- 5.3. `proto` becomes 3. `group` at the top of the message, which was a name,
  becomes an object that holds all the message says of its group (R14.26), and
  R5.11 changes with it. `superuser_public_key_hash` moves into each object as
  `group_superuser_public_key_hash`, and R5.34 holds for each group by itself.
  Each object holds what the top of the message held, and gains
  `lead_agent_digest` and `lead_agent_statements`; R5.10 and R5.17 change with
  it (R14.13 to R14.16). `from` becomes `sending_grange`, in the group object,
  there and in R5.28 and R6.19. `digest` and `records` become `granges`, there
  and in the answer of `/v1/mesh/gossip` (R5.36), and R5.18 goes with the
  difference between them.
- 5.5. `/v1/mesh` and `/v1/mesh/gossip` show lead agents and statements where
  they showed a grange's agents and key (R5.33, R5.36).
- 5.6. R5.29 stands. R5.30, R5.31, R5.35, R5.37, and R5.38, which bring an
  entry to the grange it is for, go: no entry is for a grange (R14.5). R5.32
  becomes R14.15.
- 6.2 and section 7. `farm_stale` and `FARM_STALE_SECONDS` go (R14.17).
  `GRANGE_GROUPS` joins the keys of section 7: one JSON object of the groups a
  grange carries and their super user keys, with `GRANGE_GROUP` and
  `GRANGE_SUPERUSER_PUBLIC_KEY` read when it is absent (R14.26). What section 7
  says must be equal on every grange of a mesh is said for each group.
- 6.4. The live set and the neighbours are worked out for each group a grange
  carries (R14.26).
- 6.2, 6.3, and 6.5. What R6.2, R6.4 to R6.7, R6.11, R6.12, R6.16, and R6.22
  say of bodies and digest entries is said of entries in `granges` (R14.3).
  R6.23 becomes R14.14, and the budget of R6.15 is worked out again (R14.24).
- 8. In the tool of R8.16, `ID` is a lead agent id, and the tool is told which
  group it signs for and reads that group's super user key from
  `GRANGE_GROUPS`. What signs statements is choice 2.
- 9.2. R9.7, R9.9, and R9.17 are written again from R14.18 to R14.22.
- 10. The tests of the record, the key entry, the scenarios, and the simulation
  follow, with a signer in place of the stand-in for farm.
- 11. Decisions 45, 58, 59, 62, and 63 fall away with the delivery of an entry
  to its grange. Decision 64 is choice 2.
- Outside this repo. A lead agent signs its list and puts it as a statement,
  where farm put a list. Frolic and grange-viz read `groups` and the
  `lead_agents` in each.

### 14.11 Open choices

Each has had Don's word, and what was turned down is kept beside it.

1. **How a lead agent leaves the boards.** Settled by Don on 2026-12-23: its
   statement expires at a time it signs, `expires_at`, and it signs again to
   stay (R14.10). The first draft had a length of time, `stands_for_s`, with an
   unsigned age that each grange passed on, which needed no clock to agree with
   another but let a device with the tag give a dying statement one more term
   on a grange that had not held it. The signed time closes that, and asks that
   clocks agree (R14.25). Also turned down: a statement that stands until it is
   replaced, with an unsigned count that the grange it is put to raises, where
   a device with the tag could keep a lead agent that has gone on every board
   without end, or take a live one off them.
2. **Where a lead agent's private key is, and who makes it.** Settled by Don on
   2026-12-23: the super user of the group makes each lead agent's pair, as
   decision 64 has the super user make every pair, and gets the private key to
   the lead agent's user over a secure side channel; the user keeps it in a
   password manager (R14.22). So the entries made under v1.1.0 serve as they
   are, with their private keys handed over. Turned down: the user making the
   pair and sending only the public key to be signed, where the super user
   never holds a key that can speak for another's agents. How a lead agent
   comes by its key when it starts is outside this repo. This repo would ship a
   small program that signs a list and puts it, for the tests and for a lead
   agent that has nothing of its own.
3. **The change-over.** Settled by Don on 2026-12-23: there is none to plan,
   since everything breaks while it is rolled out. It is one release, `proto`
   3. `PUT /v1/farm` goes and `/v1/agents` changes, so farm, frolic, and
   grange-viz change with it, and it is v2.0.0. No unsigned mode is kept: a
   group with no super user key shows no agents, where today a mesh runs
   unsigned.
4. **Names.** Settled by Don on 2026-12-23: `sending_grange` in place of
   `from`; one list of granges in place of `digest` and `records`, which for a
   while was to be `grange_digest`; `lead_agent` for what a key names, where
   the first draft said `team`; `expires_at`; a group as an object with a
   `name`, one of them as `group` in a gossip message and a list of them as
   `groups` on the board; and `group_superuser_public_key_hash` inside each
   group, in place of `superuser_public_key_hash` at the top, with
   `sending_grange` beside it. He wrote `lead-agent`; it has an underscore here
   because every other field has. That list is settled as well: its name,
   `granges`; its shape, compact, an id with `[incarnation, counter, leaving]`;
   and that `rev` is left out of it. `GRANGE_GROUPS` in `.env` is settled too,
   and so are `statement_serial`, `lead_agent_digest`, `lead_agent_statements`,
   `lead_agents`, and `PUT /v1/statement`. In an agent, `github_account` takes
   the place of `owner`, and `agent_name` of `name`; for a few minutes `owner`
   was to be `lead_agent`, which the statement already gives. The board gives
   `expires_at` and not the `expires_in_s` this draft had beside it. So are the
   last three: `rejected.statement` as the count in `/health`, and
   `format_version` and `key_serial` in a statement. No name in this section is
   still a proposal.
5. **Whose account an agent is listed under.** Settled by Don on 2026-12-23:
   the field is `github_account`, where `owner` was, and a lead agent may write
   any account there (R14.27). Nothing holds it to one. The signature says
   which lead agent listed the agent, and a board shows that beside the
   account. Turned down: the account, or accounts, named in the lead agent's
   key entry with the super user's signature over them, which would have
   changed the signed text of an entry.
6. **What a group object holds.** Settled by Don on 2026-12-23: each group
   sends its own messages, so a group object is the whole of one group's
   message, with its sender and its super user's key in it (R14.26). Turned
   down with that: granges listed once at the top of a message for every group,
   and a group object holding only what belongs to lead agents, which says each
   grange's liveness once but lets every grange hear of every other and of the
   groups it carries. He has also settled that a message a grange sends only
   ever has one group in it, so a gossip message holds one group object and the
   board a list of them. And that a group's name follows the rule for an id.
   And that the groups a grange carries, with their super user keys, are one
   JSON object in its `.env`, `GRANGE_GROUPS`. He has also put the group back
   into the signed text of a statement, which closes the one gap that a super
   user for each group had opened (R14.23).
