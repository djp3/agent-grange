# agent-grange: the service

A developer runs a grange on their machine, or as many granges as they want,
each with an id of its own. A **lead agent**, such as
**agent-farm**, signs a statement of its agents and puts it to any grange of
its group. Granges check the signature, gossip the statement to each other
over a Tailscale tailnet run by headscale, serve the merged picture to
**agent-frolic**, and show **agent-grange-viz** how the mesh and the sidecar
are doing. Every call to a grange is signed: by a lead agent's key, by the key
of a **read-only agent**, which is what a program that only reads has, or by
the group's super user's. A grange checks signatures and signs nothing. JSON
only, nothing on disk, no history. The full design
is in [`docs/requirements.md`](../docs/requirements.md); the control server
runbook is [`docs/headscale.md`](../docs/headscale.md).

```
 this machine                                              a teammate's machine
 ┌──────────────────────────────────────────────┐          ┌───────────────────┐
 │ lead agent ─PUT /v1/statement▶ 127.0.0.1:7788 │          │                   │
 │ agent-frolic ◀─GET /v1/agents──┤              │          │                   │
 │ agent-grange-viz ◀─/v1/mesh────┘              │          │                   │
 │   ┌──────────────┐  shares its  ┌─────────┐   │  tailnet │ ┌───────┐ ┌─────┐ │
 │   │  tailscale   │◀─ namespace ─┤ grange  │◀──┼─ :7789 ──┼▶│ ts    │ │grng │ │
 │   │  sidecar     │              │ python  │   │  gossip  │ └───────┘ └─────┘ │
 │   └──────────────┘              └─────────┘   │          │                   │
 └──────────────────────────────────────────────┘          └───────────────────┘
```

## Join the mesh

You need Docker (Docker Desktop for Mac or Docker Engine on Linux, R8.6), the
three values from the team's password manager, and your group's super user
public key, which its super user gives you and which is no secret (R8.4).

```bash
cd docker
cp .env.example .env      # then fill in GRANGE_ID, TS_AUTHKEY, HEADSCALE_URL,
                          # and GRANGE_SUPERUSER_PUBLIC_KEY
make up
```

Without the key your grange starts and reports healthy, and every grange that
has the key refuses it: you are in nobody's list, and your board stays empty.
Your grange can check no signature either, so it answers every call, `/health`
included, with 401 and the code `group_without_superuser_key`: that code is how
a missing key shows. On theirs `/health` has a count under
`rejected.superuser`. A team with several groups sets `GRANGE_GROUPS` in place
of the one key (see [Configuration](#configuration)).

`GRANGE_ID` is this grange's id in the mesh, and no two granges may share
one: 1 to 56 lowercase letters, digits, or
hyphens, not starting or ending with a hyphen. `make up` builds the image,
checks `.env`, starts the sidecar, which joins the tailnet with the key (no
browser, no approval), then the grange, and waits until both are healthy. An
id outside that rule, or any other bad value, stops `make up` before the
sidecar joins, with the reason; fix `.env` and run `make up` again. Other granges
find you by the tag within 30 seconds; you see them within a few.

**After a reboot, or a restart of Docker, the grange does not come back by
itself** (R8.9). Run `make up` again.

## Make targets

```bash
make up            # build if needed, check .env, start both containers, wait for healthy
make down          # stop; a leaving entry tells the mesh at once
make update        # git pull --ff-only, then make up: the fix when the image is stale
make logs          # follow the grange's log
make info          # the git summary the build would bake in, and the TLS key's hash
make new-tls-key   # a new TLS key for the running grange; every caller confirms it again
make ps            # both containers' status, and the check's exit code
make test          # unit tests and a short simulation, inside the built image
make test-host     # the same unit tests on your own Python, a fast loop
make test-sim      # the hour-long simulations at 100 granges, about 10 minutes;
                   # SIM=HourLongTest.test_half_dead runs one (tools/list_sims.py names them)
make test-plain    # five granges on a plain Docker network, scripted, several minutes
make test-headscale  # a local headscale, three sidecar and grange pairs, an untagged device
make new-key       # for a super user: a key pair and its signed entry, for a lead agent or,
                   # with READ_ONLY=1, for a program that only reads (below)
make reload-key    # for a super user: an entry again, from a private key file
make remove-key    # for a super user: a removal of a key
```

Use `make`, not `docker compose` directly: compose cannot run `git`, so the
Makefile is where the build's git metadata comes from, and an image built
without it refuses to start. `make test-plain` and `make test-headscale` drive
Docker from the host and need Python 3.9 or later there; everything else needs
only Docker. The two drivers make their keys and sign inside the image, so
the host needs no particular `openssl`, and they reach each grange's encrypted
port through a relay in a container of the image (`tools/tls_relay.py`), so
the host's TLS library does not matter either. `GRANGE_IMAGE=<name>` has them run
another image than `agent-grange:local`.

## The encrypted port

Since release 1.5.0 the local API on `127.0.0.1:${GRANGE_PORT}` speaks HTTPS
and nothing else (requirements section 5.8): TLS 1.3, the hybrid post-quantum
key exchange X25519MLKEM768 and no other, and a TLS key of the grange's own,
ML-DSA-44. A connection in plain HTTP is closed with no answer.

- The grange makes its TLS key at its first start and keeps it in the volume
  `grange-tls`. `make up` and `make info` print its hash, `sha256:` and 64
  hexadecimal digits, and `/v1/mesh` gives it as `tls_public_key_hash`.
- No authority vouches for the key. Each program that calls the grange holds
  the address to the key a person confirmed the first time, as `ssh` does with
  a host's key: it shows the hash, you compare it with the one `make up`
  printed, or, for a grange on another machine, the one its user sent you by a
  way nobody on the network can change, and you confirm it. After that it asks
  nothing, and it refuses any other key at that address with both hashes.
- The tools here keep what you confirmed in `~/.agent-grange/known_granges`,
  one line for each address, readable by you alone. `--tls-key-hash` gives a
  tool the hash instead, for a script. `grange_statement.py`, which runs as a
  lead agent with nobody there, never confirms a key itself (R5.52).
- `make new-tls-key` makes a new key, as when the old one may have been taken,
  and so does losing the volume. Every program then refuses the grange until
  you send the new hash and each of its users removes the old line and
  confirms it again.
- A program needs a TLS library with X25519MLKEM768 and ML-DSA-44: OpenSSL 3.5
  or later. macOS's own `/usr/bin/python3` cannot connect; a Python from
  Homebrew or python.org can, when it is built on OpenSSL 3.5 or later.

## Read the board

Every call to the local API is signed (requirements section 5.7). Plain
`curl` was answered 401, and since release 1.5.0 has its connection closed.
`tools/grange_call.py` signs one call with a private key and sends it (R8.19).
Give it the key and the entry file that came with the key, which says the
group, the kind of key, the id, and the serial:

```bash
call() { python3 tools/grange_call.py --private-key ~/keys/alice-frolic-private.pem \
             --entry-file ~/keys/alice-frolic-entry-1.json "$@"; }
call GET /v1/agents
call GET '/v1/agents?after=42&wait=30'     # long-poll: answers when the cursor moves
call GET /health                           # freshness, cursor, peers, rejected counts
call GET /version                          # the commit this image was built from
call GET /v1/mesh                          # who this grange talks to, and how it went
call GET '/v1/mesh/gossip?lead_agent=alice-web'          # what gossip carries about one lead agent
call GET '/v1/mesh/gossip?read_only_agent=alice-frolic'  # and about one read-only agent
call GET /v1/tailnet                       # what the sidecar reports
call POST '/v1/tailnet/ping?peer=alice'    # one ping to a peer, by id or address
```

It prints the status and the answer. `openssl` asks for the key's passphrase
each time, or reads it from where `--passphrase-from env:NAME` says. A super
user reads with `--kind superuser --private-key <their private key file>` in
place of the entry file. It needs the `openssl` command at 3.5 or later, and a
Python built on OpenSSL 3.5 or later. The first time it asks you to confirm the
grange's TLS key (above).

What a key may ask depends on its kind (R5.47). A read-only agent's key reads
everything above and sends the ping, and is refused anything that writes. A
lead agent's key also puts its own statement. The super user's key alone puts
or removes a key entry. A call that fails its signature check is answered 401
with a code in `refusal_reason`, such as `call_not_signed`, `no_key_entry`,
`key_removed`, `signature_invalid`, or `signed_too_long_ago` (R5.42). A grange
takes a call for 60 seconds from when it was signed, so the caller's clock has
to be about right.

A call is answered for the group it is signed for, and for no other.
`/v1/agents` is the whole board of that group: the lead agents whose
statements this grange holds, in order of id, each with its `key_serial`,
`statement_serial`, `expires_at`, key entry, and agents. Pass the `cursor` you
last saw as `after` and the request waits, up to `wait` seconds (default and
maximum 30), until something changes. An `after` other than the current cursor
answers at once, which covers a grange restart. `?group=<name>` on `/v1/mesh`
and `/v1/mesh/gossip` may be left out; given, it has to be the call's own group.

### From another machine

From release 1.4.0, `GRANGE_PUBLISH_ADDRESS` in `.env` is the address of this
machine that the port is published on. It is `127.0.0.1` unless you set it. Set to another IPv4
address of this machine, or to `0.0.0.0` for all of them, it lets whatever can
reach that address call the grange (R8.18). Nothing else changes: every call
is signed as before, from this machine or another. Up to release 1.4.0 the
answers were not encrypted, so anyone on the path could read a board. Since
release 1.5.0 the connection is encrypted (above), and a program on another
machine holds the grange to the TLS key its user confirmed, so send them the
hash `make info` prints. The answers are still not signed, and whatever
reaches the address can hold connections open and keep the grange busy, so
open the port on a network you trust (R9.22, R9.24).

A caller has 60 seconds to send a request whole, from this machine or another;
after that the grange hangs up (R5.49). It hangs up sooner on a caller that
sends nothing for 40 seconds before its request is whole. The time a long poll
is held does not count.

## How lead agents, frolic, and grange-viz connect

Each of them signs every call it makes, with the six headers of requirements
R5.44 over the text of R5.45. A lead agent signs with the key it signs its
statements with. agent-frolic and agent-grange-viz each hold a read-only
agent's key, made for that one program by the group's super user.

- **A lead agent** puts a statement with `PUT /v1/statement`: its group, its
  id, the serial of its key, a statement serial that goes up, the time the
  statement expires at, and the complete list of its agents as
  `{"github_account", "agent_name", "state"}`, all of it signed with the lead
  agent's private key (requirements section 4.5). The grange answers 204, or
  refuses: 401 when the call itself does not check, which is what a lead agent
  whose key has been removed or replaced is told; 403
  when the statement's signature does not check, or it is another lead
  agent's or another group's; 409 when the statement has expired, is
  more than 72 hours ahead, or is no newer than the one held. A lead agent puts
  to any grange of its group, and signs again before its statement expires to
  stay on the boards. When it stops, its agents leave every board at
  `expires_at`. A refusal has the words as `error`, a code as
  `refusal_reason` (`not_newer`, `expired`, `no_key_entry`, `key_removed`, and so on), and
  the numbers it speaks of as fields, such as `statement_serial_taken`
  (requirements R5.42). Grange relays the three fields of an agent and nothing else
  (R4.4).
- **agent-frolic** long-polls `GET /v1/agents`, compares cursors for equality
  only, and maps the raw states to what it draws.
- **agent-grange-viz** reads four routes that show how the mesh itself is
  doing (requirements section 5.5):
  - `GET /v1/mesh`: what this grange knows itself, for one group. For every
    discovered address: who it is, whether it carries the group, whether it is
    a neighbour, when the last exchange with it worked or failed and why, how
    much went each way, and the entry held for it. Also the granges that
    expired or left, who was refused, and the lead agents a key entry is
    remembered for, each with the hash of its key, which is `null` once the
    key has been removed. Agents appear as a count only.
  - `GET /v1/mesh/gossip?lead_agent=<id>`: what this grange holds for one lead
    agent, as one gossip message: the group, the whole list of granges, and
    that lead agent's key entry and statement, each whole. Asking changes
    nothing and sends nothing.
  - `GET /v1/tailnet`: what the Tailscale sidecar reports, relayed: its state
    and health, whether the control server counts it as online and whether
    it carries the tag, traffic by path, and each grange device's path,
    bytes, last handshake and last ping. The state is `no-control` as soon
    as the sidecar says it is not online. The grange reads its sidecar when
    this is asked, at most once every 2 seconds, and never on a timer.
  - `POST /v1/tailnet/ping?peer=<id or address>`: one ping to one grange
    device, one at a time, with a 2-second limit.
- **A key entry** is put with `PUT /v1/key`, in a call the super user signs: a
  lead agent's public key, or a read-only agent's, signed
  by its group's super user (requirements sections 4.4 and 5.6). Any grange
  that carries the group takes it, as long as the signature checks against the
  group's super user key in its configuration. Gossip carries it to every
  grange of the group, and every grange remembers the newest entry it has seen
  for each lead agent, so a grange that restarts has them all back from the
  first one it talks to. An entry has a serial, which the super user raises
  with each new key for a lead agent. A grange takes no entry with a lower
  serial than the one it remembers, so a replaced key cannot be put back, and a
  new key takes the statement the old one signed off the boards (R4.14). Keys
  and signatures are ML-DSA-44 (FIPS 204), a post-quantum signature scheme;
  the tailnet's encryption, between granges, is not post-quantum, and the local
  API's is (R9.18). A read-only agent's
  entry names a `read_only_agent` and is signed over a text of its own, so a
  key signed for reading can never be passed off as a lead agent's (R4.24). It
  is remembered apart from lead agents' entries, listed under
  `read_only_agents` in `/v1/mesh`, and never on a board.
- **A removal** is sent with `DELETE /v1/key`: a key entry with `null` for its
  key and a higher serial than the entry it removes, signed by the group's
  super user (requirements R4.23, R5.43). Gossip carries it as it carries an
  entry, and every grange remembers it as that lead agent's newest entry: the
  lead agent's statement leaves every board, what its key signs is refused
  with `key_removed`, and the entry that was removed is refused as older.
  Nothing is banned. An entry with a higher serial, and only a higher one,
  still gives the lead agent a key again. `/v1/mesh` lists each lead agent with `public_key_hash`, the
  hash of its key, which is `null` once the key is removed. A removal with no
  signature is not possible: nothing a program on the machine sends takes a
  key away but what the super user signed.
- All of these use only the one published port, on `127.0.0.1` unless
  `GRANGE_PUBLISH_ADDRESS` opens it. The gossip port is never
  published, and nothing but the grange reaches into the sidecar (R9.14): a
  program that wants to know what the sidecar reports reads `/v1/tailnet`.

## Keys, for a super user

Each group has one super user, who makes a key pair for each lead agent and
for each program that only reads, signs an entry for the public key, and gets
the private key, its passphrase, and the entry file to that user over a
channel trusted with secrets (requirements R8.16, R9.21). Nobody else needs
these three commands, and they are run on the super user's own machine, beside
a running grange whose `.env` has the group's super user key.

```bash
make new-key ID=alice-web SUPERUSER_PRIVATE_KEY=<your private key file>
make reload-key ID=alice-web PRIVATE_KEY=<its private key file> SUPERUSER_PRIVATE_KEY=<your private key file>
make remove-key ID=alice-web SUPERUSER_PRIVATE_KEY=<your private key file>
make new-key ID=alice-frolic READ_ONLY=1 SUPERUSER_PRIVATE_KEY=<your private key file>
```

- `READ_ONLY=1` with any of the three says that `ID` is a read-only agent's: a
  program that reads a grange and puts nothing on a board, such as
  agent-frolic or agent-grange-viz. The key is the same kind of key. The entry
  says which kind it is for, and a grange refuses a read-only agent's key every
  call that writes. An id is given to one kind: the tool stops when the id
  already has files, or an entry on this grange, of the other kind.

- `make new-key` makes a key pair for the lead agent, signs an entry for it,
  and puts the entry to this grange. Gossip carries it to every grange of the
  group. It writes `<id>-private.pem` and `<id>-entry-<serial>.json` to
  `~/agent-grange-keys/<group>/<id>/`; `OUT=<dir>` names another place, outside
  the checkout.
- `make reload-key` makes no key. It reads the public half of a private key you
  already have, signs an entry for it, and puts that. It is how an entry is
  brought back when no grange remembers it, and the private key is all you need
  to have kept. If the grange remembers another key for that lead agent it
  stops; `REPLACE=1` says the change is meant.
- `make remove-key` takes a lead agent's key away. It makes no key and reads
  none of the lead agent's: it signs a removal with the next serial and sends
  it to this grange, and gossip carries it to every grange of the group. It
  writes `<id>-removal-<serial>.json` beside the entry files and deletes
  nothing. Run again, it signs the same removal, which is what to do when
  every grange of the group has restarted and none remembers it. To give the
  lead agent a key again, run `make new-key` or `make reload-key`: the tool
  gives the next serial after the removal.
- The serial is 1 for a lead agent's first entry. An entry made again for a key
  that has not changed keeps its serial, because a lead agent names its key's
  serial in every statement. A new key gets the next serial, and so does a
  removal, and the key that follows one. `SERIAL=<n>` gives one in place of
  that.
- The tool works the serial out from what this grange remembers and from the
  files under `OUT=`, so this grange has to be in touch with the rest of the
  group. If it has had no exchange with another grange of the group in the
  last 30 seconds, the tool waits up to 15 seconds for one, and then stops
  with nothing made or signed. Run it again once the grange is back in touch,
  or give `SERIAL=<n>`, higher than any serial the lead agent has had.
- `GROUP=<name>` says which group the entry is for. It may be left out when the
  grange carries one group.
- `openssl` asks for every passphrase at the terminal: a new one, twice, for a
  new key, the existing one for a key it reads, and yours three times in a
  run. The tool's own two calls to this grange are signed with your key, as
  every call is: one reads what the grange remembers and one puts what was
  made, and with the entry itself that is three signatures. The line printed
  before each prompt says what is being signed. The tool sees no passphrase
  and no private key, and it talks to no password manager.
- The private key file is the only secret it leaves: get it, its passphrase,
  and the entry file beside it to the user, and delete the key file or move it
  to where you keep secrets. The entry file is no secret. It says the group,
  the kind of key, the id, and the serial, which are what a program signs its
  calls under, so a program can read them from it and can turn away a key of
  the wrong kind before it signs anything.
- The tool needs the `openssl` command at 3.5 or later, which is where
  ML-DSA-44 arrived.

A lead agent that has nothing of its own to sign with can use
`tools/grange_statement.py`, which signs a list of agents with the lead agent's
private key and puts it, in calls signed with the same key (R8.17):

```bash
python3 tools/grange_statement.py --lead-agent alice-web --private-key <its private key file> \
    --entry-file <the entry file that came with it> --agents agents.json --stands-for 300
```

## What the containers may do

All three containers run with a read-only root filesystem, cannot gain
privileges, and have every capability dropped, except that the sidecar keeps
the two a Tailscale client needs, `NET_ADMIN` and `NET_RAW` (R8.10, R8.12).
The sidecar still runs as root with the tun device, because the grange lives
in the network interface it creates. It may write only to its two volumes and
to `/tmp` and `/run`, which are kept in memory and start empty, and it is
limited to 512 MiB of memory and 256 processes. The grange, which holds about
40 MiB, is limited to 256 MiB and 256 processes. The sidecar's image is named
by version and by digest, so what runs is what was tested; a new client version changes
both in `docker-compose.yml` and in `compose.headscale.yml`, in one commit
(R8.11).

This limits what a misbehaving sidecar can do. It does not stop someone who
controls Docker on the machine (R8.13).

## Configuration

Everything is in `.env`, documented key by key in `.env.example`. An empty
value means the default, and the defaults live in `content/grange/config.py`.
`GRANGE_GOSSIP_PORT` and `TS_TAG` must be equal on every grange that shares
the tailnet. Timing keys are local: you may try a value in your own `.env`; a
team-wide change is a new default in the code.

`GRANGE_GROUPS` names the groups this grange carries and each group's super
user's public key, as one JSON object on one line:

```
GRANGE_GROUPS='{"default": "ml-dsa-44:...", "staging": null}'
```

Each group is a mesh of its own, with its own granges, lead agents, and super
user, and a grange carries up to 16. A group's super user key must be equal on
every grange that carries the group: a grange with a different value, or with
none where the others have one, is refused by the rest for that group with 409
and counted in `/health` under `rejected.superuser` (R5.34). `null` means no
super user key, and then the group takes no key entries, and every call signed
for it is answered 401, `group_without_superuser_key`.
When `GRANGE_GROUPS` is empty, `GRANGE_GROUP` and `GRANGE_SUPERUSER_PUBLIC_KEY`
name one group.

### Working ahead of the tag

A build whose protocol or message schema differs from the tagged release must
run with a private group in its `.env`, for example
`GRANGE_GROUP=proto-yourname` (R6.21). It then neither disturbs nor is disturbed
by the team mesh; mismatched exchanges are refused with 409 and counted in
`/health` under `rejected.group`, so a split mesh is visible.

## Files

```
Makefile               git metadata and every target above
docker-compose.yml     the tailscale sidecar and the grange in its namespace (R8.1)
compose.plain.yml      five granges on a plain Docker network, for make test-plain
compose.headscale.yml  a local headscale and sidecars, for make test-headscale
headscale/             that local headscale's config and test policies
Dockerfile             python:3.15-slim, nothing installed, Python files compiled at build
                       (R8.15), runs as uid 10001
.env.example           every key, one line each
content/entrypoint.py  launch-time freshness check: start or refuse (exit 78)
content/freshness.py   the tag comparison, shared by the entrypoint and the server
content/healthcheck.py Docker HEALTHCHECK, over the encrypted port; prints the reason into
                       the health log
content/tls_key.py     the TLS key's hash, and a new key, for the Makefile
content/server.py      wires the grange package together; startup as in requirements 6.1
content/grange/        config, model, state (the Store), ticker, gossip core, runtime,
                       local API, gossip endpoint, discovery, tailnet (every call to
                       the sidecar's daemon)
tests/                 unittest modules, replays of the worked examples, tests/sim/
tools/                 host-side: mock_github.py, scenario.py, headscale_scenario.py,
                       lead_agents.py (keys and lead agents for those two), list_sims.py,
                       grange_key.py, a super user's key tool, grange_statement.py,
                       which signs a list of agents and puts it, grange_call.py,
                       which signs one call to a grange and sends it, known_granges.py,
                       the TLS keys those three hold granges to, and tls_relay.py, the
                       drivers' way to an encrypted port
```

## Freshness check

Problem: each developer updates with `git pull` and then (ideally) `make up`.
If they skip either step they run stale code and nothing tells them. Worse,
two protocol versions would gossip with each other.

The team marks the current release with a moving git tag,
`agent-grange-latest`. Every container start compares itself to that tag, and
the running grange keeps comparing.

**Build time** (`Makefile` -> compose build args -> Dockerfile `ARG`/`ENV`):

| baked in     | from                                      |
|--------------|-------------------------------------------|
| `GIT_REPO`   | `remote.origin.url`, e.g. `owner/agent-grange` |
| `GIT_COMMIT` | `git rev-parse HEAD`                      |
| `GIT_BRANCH` | informational only                        |
| `GIT_DIRTY`  | 1 if this directory had uncommitted changes |
| `GIT_PUSHED_BASE` | nearest ancestor(s) of HEAD that exist on origin (`git rev-list --boundary HEAD --not --remotes=origin`); HEAD itself if nothing is unpushed |

The commit is also stored as the OCI label `org.opencontainers.image.revision`,
so `docker image inspect` shows it, and the grange returns it at `/version`.

**Launch time** (`entrypoint.py`, before the server starts):

1. Resolve the tag: `GET /repos/{repo}/git/ref/tags/{CHECK_TAG}`. An annotated
   tag is peeled to its commit with one more call.
2. If the tag's commit equals `GIT_COMMIT`: start.
3. Otherwise `GET /repos/{repo}/compare/{GIT_COMMIT}...{tag_commit}` and act on
   `status`:

| GitHub says                       | meaning                              | action            |
|-----------------------------------|--------------------------------------|-------------------|
| `ahead`                           | tag moved past this image            | **refuse**, exit 78 |
| `diverged`                        | tag has history this image lacks     | **refuse**, exit 78 |
| `behind`                          | image is newer than the tag          | start, warn       |
| 404 on compare                    | built commit not pushed yet          | judge by `GIT_PUSHED_BASE`, see below |
| 404 on tag                        | tag not created, or no token         | **refuse** (default) |
| network error / other HTTP error  | cannot reach GitHub                  | **refuse** (default) |

**Unpushed commits.** GitHub has never seen a local-only commit, so the compare
call 404s. The entrypoint then compares each recorded pushed ancestor with the
tag instead. If the tag's commit is an ancestor of one of them, the image
descends from the tag: start with a warning. If the tag has moved past the
ancestor, or diverged from it, the image lacks that history: refuse. If no
ancestor was recorded, or none is on GitHub: cannot verify.

The compose file sets `FRESHNESS_STRICT=1`, so the last two rows refuse. Run with
`FRESHNESS_STRICT=0 make up` to start with a loud warning instead (offline).

**While running.** The grange polls the tag every `RECHECK_SECONDS` (default
30, with 10% jitter so a team does not poll in lockstep). The poll is a
conditional GET: it sends the `ETag` from the last tag-ref response as
`If-None-Match`, and GitHub answers `304 Not Modified` when the tag has not
moved. A 304 is not counted against the API rate limit and triggers no further
calls, so the steady state costs nothing; only a real move runs the full
comparison. Only a confirmed STALE verdict changes state; a transient GitHub
error keeps the previous state. Once stale:

- every route, `/health` and `/v1/gossip` included, answers `503` with a JSON
  body naming the built commit, the tag's commit, and the fix, plus
  `Connection: close` and `Retry-After` (R5.16);
- the grange stops sending gossip, so its entry ages out of every list of granges, and
  boards go blank for that teammate until they update (R6.18);
- `healthcheck.py` sees the 503 and prints its summary, so after 3 misses Docker
  marks the container **unhealthy** with the reason in its health log;
- if the tag later points back at this commit, the grange recovers on its own.

The fix is always the same: `make update`. It pulls (fast-forward only) and
re-invokes `make up`, so the git metadata is recomputed after the pull, the
image is rebuilt from the new commit, and compose replaces the stale container.
Plain `make up` without pulling is a cache hit and changes nothing.
`SKIP_FRESHNESS_CHECK=1` skips the check entirely.

Private repos need `GITHUB_TOKEN` at run time. The Makefile borrows the `gh`
CLI's token if the variable is not already set. The token is passed as a
container environment variable; it is visible in `docker inspect` on your own
machine and is never baked into the image.

### Moving the tag

The tag is the team's "this is current" pointer, and it is moved by hand, never
by a workflow (decision 23):

```bash
git tag -f agent-grange-latest <commit>
git push -f origin agent-grange-latest
```

Every running grange built from an earlier commit refuses on its next poll,
which is the signal to run `make update`. Announce the move, and do it when the
team is not in the middle of a review.

## Things that would break it

- Publishing the gossip port, or binding the grange to all interfaces: gossip
  must stay on the tailnet (R3.4).
- Setting `GRANGE_PUBLISH_ADDRESS` on a network you do not trust: calls are
  signed and, since release 1.5.0, the connection is encrypted, but answers are
  not signed, and whatever reaches the address can hold connections open and
  keep the grange busy (R9.22, R9.24).
- Confirming a grange's TLS key without comparing it with the hash its user
  sent: a program holds the address to whatever key it was shown from then on
  (R9.22).
- Passing `--advertise-tags` to the sidecar: with the tag owned by the admin,
  headscale refuses the registration. The tag comes from the key.
- Any restart policy: a refusal would become a crash loop, and the grange is
  meant to stay down until `make up` (R8.9). Compose sets none.
- Building with plain `docker compose` instead of `make`: metadata is `unknown`.
- A different `GRANGE_GOSSIP_PORT` or `TS_TAG` on one teammate, or a different
  group name or super user key for a group: that grange forms a mesh of one.
