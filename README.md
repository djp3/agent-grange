# agent-grange

The communication plane for three programs:

- **agent-grange-viz**, a data visualization of the communication plane itself;
- **agent-farm**, which watches each developer's Claude Code and Codex sessions and reports agent statuses;
- **agent-frolic**, the team's board of github PRs;

A developer runs a grange and holds a key for a lead agent, such as used in agent-farm. The lead agent
signs statements declaring the state of its agents and reports it to any grange of its group. Granges
check the signature, gossip the statement to each other over a Tailscale tailnet
run by headscale.  This enables programs like frolic to visualize agent state.
Granges act as gatekeepers for authenticated messages, but don't authenticate anything themselves.

The current release is **1.4.0**. Its [release notes](../../releases/tag/v1.4.0)
say what changed and what it breaks.

```
 super user ──signs──▶ key entry: a lead agent's public key
 lead agent ──signs──▶ statement: about its agents
                           │
                           │  PUT /v1/statement, to any grange of its group
                           ▼
     grange ◀───── gossip over the tailnet ─────▶ grange ◀─────▶ grange
        │    each grange checks both signatures before it takes anything
        ▼
     GET /v1/agents ─────────────▶ agent-frolic
     GET /v1/mesh, /v1/tailnet ──▶ agent-grange-viz
```

## What protects the three layers

1. **Who is on the network.** The headscale server admits a device to the
   tailnet based on an invitation key, and a grange listens only to devices that carry the grange tag.
2. **Who can read the traffic.** The tailnet encrypts everything between
   granges. A grange's own port is encrypted too, for programs on its machine
   as for any other: TLS 1.3 with the hybrid post-quantum key exchange
   X25519MLKEM768, and a key of the grange's own, ML-DSA-44, that each program
   confirms the first time it connects, as `ssh` does with a host's key.
3. **Who said it.** Everything a board shows is signed. A group's super user signs a
   key entry for each lead agent (validating the lead agent keys), and the lead agent signs its own statements. A
   grange holds no private key, so a grange that is taken over cannot sign
   anything in a lead agent's name. Keys and signatures are ML-DSA-44
   (FIPS 204), a post-quantum signature scheme; the tailnet's encryption, between
   granges, is not post-quantum.

## The words

- **Grange**: a set of docker containers in a docker-compose file.
- **Group**: a name for a set of granges, lead agents, and super user.
- **Super user**: one for each group. Makes a key pair for each lead agent and signs the public half.
- **Lead agent**: a program that speaks for some agents, such as an agent-farm.
  Its private key is the one key a developer holds.
- **Read-only agent**: a program that only reads a grange, such as agent-frolic or agent-grange-viz.
  It has a key of its own, which a grange refuses on anything that writes.
- **Statement**: a lead agent's signed list of its agent statuses.

## The local API

On `127.0.0.1:7788` (the default port) in JSON. From release 1.3.0 every call is signed: by a lead
agent's key, a read-only agent's, or the super user's. From release 1.4.0, `GRANGE_PUBLISH_ADDRESS` in `.env` opens
the port to other machines.

| Route | Who calls it | What it is |
|---|---|---|
| `PUT /v1/key` | a super user | registration for a lead agent's public key, or a read-only agent's, signed by the super-user |
| `DELETE /v1/key` | a super user | removal of such a public key, signed by the super-user |
| `PUT /v1/statement` | a lead agent | the status of it's agents, signed by the lead-agent |
| `GET /v1/agents` | agent-frolic | the agents' statuses of the group the call is signed for; can be long-polled |
| `GET /v1/mesh` | agent-grange-viz | data for the dashboard of what this grange knows of one group's mesh |
| `GET /v1/mesh/gossip` | agent-grange-viz | what gossip carries about one lead agent or one read-only agent |
| `GET /v1/tailnet` | agent-grange-viz | what the Tailscale sidecar reports |
| `POST /v1/tailnet/ping` | agent-grange-viz | one ping to one grange |
| `GET /health` | any key | whether the image is current, who is live, what was refused |
| `GET /version` | any key | the commit this image was built from |

[docker/README.md](docker/README.md#read-the-board) has examples.

## Where to go

- To join: [docker/README.md](docker/README.md#join-the-mesh). In short, copy
  `docker/.env.example` to `docker/.env`, fill in four values, and run
  `make up` in `docker/`.
- For a super user, making keys: [docker/README.md](docker/README.md#keys-for-a-super-user).
- What it does and why: [docs/requirements.md](docs/requirements.md).
- For whoever runs the headscale server: [docs/headscale.md](docs/headscale.md).


A grange holds no history and stores nothing on disk. 

## kill-switch 

A grange refuses to run when its image is older than the `agent-grange-latest` tag, so the whole team speaks one
protocol version; `make update` is the fix.
