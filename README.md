# agent-grange

The communication plane for three programs:

- **agent-farm**, which watches each developer's Claude Code and Codex
  sessions and reports the ones the developer picks;
- **agent-frolic**, the team's board of pull requests;
- **agent-grange-viz**, a dashboard of the mesh itself.

A developer runs one grange, or as many as they want, and no grange has a key.
What a developer holds is the key of a lead agent, such as farm. The lead agent
signs a statement of its agents and puts it to any grange of its group. Granges
check the signature, gossip the statement to each other over a Tailscale tailnet
run by headscale, serve the merged picture to frolic, and show grange-viz how
the mesh and its own Tailscale sidecar are doing. A grange checks signatures and
signs nothing.

The current release is **1.2.0**. Its [release notes](../../releases/tag/v1.2.0)
say what changed and what it breaks.

```
 super user ──signs──▶ key entry: a lead agent's public key
 lead agent ──signs──▶ statement: its agents, until a time it names
                           │
                           │  PUT /v1/statement, to any grange of its group
                           ▼
     grange ◀───── gossip over the tailnet ─────▶ grange ◀─────▶ grange
        │    each grange checks both signatures before it takes anything
        ▼
     GET /v1/agents ─────────────▶ agent-frolic
     GET /v1/mesh, /v1/tailnet ──▶ agent-grange-viz
```

## What protects it

Three layers, each answering a different question.

1. **Who is on the network.** The headscale server admits a device to the
   tailnet, and a grange listens only to devices that carry the grange tag.
2. **Who can read the traffic.** The tailnet encrypts everything between
   granges.
3. **Who said it.** What a board shows is signed. A group's super user signs a
   key entry for each lead agent, and the lead agent signs its statements. A
   grange holds no private key, so a grange that is taken over cannot sign
   anything in a lead agent's name. Keys and signatures are ML-DSA-44
   (FIPS 204), a post-quantum signature scheme; the tailnet's encryption is not
   post-quantum.

## The words

- **Grange**: checks signatures and carries what passes. A developer runs one,
  or as many as they want, each with an id of its own. None of them has a key.
- **Group**: a mesh of its own, with its own granges, lead agents, and super
  user. A grange carries up to 16.
- **Super user**: one for each group. Makes a key pair for each lead agent and
  signs the public half.
- **Lead agent**: a program that speaks for some agents, such as agent-farm.
  Its private key is the one key a developer holds.
- **Statement**: a lead agent's signed list of its agents. It expires at a time
  the lead agent names, at most 72 hours ahead, and the agents leave every
  board then unless the lead agent has signed again.

## The local API

On `127.0.0.1:7788` (the default port) and nowhere else, in JSON.

| Route | Who calls it | What it is |
|---|---|---|
| `PUT /v1/statement` | a lead agent | its agents, signed |
| `PUT /v1/key` | a super user | a lead agent's public key, signed |
| `GET /v1/agents` | agent-frolic | the board: each group, its lead agents, and their agents; can be long-polled |
| `GET /v1/mesh` | agent-grange-viz | what this grange knows of one group's mesh |
| `GET /v1/mesh/gossip` | agent-grange-viz | what gossip carries about one lead agent |
| `GET /v1/tailnet` | agent-grange-viz | what the Tailscale sidecar reports |
| `POST /v1/tailnet/ping` | agent-grange-viz | one ping to one grange |
| `GET /health` | anyone | whether the image is current, who is live, what was refused |
| `GET /version` | anyone | the commit this image was built from |

A refused put says why twice: in words as `error`, and as a code a program can
act on as `refusal_reason`, such as `not_newer` or `expired`.
[docker/README.md](docker/README.md#read-the-board) has examples.

## Where to go

- To join: [docker/README.md](docker/README.md#join-the-mesh). In short, copy
  `docker/.env.example` to `docker/.env`, fill in four values, and run
  `make up` in `docker/`.
- For a super user, making keys: [docker/README.md](docker/README.md#keys-for-a-super-user).
- What it does and why: [docs/requirements.md](docs/requirements.md).
- How it was built, phase by phase: [docs/plan.md](docs/plan.md).
- For whoever runs the headscale server: [docs/headscale.md](docs/headscale.md).
- To try one throwaway remote grange on AWS: [lightsail-test/README.md](lightsail-test/README.md).

A grange holds no history and stores nothing on disk. It refuses to run when its
image is older than the `agent-grange-latest` tag, so the whole team speaks one
protocol version; `make update` is the fix.
