# agent-grange

The communication plane for three programs:

- **agent-grange-viz**, a data visualization of the communication plane itself;
- **agent-farm**, which watches each developer's Claude Code and Codex sessions and reports the ones the developer picks;
- **agent-frolic**, the team's board of pull requests;

A developer runs one or more granges. A developer holds a key for a lead agent, such as used in agent-farm. The lead agent
signs a statement declaring the state of its agents and puts it to any grange of its group. Granges
check the signature, gossip the statement to each other over a Tailscale tailnet
run by headscale, serve the merged picture to frolic, and show grange-viz how
the mesh and its own Tailscale sidecar are doing. 
Granges act as gatekeepers for authenticated messages.

The current release is **1.2.0**. Its [release notes](../../releases/tag/v1.2.0)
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
   granges.
3. **Who said it.** Everything a board shows is signed. A group's super user signs a
   key entry for each lead agent (validating the lead agent keys), and the lead agent signs its own statements. A
   grange holds no private key, so a grange that is taken over cannot sign
   anything in a lead agent's name. Keys and signatures are ML-DSA-44
   (FIPS 204), a post-quantum signature scheme; the tailnet's encryption is not
   post-quantum.

## The words

- **Grange**: a set of docker containers in a docker-compose file.
- **Group**: a name for a set of granges, lead agents, and super user.
- **Super user**: one for each group. Makes a key pair for each lead agent and signs the public half.
- **Lead agent**: a program that speaks for some agents, such as an agent-farm.
  Its private key is the one key a developer holds.
- **Statement**: a lead agent's signed list of its agent statuses.

## The local API

On `127.0.0.1:7788` (the default port) in JSON.

| Route | Who calls it | What it is |
|---|---|---|
| `PUT /v1/key` | a super user | registration for a lead agent's public key, signed by the super-user |
| `PUT /v1/statement` | a lead agent | the status of it's agents, signed by the lead-agent |
| `GET /v1/agents` | agent-frolic | each group and its agents statuses; can be long-polled |
| `GET /v1/mesh` | agent-grange-viz | data for the dashboard of what this grange knows of one group's mesh |
| `GET /v1/mesh/gossip` | agent-grange-viz | what gossip carries about one lead agent |
| `GET /v1/tailnet` | agent-grange-viz | what the Tailscale sidecar reports |
| `POST /v1/tailnet/ping` | agent-grange-viz | one ping to one grange |
| `GET /health` | anyone | whether the image is current, who is live, what was refused |
| `GET /version` | anyone | the commit this image was built from |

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
