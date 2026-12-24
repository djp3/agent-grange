# agent-grange

The communication plane for three programs: **agent-farm**, which watches each
developer's Claude Code sessions; **agent-frolic**, the team's board of pull
requests; and **agent-grange-viz**, a dashboard of the mesh itself. Each
developer runs one grange. A lead agent, such as farm, signs a statement of its
agents and puts it to any grange of its group. Granges check the signature,
gossip the statement to each other over a Tailscale tailnet run by headscale,
serve the merged picture to frolic, and show grange-viz how the mesh and its
own Tailscale sidecar are doing. A grange checks signatures and signs nothing.

- To join: [docker/README.md](docker/README.md#join-the-mesh). In short, copy
  `docker/.env.example` to `docker/.env`, fill in three values, and run
  `make up` in `docker/`.
- What it does and why: [docs/requirements.md](docs/requirements.md).
- How it was built, phase by phase: [docs/plan.md](docs/plan.md).
- For whoever runs the headscale server: [docs/headscale.md](docs/headscale.md).
- To try one throwaway remote grange on AWS: [lightsail-test/README.md](lightsail-test/README.md).

A grange holds no history and stores nothing on disk. It refuses to run when its
image is older than the `agent-grange-latest` tag, so the whole team speaks one
protocol version; `make update` is the fix.
