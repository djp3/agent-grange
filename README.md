# agent-grange

The communication plane for three programs: **agent-farm**, which watches each
developer's Claude Code sessions; **agent-frolic**, the team's board of pull
requests; and **agent-grange-viz**, a dashboard of the mesh itself. Each
developer runs one grange. It takes that machine's agent status from farm,
gossips it to every teammate's grange over a Tailscale tailnet run by headscale,
serves the whole team's merged picture to frolic, and shows grange-viz how the
mesh and its own Tailscale sidecar are doing.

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
