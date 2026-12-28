# Build-time git metadata baked into the image. Compose cannot run git, so it
# happens here. Use `make up` / `make build` instead of calling compose directly.
GIT_COMMIT := $(shell git rev-parse HEAD 2>/dev/null || echo unknown)
GIT_BRANCH := $(shell git rev-parse --abbrev-ref HEAD 2>/dev/null || echo unknown)
GIT_REPO   := $(shell git config --get remote.origin.url 2>/dev/null | sed -E 's|^(git@github\.com:\|https://github\.com/)||; s|\.git$$||')
GIT_DIRTY  := $(shell test -z "$$(git status --porcelain -- . 2>/dev/null)" && echo 0 || echo 1)
export GIT_COMMIT GIT_BRANCH GIT_REPO GIT_DIRTY

# Nearest pushed ancestor(s) of HEAD: the boundary between local-only commits
# and commits that exist on origin. GitHub has never seen an unpushed HEAD, so
# at launch entrypoint.py reasons about the tag relative to this instead.
# If nothing is unpushed there is no boundary, so fall back to HEAD itself.
GIT_PUSHED_BASE := $(shell git rev-list --boundary HEAD --not --remotes=origin 2>/dev/null | sed -n 's/^-//p' | tr '\n' ' ')
ifeq ($(strip $(GIT_PUSHED_BASE)),)
GIT_PUSHED_BASE := $(GIT_COMMIT)
endif
export GIT_PUSHED_BASE

# Which tag the container checks itself against at launch. Same default as
# docker-compose.yml; defined here too so the summary below can show it.
CHECK_TAG ?= agent-grange-latest
export CHECK_TAG

# Runtime: GitHub token so the container can query a private repo. If the
# variable is not already set, borrow the gh CLI's token.
GITHUB_TOKEN ?= $(shell gh auth token 2>/dev/null)
export GITHUB_TOKEN

# Display-only figures for the summary.
GIT_UNPUSHED    := $(shell git rev-list --count HEAD --not --remotes=origin 2>/dev/null || echo ?)
GIT_DIRTY_COUNT := $(shell git status --porcelain --untracked-files=all -- . 2>/dev/null | wc -l | tr -d ' ')
# No commas inside $(if ...): make would read them as argument separators.
DIRTY_TEXT      := $(if $(filter 1,$(GIT_DIRTY)),yes: $(GIT_DIRTY_COUNT) path(s) in this directory,no)

.PHONY: up build down logs ps info git-status update test test-sim test-host test-plain test-headscale
.PHONY: new-key reload-key remove-key new-tls-key

# Printed before every target.
git-status:
	@echo "---- git status: $(CURDIR) ----"
	@echo "  repo         $(GIT_REPO)"
	@echo "  branch       $(GIT_BRANCH)"
	@git --no-pager log -1 --format='  commit       %h  %s  (%cr)' 2>/dev/null || echo "  commit       unknown"
	@echo "  unpushed     $(GIT_UNPUSHED) commit(s) not on origin; pushed base: $$(echo $(GIT_PUSHED_BASE) | tr ' ' '\n' | cut -c1-12 | tr '\n' ' ')"
	@echo "  dirty        $(DIRTY_TEXT)"
	@git status --short --untracked-files=all -- . 2>/dev/null | head -10 | sed 's/^/               /'
	@test $(GIT_DIRTY_COUNT) -le 10 || echo "               ... and $$(( $(GIT_DIRTY_COUNT) - 10 )) more"
	@echo "  check tag    $(CHECK_TAG)"
	@echo "  token        $(if $(GITHUB_TOKEN),set,unset)"
	@echo "----------------------------------------"

# The hash of the grange's TLS key (R5.51): what a caller compares with the one it is shown on its first
# connection, and what the grange's user sends to whoever calls it from another machine.
TLS_KEY_LINE = docker compose exec -T grange python3 /app/tls_key.py

# When the check or the grange refuses, compose reports only the exit code; the
# reason is in that container's log, so show it.
up: git-status      ## build if needed, start, wait for healthy, print the TLS key's hash
	docker compose up -d --build --wait || { docker compose logs --no-log-prefix --tail 15 check grange; exit 1; }
	@echo "  TLS key      $$($(TLS_KEY_LINE) hash)"
build: git-status   ## build the image only
	docker compose build
down: git-status
	docker compose down
logs: git-status     ## follow the grange service
	@docker compose logs -f --no-log-prefix grange
ps: git-status
	@docker compose ps -a
info: git-status    ## just the summary, and the TLS key's hash when the grange is running
	@hash=$$($(TLS_KEY_LINE) hash 2>/dev/null) && echo "  TLS key      $$hash" || echo "  TLS key      (the grange is not running)"
update: git-status  ## what to run when a container reports it is out of date
	git pull --ff-only
	$(MAKE) up
# In a container of its own, since a grange that refuses its TLS key at start is not running to be
# asked, and this is what its refusal says to run. The check service has the image and no network.
# `compose run` takes a volume by its full name, which begins with the project's.
TLS_VOLUME = $(or $(COMPOSE_PROJECT_NAME),agent-grange)_grange-tls
new-tls-key: git-status  ## a new TLS key for the grange, running or not; every caller must confirm it again (R5.51)
	@docker volume inspect $(TLS_VOLUME) >/dev/null 2>&1 || { echo "there is no volume $(TLS_VOLUME), so no key to replace: make up makes one"; exit 1; }
	@docker compose run --rm --no-deps -T -v $(TLS_VOLUME):/var/lib/grange-tls --entrypoint python3 check /app/tls_key.py new >/dev/null
	docker compose stop grange
	docker compose up -d --wait || { docker compose logs --no-log-prefix --tail 15 check grange; exit 1; }
	@echo "  TLS key      $$($(TLS_KEY_LINE) hash)   (new: send it to whoever calls this grange)"

# ------------------------------------------------- the super user's keys (R8.16)
# For the super user's machine alone. openssl asks for every passphrase at the
# terminal; the tool sees none of them and talks to no password manager.
#   make new-key    ID=alice-web SUPERUSER_PRIVATE_KEY=<file>                     [GROUP=<name>] [OUT=<dir>] [SERIAL=<n>]
#   make reload-key ID=alice-web PRIVATE_KEY=<file> SUPERUSER_PRIVATE_KEY=<file>  [GROUP=<name>] [OUT=<dir>] [SERIAL=<n>]
#                                                                                 [REPLACE=1]
#   make remove-key ID=alice-web SUPERUSER_PRIVATE_KEY=<file>                     [GROUP=<name>] [OUT=<dir>] [SERIAL=<n>]
# READ_ONLY=1 with any of the three says that ID is a read-only agent's, a program that reads a
# grange and puts nothing on a board (R4.24): make new-key ID=alice-frolic READ_ONLY=1 ...
# The tool signs its own two calls to the grange with the super user's key (R5.44), so openssl
# asks for that key's passphrase three times in a run.
KEY_TOOL = python3 tools/grange_key.py
KEY_ARGS = --id="$(ID)" --superuser-private-key="$(SUPERUSER_PRIVATE_KEY)" $(if $(GROUP),--group="$(GROUP)") \
           $(if $(OUT),--out="$(OUT)") $(if $(SERIAL),--serial="$(SERIAL)") $(if $(filter 1,$(READ_ONLY)),--read-only)
new-key:             ## make a key pair and its entry for a lead agent, or a read-only agent, and put the entry
	@$(KEY_TOOL) new-key $(KEY_ARGS)
reload-key:          ## make an entry again from a private key file, and put it
	@$(KEY_TOOL) reload-key $(KEY_ARGS) --private-key="$(PRIVATE_KEY)" $(if $(filter 1,$(REPLACE)),--replace)
remove-key:          ## sign a removal of a key, and send it to this grange (R5.43)
	@$(KEY_TOOL) remove-key $(KEY_ARGS)

# ---------------------------------------------------------------- tests (R8.8)
# The unit tests run inside the built image, on the interpreter it ships, with
# tests/ bind-mounted read-only and the entrypoint (freshness check) bypassed.
IMAGE      := agent-grange:local
TEST_RUN    = docker run --rm --entrypoint python3 \
                -e PYTHONDONTWRITEBYTECODE=1 -e PYTHONPATH=/app $(TEST_ENV) \
                -v "$(CURDIR)/tests:/tests:ro" -w /tests $(IMAGE)

test: build          ## unit tests and the short simulation, inside the image
	$(TEST_RUN) -m unittest discover -s /tests -t /tests
test-host:           ## the same unit tests on the host interpreter; optional fast loop
	cd content && PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s ../tests -t ../tests
test-sim: TEST_ENV = -e GRANGE_SIM=long
test-sim: build      ## the hour-long simulations at design size (R10.5), inside the image; SIM=<name> runs one
	$(TEST_RUN) -m unittest -v sim.test_design_size$(if $(SIM),.$(SIM))
test-plain: build    ## five granges on a plain Docker network, scripted scenarios (R10.2); several minutes
	python3 tools/scenario.py
test-headscale: build  ## local headscale, three sidecar and grange pairs, an untagged device (R10.3)
	python3 tools/headscale_scenario.py
