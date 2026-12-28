# 3.15 for SSLContext.set_groups, which holds one connection to one key exchange
# (R5.49, R8.2). Its OpenSSL is 3.5, with ML-KEM and ML-DSA.
FROM python:3.15-slim

# A non-root user (R8.7). The phase 5 spike confirmed that the sidecar's shared
# daemon socket answers status and whois for a non-root caller. Nothing is
# installed: the image stays the standard library only (R8.2).
RUN useradd --system --uid 10001 --no-create-home --shell /usr/sbin/nologin grange

# Where the volume grange-tls is mounted, owned by the grange's user alone, so a
# new volume takes the same owner and mode (R5.50). The grange makes its TLS key
# there at its first start; it is the one place it writes (R8.12).
RUN mkdir -p /var/lib/grange-tls && chown grange:grange /var/lib/grange-tls && chmod 700 /var/lib/grange-tls

# Compile once, here, and never write a compiled file at run time (R8.15): every
# module a Python start imports is then loaded from its compiled file. (The
# script named on the command line is still compiled at each start, as Python
# always does; it is small and nothing is saved.) The base image ships the
# standard library without its compiled files, and the grange's user cannot
# write them. Left so, every Python start recompiles each module it imports
# and fails to save the result under a new temporary name, and the kernel
# keeps an entry for every one of those names. The healthcheck is a Python
# start every 2 seconds: in ten days it had filled about 400 MiB of kernel
# cache charged to the container, and recompiled 118 modules each time.
RUN python3 -m compileall -q /usr/local/lib/python3.15
ENV PYTHONDONTWRITEBYTECODE=1

WORKDIR /app
COPY content/ ./
RUN python3 -m compileall -q /app

# Git metadata captured by the Makefile at build time (see entrypoint.py).
# Declared after COPY so changing the commit does not invalidate the code layer.
ARG GIT_COMMIT=unknown
ARG GIT_BRANCH=unknown
ARG GIT_REPO=unknown
ARG GIT_DIRTY=0
ARG GIT_PUSHED_BASE=""
ENV GIT_COMMIT=$GIT_COMMIT GIT_BRANCH=$GIT_BRANCH GIT_REPO=$GIT_REPO GIT_DIRTY=$GIT_DIRTY GIT_PUSHED_BASE=$GIT_PUSHED_BASE
LABEL org.opencontainers.image.revision=$GIT_COMMIT \
      org.opencontainers.image.source=https://github.com/$GIT_REPO

ENV PORT=8080
EXPOSE 8080
USER grange
ENTRYPOINT ["python3", "/app/entrypoint.py"]
CMD ["python3", "server.py"]
