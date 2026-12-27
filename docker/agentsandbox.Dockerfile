# Agent-sandbox image: plimsoll's project image with sandboxd, the runtime daemon of
# Kubernetes agent-sandbox, built from source at v1.0.7 (the project publishes no released
# image of it, only a staging latest-main); plimsoll-sandboxd-tls, the TLS terminator in
# front of it (sandboxdtls/main.go: sandboxd serves no TLS); and util-linux setpriv, which
# the provider (sandbox/agentsandbox) uses to drop every command to the guest uid:
# BusyBox's setpriv, which the base carries, cannot change uid; and plimsoll's guest guard
# (sandbox/internal/guestguard), the program every command the provider sends a pod starts
# behind, at /usr/local/libexec/plimsoll-guard, root's, mode 0711. The runner and its guard
# library come from the base.
#
# A SandboxTemplate runs it as root with only CAP_SETUID and CAP_SETGID, with the command
# /usr/local/bin/plimsoll-sandboxd-tls and sandboxd's flags, among them
# --listen-host=127.0.0.1, --grpc-port=9091 and --auth-token-sha256, and the pod's own key
# volume mounted at /etc/plimsoll/sandboxd-tls (docs/agentsandbox.md). Build with
#   docker build -f docker/agentsandbox.Dockerfile \
#     --build-context guestguard=sandbox/internal/guestguard/program \
#     -t plimsoll/sandbox-agentsandbox docker
# Its context is docker/ filtered by agentsandbox.Dockerfile.dockerignore, which admits
# the terminator's source alone. The guest guard's bytes are the committed build at its pin,
# handed to this build as the named build context guestguard, as the native helper is handed
# to docker/Dockerfile, checked here against the pin (guard.sha256), and checked again by
# plimsolld's startup test against the copy compiled into plimsolld. Only an x86-64 build is
# committed: on another machine the COPY finds no file and the build fails. The sandboxd build fetches the agent-sandbox source and
# its modules, so it needs network.
# The base is pinned by digest, so every build of this context starts from the same
# bytes: local builds once used whatever their cache held while CI pulled the tag fresh,
# both under one inputs label (review, 2026-10-23). The tag is for readers; the digest
# decides. To move it: docker pull the tag, then copy its RepoDigests entry here. With
# DOCKER_HUB_MIRROR set, make docker-images passes the same digest from the mirror.
# GO_VERSION is the Go that digest holds, which builds sandboxd and the terminator's TLS
# server: a digest says no version, so the first stage fails when the base's Go is another,
# and a test holds this number to go.mod's (sandbox/agentsandbox/guard_test.go). Move both
# together.
ARG BASE_GO=golang:1.26-alpine@sha256:4d2cf55d41880773be5cf6ad35fbdd53d3555d44e476a7892594482eac973bbe
ARG GO_VERSION=1.26.12
FROM ${BASE_GO} AS go
ARG GO_VERSION
RUN test "$(go env GOVERSION)" = "go$GO_VERSION" \
 || { echo "BASE_GO holds $(go env GOVERSION), not go$GO_VERSION" >&2; exit 1; }

FROM go AS sandboxd
ARG AGENT_SANDBOX_COMMIT=807cc37107bd7c012115afac9fa9c3b77b8365c2
RUN apk add --no-cache git
RUN git clone --filter=blob:none https://github.com/kubernetes-sigs/agent-sandbox /src \
 && git -C /src checkout --detach "$AGENT_SANDBOX_COMMIT" \
 && test "$(git -C /src rev-parse HEAD)" = "$AGENT_SANDBOX_COMMIT"
WORKDIR /src
# The module asks for toolchain go1.27.1; its go line (1.26.0) is met by this image's Go,
# so no toolchain is downloaded. Its golang.org/x/net, v0.59.0, has four published flaws in
# the HTTP/2 server sandboxd runs (GO-2026-6603, 6611, 6612 and 6617, fixed in v0.60.0), so
# the build raises it to the version plimsoll itself is built with, which the same test
# holds to go.mod's; go checks the download against the public checksum database.
ARG NET_VERSION=v0.64.0
RUN GOTOOLCHAIN=local go get "golang.org/x/net@$NET_VERSION" \
 && GOTOOLCHAIN=local CGO_ENABLED=0 go build -trimpath -ldflags=-buildid= -o /sandboxd ./packages/sandboxd/cmd/sandboxd

# The terminator imports the standard library only, so a module of its own needs no
# download.
FROM go AS tls
WORKDIR /tls
COPY sandboxdtls/main.go ./
RUN printf 'module plimsoll-sandboxd-tls\n\ngo 1.26\n' > go.mod \
 && GOTOOLCHAIN=local CGO_ENABLED=0 go build -trimpath -ldflags=-buildid= -o /plimsoll-sandboxd-tls .

FROM ${BASE_GO} AS guard
ARG TARGETARCH
COPY --from=guestguard guard_${TARGETARCH} guard.sha256 /g/
RUN cd /g && pin="$(grep -x "[0-9a-f]\{64\}  program/guard_${TARGETARCH}" guard.sha256)" \
 && echo "${pin%%  *}  guard_${TARGETARCH}" | sha256sum -c - \
 && install -m 0711 guard_${TARGETARCH} /plimsoll-guard

FROM plimsoll/sandbox:latest
USER root
# /etc/plimsoll holds the key volume's mount; root's and closed to every other user, so
# the guest cannot even reach the key file below it, whatever the volume's own modes.
RUN apk add --no-cache setpriv && /bin/setpriv --version | grep -q util-linux \
 && install -d -o root -g root -m 0700 /etc/plimsoll /etc/plimsoll/sandboxd-tls
COPY --from=sandboxd /sandboxd /usr/local/bin/sandboxd
COPY --from=tls /plimsoll-sandboxd-tls /usr/local/bin/plimsoll-sandboxd-tls
# The guest guard, root's, mode 0711 (install's, kept by COPY): the guest may run it and not
# read it, so the kernel makes a process started from it non-dumpable from its exec.
COPY --from=guard /plimsoll-guard /usr/local/libexec/plimsoll-guard
ENTRYPOINT ["/usr/local/bin/plimsoll-sandboxd-tls"]
