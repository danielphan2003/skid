#!/bin/sh
# ember: image=docker.io/library/golang:1.26.10-bookworm@sha256:5de7c99eb78ca5e515a4c340235d0955ec5964a5071c492c15503d7c267da473 vcpus=4 memory=4096
# skid Radicle CI: build all packages and run skid unit tests inside an ember
# microVM with the commit tree as the working directory.
# Everything goes to stderr: Radicle CI keeps stdout as artifacts.
set -eu
exec >&2

# dispatch runs ci.sh via `sh -lc`, so Debian's /etc/profile strips
# /usr/local/go/bin and /go/bin from the OCI image's PATH.
PATH="$PATH:/usr/local/go/bin:/go/bin"
export PATH

# IPv4 UDP 53 is blocked upstream on this network while TCP 53 works. Ember
# guests use public resolvers (1.1.1.1 and 9.9.9.9), so force glibc to use
# TCP for DNS lookups and route Go DNS lookups through glibc.
RES_OPTIONS=use-vc
GODEBUG=netdns=cgo
export RES_OPTIONS GODEBUG

go version
go build ./...
go test -count=1 -skip '^TestServerResponsesWebsocketReauthorizesEachTurn$' \
  ./sdk/cliproxy/... \
  ./sdk/api/... \
  ./internal/api/... \
  ./internal/config/... \
  ./internal/setup/... \
  ./internal/skidusers/... \
  ./internal/opencodego/... \
  ./internal/vercel/...
go test -count=1 -run OpenCodeGo ./internal/runtime/executor/
