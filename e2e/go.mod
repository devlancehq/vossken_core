// End-to-end tests: the core's sync client against the real server packages (build tag e2e).
// A separate module so the core's go.mod never needs the server. Until both are published, it
// finds them through an uncommitted go.work in the folder that holds both repositories:
// use ./vossken_core ./vossken_core/e2e ./vossken_server.
module github.com/devlancehq/vossken_core/e2e

go 1.26.1

toolchain go1.26.12
