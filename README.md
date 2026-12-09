# envd

envd keeps API keys safe for AI agents. It works like `ssh-agent`, but for API
keys.

Normally an agent gets its API key from an environment variable. The problem is
that anything running inside the agent can read it. If the agent gets prompt
injected, or one of its dependencies is malicious, the key is gone.

With envd, the key stays inside a separate daemon. The agent never gets the
key, and there is no command to read it back.

**Note:** This project is at an early stage. As of now envd can only store,
list and remove secrets. The proxy which will actually use these secrets is not
built yet. Please do not use it for real work.

## Building

You need:

- Linux, kernel 4.14 or above
- A C++23 compiler (tested with GCC 13 and GCC 15)
- CMake 3.25 or above
- Ninja

```sh
sudo apt install g++ cmake ninja-build nlohmann-json3-dev
cmake -S . -B build -G Ninja
cmake --build build
```

If nlohmann/json is not installed, CMake will download it during the build.

You will get one binary, `build/envd`. The same binary is used as the daemon
and as the command line tool.

## How to use

First set the socket path and start the daemon:

```sh
export ENVD_SOCKET="$XDG_RUNTIME_DIR/envd.sock"
build/envd serve
```

Then open another terminal, set the same `ENVD_SOCKET`, and run:

```sh
build/envd add openai --ttl 8h    # it will ask for the key
build/envd ls                     # shows name, size and expiry
build/envd rm openai
```

Some points to note:

- If you do not give `--ttl`, the secret stays until you remove it or stop the
  daemon. For `--ttl` you can give values like `90s`, `15m`, `8h` or `7d`.
- You can also pipe the key instead of typing it:
  `pass show openai | envd add openai`
- You cannot add a name which already exists. Remove it first and then add.
- A name can have letters, digits, `_`, `-` and `.`. It can be up to 64
  characters and cannot start with a dot.
- If `ENVD_SOCKET` is not set, the socket path is `/run/envd/control.sock`.
- Only the user who started the daemon can talk to it. If you want a different
  user to manage it, start it with `serve --operator-uid UID`.

## How it works

**Memory.** All secrets are kept in one 64 KiB block of memory. This block is
taken directly from the kernel and is not part of the normal heap. It is locked
in RAM, so it never goes to swap. It is not included in core dumps. If the
daemon forks, the child process gets zeros in place of this block. When you add
a key, it is read from the socket directly into this block, so there is only
one copy of it in the daemon. When a secret is removed or it expires, its bytes
are set to zero.

**Control socket.** The daemon listens on a Unix socket with mode 0600. File
permission alone is not enough, because root can bypass it and it can also be
set wrongly by mistake. So for every connection the daemon also asks the kernel
which user is connecting. If it is not the operator, the daemon closes the
connection without any reply.

**Protocol.** Every message has a length, a small JSON header and an optional
payload. The secret is sent only in the payload and never in the JSON. A
message cannot be more than 256 KiB and must arrive within 5 seconds. If the
header has any unknown field, the message is rejected.

## Tests

```sh
build/envd_test                      # unit tests
sudo sh tests/smoke.sh build/envd    # starts a real daemon and tests it
```

The smoke test needs root for one check. It verifies that the daemon rejects a
wrong user even when the file permission allows the connection. Root is used
here because root can bypass file permissions.

There is also a fuzzer for the protocol parser. It needs clang:

```sh
cmake -S . -B build-fuzz -G Ninja -DCMAKE_CXX_COMPILER=clang++ -DENVD_FUZZ=ON
cmake --build build-fuzz --target wire_fuzz
build-fuzz/wire_fuzz -max_len=1024 -max_total_time=60
```

Please do not increase `-max_len`. The fuzzer does not read the replies from
the daemon, so with bigger inputs the socket buffer becomes full and the run
gets stuck.

## Known issues

- The daemon handles only one control connection at a time. A slow client can
  make the next one wait for up to 5 seconds.
- `envd add` keeps the key in normal memory for a short time before sending it.
  This memory is cleared after sending, but it is not locked, so it can go to
  swap.
- The daemon does not protect its own process yet. A debugger running as the
  same user can still attach to it.
- envd cannot protect against root. This is out of scope.

## Upcoming work

1. HTTP proxy which adds the real key to the agent's requests. envd becomes
   useful only after this.
2. Policy file to control which agent can call which host and path, how many
   times, and for how long. Also an audit log.
3. Better memory protection using `memfd_secret`, and protection for the
   daemon's own process.
4. Optional enforcement at the kernel level using BPF LSM.
5. Signing support, and removing keys from responses which send them back.

## License

[MIT](LICENSE)
