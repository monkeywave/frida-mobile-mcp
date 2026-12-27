# Client Setup

How to connect `frida-mobile-mcp` to MCP clients, run it over HTTP, reach a remote frida-server, and match Frida versions.

The server entry is the same for every client: run `npx -y frida-mobile-mcp` and pass options through environment variables. Replace `emulator-5554` with the device ID from `frida-mobile-mcp --list-devices` (or omit `FRIDA_DEVICE_ID` to pick the first USB device).

## Contents

- [Running the server](#running-the-server)
- [Automatic setup](#automatic-setup)
- [Claude Desktop](#claude-desktop)
- [Claude Code](#claude-code)
- [Cursor](#cursor)
- [VS Code](#vs-code)
- [Windsurf](#windsurf)
- [Codex](#codex)
- [HTTP mode](#http-mode)
- [Non-rooted Android](#non-rooted-android)
- [Remote frida-server](#remote-frida-server)
- [Version matching](#version-matching)
- [Running next to other MCP servers](#running-next-to-other-mcp-servers)
- [Environment variables](#environment-variables)

## Running the server

```bash
npx -y frida-mobile-mcp            # stdio transport (default)
frida-mobile-mcp --list-devices    # print Frida devices and exit
frida-mobile-mcp doctor            # check the local setup
```

```
Usage: frida-mobile-mcp [options]
       frida-mobile-mcp doctor
       frida-mobile-mcp setup --client <name> [options]

Options:
  --device <id>            Frida device ID
  --remote <host[:port]>   Add a remote frida-server at startup (or FRIDA_MCP_REMOTE)
  --remote-token <token>   Auth token of that frida-server (or FRIDA_MCP_REMOTE_TOKEN)
  --remote-cert <path>     PEM certificate of a TLS frida-server (or FRIDA_MCP_REMOTE_CERT)
  --allow-custom-scripts   Allow custom Frida script execution
  --allow-memory-write     Allow memory write operations
  --allow-adb-shell        Allow raw adb shell commands (adb_shell)
  --no-mobile-mcp          Disable mobile-mcp integration
  --debug                  Enable debug logging
  --list-devices           Print Frida devices and exit
  --transport <type>       stdio (default) or http
  --host <addr>            HTTP bind address (default: 127.0.0.1)
  --port <n>               HTTP port; 0 picks a free port
  --http-token <token>     Bearer token for HTTP clients (or FRIDA_MCP_HTTP_TOKEN)
  --allowed-hosts <list>   Extra Host names to accept, hostname[:port] (or FRIDA_MCP_ALLOWED_HOSTS)
  --http-session-timeout <minutes>  Close idle HTTP sessions, 0 disables (default: 60; or FRIDA_MCP_HTTP_SESSION_TIMEOUT_MINUTES)
```

### doctor

`frida-mobile-mcp doctor` is the first thing to run when a client cannot talk to a device. It checks:

- Node.js >= 22.12
- the frida native binding loads
- `adb` is on `PATH` and lists devices
- Frida devices, and whether frida-server is reachable on each USB device (access `full` or `jailed`; for a jailed Android device also whether the gadget file is present), with hints when the frida-server version does not match the bundled frida-node
- bridge bundles are present
- `fritap` on `PATH` (optional)
- the config file at `~/.config/frida-mobile-mcp/config.json`

It exits with status 1 when a required check fails, so it can be used in scripts.

## Automatic setup

`frida-mobile-mcp setup` writes the server entry into a client's config for you:

```bash
frida-mobile-mcp setup --client claude-desktop
frida-mobile-mcp setup --client cursor --device emulator-5554
frida-mobile-mcp setup --client vscode --allow-custom-scripts
frida-mobile-mcp setup --client windsurf --print
frida-mobile-mcp setup --client codex
frida-mobile-mcp setup --client claude-code
```

- `--client` accepts `claude-code`, `claude-desktop`, `cursor`, `vscode`, `windsurf` or `codex`.
- `--device` is written into the entry's `env` block; `--allow-custom-scripts`, `--allow-memory-write`, `--allow-native-injection` and `--allow-adb-shell` are baked into the entry's `args` as the matching server flags.
- Existing config files are merged, not replaced; the previous file is saved next to it with a `.bak` suffix.
- `--print` prints the entry without writing anything.
- `codex` prints a TOML snippet to paste into `~/.codex/config.toml`.
- `claude-code` runs `claude mcp add --scope user frida -- npx -y frida-mobile-mcp`.

The sections below show the resulting configuration for each client if you prefer to edit by hand.

## One-click install (.mcpb)

Each GitHub release attaches an `frida-mobile-mcp.mcpb` bundle. MCPB-aware clients (e.g. Claude
Desktop) can install it in one click from the release page — no manual config needed. The server is
also published to the [MCP registry](https://github.com/modelcontextprotocol/registry) as
`io.github.monkeywave/frida-mobile-mcp` for clients that browse the registry.

## Claude Desktop

Config file:

| OS | Path |
|----|------|
| macOS | `~/Library/Application Support/Claude/claude_desktop_config.json` |
| Windows | `%APPDATA%\Claude\claude_desktop_config.json` |
| Linux | `~/.config/Claude/claude_desktop_config.json` |

```json
{
  "mcpServers": {
    "frida": {
      "command": "npx",
      "args": ["-y", "frida-mobile-mcp"],
      "env": {
        "FRIDA_DEVICE_ID": "emulator-5554"
      }
    }
  }
}
```

Restart Claude Desktop after editing. Claude Desktop only supports stdio servers launched from this file.

## Claude Code

Register the server once for your user:

```bash
claude mcp add --scope user frida -- npx -y frida-mobile-mcp
```

With a fixed device:

```bash
claude mcp add --scope user -e FRIDA_DEVICE_ID=emulator-5554 frida -- npx -y frida-mobile-mcp
```

Connect to a server already running in [HTTP mode](#http-mode):

```bash
claude mcp add --transport http frida http://127.0.0.1:PORT/mcp \
  --header "Authorization: Bearer <token>"
```

Check the connection with `claude mcp list` or `/mcp` inside Claude Code.

## Cursor

Global config: `~/.cursor/mcp.json`. Project config: `.cursor/mcp.json` in the repository root.

```json
{
  "mcpServers": {
    "frida": {
      "command": "npx",
      "args": ["-y", "frida-mobile-mcp"],
      "env": {
        "FRIDA_DEVICE_ID": "emulator-5554"
      }
    }
  }
}
```

Enable the server under Settings > MCP after saving.

## VS Code

Workspace config: `.vscode/mcp.json`. Note the top-level key is `servers` and each entry carries a `type`.

```json
{
  "servers": {
    "frida": {
      "type": "stdio",
      "command": "npx",
      "args": ["-y", "frida-mobile-mcp"],
      "env": {
        "FRIDA_DEVICE_ID": "emulator-5554"
      }
    }
  }
}
```

To connect to a server running in [HTTP mode](#http-mode):

```json
{
  "servers": {
    "frida": {
      "type": "http",
      "url": "http://127.0.0.1:PORT/mcp",
      "headers": {
        "Authorization": "Bearer <token>"
      }
    }
  }
}
```

## Windsurf

Config file: `~/.codeium/windsurf/mcp_config.json`.

```json
{
  "mcpServers": {
    "frida": {
      "command": "npx",
      "args": ["-y", "frida-mobile-mcp"],
      "env": {
        "FRIDA_DEVICE_ID": "emulator-5554"
      }
    }
  }
}
```

## Codex

Config file: `~/.codex/config.toml`.

```toml
[mcp_servers.frida]
command = "npx"
args = ["-y", "frida-mobile-mcp"]

[mcp_servers.frida.env]
FRIDA_DEVICE_ID = "emulator-5554"
```

`frida-mobile-mcp setup --client codex` prints this snippet; paste it into the file.

## HTTP mode

The HTTP transport exposes a Streamable HTTP endpoint at `/mcp` and holds one MCP session per client. Use it when the client cannot spawn a local process, or to share one server between several clients.

### Start

```bash
# Loopback, fixed port
frida-mobile-mcp --transport http --host 127.0.0.1 --port 3000 --http-token <token>

# Loopback, ephemeral port
frida-mobile-mcp --transport http --port 0

# Reachable from the network (token is mandatory)
FRIDA_MCP_HTTP_TOKEN=<token> frida-mobile-mcp --transport http --host 0.0.0.0 --port 3000
```

On start the server prints a single JSON line to stderr with the bound URL. This is the line to parse when you used `--port 0`:

```json
{"event":"listening","url":"http://127.0.0.1:3000/mcp","transport":"http"}
```

### Talk to it with curl

Initialize a session:

```bash
curl -i http://127.0.0.1:3000/mcp \
  -H "Accept: application/json, text/event-stream" \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer <token>" \
  -H "MCP-Protocol-Version: 2025-06-18" \
  -d '{
    "jsonrpc": "2.0",
    "id": 1,
    "method": "initialize",
    "params": {
      "protocolVersion": "2025-06-18",
      "capabilities": {},
      "clientInfo": { "name": "curl", "version": "1.0" }
    }
  }'
```

The response carries an `Mcp-Session-Id` header. Send it on every following request, for example to list tools:

```bash
curl http://127.0.0.1:3000/mcp \
  -H "Accept: application/json, text/event-stream" \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer <token>" \
  -H "MCP-Protocol-Version: 2025-06-18" \
  -H "Mcp-Session-Id: <session-id>" \
  -d '{"jsonrpc":"2.0","id":2,"method":"tools/list"}'
```

End the session:

```bash
curl -X DELETE http://127.0.0.1:3000/mcp \
  -H "Authorization: Bearer <token>" \
  -H "Mcp-Session-Id: <session-id>"
```

A client that disappears without `DELETE` leaves its session behind. The server closes a session after 60 minutes without activity; change this with `--http-session-timeout <minutes>` or `FRIDA_MCP_HTTP_SESSION_TIMEOUT_MINUTES` (`0` disables it). A session with an open SSE stream or a running request is never closed. Later requests with a closed session's id get 404, and the client has to `initialize` again. Frida sessions, hooks and captures belong to the server process, so they keep running and a new MCP session can use them.

### Security

- The server binds to `127.0.0.1` by default. Only local clients can reach it.
- A Bearer token (`--http-token` or `FRIDA_MCP_HTTP_TOKEN`) is required when `--host` is anything other than a loopback address; the server refuses to start without one. Set one on loopback too if other users share the machine.
- `Host` and `Origin` request headers are validated against the bound host to block DNS rebinding from a browser. With a wildcard bind (`--host 0.0.0.0` or `::`) the machine's own interface IP addresses and the loopback names are accepted, so `http://192.168.1.10:3000/mcp` works; DNS names are rejected with 403 unless listed.
- `--allowed-hosts` / `FRIDA_MCP_ALLOWED_HOSTS` lists further names, comma-separated, as `hostname[:port]` without a scheme or wildcard (case-insensitive). An entry without a port matches the bare name and the name with the server's own port; list any other port explicitly. A token is required whenever hosts are listed, even on loopback, because a reverse proxy makes the server reachable from outside.
- There is no TLS. For access across a network, put the server behind a reverse proxy that terminates HTTPS, or tunnel over SSH. Behind a proxy that forwards the original `Host`, list its public name:

  ```bash
  FRIDA_MCP_HTTP_TOKEN=<token> frida-mobile-mcp --transport http --port 3000 --allowed-hosts mcp.example.com
  ```
- The server has the same powers as any Frida session on the connected device. Treat the token like a credential.

## Non-rooted Android

When no compatible frida-server is reachable on a USB-connected Android device, Frida falls back to injecting a frida-gadget into the app over adb and JDWP. frida-node does this itself; the usual tools (`attach_process`, `spawn_process`, `hook_method`, ...) need no extra option. Spawning worked before; attaching to a running app needs Frida >= 17.27 ([release notes](https://frida.re/news/2026/11/17/frida-17-27-0-released/)).

Requirements:

- The app is debuggable (`android:debuggable="true"`, for example a debug build). `get_app_info` reports `debuggable`.
- USB debugging is authorized (`adb devices` shows `device`).
- The frida-gadget for the app's ABI is on the host. Frida does not download it, and neither does this server.

For an arm64 device:

```bash
mkdir -p ~/.cache/frida
curl -L -o ~/.cache/frida/gadget-android-arm64.so.xz \
  https://github.com/frida/frida/releases/download/17.32.3/frida-gadget-17.32.3-android-arm64.so.xz
xz -d ~/.cache/frida/gadget-android-arm64.so.xz
```

Use the version that `frida-mobile-mcp doctor` prints for frida-node. Frida always looks for the file name `gadget-android-arm64.so`, so for an `arm`, `x86` or `x86_64` app download that asset and save it under the same name. With `XDG_CACHE_HOME` set the directory is `$XDG_CACHE_HOME/frida`; on Windows the `GADGET_MISSING` error names the path.

`frida-mobile-mcp doctor`, `get_device_info` and `get_status` show the mode: `access` is `full` with frida-server and `jailed` without. `jailed` also appears on a rooted device whose frida-server is stopped or incompatible.

Limits without frida-server:

- No system processes or non-debuggable apps (`APP_NOT_DEBUGGABLE`).
- `kill_process`, spawn gating and `inject_library` fail with `FRIDA_SERVER_NOT_RUNNING`. Stop an app with `adb shell am force-stop <package>`.
- Spawning runs `am set-debug-app -w --persistent <package>` and Frida does not undo it. If the app waits for a debugger on later launches, run `adb shell am clear-debug-app`.
- Spawning a non-debuggable app may end in `FRIDA_TIMEOUT` instead of a clear error, so check `debuggable` first.

## Remote frida-server

By default the server talks to USB devices through the local Frida daemon. To reach a frida-server listening on the network, add it as a remote device.

At startup:

```bash
FRIDA_MCP_REMOTE=192.168.1.5:27042 npx -y frida-mobile-mcp
```

The port defaults to `27042` when omitted. The device is registered through Frida's `addRemoteDevice` at startup and then shows up alongside USB devices in `get_status`.

At runtime, through the `select_device` tool:

```json
{ "type": "remote", "host": "192.168.1.5:27042" }
```

On the device, frida-server must be told to listen on the network interface instead of the local socket:

```bash
adb shell "su -c '/data/local/tmp/frida-server -l 0.0.0.0:27042 &'"
```

A frida-server reachable over the network is open to anyone who can connect to it. Start it with an auth token (`frida-server -l 0.0.0.0:27042 --token <t>`, or `frida_server_start` with `token`) and pass the same token as `FRIDA_MCP_REMOTE_TOKEN` / `--remote-token`, or as `token` to `select_device`. For a TLS-enabled server (`--certificate`), point `FRIDA_MCP_REMOTE_CERT` / `--remote-cert` (or `select_device` `certificate`) at its PEM file. The token is never echoed in tool results.

```bash
FRIDA_MCP_REMOTE=192.168.1.5:27042 FRIDA_MCP_REMOTE_TOKEN=<t> npx -y frida-mobile-mcp
```

### Frida Portal

The same settings reach the control endpoint of a [Frida Portal](https://frida.re/docs/gadget/#connect), which apps with an embedded Gadget connect out to. Create the Gadget config with the Portal's cluster address, token and TLS certificate:

```bash
frida-mobile-mcp gadget --platform ios --interaction connect --address portal.example.com \
  --token-file cluster-token.txt --certificate-file portal.pem --code-signing required
```

The cluster port defaults to `27052`. The generated config holds the token in plain text (written with mode 0600), so share neither it nor the repackaged app. `--code-signing required` is for jailed iOS devices without a debugger; it disables Frida's Interceptor, so leave it out where Interceptor is needed and allowed.

Then connect this server to the control endpoint:

```bash
FRIDA_MCP_REMOTE=portal.example.com:27042 FRIDA_MCP_REMOTE_TOKEN=<control-token> \
  FRIDA_MCP_REMOTE_PLATFORM=ios npx -y frida-mobile-mcp
```

A Portal does not report system parameters, so `FRIDA_MCP_REMOTE_PLATFORM` tells the server which bridge to load. It applies only to remote devices that do not report a platform themselves. A Portal cannot spawn apps either: launch the app on the device first, then attach.

### USB port forwarding

For a USB-tethered device you can forward the port instead of exposing it on Wi-Fi:

```bash
adb forward tcp:27042 tcp:27042
FRIDA_MCP_REMOTE=127.0.0.1:27042 npx -y frida-mobile-mcp
```

## Version matching

This package bundles frida-node 17.32.x, which speaks to frida-server 17.x. Keep the major version identical and ideally the minor version too. Avoid frida-server 17.32.0: `Java.use()` is broken there (fixed in 17.32.1).

Symptoms of a mismatch:

- `unable to connect to remote frida-server`
- protocol or serialization errors right after attaching
- tool calls that time out while `adb devices` still shows the device

Fix:

1. Run `frida-mobile-mcp doctor`. It prints the frida-node version and explains connection errors that point to a mismatch. Neither it nor `frida_server_status` reads the version of the installed frida-server; run `/data/local/tmp/frida-server --version` on the device to check it.
2. Download the matching `frida-server` for your device architecture from <https://github.com/frida/frida/releases> (for example `frida-server-17.32.3-android-arm64.xz`).
3. Install and start it as root:

```bash
xz -d frida-server-17.32.3-android-arm64.xz
adb push frida-server-17.32.3-android-arm64 /data/local/tmp/frida-server
adb shell "chmod 755 /data/local/tmp/frida-server"
adb shell "su -c '/data/local/tmp/frida-server &'"
```

4. Run `frida-mobile-mcp doctor` again and confirm every check passes.

On jailbroken iOS, install the Frida package whose version matches from the Frida Cydia/Sileo repository.

## Running next to other MCP servers

frida-mobile-mcp is meant to share a client with static-analysis servers such as REA, ReVa (Ghidra) and IDA. Register each server under its own name; `frida-mobile-mcp setup --client <name>` only adds or replaces the `frida` entry and keeps the others. To keep the combined tool catalog small, trim this server:

```bash
FRIDA_MCP_TOOL_PROFILE=core                  # core tool set only
FRIDA_MCP_TOOLS_EXCLUDE=adb_*,frida_server_*  # hide tools another server covers
FRIDA_MCP_SCHEMA_PROFILE=compact             # short descriptions; core + compact is 17% of the full catalog
```

`get_status` reports how many tools were hidden (`hidden_tools`). Routing rules, the REA install lines and the evidence mapping are in [rea.md](rea.md); address notation and the three-server ReVa/IDA setup are in [interop.md](interop.md).

## Environment variables

| Variable | Default | Description |
|----------|---------|-------------|
| `FRIDA_DEVICE_ID` | first USB device | Device ID to use; same as `--device` |
| `FRIDA_MCP_ALLOW_CUSTOM_SCRIPTS` | unset | `1` enables `execute_script` with arbitrary JavaScript; same as `--allow-custom-scripts` |
| `FRIDA_MCP_MEMORY_WRITE` | unset | `1` enables `write_memory`; same as `--allow-memory-write` |
| `FRIDA_MCP_ALLOW_NATIVE_INJECTION` | unset | `1`/`true` enables `inject_library` (native .so/.dylib injection); same as `--allow-native-injection` |
| `FRIDA_MCP_ALLOW_ADB_SHELL` | unset | `1`/`true` enables `adb_shell` (arbitrary device shell commands); same as `--allow-adb-shell` |
| `FRIDA_MCP_DEBUG` | unset | `1` enables debug logging on stderr; same as `--debug` |
| `FRIDA_MCP_RUNTIME` | Script runtime override: `qjs` (default) or `v8` (Android debugging only) |
| `FRIDA_MCP_SNAPSHOTS` | unset | `1` pre-warms a per-session V8 snapshot of the Java/ObjC bridge; same as config `snapshots`. Only effective together with `FRIDA_MCP_RUNTIME=v8` |
| `FRIDA_MCP_EVIDENCE` | `1` | `0` stops persisting tool results to the evidence store; same as config `evidence.enabled` |
| `FRIDA_MCP_EVIDENCE_PATH` | `~/.config/frida-mobile-mcp/evidence` | Evidence store directory (`YYYY-MM-DD/<evidence_id>.json` plus `index.jsonl`, mode 0600); same as config `evidence.path` |
| `FRIDA_MCP_EVIDENCE_MAX_MB` | `200` | Size cap of the evidence store in MB, oldest records pruned first; same as config `evidence.maxMb` |
| `FRITAP_VERSION` | friTap release tag to download when no local agent is found (default v2.6.5; v2.7.2 also works but bundles frida-java-bridge 7.1.0, which can crash the app after detaching) |
| `FRITAP_AGENT_SHA256` | Bare sha256 of the downloaded friTap agent for the selected `FRITAP_VERSION` tag. v2.5.2, v2.6.5 and v2.7.2 are pinned built in; unpinned tags download with a warning. Not applied to `FRITAP_AGENT_PATH` or pip-installed agents |
| `FRITAP_AGENT_PATH` | Path to a friTap fritap_agent.js bundle for capture_tls (otherwise the installed friTap Python package or a pinned download is used) |
| `FRIDA_MCP_COMPILER_PROJECT_DIR` | Cache directory for the frida.Compiler project used to compile ES module scripts |
| `FRIDA_MCP_BRIDGES_DIR` | Directory with prebuilt Java/ObjC bridge bundles (defaults to dist/bridges inside the package) |
| `FRIDA_MCP_REMOTE` | unset | `host[:port]` of a frida-server or Frida Portal control endpoint to add as a remote device at startup; port defaults to `27042`; same as `--remote` |
| `FRIDA_MCP_REMOTE_TOKEN` | unset | Auth token the remote frida-server was started with (`--token`), or the Portal's control token; same as `--remote-token` |
| `FRIDA_MCP_REMOTE_CERT` | unset | Path to the PEM certificate of a TLS remote frida-server (`--certificate`); same as `--remote-cert` |
| `FRIDA_MCP_REMOTE_PLATFORM` | unset | Platform of a remote device that cannot report system parameters, such as a Frida Portal: `android`, `ios`, `linux`, `macos` or `windows` |
| `FRIDA_MCP_HTTP_TOKEN` | unset | Bearer token for the HTTP transport; same as `--http-token`; required when `--host` is not loopback or allowed hosts are set |
| `FRIDA_MCP_ALLOWED_HOSTS` | unset | Comma-separated extra `Host` names (`hostname[:port]`) the HTTP transport accepts, e.g. behind a reverse proxy; needs a token; same as `--allowed-hosts` |
| `FRIDA_MCP_HTTP_SESSION_TIMEOUT_MINUTES` | `60` | Minutes without activity after which the HTTP transport closes an MCP session; `0` disables; same as `--http-session-timeout` |
| `FRIDA_MCP_SCHEMA_PROFILE` | `full` | `compact` shortens tool schemas and descriptions for clients with small context windows |
| `FRIDA_MCP_TOOL_PROFILE` | `full` | `core` registers only the core tool set (smaller `tools/list`, e.g. next to REA); also `--tool-profile` |
| `FRIDA_MCP_TOOLS_EXCLUDE` | (none) | Comma-separated tool-name globs never registered, e.g. `adb_*,frida_server_*`; also `--exclude-tools` |
| `FRIDA_MCP_MAX_RESPONSE_CHARS` | `25000` | Maximum characters in a single tool response; longer output is truncated |

Persistent settings such as the device allowlist, rate limits and session timeouts live in `~/.config/frida-mobile-mcp/config.json`; see the README for the full file.

### Script snapshots (`snapshots` / `FRIDA_MCP_SNAPSHOTS`)

Every script the server creates carries the agent preamble plus the ~300 KB Java (or ~50 KB ObjC) bridge bundle. With `snapshots: true` in `config.json` (or `FRIDA_MCP_SNAPSHOTS=1`; `0` forces it off) the server instead takes one `session.snapshotScript` of the preamble and bridges per session and creates later scripts from that heap, so only the per-script context and body are sent. Snapshots are a V8 feature: QuickJS, Frida's default runtime, cannot produce them, so the setting is a no-op unless `FRIDA_MCP_RUNTIME=v8` is also set; a failed snapshot is remembered per session and the full source is sent as before. The feature is off by default because on a remote device the ~775 KB snapshot travels inline with each `createScript`, which measured no faster than sending the source (about 36 ms create+load either way on an Android 16 emulator with frida-server 17.24.3); it is kept for local or shared-memory setups and for experiments. The MCP library API exposes the same switch as `useSnapshot` on `createAgentScript`.
