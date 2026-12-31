# Changelog

## [0.7.4](https://github.com/monkeywave/frida-mobile-mcp/compare/v0.7.3...v0.7.4) (2026-12-27)


### Features

* add find_tls_process to locate the process carrying TLS traffic ([364c952](https://github.com/monkeywave/frida-mobile-mcp/commit/364c952a3a4900111d7cb9881d2016a4b72c8311))
* add Portal gadget mode, allowed hosts and remote platform override ([778e3f3](https://github.com/monkeywave/frida-mobile-mcp/commit/778e3f3ee1e90af4054ae74a9d1d6f8135d8e5a3))
* Frida 17.32, friTap 2.7.2 and find_tls_process ([dbb3e2e](https://github.com/monkeywave/frida-mobile-mcp/commit/dbb3e2e49f6e127cd750eb498978be4642fe8123))
* support debuggable apps on non-rooted Android ([85d05c1](https://github.com/monkeywave/frida-mobile-mcp/commit/85d05c13dfb4c0f973953170c9bc8f04cc942837))
* support the friTap 2.7.2 agent in capture_tls ([171ba79](https://github.com/monkeywave/frida-mobile-mcp/commit/171ba798a8796728eb662d4a7c69493ff8ed2661))


### Bug Fixes

* **deps:** update cross-spawn to 7.1.2 ([956277a](https://github.com/monkeywave/frida-mobile-mcp/commit/956277aadaa660c6d0c453359bba0c1ee2b40e59))
* harden session, device and HTTP session lifecycle ([49c3b01](https://github.com/monkeywave/frida-mobile-mcp/commit/49c3b01ac892917c8f06ed57afd58ca18f2b0776))
* respect device, unload order and allowlist across tools ([4631e8d](https://github.com/monkeywave/frida-mobile-mcp/commit/4631e8d7442e828cde38d5421de8f1c06d77b04d))
* update frida to 17.32.3 and correct frida-server downloads ([ba204ac](https://github.com/monkeywave/frida-mobile-mcp/commit/ba204ac9ea35662723b95bf7161d369158849b0f))

## [0.7.3](https://github.com/monkeywave/frida-mobile-mcp/compare/v0.7.2...v0.7.3) (2026-11-12)


### Bug Fixes

* use MCPB prompt argument format in manifest.json so the .mcpb bundle builds ([12e28f7](https://github.com/monkeywave/frida-mobile-mcp/commit/12e28f764c1e736507285580c9fbe5e276ed03a0))

## [0.7.2](https://github.com/monkeywave/frida-mobile-mcp/compare/v0.7.1...v0.7.2) (2026-11-12)


### Features

* selectable tool groups (core/mobile/fritap) for embedding in other MCP servers ([38e8a94](https://github.com/monkeywave/frida-mobile-mcp/commit/38e8a94422eb87c43107d7e6c35512427e8e444f))


### Bug Fixes

* detect adbd-root/Magisk/legacy su for frida-server start/stop and wait for server exit ([3884278](https://github.com/monkeywave/frida-mobile-mcp/commit/3884278c35c520ced29e62fc6e1b6d3a6db56ad6))

## [0.7.1](https://github.com/monkeywave/frida-mobile-mcp/compare/v0.7.0...v0.7.1) (2026-11-09)


### Features

* friTap 2.6.5 (ABI 3, read/write direction fix, new capture_tls options), Frida 17.26.2 (realm, Stalker coverage) and Java-bridge unload safety ([8de1d3c](https://github.com/monkeywave/frida-mobile-mcp/commit/8de1d3cc3eec3866d018b670bbb98bf0ac7962f9))


### Tests

* normalise CRLF in skill frontmatter test for Windows CI ([931c946](https://github.com/monkeywave/frida-mobile-mcp/commit/931c9469e709850c35e6d4baadb330fd320693b5))


### Miscellaneous

* release 0.7.1 ([17856f7](https://github.com/monkeywave/frida-mobile-mcp/commit/17856f70a1f44ef722ddbbdfcbb0562f17e55edf))

## [0.7.0](https://github.com/monkeywave/frida-mobile-mcp/compare/v0.7.0...v0.7.0) (2026-10-24)


### ⚠ BREAKING CHANGES

* Node.js 20 is no longer supported; Node.js >= 22.12 is required.

### Features

* Frida 17 support, native address interchange and static-tool analysis hand-off ([cf5bb38](https://github.com/monkeywave/frida-mobile-mcp/commit/cf5bb38df6d6deafb2d818c3c32ad729739cd274))
* improved the different scripts ([e08b67a](https://github.com/monkeywave/frida-mobile-mcp/commit/e08b67ac6c0938d2c352cde45ba1f3a9994a141f))
* require Node.js &gt;= 22.12 ([d1a74f2](https://github.com/monkeywave/frida-mobile-mcp/commit/d1a74f20579ea21ee6afae43d4a9080c65320e63))


### Bug Fixes

* add active_oracles to the session_context output schema ([75919d4](https://github.com/monkeywave/frida-mobile-mcp/commit/75919d4ecbf012e8f369cd969adec2464a685b8e))
* changed to Trusted Publishing ([4efc560](https://github.com/monkeywave/frida-mobile-mcp/commit/4efc5607e236b39bffe7b92fa95cbb25b7b42a2a))
* **ci:** make the ESM compiler project and path tests work on Windows ([2e76ef1](https://github.com/monkeywave/frida-mobile-mcp/commit/2e76ef1225be8bcacf6c22542013aeb8d5d2e8d8))
* missing repo in package.json definition ([b2da55d](https://github.com/monkeywave/frida-mobile-mcp/commit/b2da55d6429438ed36e829e7478de42430cb4ef9))
* publish workflow fix ([3c273f0](https://github.com/monkeywave/frida-mobile-mcp/commit/3c273f0b1ca00cf605266d5b1b6b81262e6d9c89))
* publish workflow fix ([08cdee9](https://github.com/monkeywave/frida-mobile-mcp/commit/08cdee9f7ff663e5bdd946068b32044b83c93864))
* remove duplicate publish job from release.yml ([28a1504](https://github.com/monkeywave/frida-mobile-mcp/commit/28a150468ee4a32987bbab700c0467f8adc048a8))
* **security:** resolve CodeQL ReDoS and incomplete-escaping alerts ([e31817b](https://github.com/monkeywave/frida-mobile-mcp/commit/e31817ba3c2c8ef33e244e3069f316b01f33ca69))
* update CI pipeline and commit lock file ([7be4d80](https://github.com/monkeywave/frida-mobile-mcp/commit/7be4d8084ca795e7ceae2106200908abea357730))


### CI/CD

* split MCP-registry publish into its own re-runnable job ([4f42520](https://github.com/monkeywave/frida-mobile-mcp/commit/4f425204e103de851ed2067b940b497dd60adfed))
* wait for npm propagation before MCP-registry publish ([e21a3fc](https://github.com/monkeywave/frida-mobile-mcp/commit/e21a3fc13968c8c1f62577ae5833280f879b6b03))


### Miscellaneous

* **main:** release 0.2.1 ([e50ef0c](https://github.com/monkeywave/frida-mobile-mcp/commit/e50ef0c0a1d7b1e9a49d1e7c089e915d0e00a31b))
* **main:** release 0.2.1 ([deb6c55](https://github.com/monkeywave/frida-mobile-mcp/commit/deb6c555faa90db5c9a6f5b1a60b527d35f8a656))
* **main:** release 0.2.2 ([f3697b5](https://github.com/monkeywave/frida-mobile-mcp/commit/f3697b5eb85973720d89de5dd0654f4775d19594))
* **main:** release 0.2.2 ([c2efda3](https://github.com/monkeywave/frida-mobile-mcp/commit/c2efda308fc5a1d2c5098bc7b3820c539887117b))
* **main:** release 0.2.3 ([f997cc1](https://github.com/monkeywave/frida-mobile-mcp/commit/f997cc12dcbb8e7fb000ce5064061e5d8c27ff63))
* **main:** release 0.2.3 ([5151502](https://github.com/monkeywave/frida-mobile-mcp/commit/515150279b1165c283a49e989f9683d8356c579c))
* **main:** release 0.3.0 ([#4](https://github.com/monkeywave/frida-mobile-mcp/issues/4)) ([d73c785](https://github.com/monkeywave/frida-mobile-mcp/commit/d73c78560c0abcf14a3efc63a81c9d047e761136))
* **main:** release 0.5.0 ([#16](https://github.com/monkeywave/frida-mobile-mcp/issues/16)) ([6a416cf](https://github.com/monkeywave/frida-mobile-mcp/commit/6a416cfd1aae64e2c8c326228c89f75ed5afc398))
* **main:** release 0.5.1 ([#17](https://github.com/monkeywave/frida-mobile-mcp/issues/17)) ([d366b55](https://github.com/monkeywave/frida-mobile-mcp/commit/d366b55874d892986542373febd18a081182e4f2))
* **main:** release 0.6.0 ([#18](https://github.com/monkeywave/frida-mobile-mcp/issues/18)) ([c4a6265](https://github.com/monkeywave/frida-mobile-mcp/commit/c4a6265a022559d0629d2630af023bfc8f1de39b))
* release 0.4.0 ([fcd3934](https://github.com/monkeywave/frida-mobile-mcp/commit/fcd393418208981247a745d6df1f818021a62c87))
* release 0.5.0 ([5586f90](https://github.com/monkeywave/frida-mobile-mcp/commit/5586f90ce91f8419357b44be24732f8dc89561db))
* release 0.5.1 ([b4e22a7](https://github.com/monkeywave/frida-mobile-mcp/commit/b4e22a72e0e50e770ab44333c98e3cbfbc881428))
* release 0.6.0 ([4b26a08](https://github.com/monkeywave/frida-mobile-mcp/commit/4b26a089eb579e4dfd5d8a4952c933a3041e1024))
* release 0.7.0 ([5af6ee4](https://github.com/monkeywave/frida-mobile-mcp/commit/5af6ee4f093fcac7abca78980db2706037a33dad))

## [0.6.0](https://github.com/monkeywave/frida-mobile-mcp/compare/v0.5.1...v0.6.0) (2026-10-23)


### CI/CD

* wait for npm propagation before MCP-registry publish ([e21a3fc](https://github.com/monkeywave/frida-mobile-mcp/commit/e21a3fc13968c8c1f62577ae5833280f879b6b03))


### Miscellaneous

* release 0.6.0 ([4b26a08](https://github.com/monkeywave/frida-mobile-mcp/commit/4b26a089eb579e4dfd5d8a4952c933a3041e1024))

## [0.5.1](https://github.com/monkeywave/frida-mobile-mcp/compare/v0.5.0...v0.5.1) (2026-10-22)


### Bug Fixes

* add active_oracles to the session_context output schema ([75919d4](https://github.com/monkeywave/frida-mobile-mcp/commit/75919d4ecbf012e8f369cd969adec2464a685b8e))


### Miscellaneous

* release 0.5.1 ([b4e22a7](https://github.com/monkeywave/frida-mobile-mcp/commit/b4e22a72e0e50e770ab44333c98e3cbfbc881428))

## [0.5.0](https://github.com/monkeywave/frida-mobile-mcp/compare/v0.3.0...v0.5.0) (2026-10-22)


### Features

* improved the different scripts ([e08b67a](https://github.com/monkeywave/frida-mobile-mcp/commit/e08b67ac6c0938d2c352cde45ba1f3a9994a141f))


### Miscellaneous

* release 0.4.0 ([fcd3934](https://github.com/monkeywave/frida-mobile-mcp/commit/fcd393418208981247a745d6df1f818021a62c87))
* release 0.5.0 ([5586f90](https://github.com/monkeywave/frida-mobile-mcp/commit/5586f90ce91f8419357b44be24732f8dc89561db))

## [0.3.0](https://github.com/monkeywave/frida-mobile-mcp/compare/v0.2.3...v0.3.0) (2026-10-21)


### ⚠ BREAKING CHANGES

* Node.js 20 is no longer supported; Node.js >= 22.12 is required.

### Features

* Frida 17 support, native address interchange and static-tool analysis hand-off ([cf5bb38](https://github.com/monkeywave/frida-mobile-mcp/commit/cf5bb38df6d6deafb2d818c3c32ad729739cd274))
* require Node.js &gt;= 22.12 ([d1a74f2](https://github.com/monkeywave/frida-mobile-mcp/commit/d1a74f20579ea21ee6afae43d4a9080c65320e63))


### Bug Fixes

* **ci:** make the ESM compiler project and path tests work on Windows ([2e76ef1](https://github.com/monkeywave/frida-mobile-mcp/commit/2e76ef1225be8bcacf6c22542013aeb8d5d2e8d8))
* missing repo in package.json definition ([b2da55d](https://github.com/monkeywave/frida-mobile-mcp/commit/b2da55d6429438ed36e829e7478de42430cb4ef9))
* publish workflow fix ([3c273f0](https://github.com/monkeywave/frida-mobile-mcp/commit/3c273f0b1ca00cf605266d5b1b6b81262e6d9c89))
* publish workflow fix ([08cdee9](https://github.com/monkeywave/frida-mobile-mcp/commit/08cdee9f7ff663e5bdd946068b32044b83c93864))
* **security:** resolve CodeQL ReDoS and incomplete-escaping alerts ([e31817b](https://github.com/monkeywave/frida-mobile-mcp/commit/e31817ba3c2c8ef33e244e3069f316b01f33ca69))

## [0.2.3](https://github.com/monkeywave/frida-mobile-mcp/compare/v0.2.2...v0.2.3) (2026-04-03)


### Bug Fixes

* remove duplicate publish job from release.yml ([28a1504](https://github.com/monkeywave/frida-mobile-mcp/commit/28a150468ee4a32987bbab700c0467f8adc048a8))

## [0.2.2](https://github.com/monkeywave/frida-mobile-mcp/compare/v0.2.1...v0.2.2) (2026-04-03)


### Bug Fixes

* changed to Trusted Publishing ([4efc560](https://github.com/monkeywave/frida-mobile-mcp/commit/4efc5607e236b39bffe7b92fa95cbb25b7b42a2a))

## [0.2.1](https://github.com/monkeywave/frida-mobile-mcp/compare/v0.2.0...v0.2.1) (2026-04-03)


### Bug Fixes

* update CI pipeline and commit lock file ([7be4d80](https://github.com/monkeywave/frida-mobile-mcp/commit/7be4d8084ca795e7ceae2106200908abea357730))

## [0.2.0]

### Features

* new `detect_app_technologies` tool — fingerprints 20+ libraries and recommends targeted scripts
* shared Frida runtime helpers (`hookNative`, `hookJava`, `hookObjC`) for consistent error reporting
* `PlatformContext` type for API-level-aware script generation
* enhanced `SuggestedAction` with `condition` and `priority` fields
* task-oriented `script_catalog` help topic
* comprehensive test suite (118 tests, up from 36)
* CI workflow for GitHub Actions (Node 18+22, ubuntu+macos)
* release-please integration for automated CHANGELOG generation from conventional commits
* SSL pinning bypass: added OkHttp4 `check$okhttp`, WebViewClient, NetworkSecurityTrustManager, BoringSSL per-connection, AFNetworking (8→18 hooks)
* root/jailbreak bypass: added ProcessBuilder, SystemProperties, PackageManager, native fopen/access/stat, canOpenURL, sysctl (5→25 hooks)
* crypto monitor: added Cipher lifecycle, SecretKeySpec, Mac/HMAC, CCCryptorCreate, CC_SHA256, CC_MD5 (4→15 hooks)
* network inspector: added getaddrinfo (DNS), sendto/recvfrom (UDP), SSL_read/SSL_write (TLS plaintext) (3→12 hooks)
* keychain/prefs: added SecItemUpdate, SecItemDelete (12→18 hooks)
* filesystem monitor: added openat, stat/lstat, sqlite3_open/exec (8→15 hooks)
* class enumeration: added method listing, inheritance chain, interface/protocol info
* method hook: added ObjC method hooking support

### Bug Fixes

* SSL pinning bypass: `SSLContext.init` now injects permissive TrustManager (was passing original)
* SSL pinning bypass: BoringSSL `SSL_CTX_set_custom_verify` now installs permissive callback (was no-op causing default-deny)
* SSL pinning bypass: NULL pointer guard on `SecTrustEvaluate` result parameter
* script injection vulnerability: all user options now escaped via `escapeForScript()` before interpolation
* NULL pointer safety: try-catch wrappers on all native hook callbacks
* `--debug` CLI flag now correctly sets `FRIDA_MCP_DEBUG` environment variable
* version string now derived from package.json instead of hardcoded

## [0.1.0](https://github.com/user/frida-mobile-mcp/releases/tag/v0.1.0) (2026-03-31)

### Features

* initial release with 31 MCP tools (15 Tier 1 + 16 Tier 2)
* 8 pre-built Frida scripts
* mobile-mcp integration via gateway pattern
* security guardrails (rate limiting, audit logging, session timeout)
* stdio transport
