# CryingObsidian v3.0

[![Creator: prototbh](https://img.shields.io/badge/Creator-prototbh-9b4dff?style=flat-square&logo=github)](https://github.com/prototbh)
[![Built With: Google Antigravity](https://img.shields.io/badge/Built%20With-Google%20Antigravity-4285F4?style=flat-square&logo=google&logoColor=white)](https://antigravity.google)
[![License: Source-Available](https://img.shields.io/badge/License-Source--Available%20(No%20Forks)-e11d48?style=flat-square)](./LICENSE)
![Target: Minecraft Bedrock QuickJS](https://img.shields.io/badge/Bedrock-QuickJS%20%26%20Pack%20Armor-14b8a6?style=flat-square)
![Python: 3.10+](https://img.shields.io/badge/Python-3.10%2B-3776AB?style=flat-square&logo=python&logoColor=white)

**Standalone Python AST Bundler, Polymorphic Multi-VM Compiler, Bedrock Asset Armor, and Key-Locked Recovery CLI for Minecraft Bedrock Edition (`.mcpack` / `.mcaddon` / `.js`)**

CryingObsidian is a custom protection suite built from scratch in Python for Minecraft Bedrock Edition Script API addons and resource packs. It compiles and virtualizes JavaScript directly for Bedrock's QuickJS engine while armoring textures, JSON-UI, geometries, animations, render controllers, and Molang variables across the entire pack.

It uses zero third-party JavaScript obfuscators (no `javascript-obfuscator`, no `obfuscator.io`, no Terser), zero Node.js runtime, and zero external imaging libraries like Pillow. Everything runs from pure Python plus `tree-sitter` for exact ES2022+ AST parsing.

---

## Why CryingObsidian Works So Well on Bedrock

Generic web obfuscators break constantly on Minecraft Bedrock or get unpacked in minutes by scripts and AI tools:
- Web obfuscators inject browser or Node globals (`window`, `document`, `Buffer`, `process`, `atob`), `eval()` loops, or `debugger` traps that immediately crash QuickJS or trip Bedrock's 6 ms tick watchdog.
- Standard string-array obfuscators decode one big string pool at startup, letting anyone run the init stub once and dump every string in plain text.
- Naive pack "protectors" corrupt ZIP headers or `\u00xx`-escape Cereal JSON keys, breaking Android, iOS, Xbox, PlayStation, Switch, or Bedrock Dedicated Server (BDS).

CryingObsidian is engineered around Bedrock's actual C++ and QuickJS runtime rules:
- **100% Cross-Platform Safe:** Output `.mcpack` and `.mcaddon` files load cleanly across Windows, Android, iOS, Xbox, PlayStation, Nintendo Switch, and BDS with zero Content Log errors.
- **Zero Startup String Pool:** At Level 5, top-level module initialization, event subscriptions (`world.afterEvents`, `system.beforeEvents`), and callbacks all execute inside the bytecode VM. Strings decrypt lazily on demand per `(functionId, instructionPointer)` and are never cached in plain text.
- **Multi-VM Bytecode Architecture:** Instead of relying on one static VM interpreter, Level 5 splits root functions across **2 to 3 independent, freshly synthesized VM interpreters** inside the same `.js` file, each with its own cipher circuit, rolling-key state machine, endianness, operand wire layout, and shuffled opcode table.
- **Engine-Aware Pack Armor:** Exploits Bedrock's native C++ `TextureGroup` `.tga > .png` priority rule to serve real 32-bit `.tga` textures in-game while replacing every `.png` in the pack with a custom `256x144` Crying Obsidian poster reading **`PNG PROTECTED BY CRYINGOBSIDIAN`**, alongside cross-JSON Resource Pack alias and custom Molang variable scrambling.
- **Tick-Safe Performance (Even on Heavy Single-Tick Decoders & Meshers):** Automatically compiles 100% of functions into register/stack superinstructions, executes intra-partition calls on a zero-allocation `WeakMap`-authenticated flat VM call stack, and lazily tiers up long synchronous bursts (`>= 256` ops, including native `.sort`/`.map`/`.filter` callback bursts) into an 8192-slot ephemeral ring I-cache that is completely zeroed and dereferenced the instant the synchronous tick finishes—preventing Bedrock's 10,000 ms QuickJS Watchdog on heavy LZMA2/voxel workloads while leaving zero decoded state at rest.

---

## Public-Source Security (Kerckhoffs's Principle)

CryingObsidian is designed under **Kerckhoffs's Principle**: a protection system must remain secure even when 100% of its source code is public, relying solely on the per-build secret key rather than keeping the compiler secret.

Even if someone studies every line of this repository, they cannot build a universal "one-click deobfuscator" or recover your original source without your build key:

1. **Cryptographic HKDF-HMAC DRBG & Zero Fixed Magic Constants:** Compiler randomness uses an **RFC 5869 HKDF-SHA256 + HMAC-SHA256 CSPRNG** (replacing non-cryptographic Mersenne Twister PRNGs) with strict per-build 96-bit nonce uniqueness enforcement. Classic PRNG/hash constants (`1664525`, `1013904223`, `0x811c9dc5`, `0x9e3779b9`, etc.) never appear as literal fingerprints, and two builds of the same script share zero 32-bit `NumericLiteral` constants.
2. **Compartmentalized 3-VM Architecture & Per-VM 256-Bit Authenticated Containers:** Level 5 partitions eligible functions across **2 to 3 independent VM interpreters**. Each VM derives its own isolated **256-bit master key** and domain-separated subkeys (`HKDF-Expand-SHA256`) to verify and decrypt three separate **RFC 8439 ChaCha20 + 128-bit Encrypt-then-MAC (`HMAC-SHA256`)** containers (bytecode stream, shuffled/deduplicated lazy string pool, and binary `FN_META` table), wiping intermediate key buffers (`fill(0)`) immediately after initialization. Compromising one VM partition reveals zero keys, private module variables, or unreferenced capabilities for sibling VMs.
3. **Homophonic Opcode Aliasing, Zero-Prototype Stack Engine & Encrypted Constants:** Frequent opcodes map to 2 to 3 distinct byte IDs (~185 `switch` arms per VM including 18 to 24 decoy handlers and 17 register/stack-top/branch superinstructions) with computed expression `case` labels, snapshot-captured JS intrinsics (`Uint8Array`, `Int32Array`, `DataView`, `WeakMap`, `WeakSet`, `Math.imul`, `String.fromCharCode`, `Object.defineProperty`, bound `Function.prototype.toString`), a zero-allocation `WeakMap`-authenticated flat intra-VM call stack, and an explicit stack-pointer (`sp`) engine that never calls hookable `Array.prototype.push`/`pop`/`splice`/`slice` methods and scrubs stack slots and non-captured registers to `undefined` on frame exit. IEEE-754 `float64` values (`OP_IMM_F64`) and `BigInt` constants (`OP_BIGINT`) execute directly from encrypted bytecode with zero outer `consts` arrays.
4. **Capability-MAC Encrypted `FN_META` & Edge-Blinded Memoized `OP_PEER_CLOSURE`:** Plaintext `FN_META` tuple tables and outer JS wrapper closures are eliminated. Each function's `(entryOffset, registerCount, initRollingKey, capVerifier16)` record is encrypted under a **6-round ChaCha-quarter-round 128-bit ARX PRF** keyed by `(K_cap, fnId, capToken, selfGuard16)`. Cross-VM calls resolve lazily inside bytecode via edge-blinded `OP_PEER_CLOSURE` tokens with canonical closure memoization (preserving `fn === fn` identity for `unsubscribe()` and `instanceof` while exposing zero wrapper functions at startup).
5. **Fail-Closed Tamper Classification & Trust-Boundary Layering:** Instead of silently executing corrupted bytecode that could mutate world state or relying on brittle `[object Module]` tags, CryingObsidian verifies **128-bit `HMAC-SHA256` tags** before accepting any decrypted container and classifies fatal faults (`[CO:E_ENV]`, `[CO:E_KEY]`, `[CO:E_AUTH]`, `[CO:E_DATA]`, `[CO:E_INTEGRITY]`, `[CO:E_CAP]`, `[CO:E_BC]`) via a closure-private `WeakSet` that inner user `try/catch` blocks cannot swallow.
6. **ChaCha-ARX Lazy String Decryption & Plaintext Lifetime Minimization:** Shuffled intrinsic names are wiped from the string buffer immediately after binding. Application strings remain encrypted in RAM under a 128-bit ChaCha-ARX PRF, decode on demand with immediate scratch-buffer zeroing, use a bounded 32-slot position-stream-masked `Uint16Array` ring for Fast-Tier callbacks, and lazily activate a tick-ephemeral 128-slot short-identifier (`<= 8` chars) ring on `>= 256`-op synchronous compute bursts that scrubs and dereferences itself the instant the tick returns (zero permanent plaintext string caches at L3, L4, and L5).
7. **Versioned Vault Recovery (`COVAULT4` + Legacy `COVAULT3`) & 256-Bit World Key-Locking (`--pack-key`):**
   - **Owner Decryption (`decrypt`):** Unlocks an authenticated **RFC 8439 ChaCha20 + PBKDF2-HMAC-SHA256 (`250,000` iterations) + HKDF-SHA256 + inner SHA-256 verified** `COVAULT4` archive (while retaining transparent backwards recovery for legacy `COVAULT3` vaults).
   - **Runtime World Lock (`--pack-key`):** Derives a **256-bit root key** via **PBKDF2-HMAC-SHA256 (`1,024` iterations, 128-bit CSPRNG salt)** and per-VM HKDF subkeys with a dedicated 128-bit pack-key authentication MAC. Missing keys throw `[CO:E_KEY]` and wrong keys throw `[CO:E_AUTH]` non-destructively without locking out later retries once `world.setDynamicProperty("co:pack_key", "<SECRET>")` is provisioned.

### Explicit Trust Boundaries & Platform Limitations

Local JavaScript execution inside an untrusted host cannot establish an unforgeable hardware or cryptographic trust boundary:
- **Modified Native Engines:** An analyst running a custom-compiled C++ QuickJS/V8 binary can instrument bytecode hooks, memory reads, or reflection responses below the JavaScript layer without modifying JS objects. Without `--pack-key`, all key shares required for autonomous Bedrock execution necessarily exist within the distributed script and its execution state.
- **Host API Boundary Plaintext:** Once a decrypted string or value is passed to an external JavaScript or `@minecraft/*` API that requires plaintext (e.g., `player.sendMessage`, `setDynamicProperty`, `ActionFormData.title`), that value is observable by the host or a mocked API sink at the moment of the call. CryingObsidian minimizes *at-rest* and *post-use* plaintext exposure and blocks uninvoked paths from leaking, rather than claiming impossible secrecy across plaintext host API calls.
- **True Cryptographic Secrecy Requires `--pack-key`:** When protection against offline extraction by a modified JS engine is required, compile with `--pack-key "<SECRET>"` so the 256-bit decryption entropy resides exclusively in the server/Realm world save rather than inside the distributed `.mcpack`/`.mcaddon`.

---

## What Gets Protected

### 1. The 5 Cumulative JavaScript Protection Levels

| Level | Tier | What It Does |
| :---: | :--- | :--- |
| **L1** | **No Skids** *(Light)* | Strips all comments, collapses code to single-line output, renames local variables, parameters, labels, and non-exported helpers via full lexical scope analysis (`_0x1a3f`, `_v9b`), lowers untagged template literals, rewrites integers into hex/bitwise forms, and encrypts strings into an XOR + index-offset array. |
| **L2** | **Confuse Casual AI** *(Medium)* | Everything in L1 + per-build rolling multi-byte XOR + bit-rotation + shuffled 64-char custom alphabet cipher (lossless UTF-16 for `§` formatting codes, custom UI glyphs, and emojis), out-of-order string chunk splitting, safe bracket property indirection, and multi-step constant arithmetic noise. |
| **L3** | **Break Static Analysis** *(Heavy)* | Everything in L2 + runtime dynamic key derivation (`Math.imul` + `xorshift32` over decoy arrays with zero plaintext keys), runtime checksum-tied opaque predicates, 2-tier nested Control-Flow Flattening (skipping hot tick callbacks), and lookalike homoglyph identifiers (`_lI1l1I`, `_O0oQ0O`). |
| **L4** | **AI Hallucinates / Partial Only** *(Extreme)* | Everything in L3 + multi-file ES module bundling, anonymous `@minecraft/*` namespace import cloaking (`import * as _O0oQ from "@minecraft/server"` so `world`, `system`, and `ActionFormData` disappear from headers), 3 to 5 distinct polymorphic inline string decoders per file (RC4-variant, 4-round byte Feistel, affine + CBC, bit-rotate + CBC, synthesized byte circuit), checksum-masked operator trampolines, layered XOR state machines, and decoy Bedrock helper structures. |
| **L5** | **Completely Cooked** *(Multi-VM Hybrid Bytecode)* | Multi-file bundling + namespace API cloaking + **2 to 3 compartmentalized Hybrid Register/Stack Bytecode VMs per file** + **per-VM 256-bit RFC 8439 ChaCha20 + 128-bit HMAC-SHA256 authenticated containers** + **capability-MAC encrypted `FN_META` & memoized edge-blinded `OP_PEER_CLOSURE`** + **zero-allocation `WeakMap` intra-VM call stack & 256-op lazy tier-up ephemeral I-cache (wiped on tick exit)** + **partition-private vs shared closure heaps** + **encrypted `OP_IMM_F64`/`OP_BIGINT` constants** + **ChaCha-ARX lazy string decryption with buffer/stack/register exit scrubbing** + **QuickJS-safe fail-closed tamper classification (`[CO:E_*]`)** + optional **256-bit PBKDF2-HMAC-SHA256 `--pack-key` world lock**. |

### 2. Cross-Platform Bedrock Pack Armor (Enabled Automatically on `.mcpack` / `.mcaddon`)

When encrypting any `.mcpack` or `.mcaddon` (including pure Resource Packs with zero `.js` files; disable anytime with `--no-armor`), CryingObsidian also armors non-script pack assets:

- **Pure-Python `.png` to 32-Bit `.tga` Converter + Troll `.png` Shadowing:** Losslessly decodes eligible `textures/**/*.png` files (`RGBA`, `RGB`, `Indexed PLTE + tRNS`, `Grayscale`, `Grayscale+Alpha`, and all 5 PNG scanline filters) into RenderDragon-compliant 32-bit uncompressed Truevision TGA v1 (`BGRA`) files at the exact same texture stem, strips `.png` extensions from JS texture literals (such as `ActionFormData.button` icons), indexes all stems in `textures/textures_list.json`, and replaces the `.png` files with a custom `256x144` Crying Obsidian pixel-art poster reading **`PNG PROTECTED BY CRYINGOBSIDIAN`**. Automatically skips `pack_icon.png`, `world_icon.png`, `font/`, `textures/colormap/`, `textures/environment/`, `textures/gui/`, `textures/map/`, and textures above `512x512`.
- **Cross-JSON Resource Pack Alias & Custom Molang Scrambling:** Builds a full RP reference graph renaming pack-defined `geometry.*`, `animation.*`, `controller.animation.*` (and internal state names), `controller.render.*`, custom particle identifiers, `client_entity` / `attachable` short-aliases (`Geometry.*`, `Texture.*`), and custom Molang `v.*` / `variable.*` math variables to lowercase case-safe homoglyphs while keeping vanilla player variables (including newer Bedrock `offhand_parity` and `melee_spear` variables such as `variable.is_first_person`, `variable.hand_bob`, `variable.offhand_melee_spear_equipped`, and `variable.first_person_item_rotation_factor`) intact.
- **Custom JSON-UI `.colock` Cloaking & Safe Vanilla Override Preservation:** Converts custom-namespaced UI modules registered in `ui/_ui_defs.json` into `ui/*.colock` files while automatically preserving vanilla UI screen override paths (`ui/server_form.json`, `ui/hud_screen.json`, `ui/start_screen.json`, etc.) and plain-ASCII structural keys so `ModalFormData` `$max_text_edit_length` overrides and HUD bindings merge cleanly over vanilla.
- **Homoglyph JSON Filename Scrambling & Cereal-Safe Minification:** Scrambles unreferenced filenames inside directory-scanned folders (`entities/`, `entity/`, `items/`, `blocks/`, `recipes/`, `spawn_rules/`, `animations/`, `animation_controllers/`, `render_controllers/`, `models/`, `particles/`, `attachables/`, `fogs/`, `dialogue/`) and minifies all JSONC files to single-line ASCII-key output stripping `//` and `/* */` comments and trailing commas.
- **Binary `scripts/*.colock` Honeypots & Metadata Hygiene:** Places high-entropy `COLOCK` decoy files beside the bundled `.js` entry script, strips `tEXt`/`zTXt`/`iTXt`/`tIME` authorship metadata from remaining PNGs, and strips `#` comments from `.mcfunction` files.

### 3. Multi-Signal Forensic Detection & Unremovable Watermarks (`detect`)

CryingObsidian includes a built-in forensic scanner (`[3] Detect` in interactive mode or `python crying_obsidian.py detect <path>`) to verify whether any `.mcpack`, `.mcaddon`, `.zip`, or `.js` file was protected with CryingObsidian:

- **Cryptographic Subspace Identifiers & Constants:** Generated JS identifiers, 32-bit XOR/key-schedule masks, JSON homoglyph filenames, and scrambled RP/Molang identifiers look completely random to humans and other tools, but sit inside verifiable SHA-256 mathematical subspaces (`~0.4%` random chance vs `85% to 100%` hit rate on CryingObsidian builds).
- **Execution-Bound Identifier Key Lock (Unremovable):** Every level binds runtime `Function.prototype.name` and sentinel object property keys directly into the string vault and Level 5 VM master key shares using branchless XOR/SHA-256 key derivation. If someone reads the public source code and runs an AST renamer (such as Terser or Babel) to scrub the identifier subspace tags, the derived decryption keys drift—failing closed with `[CO:E_INTEGRITY]` before execution at Level 5 or breaking vault decryption at lower levels.
- **Multi-Flag Corroboration & Fallback Structural Forensics:** A target never pops positive on a single weak heuristic. The detector evaluates up to 9 independent signals (identifier subspace, 32-bit constant subspace, runtime `.name` key-lock circuits, dual-width UTF-16 + custom-64/S-box cipher ASTs, Multi-VM / nested XOR-CFF AST topologies, cross-VM anti-beautify & anti-hook circuits, 32-bit `.tga` + troll `.png` pairs, subspace-tagged RP/Molang symbols, and `COLOCK` / `COVAULT4` / `COVAULT3` records) and requires at least 2 independent flags to match. Even if every identifier in a script is manually scrubbed, the AST cipher and VM/CFF structural analyzers still detect CryingObsidian and report the tamper attempt.

---

## Installation

Requires **Python 3.10+** (tested through Python 3.15). Install the two pure-wheel parser packages:

```bash
pip install -r requirements.txt
```

Or directly:

```bash
pip install tree-sitter tree-sitter-javascript
```

---

## Usage

### Interactive TUI Mode (Drag-and-Drop Friendly)

Launch with no arguments (or `-i` / `--interactive`) to open the 24-bit ANSI Crying Obsidian terminal interface:

```bash
python crying_obsidian.py
```

1. Select **`[1] Encrypt`**, **`[2] Decrypt`**, or **`[3] Detect`**.
2. Drag and drop your `.mcpack`, `.mcaddon`, `.js`, or `.covault` file into the terminal (surrounding quotes and PowerShell `& '...'` prefixes are cleaned automatically).
3. **To Encrypt:** Choose a Protection Level (`1` to `5`, default `5`) and press Enter to generate a fresh **128-bit cryptographic recovery key** (or type your own custom key). Save the printed recovery key if you ever want to restore the original pack.
4. **To Decrypt:** Enter your recovery key to verify the `HMAC-SHA256` authentication tag and restore `<name>_decrypted.<ext>` byte-for-byte.
5. **To Detect:** Instantly runs a multi-layer AST, subspace, and archive forensic scan reporting confidence percentage, matched forensic flags, estimated protection level (`L1` to `L5`), synthesized VM count, and Pack Armor status.

### CLI Examples

```bash
# Encrypt a .mcaddon or .mcpack at Level 5 (Multi-VM + ES Bundler + Pack Armor + AST Verification)
python crying_obsidian.py encrypt MyAddon.mcaddon --level 5 --verify

# Encrypt with a custom recovery key and embed the encrypted ChaCha20-HMAC vault inside the archive
python crying_obsidian.py encrypt MyAddon.mcaddon -l 5 -s "MyOwnerRecoveryKey#2026" --embed-vault --verify

# Restore an encrypted .mcpack, .mcaddon, .js, or .covault back to the exact original source
python crying_obsidian.py decrypt MyAddon_crying_obsidian_L5.mcaddon --key "MyOwnerRecoveryKey#2026"

# Forensically scan any .mcpack, .mcaddon, or .js to check if it was protected with CryingObsidian
python crying_obsidian.py detect SuspiciousPack.mcaddon
python crying_obsidian.py detect SuspiciousScript.js --json

# Encrypt scripts only without non-JS Pack Armor
python crying_obsidian.py encrypt MyAddon.mcpack -l 5 --no-armor --verify

# Mark heavy voxel or meshing loops as Fast-Tier inside the VM
python crying_obsidian.py encrypt MySkinPack.mcpack -l 5 --hot-functions buildSkinBatches,applySkinCode --verify

# Lock runtime VM execution to a secret world dynamic property (secret key is never stored in the pack)
python crying_obsidian.py encrypt MyRealmPack.mcpack -l 5 --pack-key "MyRealmSecret#2026" --key-prop "myrealm:key" --verify
```

### CLI Flags Reference

#### `encrypt` (default command)

| Flag | Description |
| :--- | :--- |
| `input` | Path to `.mcpack`, `.mcaddon`, `.zip`, or standalone `.js` file. Omit to launch interactive TUI. |
| `-l`, `--level {1..5}` | Protection level from `1` (Light) to `5` (Multi-VM Polymorphic Bytecode). Default: `5`. |
| `-s`, `--seed <KEY>` | Deterministic build and recovery key. Defaults to a random 128-bit hex key per build. |
| `-o`, `--output <PATH>` | Custom output path. Defaults to `<name>_crying_obsidian_L<level>.<ext>`. |
| `--verify` | Re-parse generated `.js` output through `tree-sitter` and verify ES module boundaries and QuickJS safety. |
| `--bundle` / `--no-bundle` | Force-enable or disable multi-file ES module bundling (auto-enabled on archives and standalone `.js` targets at Levels 4 and 5). |
| `--no-armor` | Disable non-JS Pack Armor (`.tga` + troll `.png`, RP alias/Molang scrambling, `ui/*.colock`, JSON renaming). |
| `--embed-vault` | Embed the encrypted ChaCha20-HMAC `.covault` inside the output archive (or sidecar `.covault` for `.js`). |
| `--no-vault` | Do not save a local encrypted recovery vault in `.co_vaults/`. |
| `--pack-key <SECRET>` | Lock Level 5 runtime execution to an external world secret via 256-bit PBKDF2-HMAC-SHA256 + HKDF-SHA256. |
| `--key-prop <PROP_ID>` | `world.getDynamicProperty` key queried lazily at runtime for `--pack-key` (default: `co:pack_key`). |
| `--hot-functions <NAMES>` | Comma-separated function names compiled in Fast-Tier VM mode alongside `system.runInterval`. |
| `--no-anti-beautify` | Disable cross-VM `Function.prototype.toString` anti-beautify key binding. |
| `-i`, `--interactive` | Launch interactive TUI menu. |

#### `decrypt`

| Flag | Description |
| :--- | :--- |
| `input` | Encrypted `.mcpack`, `.mcaddon`, `.js`, or `.covault` file. |
| `-k`, `--key <KEY>` | Build / recovery key (or `--pack-key` secret if compiled with external key lock). |
| `-o`, `--output <PATH>` | Custom restored output path. Defaults to `<name>_decrypted.<ext>`. |

#### `detect`

| Flag | Description |
| :--- | :--- |
| `input` | Target `.mcpack`, `.mcaddon`, `.zip`, `.js`, or `.covault` file to scan. |
| `--json` | Output the full forensic report and per-flag evidence as machine-readable JSON. |

---

## Project Layout

```text
CryingObsidian/
├── LICENSE                           # Source-Available Personal Use License (All Rights Reserved)
├── crying_obsidian.py                # CLI entry point & interactive Truecolor TUI
├── requirements.txt                  # Dependencies (tree-sitter, tree-sitter-javascript)
├── crying_obsidian/
│   ├── ui.py                         # 24-bit ANSI Crying Obsidian palette, pixel icon & step cards
│   ├── armor.py                      # Pure-Python PNG->TGA + troll PNG, RP/Molang & JSON pack armor
│   ├── detector.py                   # Multi-signal subspace, AST cipher/VM & archive forensic scanner
│   ├── vault.py                      # COVAULT4 ChaCha20 + PBKDF2-HMAC-SHA256 + HKDF vault (with COVAULT3 compat)
│   ├── ast_nodes.py                  # Mutable ES2022+ AST dataclasses & recursive ASTTransformer
│   ├── parser.py                     # tree-sitter-javascript CST to AST lowerer
│   ├── codegen.py                    # Precedence-aware compact single-line JS generator
│   ├── scope.py                      # Lexical scope binder, module signature & hot-path detector
│   ├── bundler.py                    # Topological multi-file ES module AST bundler
│   ├── rng.py                        # HKDF-HMAC-SHA256 CSPRNG, nonce registry & homoglyph name generators
│   ├── ciphers.py                    # RuntimeCryptoSuite (SHA-256/HMAC/HKDF/PBKDF2/ChaCha20), ARX PRF & vaults
│   ├── pipeline.py                   # Cumulative Level 1 to Level 5 compiler pipeline
│   ├── packager.py                   # Encrypt/decrypt .js & recursive .mcpack/.mcaddon ZIP handler
│   ├── verifier.py                   # --verify syntax, ES module & QuickJS safety verifier
│   └── transforms/
│       ├── level1.py                 # L1: Scope renaming, template lowering, hex/bitwise ints
│       ├── level2.py                 # L2: Bracket property indirection & arithmetic constant noise
│       ├── level3.py                 # L3: Checksum opaque predicates & 2-tier nested CFF
│       ├── level4.py                 # L4: Namespace API cloaking, masked trampolines & state machines
│       └── level5_vm.py              # L5: Multi-VM rolling-key Hybrid Bytecode engine, WeakMap stack & I-cache
└── tests/
    ├── test_crying_obsidian.py       # Core AST, Pack Armor, vault, detector & V8 equivalence suite
    └── test_adversarial_security.py  # Adversarial attack, crypto, capability, QuickJS --jitless Watchdog & Molang suite
```

---

## Running Tests

```bash
python -m unittest discover -s tests -v
```

---

## Author & Attribution

Created, architected, and owned by **[prototbh](https://github.com/prototbh)**. Built in collaboration with **[Google Antigravity](https://antigravity.google)**.

---

## License

Copyright (c) 2026 **prototbh**. All Rights Reserved.

CryingObsidian is released under the **[CryingObsidian Source-Available Personal Use License](./LICENSE)**:
- You may download and use CryingObsidian to protect your own packs and make minor local tweaks on your own machine for personal builds.
- You may **not** redistribute modified versions/forks, rebrand this tool, host it as a service/bot, or copy/extract any of its source code into your own obfuscator or software.
