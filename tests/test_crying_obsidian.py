from __future__ import annotations

import base64
from functools import partial
import http.server
import importlib.util
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest import mock
import zipfile

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from crying_obsidian.packager import (
    decrypt_target,
    default_output_path,
    is_scripts_js_entry,
    process_target,
    strip_drag_and_drop_path,
)
from crying_obsidian.parser import parse_js
from crying_obsidian.pipeline import obfuscate_source
from crying_obsidian import ui
from crying_obsidian.vault import VaultDecryptionError
from crying_obsidian.verifier import format_summary_table, verify_obfuscated_output

_CLI_SPEC = importlib.util.spec_from_file_location("crying_obsidian_cli", PROJECT_ROOT / "crying_obsidian.py")
assert _CLI_SPEC is not None and _CLI_SPEC.loader is not None
cli_mod = importlib.util.module_from_spec(_CLI_SPEC)
_CLI_SPEC.loader.exec_module(cli_mod)

EDGE_PATH = Path(r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe")

COMPLEX_BEDROCK_MODULE = r"""
import defSrv, { world, system as sys } from "@minecraft/server";
import { ActionFormData, ModalFormData } from "@minecraft/server-ui";
import * as gt from "@minecraft/server-gametest";
import "./init_hook.js";

export { world as bedrockWorld };
export * from "./shared_constants.js";
export * as netNs from "./network_bridge.js";

const TAG_VIP = "§6§l[VIP]§r \uE104";
let globalCounter = 10;

// Hot tick callback: compiled into Level 5 VM Fast-Tier mode with superinstructions & XOR-masked hot slots
function hotTickLoop() {
    for (const player of world.getAllPlayers()) {
        const hp = player?.getComponent("health")?.currentValue ?? 20;
        player.onScreenDisplay.setActionBar(`§aHP: ${hp}/${20}`);
    }
}
sys.runInterval(hotTickLoop, 1);

function makeMultiplier(factor = 2) {
    let calls = 0;
    return (val) => {
        calls++;
        return val * factor + calls;
    };
}

export function evaluateRewards(entries, ...extraWeights) {
    const multFn = makeMultiplier(3);
    let total = 0;
    const bonus = extraWeights.reduce((a, b) => a + b, 0);

    for (let i = 0; i < entries.length; i++) {
        let { points = 4, rank = "member", meta: { boost = 1 } = {} } = entries[i];
        points ??= 5;
        switch (rank) {
            case "vip":
                total += multFn(points) * boost + bonus;
                break;
            case "mod":
                total += points + 15;
                break;
            default:
                total += points;
                break;
        }
    }

    const obj = { a: 1, b: 2, c: 3 };
    let keyCount = 0;
    for (const k in obj) {
        if (k === "b") continue;
        keyCount += obj[k];
    }

    let errCaught = false;
    let finallyRan = 0;
    try {
        if (total > 0) {
            throw new Error("probe_catch");
        }
    } catch (err) {
        errCaught = String(err.message) === "probe_catch";
    } finally {
        finallyRan += 1;
    }

    const [firstEl, , ...restEls] = [10, 20, 30, 40];
    const { x: ox, ...restObj } = { x: 9, y: 8, z: 7 };

    return {
        total,
        keyCount,
        errCaught,
        finallyRan,
        firstEl,
        restEls,
        ox,
        restKeys: Object.keys(restObj).sort(),
        banner: `${TAG_VIP} Score=${total} 🔥`,
    };
}

// Per-iteration lexical closure loop (compiled directly into Level 5 VM via cell-boxing!)
export function testPerIterationClosures() {
    const clos = [];
    let sharedAcc = 0;
    for (let j = 0; j < 3; j++) {
        clos.push(() => { sharedAcc += j; return j; });
    }
    const perIter = clos.map(fn => fn());
    return { perIter, sharedAcc };
}

// Full try/catch/finally with early return & loop break routing inside Level 5 VM
export function testTryFinallyReturn(x) {
    const log = [];
    for (let i = 0; i < 3; i++) {
        try {
            log.push("try:" + i);
            if (i === 1) break;
        } finally {
            log.push("finLoop:" + i);
        }
    }
    try {
        log.push("outerTry");
        return { res: x * 10, snapshot: log.slice() };
    } finally {
        log.push("outerFin");
    }
}

export async function runPurchaseFlow(player, itemIndex = 0) {
    const catalog = [
        { id: "minecraft:netherite_sword", label: "Netherite Sword", cost: 250 },
        { id: "minecraft:enchanted_golden_apple", label: "Notch Apple", cost: 90 }
    ];
    const form = new ActionFormData().title("§5Obsidian Vault");
    for (const item of catalog) {
        form.button(`${item.label} - $${item.cost}`);
    }
    const response = await form.show(player);
    if (response?.canceled || response?.cancelationReason) {
        return { ok: false };
    }
    const picked = catalog[response.selection ?? itemIndex];
    globalCounter += 5;
    player.sendMessage(`§aPurchased ${picked.id} [tx=${globalCounter}]`);
    return { ok: true, id: picked.id, tx: globalCounter };
}

// Generator function (gracefully falls back to Level 4 at Level 5)
export function* sequenceGen(seed = 7) {
    yield seed;
    yield seed * 2;
}

export default class AddonController {
    static version = "2.4.0";
    #token = 99;
    constructor(prefix = "CO") {
        this.prefix = prefix;
    }
    describe() {
        return `${this.prefix}:${this.#token}:${AddonController.version}`;
    }
}
"""


class _QuietJSHandler(http.server.SimpleHTTPRequestHandler):
    extensions_map = {
        **http.server.SimpleHTTPRequestHandler.extensions_map,
        ".js": "text/javascript; charset=utf-8",
        ".html": "text/html; charset=utf-8",
    }

    def log_message(self, format: str, *args) -> None:
        pass


def _run_html_in_v8(tmp_dir: Path, html_filename: str, timeout: int = 30) -> str:
    profile_dir = tmp_dir / f"edge_prof_{html_filename}"
    handler_cls = partial(_QuietJSHandler, directory=str(tmp_dir))
    httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    port = httpd.server_address[1]
    srv_thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    srv_thread.start()
    try:
        proc = subprocess.run(
            [
                str(EDGE_PATH),
                "--headless=new",
                "--no-sandbox",
                "--disable-gpu",
                "--virtual-time-budget=5000",
                f"--user-data-dir={profile_dir.as_posix()}",
                "--dump-dom",
                f"http://127.0.0.1:{port}/{html_filename}",
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=timeout,
        )
    finally:
        httpd.shutdown()
        httpd.server_close()

    dom = proc.stdout
    s_idx = dom.find("<body>")
    e_idx = dom.find("</body>")
    return dom[s_idx + 6:e_idx].strip() if (s_idx != -1 and e_idx != -1) else dom


class CryingObsidianCoreTests(unittest.TestCase):
    def setUp(self) -> None:
        self._vault_tmp = tempfile.TemporaryDirectory()
        self._vault_patcher = mock.patch(
            "crying_obsidian.vault.default_vault_store_dir",
            return_value=Path(self._vault_tmp.name),
        )
        self._vault_patcher.start()

    def tearDown(self) -> None:
        self._vault_patcher.stop()
        self._vault_tmp.cleanup()

    def test_all_five_levels_parse_and_preserve_module_boundaries(self) -> None:
        for lvl in range(1, 6):
            obf, stats = obfuscate_source(
                COMPLEX_BEDROCK_MODULE,
                level=lvl,
                seed=f"unit_seed_{lvl}",
                filename="scripts/main.js",
            )
            errors = verify_obfuscated_output(obf, stats)
            self.assertEqual(errors, [], f"Level {lvl} verification failed: {errors}")
            self.assertTrue(stats.verified)
            self.assertNotIn("// Hot tick callback", obf)
            self.assertNotIn("\n", obf)
            self.assertNotIn("makeMultiplier", obf)
            self.assertNotIn("Obsidian Vault", obf)
            self.assertIn('"@minecraft/server"', obf)
            self.assertIn('"@minecraft/server-ui"', obf)
            self.assertIn('"@minecraft/server-gametest"', obf)
            self.assertIn('"./init_hook.js"', obf)
            self.assertIn('"./shared_constants.js"', obf)
            self.assertIn('"./network_bridge.js"', obf)

            if lvl >= 4:
                self.assertNotIn("ActionFormData", obf)
                self.assertNotIn("ModalFormData", obf)

            if lvl == 5:
                self.assertGreaterEqual(stats.vm_functions_compiled, 7)
                self.assertEqual(stats.vm_fallback_functions, 2)
                self.assertEqual(stats.trampolines_rewritten, 0, "Level 5 must not emit outer operator dictionaries")

    def test_seed_reproducibility_vs_cryptographic_uniqueness(self) -> None:
        out_a1, _ = obfuscate_source(COMPLEX_BEDROCK_MODULE, level=5, seed="fixed_seed_999")
        out_a2, _ = obfuscate_source(COMPLEX_BEDROCK_MODULE, level=5, seed="fixed_seed_999")
        self.assertEqual(out_a1, out_a2)

        out_r1, st_r1 = obfuscate_source(COMPLEX_BEDROCK_MODULE, level=5, seed=None)
        out_r2, st_r2 = obfuscate_source(COMPLEX_BEDROCK_MODULE, level=5, seed=None)
        self.assertNotEqual(st_r1.seed, st_r2.seed)
        self.assertNotEqual(out_r1, out_r2)

    def test_open_source_kerckhoffs_zero_magic_constants_and_aliased_handlers(self) -> None:
        from crying_obsidian import ast_nodes as ast_mod

        obf1, st1 = obfuscate_source(COMPLEX_BEDROCK_MODULE, level=5, seed="os_audit_alpha")
        obf2, st2 = obfuscate_source(COMPLEX_BEDROCK_MODULE, level=5, seed="os_audit_beta")
        self.assertEqual(verify_obfuscated_output(obf1, st1), [])
        self.assertEqual(verify_obfuscated_output(obf2, st2), [])

        banned_magic = (
            "1664525", "0x19660d",
            "1013904223", "0x3c6ef35f",
            "2166136261", "0x811c9dc5",
            "16777619", "0x1000193", "0x01000193",
            "2654435769", "0x9e3779b9",
            "2246822507", "0x85ebca6b",
            "3266489909", "0xc2b2ae35",
            "668265263", "0x27d4eb2f",
        )
        low1 = obf1.lower()
        low2 = obf2.lower()
        for magic in banned_magic:
            self.assertNotIn(magic, low1, f"Hardcoded magic constant {magic} leaked in build 1!")
            self.assertNotIn(magic, low2, f"Hardcoded magic constant {magic} leaked in build 2!")

        p1 = parse_js(obf1)
        p2 = parse_js(obf2)
        large_c1 = {
            int(n.value) for n in ast_mod.walk_ast(p1)
            if isinstance(n, ast_mod.NumericLiteral) and n.is_int and int(n.value) >= 0x100000
        }
        large_c2 = {
            int(n.value) for n in ast_mod.walk_ast(p2)
            if isinstance(n, ast_mod.NumericLiteral) and n.is_int and int(n.value) >= 0x100000
        }
        self.assertGreater(len(large_c1), 10)
        self.assertEqual(
            large_c1 & large_c2,
            set(),
            f"Two builds shared 32-bit fingerprint constants: {large_c1 & large_c2}",
        )

        max_switch_cases = max(
            len(n.cases) for n in ast_mod.walk_ast(p1) if isinstance(n, ast_mod.SwitchStatement)
        )
        self.assertGreaterEqual(max_switch_cases, 145, "Expected 145+ aliased + decoy VM switch cases")

    @unittest.skipUnless(EDGE_PATH.exists(), "Headless Edge V8 runtime not present on this machine")
    def test_true_kerckhoffs_external_pack_key_mode_in_v8(self) -> None:
        secret_script = """
        import { world } from "@minecraft/server";
        export function runProtectedLogic(multiplier) {
            const secretTag = "§d[KerckhoffsVerified]";
            const players = world.getAllPlayers();
            let score = 0;
            for (let i = 0; i < players.length; i++) {
                score += players[i].level * multiplier;
            }
            return `${secretTag}:${score}`;
        }
        """
        secret_key = "RealmOwner#MasterKey$2026"
        prop_id = "myrealm:auth_secret"

        locked_js, st = obfuscate_source(
            secret_script,
            level=5,
            seed="kerckhoffs_lock_seed",
            pack_key=secret_key,
            key_prop=prop_id,
        )
        self.assertEqual(verify_obfuscated_output(locked_js, st), [])
        self.assertNotIn(secret_key, locked_js)
        self.assertNotIn(prop_id, locked_js)
        self.assertNotIn("KerckhoffsVerified", locked_js)
        self.assertNotIn("__CO_KEY", locked_js)

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            for idx, runtime_key in enumerate([None, "WrongAttackerGuess", secret_key]):
                (tmp / f"locked_{idx}.js").write_text(locked_js, encoding="utf-8")
                prop_val_js = "undefined" if runtime_key is None else json.dumps(runtime_key)
                mock_srv = f"""
                export const world = {{
                    getDynamicProperty(k) {{
                        return k === {json.dumps(prop_id)} ? {prop_val_js} : undefined;
                    }},
                    getAllPlayers() {{
                        return [{{ level: 7 }}, {{ level: 5 }}];
                    }}
                }};
                """
                b_srv = base64.b64encode(mock_srv.encode()).decode()
                imap = json.dumps({"imports": {"@minecraft/server": f"data:text/javascript;base64,{b_srv}"}})
                html_name = f"pk_{idx}.html"
                (tmp / html_name).write_text(
                    f"""<!doctype html><html><head><meta charset="utf-8">
                    <script type="importmap">{imap}</script></head><body>
                    <script type="module">
                    try {{
                        const m = await import("./locked_{idx}.js");
                        const out = m.runProtectedLogic(4);
                        document.body.textContent = "RES:" + String(out);
                    }} catch (e) {{
                        document.body.textContent = "LOCKED_ERR:" + String(e);
                    }}
                    </script></body></html>""",
                    encoding="utf-8",
                )
                res = _run_html_in_v8(tmp, html_name)
                if runtime_key != secret_key:
                    self.assertNotEqual(
                        res,
                        "RES:§d[KerckhoffsVerified]:48",
                        f"Locked pack must NOT decrypt without exact key (case {idx}): {res}",
                    )
                else:
                    self.assertEqual(res, "RES:§d[KerckhoffsVerified]:48")

    def test_hot_path_virtualized_in_fast_tier_at_l5_and_skipped_by_cff_at_l3(self) -> None:
        hot_script = """
        import { world, system } from "@minecraft/server";
        function fastTick() {
            let a = 1;
            let b = 2;
            let c = a + b;
            return c;
        }
        system.runInterval(fastTick, 1);
        export function normalFn() {
            let x = 10;
            let y = 20;
            let z = x + y;
            return z;
        }
        """
        obf_l3, st_l3 = obfuscate_source(hot_script, level=3, seed="hot_check")
        self.assertEqual(verify_obfuscated_output(obf_l3, st_l3), [])
        self.assertEqual(st_l3.cff_functions_flattened, 1)

        obf_l5, st_l5 = obfuscate_source(hot_script, level=5, seed="hot_check")
        self.assertEqual(verify_obfuscated_output(obf_l5, st_l5), [])
        self.assertEqual(st_l5.vm_functions_compiled, 3)
        self.assertEqual(st_l5.vm_fallback_functions, 0)
        self.assertNotIn("fastTick", obf_l5)
        self.assertNotIn("runInterval", obf_l5)

    def test_drag_and_drop_path_sanitization_and_scripts_detection(self) -> None:
        self.assertEqual(strip_drag_and_drop_path('  "C:\\packs\\My Pack.mcaddon"  '), r"C:\packs\My Pack.mcaddon")
        self.assertEqual(strip_drag_and_drop_path("& 'C:\\packs\\My Pack.mcpack'"), r"C:\packs\My Pack.mcpack")
        self.assertTrue(is_scripts_js_entry("scripts/main.js"))
        self.assertTrue(is_scripts_js_entry("BehaviorPack/Scripts/Sub/Util.JS"))
        self.assertFalse(is_scripts_js_entry("manifest.json"))
        self.assertFalse(is_scripts_js_entry("entities/zombie.js"))
        self.assertEqual(
            default_output_path(Path("C:/addons/SkyWars.mcaddon"), 5),
            Path("C:/addons/SkyWars_crying_obsidian_L5.mcaddon"),
        )

    def test_multifile_skin_addon_bundling_and_zero_api_shopping_list(self) -> None:
        manifest = {
            "format_version": 2,
            "header": {"name": "SkinPack", "uuid": "00000000-0000-0000-0000-000000000001", "version": [1, 0, 0]},
            "modules": [
                {"type": "script", "language": "javascript", "entry": "scripts/main.js", "uuid": "00000000-0000-0000-0000-000000000002", "version": [1, 0, 0]}
            ],
        }
        xz_decoder_js = """
        export function decodeSkinPayload(encodedBytes) {
            const out = new Uint8Array(encodedBytes.length);
            for (let i = 0; i < encodedBytes.length; i++) {
                out[i] = (encodedBytes[i] ^ 0x5A) & 0xFF;
            }
            return out;
        }
        """
        skin_mesher_js = """
        import { decodeSkinPayload } from "./xz_decoder.js";
        export function buildSkinMesh(rawPayload, scale = 2) {
            const decoded = decodeSkinPayload(rawPayload);
            let checksum = 0;
            for (let i = 0; i < decoded.length; i++) {
                checksum = (checksum + decoded[i] * scale) | 0;
            }
            return { voxels: decoded.length, checksum };
        }
        """
        main_js = """
        import { world, system } from "@minecraft/server";
        import { ModalFormData } from "@minecraft/server-ui";
        import { buildSkinMesh } from "./skin_mesher.js";

        const activeLocks = new Set();
        const TOP_LEVEL_BANNER = "§5§lObsidianSkinEngine_v3";

        function applySkinCode(player, payload) {
            activeLocks.add(player.name);
            try {
                const mesh = buildSkinMesh(payload, 3);
                player.setDynamicProperty("custom:skin_hash", mesh.checksum);
                return mesh;
            } finally {
                activeLocks.delete(player.name);
            }
        }

        function openPasteModal(player, payload) {
            const modal = new ModalFormData().title("Paste Skin");
            return modal.show(player).then((res) => {
                if (res.canceled) return null;
                return applySkinCode(player, payload);
            });
        }

        system.beforeEvents.startup.subscribe((ev) => {
            ev.customCommandRegistry.registerCommand({ name: "skin:paste" }, (origin) => {
                system.runTimeout(() => {
                    openPasteModal(origin.player, [0x10, 0x20, 0x30]);
                }, 1);
            });
        });

        world.afterEvents.playerSpawn.subscribe((ev) => {
            ev.player.setDynamicProperty("custom:spawn_banner", TOP_LEVEL_BANNER);
        });

        system.runInterval(() => {
            for (const p of world.getAllPlayers()) {
                p.setDynamicProperty("custom:tick_seen", true);
            }
        }, 20);
        """
        png_bytes = b"\x89PNG\r\n\x1a\nSKIN_ICON_RAW"

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            pack_in = tmp / "CustomSkins.mcpack"
            with zipfile.ZipFile(pack_in, "w", zipfile.ZIP_DEFLATED) as zin:
                zin.writestr("manifest.json", json.dumps(manifest))
                zin.writestr("pack_icon.png", png_bytes)
                zin.writestr("scripts/main.js", main_js)
                zin.writestr("scripts/xz_decoder.js", xz_decoder_js)
                zin.writestr("scripts/skin_mesher.js", skin_mesher_js)

            out_pack, _, stats = process_target(pack_in, level=5, seed="skin_addon_seed", verify=True)
            self.assertEqual(len(stats), 1)
            self.assertEqual(stats[0].bundled_modules, 3)
            self.assertEqual(stats[0].vm_fallback_functions, 0, "100% of functions & callbacks must be virtualized!")

            with zipfile.ZipFile(out_pack, "r") as zout:
                names_in_zip = set(zout.namelist())
                self.assertIn("scripts/main.js", names_in_zip)
                self.assertNotIn("scripts/xz_decoder.js", names_in_zip)
                self.assertNotIn("scripts/skin_mesher.js", names_in_zip)
                self.assertEqual(zout.read("pack_icon.png"), png_bytes)
                obf_main = zout.read("scripts/main.js").decode("utf-8")

            for forbidden_leak in (
                "decodeSkinPayload",
                "buildSkinMesh",
                "applySkinCode",
                "openPasteModal",
                "ModalFormData",
                "setDynamicProperty",
                "registerCommand",
                "customCommandRegistry",
                "beforeEvents",
                "runTimeout",
                "runInterval",
                "custom:skin_hash",
                "Paste Skin",
                "afterEvents",
                "playerSpawn",
                "ObsidianSkinEngine_v3",
            ):
                self.assertNotIn(forbidden_leak, obf_main, f"Leaked identifier/string {forbidden_leak!r} in L5 output!")

            from crying_obsidian import ast_nodes as ast_mod
            parsed_l5_skin = parse_js(obf_main)
            outer_string_arrays = [
                n for n in ast_mod.walk_ast(parsed_l5_skin)
                if isinstance(n, ast_mod.ArrayExpression)
                and len(n.elements) > 0
                and any(isinstance(el, ast_mod.StringLiteral) for el in n.elements)
            ]
            self.assertEqual(
                outer_string_arrays,
                [],
                f"Expected 0 outer string-fragment pools at Level 5, found {len(outer_string_arrays)}!",
            )

            if EDGE_PATH.exists():
                mock_srv = """
                const _player = {
                    name: "Steve",
                    props: {},
                    setDynamicProperty(k, v) {
                        if (this !== _player) throw new TypeError("Lost this on setDynamicProperty");
                        this.props[k] = v;
                    }
                };
                export const world = {
                    _spawnCbs: [],
                    afterEvents: {
                        playerSpawn: {
                            subscribe(fn) { world._spawnCbs.push(fn); }
                        }
                    },
                    getAllPlayers() { return [_player]; }
                };
                export const system = {
                    _startupCbs: [],
                    _intervals: [],
                    _timeouts: [],
                    beforeEvents: {
                        startup: {
                            subscribe(fn) { system._startupCbs.push(fn); }
                        }
                    },
                    runTimeout(fn, t) { this._timeouts.push(fn); },
                    runInterval(fn, t) { this._intervals.push(fn); }
                };
                """
                mock_ui = """
                export class ModalFormData {
                    title(t) { this._t = t; return this; }
                    show(p) { return Promise.resolve({ canceled: false }); }
                }
                """
                (tmp / "bundled_l5.js").write_text(obf_main, encoding="utf-8")
                b_s = base64.b64encode(mock_srv.encode()).decode()
                b_u = base64.b64encode(mock_ui.encode()).decode()
                imap = json.dumps({
                    "imports": {
                        "@minecraft/server": f"data:text/javascript;base64,{b_s}",
                        "@minecraft/server-ui": f"data:text/javascript;base64,{b_u}",
                    }
                })
                (tmp / "run_skin.html").write_text(
                    f"""<!doctype html><html><head><meta charset="utf-8">
                    <script type="importmap">{imap}</script></head><body>
                    <script type="module">
                    try {{
                        const srv = await import("@minecraft/server");
                        await import("./bundled_l5.js");
                        let registeredCmd = null, registeredHandler = null;
                        srv.system._startupCbs[0]({{
                            customCommandRegistry: {{
                                registerCommand(meta, handler) {{
                                    registeredCmd = meta.name;
                                    registeredHandler = handler;
                                }}
                            }}
                        }});
                        const p = srv.world.getAllPlayers()[0];
                        srv.world._spawnCbs[0]({{ player: p }});
                        registeredHandler({{ player: p }});
                        srv.system._timeouts[0]();
                        await new Promise(r => setTimeout(r, 20));
                        srv.system._intervals[0]();
                        document.body.textContent = "SKIN_OK:" + JSON.stringify({{
                            cmd: registeredCmd,
                            props: p.props
                        }});
                    }} catch (e) {{
                        document.body.textContent = "SKIN_ERR:" + String(e);
                    }}
                    </script></body></html>""",
                    encoding="utf-8",
                )
                skin_res = _run_html_in_v8(tmp, "run_skin.html")
                self.assertTrue(skin_res.startswith("SKIN_OK:"), f"Bundled skin addon failed in V8: {skin_res}")
                parsed_skin = json.loads(skin_res[len("SKIN_OK:"):])
                self.assertEqual(parsed_skin["cmd"], "skin:paste")
                self.assertEqual(parsed_skin["props"]["custom:skin_hash"], 906)
                self.assertEqual(parsed_skin["props"]["custom:tick_seen"], True)
                self.assertEqual(parsed_skin["props"]["custom:spawn_banner"], "§5§lObsidianSkinEngine_v3")

                (tmp / "run_qjs_native_tostring.html").write_text(
                    f"""<!doctype html><html><head><meta charset="utf-8">
                    <script type="importmap">{imap}</script></head><body>
                    <script type="module">
                    Function.prototype.toString = function() {{ return "function () {{\\n    [native code]\\n}}"; }};
                    try {{
                        const srv = await import("@minecraft/server");
                        await import("./bundled_l5.js?qjs=1");
                        const p = srv.world.getAllPlayers()[0];
                        srv.world._spawnCbs[0]({{ player: p }});
                        document.body.textContent = "QJS_SAFE:" + p.props["custom:spawn_banner"];
                    }} catch (e) {{
                        document.body.textContent = "QJS_FALSE_POS:" + String(e);
                    }}
                    </script></body></html>""",
                    encoding="utf-8",
                )
                qjs_res = _run_html_in_v8(tmp, "run_qjs_native_tostring.html")
                self.assertEqual(qjs_res, "QJS_SAFE:§5§lObsidianSkinEngine_v3")

                self.assertGreaterEqual(stats[0].vm_partitions, 2)
                vm_switches = [
                    n for n in ast_mod.walk_ast(parsed_l5_skin)
                    if isinstance(n, ast_mod.SwitchStatement) and len(n.cases) >= 140
                ]
                self.assertEqual(len(vm_switches), stats[0].vm_partitions)

                top_rest_wrapper_stubs = [
                    s for s in parsed_l5_skin.body
                    if isinstance(s, ast_mod.FunctionDeclaration)
                    and len(s.params) == 1
                    and isinstance(s.params[0], ast_mod.RestElement)
                ]
                self.assertEqual(
                    top_rest_wrapper_stubs,
                    [],
                    f"Expected 0 outer rest-param user function wrapper stubs, found {len(top_rest_wrapper_stubs)}!",
                )

                (tmp / "run_hook_poison.html").write_text(
                    f"""<!doctype html><html><head><meta charset="utf-8">
                    <script type="importmap">{imap}</script></head><body>
                    <script type="module">
                    const _origFcc = String.fromCharCode;
                    String.fromCharCode = (...codes) => _origFcc(...codes);
                    try {{
                        const srv = await import("@minecraft/server");
                        await import("./bundled_l5.js?hook=1");
                        const p = srv.world.getAllPlayers()[0];
                        if (srv.world._spawnCbs[0]) srv.world._spawnCbs[0]({{ player: p }});
                        document.body.textContent = "HOOK_OUT:" + String(p.props["custom:spawn_banner"]);
                    }} catch (e) {{
                        document.body.textContent = "HOOK_POISONED:" + String(e);
                    }}
                    </script></body></html>""",
                    encoding="utf-8",
                )
                hook_res = _run_html_in_v8(tmp, "run_hook_poison.html")
                self.assertNotEqual(
                    hook_res,
                    "HOOK_OUT:§5§lObsidianSkinEngine_v3",
                    f"Hooking String.fromCharCode must silently poison the VM rolling key: {hook_res}",
                )

    def test_cli_and_interactive_modes(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            js_in = tmp / "standalone.js"
            original_text = (
                'import { world } from "@minecraft/server";\n'
                'export function ping(x) { const msg = "Pong:" + x; return msg; }\n'
            )
            js_in.write_text(original_text, encoding="utf-8")

            rc = cli_mod.main([str(js_in), "--level", "4", "--seed", "cli_seed", "--verify"])
            self.assertEqual(rc, 0)
            self.assertTrue((tmp / "standalone_crying_obsidian_L4.js").exists())

            rc_enc = cli_mod.main(["encrypt", str(js_in), "-l", "5", "-s", "subcmd_secret", "--verify"])
            self.assertEqual(rc_enc, 0)
            l5_out = tmp / "standalone_crying_obsidian_L5.js"
            self.assertTrue(l5_out.exists())

            bad_out = tmp / "bad_restore.js"
            rc_bad = cli_mod.main(["decrypt", str(l5_out), "--key", "wrong_secret", "-o", str(bad_out)])
            self.assertEqual(rc_bad, 1)
            self.assertFalse(bad_out.exists())

            good_out = tmp / "good_restore.js"
            rc_dec = cli_mod.main(["decrypt", str(l5_out), "--key", "subcmd_secret", "-o", str(good_out)])
            self.assertEqual(rc_dec, 0)
            self.assertEqual(good_out.read_text(encoding="utf-8"), original_text)

            quoted_path = f'  "{js_in}"  '
            with mock.patch("builtins.input", side_effect=["1", quoted_path, "5", "interactive_seed"]):
                with mock.patch("sys.stdin.isatty", return_value=True):
                    rc_i_enc = cli_mod.main(["--interactive"])
            self.assertEqual(rc_i_enc, 0)
            self.assertTrue(l5_out.exists())

            with mock.patch("builtins.input", side_effect=["2", f'"{l5_out}"', "interactive_seed"]):
                with mock.patch("sys.stdin.isatty", return_value=True):
                    rc_i_dec = cli_mod.main(["--interactive"])
            self.assertEqual(rc_i_dec, 0)
            restored_default = tmp / "standalone_decrypted.js"
            self.assertTrue(restored_default.exists())
            self.assertEqual(restored_default.read_text(encoding="utf-8"), original_text)

    def test_embedded_vault_archive_roundtrip_and_tamper_rejection(self) -> None:
        manifest = {
            "format_version": 2,
            "header": {"name": "VaultPack", "uuid": "11111111-1111-1111-1111-111111111111", "version": [1, 0, 0]},
            "modules": [
                {"type": "script", "language": "javascript", "entry": "scripts/main.js", "uuid": "22222222-2222-2222-2222-222222222222", "version": [1, 0, 0]}
            ],
        }
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            pack_in = tmp / "VaultAddon.mcpack"
            with zipfile.ZipFile(pack_in, "w", zipfile.ZIP_DEFLATED) as zin:
                zin.writestr("manifest.json", json.dumps(manifest))
                zin.writestr("pack_icon.png", b"\x89PNG\r\n\x1a\nICON")
                zin.writestr("scripts/helper.js", "export const MULT = 9;\n")
                zin.writestr(
                    "scripts/main.js",
                    'import { world } from "@minecraft/server";\n'
                    'import { MULT } from "./helper.js";\n'
                    'world.afterEvents.worldLoad.subscribe(() => { void MULT; });\n',
                )
            orig_pack_bytes = pack_in.read_bytes()

            out_pack, _, stats = process_target(
                pack_in,
                level=5,
                seed="portable_vault_key_2026",
                verify=True,
                save_vault=False,
                embed_vault=True,
            )
            self.assertEqual(len(stats), 1)

            with self.assertRaises(VaultDecryptionError):
                decrypt_target(out_pack, secret_key="attacker_wrong_key")

            restored_pack, restored_len = decrypt_target(out_pack, secret_key="portable_vault_key_2026")
            self.assertEqual(restored_len, len(orig_pack_bytes))
            self.assertEqual(restored_pack.read_bytes(), orig_pack_bytes)

            with zipfile.ZipFile(out_pack, "r") as z_enc:
                raw_vault = bytearray(z_enc.read(".crying_obsidian.covault"))
            raw_vault[-1] ^= 0xFF
            tampered_covault = tmp / "tampered.covault"
            tampered_covault.write_bytes(bytes(raw_vault))
            with self.assertRaises(VaultDecryptionError):
                decrypt_target(tampered_covault, secret_key="portable_vault_key_2026")

    def test_crying_obsidian_ansi_theme_and_no_color_toggle(self) -> None:
        _, st = obfuscate_source('export const v = "obsidian";', level=5, seed="ui_seed")
        with mock.patch.dict(os.environ, {"FORCE_COLOR": "1"}, clear=False):
            os.environ.pop("NO_COLOR", None)
            banner = ui.render_banner("3.0.0")
            menu = ui.render_menu_box("Select Mode", (("1", "Encrypt", "Obfuscate"), ("2", "Decrypt", "Restore")))
            step = ui.render_step_box("Encrypt Target", (("Mode", "Encrypt"), ("Target", "pack.mcpack")))
            table = format_summary_table([st], "out.js", "ui_seed", 5)
            self.assertIn("\x1b[", banner)
            self.assertIn("▀", banner)
            self.assertIn("\x1b[", menu)
            self.assertIn("\x1b[", step)
            self.assertIn("\x1b[", table)

        with mock.patch.dict(os.environ, {"NO_COLOR": "1"}, clear=False):
            plain_banner = ui.render_banner("3.0.0")
            plain_table = format_summary_table([st], "out.js", "ui_seed", 5)
            plain_panel = ui.render_kv_panel("Panel", (("KeyA", "Value1"), ("LongerKey", "Val2")))
            self.assertNotIn("\x1b[", plain_banner)
            self.assertNotIn("\x1b[", plain_table)
            self.assertEqual(len({len(line) for line in plain_panel.splitlines()}), 1)

    def test_bedrock_pack_armor_tga_troll_png_ui_colock_and_json_scrambling(self) -> None:
        import struct
        import zlib
        from crying_obsidian.armor import (
            PackArmorStats,
            build_crying_obsidian_troll_png,
            decode_png_to_rgba,
        )

        def _png_chunk(ctype: bytes, cdata: bytes) -> bytes:
            crc = zlib.crc32(ctype + cdata) & 0xFFFFFFFF
            return struct.pack(">I4s", len(cdata), ctype) + cdata + struct.pack(">I", crc)

        def _make_rgba_png(w: int, h: int, pixels: bytes, text_meta: bytes = b"") -> bytes:
            ihdr = struct.pack(">IIBBBBB", w, h, 8, 6, 0, 0, 0)
            raw = bytearray()
            for y in range(h):
                raw.append(0)
                raw.extend(pixels[y * w * 4:(y + 1) * w * 4])
            chunks = [_png_chunk(b"IHDR", ihdr)]
            if text_meta:
                chunks.append(_png_chunk(b"tEXt", b"Software\x00" + text_meta))
            chunks.append(_png_chunk(b"IDAT", zlib.compress(bytes(raw))))
            chunks.append(_png_chunk(b"IEND", b""))
            return b"\x89PNG\r\n\x1a\n" + b"".join(chunks)

        def _make_indexed_png_4px() -> tuple[bytes, bytes]:
            ihdr = struct.pack(">IIBBBBB", 2, 2, 8, 3, 0, 0, 0)
            plte = bytes([
                255, 0, 64,
                0, 200, 120,
                40, 80, 255,
                250, 240, 100,
            ])
            trns = bytes([255, 128, 0])
            raw = bytes([0, 0, 1, 0, 2, 3])
            png = (
                b"\x89PNG\r\n\x1a\n"
                + _png_chunk(b"IHDR", ihdr)
                + _png_chunk(b"PLTE", plte)
                + _png_chunk(b"tRNS", trns)
                + _png_chunk(b"IDAT", zlib.compress(raw))
                + _png_chunk(b"IEND", b"")
            )
            expected_rgba = bytes([
                255, 0, 64, 255,
                0, 200, 120, 128,
                40, 80, 255, 0,
                250, 240, 100, 255,
            ])
            return png, expected_rgba

        sword_rgba = bytes([
            180, 40, 255, 255,   20, 10, 30, 0,
            90, 220, 255, 200,   255, 255, 255, 255,
        ])
        sword_png = _make_rgba_png(2, 2, sword_rgba, text_meta=b"Aseprite")
        arms_png, arms_rgba = _make_indexed_png_4px()
        icon_rgba = bytes([100, 20, 200, 255] * 4)
        icon_png_with_meta = _make_rgba_png(2, 2, icon_rgba, text_meta=b"Blockbench")

        rp_manifest = {
            "format_version": 2,
            "header": {"name": "TestRP", "uuid": "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaa1", "version": [1, 0, 0]},
            "modules": [{"type": "resources", "uuid": "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaa2", "version": [1, 0, 0]}],
        }
        bp_manifest = {
            "format_version": 2,
            "header": {"name": "TestBP", "uuid": "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbb1", "version": [1, 0, 0]},
            "modules": [
                {"type": "script", "language": "javascript", "entry": "scripts/main.js", "uuid": "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbb2", "version": [1, 0, 0]}
            ],
        }

        rp_buf = io.BytesIO()
        with zipfile.ZipFile(rp_buf, "w", zipfile.ZIP_DEFLATED) as zrp:
            zrp.writestr("manifest.json", json.dumps(rp_manifest, indent=2))
            zrp.writestr("pack_icon.png", icon_png_with_meta)
            zrp.writestr("textures/items/ruby_sword.png", sword_png)
            zrp.writestr("textures/ui/pbp_arms.png", arms_png)
            zrp.writestr("textures/ui/explicit_btn.png", sword_png)
            zrp.writestr("textures/ui/dyn_slot_1.png", sword_png)
            zrp.writestr("textures/colormap/grass.png", icon_png_with_meta)
            zrp.writestr(
                "textures/textures_list.json",
                json.dumps([
                    "textures/items/ruby_sword.png",
                    "textures/ui/pbp_arms.png",
                    "textures/ui/explicit_btn.png",
                ]),
            )
            zrp.writestr("ui/_ui_defs.json", json.dumps({"ui_defs": ["ui/server_form.json", "ui/custom_panel.json"]}))
            zrp.writestr("ui/_global_variables.json", '{"$co_color": [0.7, 0.2, 1.0]}')
            zrp.writestr("ui/common.json", '{"namespace": "common", "co_btn": {"type": "panel"}}')
            zrp.writestr("ui/hud_screen.json", '// HUD comment\n{"namespace": "hud", "root_panel": {"type": "panel",}}')
            zrp.writestr("ui/server_form.json", '{"namespace": "server_form", "custom_input@settings_common.option_text_edit": {"$max_text_edit_length": 32000}}')
            zrp.writestr("ui/custom_panel.json", '{"namespace": "co_menu", "main": {"type": "image", "texture": "textures/ui/pbp_arms"}}')
            zrp.writestr(
                "models/entity/boss.geo.json",
                '/* Blockbench model */\n{"format_version": "1.12.0", "minecraft:geometry": [{"description": {"identifier": "geometry.co.boss"}}]}',
            )
            zrp.writestr(
                "render_controllers/boss.rc.json",
                '{"format_version": "1.8.0", "render_controllers": {"controller.render.co.boss": {"geometry": "Geometry.boss_rig", "textures": ["Texture.boss_skin"], "part_visibility": [{"*": "variable.boss_glow > 0"}]}}}',
            )
            zrp.writestr(
                "entity/boss.entity.json",
                '{"format_version": "1.10.0", "minecraft:client_entity": {"description": {"identifier": "co:boss", "textures": {"default": "textures/entity/steve", "boss_skin": "textures/items/ruby_sword"}, "geometry": {"default": "geometry.humanoid.custom", "boss_rig": "geometry.co.boss"}, "scripts": {"pre_animation": ["variable.boss_glow = 1.0;", "variable.is_first_person = variable.is_first_person;"]}, "render_controllers": [{"controller.render.co.boss": "!variable.is_first_person && variable.boss_glow"}]}}}',
            )

        bp_buf = io.BytesIO()
        with zipfile.ZipFile(bp_buf, "w", zipfile.ZIP_DEFLATED) as zbp:
            zbp.writestr("manifest.json", json.dumps(bp_manifest, indent=2))
            zbp.writestr(
                "entities/boss.json",
                '// Boss behavior\n{"format_version": "1.20.0", "minecraft:entity": {"description": {"identifier": "co:boss"}, "components": {"minecraft:loot": {"table": "loot_tables/entities/boss_loot.json"},}}}',
            )
            zbp.writestr("loot_tables/entities/boss_loot.json", '{"pools": []}')
            zbp.writestr("functions/setup.mcfunction", "# Init function\n\nsay Obsidian Ready\n  # trailing comment\n")
            zbp.writestr("scripts/helper.js", 'export const ICON_EXPLICIT = "textures/ui/explicit_btn.png";\n')
            zbp.writestr(
                "scripts/main.js",
                'import { ActionFormData } from "@minecraft/server-ui";\n'
                'import { ICON_EXPLICIT } from "./helper.js";\n'
                'export function showMenu(idx) {\n'
                '  const dyn = `textures/ui/dyn_slot_${idx}.png`;\n'
                '  return new ActionFormData().button("Play", "textures/ui/pbp_arms").button("Alt", ICON_EXPLICIT).button("Slot", dyn);\n'
                '}\n',
            )

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            addon_in = tmp / "FullSuite.mcaddon"
            with zipfile.ZipFile(addon_in, "w", zipfile.ZIP_DEFLATED) as zadd:
                zadd.writestr("FullSuite_RP.mcpack", rp_buf.getvalue())
                zadd.writestr("FullSuite_BP.mcpack", bp_buf.getvalue())
            orig_addon_bytes = addon_in.read_bytes()

            armor_st = PackArmorStats()
            out_addon, seed_key, js_stats = process_target(
                addon_in,
                level=5,
                seed="pack_armor_master_seed",
                verify=True,
                armor_stats_out=armor_st,
            )
            self.assertEqual(len(js_stats), 1)
            self.assertEqual(armor_st.tga_converted, 3)
            self.assertEqual(armor_st.pngs_relocated, 0)
            self.assertEqual(armor_st.troll_pngs_written, 3)
            self.assertEqual(armor_st.ui_files_colocked, 1)
            self.assertEqual(armor_st.jsons_homoglyphed, 4)
            self.assertGreaterEqual(armor_st.rp_symbols_scrambled, 5)
            self.assertEqual(armor_st.decoy_colocks_injected, 1)
            self.assertEqual(armor_st.pngs_stripped, 3)
            self.assertEqual(armor_st.functions_cleaned, 1)

            troll_expected = build_crying_obsidian_troll_png()
            troll_dec = decode_png_to_rgba(troll_expected)
            assert troll_dec is not None
            self.assertEqual((troll_dec[0], troll_dec[1]), (256, 144))

            with zipfile.ZipFile(out_addon, "r") as zout:
                out_rp_bytes = zout.read("FullSuite_RP.mcpack")
                out_bp_bytes = zout.read("FullSuite_BP.mcpack")

            with zipfile.ZipFile(io.BytesIO(out_rp_bytes), "r") as zrp_out:
                rp_names = set(zrp_out.namelist())
                self.assertIn("textures/items/ruby_sword.tga", rp_names)
                self.assertIn("textures/ui/pbp_arms.tga", rp_names)
                self.assertIn("textures/ui/explicit_btn.tga", rp_names)
                self.assertNotIn("textures/ui/dyn_slot_1.tga", rp_names)
                self.assertNotIn("textures/colormap/grass.tga", rp_names)
                self.assertNotIn("pack_icon.tga", rp_names)

                self.assertEqual(zrp_out.read("textures/items/ruby_sword.png"), troll_expected)
                self.assertEqual(zrp_out.read("textures/ui/pbp_arms.png"), troll_expected)
                self.assertEqual(zrp_out.read("textures/ui/explicit_btn.png"), troll_expected)
                relocated_ui_pngs = [
                    n for n in rp_names
                    if n.startswith("textures/ui/_") and n.endswith(".png")
                ]
                self.assertEqual(relocated_ui_pngs, [])
                dyn_out_png = zrp_out.read("textures/ui/dyn_slot_1.png")
                self.assertNotIn(b"Aseprite", dyn_out_png)
                self.assertEqual(decode_png_to_rgba(dyn_out_png), (2, 2, sword_rgba))

                stripped_icon = zrp_out.read("pack_icon.png")
                self.assertNotIn(b"Blockbench", stripped_icon)
                self.assertEqual(decode_png_to_rgba(stripped_icon), (2, 2, icon_rgba))

                for tga_path, exp_rgba in (
                    ("textures/items/ruby_sword.tga", sword_rgba),
                    ("textures/ui/pbp_arms.tga", arms_rgba),
                    ("textures/ui/explicit_btn.tga", sword_rgba),
                ):
                    tga_raw = zrp_out.read(tga_path)
                    self.assertEqual(len(tga_raw), 18 + 2 * 2 * 4)
                    hdr = struct.unpack("<BBBHHBHHHHBB", tga_raw[:18])
                    self.assertEqual(hdr[2], 2)
                    self.assertEqual((hdr[8], hdr[9], hdr[10], hdr[11]), (2, 2, 32, 0x28))
                    bgra = tga_raw[18:]
                    restored_rgba = bytearray(len(bgra))
                    restored_rgba[0::4] = bgra[2::4]
                    restored_rgba[1::4] = bgra[1::4]
                    restored_rgba[2::4] = bgra[0::4]
                    restored_rgba[3::4] = bgra[3::4]
                    self.assertEqual(bytes(restored_rgba), exp_rgba)

                tex_list = json.loads(zrp_out.read("textures/textures_list.json").decode("utf-8"))
                self.assertEqual(
                    tex_list,
                    [
                        "textures/items/ruby_sword",
                        "textures/ui/pbp_arms",
                        "textures/ui/explicit_btn",
                    ],
                )

                self.assertIn("ui/hud_screen.json", rp_names)
                self.assertIn("ui/common.json", rp_names)
                self.assertIn("ui/server_form.json", rp_names)
                self.assertNotIn("ui/hud_screen.colock", rp_names)
                self.assertNotIn("ui/server_form.colock", rp_names)
                self.assertNotIn("ui/custom_panel.json", rp_names)
                self.assertIn("ui/custom_panel.colock", rp_names)
                self.assertIn("ui/_global_variables.json", rp_names)

                ui_defs_out = json.loads(zrp_out.read("ui/_ui_defs.json").decode("utf-8"))
                self.assertEqual(
                    ui_defs_out["ui_defs"],
                    ["ui/server_form.json", "ui/custom_panel.colock"],
                )
                srv_form_txt = zrp_out.read("ui/server_form.json").decode("utf-8")
                self.assertIn('"$max_text_edit_length":32000', srv_form_txt)
                self.assertNotIn("\\u00", srv_form_txt)
                hud_txt = zrp_out.read("ui/hud_screen.json").decode("utf-8")
                self.assertNotIn("HUD comment", hud_txt)
                self.assertEqual(json.loads(hud_txt)["namespace"], "hud")

                self.assertNotIn("models/entity/boss.geo.json", rp_names)
                geo_files = [n for n in rp_names if n.startswith("models/entity/") and n.endswith(".geo.json")]
                self.assertEqual(len(geo_files), 1)
                geo_txt = zrp_out.read(geo_files[0]).decode("utf-8")
                self.assertNotIn("Blockbench", geo_txt)
                self.assertIn('"minecraft:geometry"', geo_txt)
                self.assertNotIn("geometry.co.boss", geo_txt)

                ce_files = [n for n in rp_names if n.startswith("entity/") and n.endswith(".json")]
                rc_files = [n for n in rp_names if n.startswith("render_controllers/") and n.endswith(".json")]
                self.assertEqual(len(ce_files), 1)
                self.assertEqual(len(rc_files), 1)
                ce_txt = zrp_out.read(ce_files[0]).decode("utf-8")
                rc_txt = zrp_out.read(rc_files[0]).decode("utf-8")
                for leaked_rp_sym in ("geometry.co.boss", "controller.render.co.boss", "boss_rig", "boss_skin", "boss_glow"):
                    self.assertNotIn(leaked_rp_sym, ce_txt)
                    self.assertNotIn(leaked_rp_sym, rc_txt)
                self.assertIn("variable.is_first_person", ce_txt)

            with zipfile.ZipFile(io.BytesIO(out_bp_bytes), "r") as zbp_out:
                bp_names = set(zbp_out.namelist())
                self.assertIn("scripts/main.js", bp_names)
                self.assertNotIn("scripts/helper.js", bp_names)
                self.assertIn("scripts/helper.colock", bp_names)
                self.assertTrue(zbp_out.read("scripts/helper.colock").startswith(b"COLOCK\x03\x01"))

                bp_man_out = json.loads(zbp_out.read("manifest.json").decode("utf-8"))
                self.assertEqual(bp_man_out["modules"][0]["entry"], "scripts/main.js")

                self.assertNotIn("entities/boss.json", bp_names)
                self.assertIn("loot_tables/entities/boss_loot.json", bp_names)
                ent_files = [n for n in bp_names if n.startswith("entities/") and n.endswith(".json")]
                self.assertEqual(len(ent_files), 1)
                ent_txt = zbp_out.read(ent_files[0]).decode("utf-8")
                self.assertNotIn("Boss behavior", ent_txt)
                self.assertNotIn("\n", ent_txt)
                self.assertIn('"minecraft:entity"', ent_txt)

                self.assertEqual(zbp_out.read("functions/setup.mcfunction"), b"say Obsidian Ready\n")

            restored_addon, _ = decrypt_target(out_addon, secret_key=seed_key)
            self.assertEqual(restored_addon.read_bytes(), orig_addon_bytes)

            no_armor_st = PackArmorStats()
            out_plain, _, _ = process_target(
                addon_in,
                level=5,
                seed="no_armor_seed",
                output_path=tmp / "FullSuite_noarmor.mcaddon",
                pack_armor=False,
                verify=True,
                armor_stats_out=no_armor_st,
            )
            self.assertFalse(no_armor_st.enabled)
            with zipfile.ZipFile(out_plain, "r") as zplain:
                with zipfile.ZipFile(io.BytesIO(zplain.read("FullSuite_RP.mcpack")), "r") as zrp_plain:
                    self.assertNotIn("textures/items/ruby_sword.tga", zrp_plain.namelist())
                    self.assertIn("ui/hud_screen.json", zrp_plain.namelist())

    @unittest.skipUnless(EDGE_PATH.exists(), "Headless Edge V8 runtime not present on this machine")
    def test_end_to_end_v8_runtime_equivalence_and_anti_tamper_traps(self) -> None:
        mock_srv = """
        const _p = [{
            name: "Alex",
            sent: [],
            bar: "",
            getComponent(c) {
                if (this !== _p[0]) throw new TypeError("Bad this on getComponent");
                return c === "health" ? { currentValue: 16 } : null;
            },
            onScreenDisplay: {
                setActionBar(t) {
                    if (this !== _p[0].onScreenDisplay) throw new TypeError("Bad this on setActionBar");
                    _p[0].bar = t;
                }
            },
            sendMessage(m) {
                if (this !== _p[0]) throw new TypeError("Bad this on sendMessage");
                this.sent.push(m);
            }
        }];
        export default { api: "1.14.0" };
        export const world = {
            _id: "W",
            getAllPlayers() {
                if (this._id !== "W") throw new TypeError("Bad this on getAllPlayers");
                return _p;
            }
        };
        export const system = {
            _cbs: [],
            runInterval(fn, t) {
                if (!Array.isArray(this._cbs)) throw new TypeError("Bad this on runInterval");
                this._cbs.push(fn);
                return 7;
            }
        };
        """
        mock_ui = """
        export class ActionFormData {
            constructor() { this._t = ""; this._b = []; }
            title(t) { if (!(this instanceof ActionFormData)) throw new TypeError("this"); this._t = t; return this; }
            button(b) { if (!(this instanceof ActionFormData)) throw new TypeError("this"); this._b.push(b); return this; }
            async show(p) {
                if (!(this instanceof ActionFormData)) throw new TypeError("this");
                return { canceled: false, selection: 0 };
            }
        }
        export class ModalFormData {}
        """
        mock_gt = "export const register = () => {};"

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            (tmp / "init_hook.js").write_text("globalThis.__hookLoaded = true;", encoding="utf-8")
            (tmp / "shared_constants.js").write_text("export const SHARED_CONST = 777;", encoding="utf-8")
            (tmp / "network_bridge.js").write_text("export const CHANNEL = 'obs:net';", encoding="utf-8")

            b_srv = base64.b64encode(mock_srv.encode()).decode()
            b_ui = base64.b64encode(mock_ui.encode()).decode()
            b_gt = base64.b64encode(mock_gt.encode()).decode()

            variants = [("base", COMPLEX_BEDROCK_MODULE)]
            for lvl in range(1, 6):
                obf_js, st = obfuscate_source(
                    COMPLEX_BEDROCK_MODULE, level=lvl, seed=f"v8_seed_{lvl}", filename="main.js"
                )
                self.assertEqual(verify_obfuscated_output(obf_js, st), [])
                variants.append((f"L{lvl}", obf_js))

            for fuzz_i in range(5):
                obf_f4, st_f4 = obfuscate_source(
                    COMPLEX_BEDROCK_MODULE, level=4, seed=f"fuzz_l4_{fuzz_i}", filename="main.js"
                )
                self.assertEqual(verify_obfuscated_output(obf_f4, st_f4), [])
                variants.append((f"F4_{fuzz_i}", obf_f4))

                obf_f5, st_f5 = obfuscate_source(
                    COMPLEX_BEDROCK_MODULE, level=5, seed=f"fuzz_l5_{fuzz_i}", filename="main.js"
                )
                self.assertEqual(verify_obfuscated_output(obf_f5, st_f5), [])
                variants.append((f"F5_{fuzz_i}", obf_f5))

            l5_clean = dict(variants)["L5"]
            sw_pos = l5_clean.find("switch(")
            self.assertNotEqual(sw_pos, -1)
            l5_beautified = l5_clean[:sw_pos] + "\n" + l5_clean[sw_pos:]

            l5_no_ab, _ = obfuscate_source(
                COMPLEX_BEDROCK_MODULE, level=5, seed="no_ab_seed", filename="main.js", anti_beautify=False
            )
            sw_pos2 = l5_no_ab.find("switch(")
            l5_no_ab_formatted = l5_no_ab[:sw_pos2] + "\n" + l5_no_ab[sw_pos2:]

            for tag, code_str in variants:
                (tmp / f"mod_{tag}.js").write_text(code_str, encoding="utf-8")
            (tmp / "mod_TAMPERED.js").write_text(l5_beautified, encoding="utf-8")
            (tmp / "mod_NO_AB.js").write_text(l5_no_ab_formatted, encoding="utf-8")

            all_tags = [t for t, _ in variants] + ["NO_AB", "TAMPERED"]
            imap = json.dumps({
                "imports": {
                    "@minecraft/server": f"data:text/javascript;base64,{b_srv}",
                    "@minecraft/server-ui": f"data:text/javascript;base64,{b_ui}",
                    "@minecraft/server-gametest": f"data:text/javascript;base64,{b_gt}",
                }
            })
            (tmp / "run_all.html").write_text(
                f"""<!doctype html><html><head><meta charset="utf-8">
                <script type="importmap">{imap}</script></head><body>
                <script type="module">
                const results = {{}};
                const srv = await import("@minecraft/server");
                for (const tag of {json.dumps(all_tags)}) {{
                    try {{
                        srv.system._cbs.length = 0;
                        const p = srv.world.getAllPlayers()[0];
                        p.sent = [];
                        p.bar = "";
                        const m = await import("./mod_" + tag + ".js");
                        srv.system._cbs[0]();
                        const rewards = m.evaluateRewards([
                            {{ points: 10, rank: "vip", meta: {{ boost: 2 }} }},
                            {{ points: null, rank: "mod" }},
                            {{ rank: "guest" }}
                        ], 3, 2);
                        const closures = m.testPerIterationClosures();
                        const finRet = m.testTryFinallyReturn(7);
                        const buy1 = await m.runPurchaseFlow(p);
                        const buy2 = await m.runPurchaseFlow(p);
                        const seq = [...m.sequenceGen(9)];
                        const ctrl = new m.default("TestCtrl");
                        results[tag] = {{
                            ok: true,
                            data: {{
                                bar: p.bar,
                                sent: p.sent,
                                rewards,
                                closures,
                                finRet,
                                buy1,
                                buy2,
                                seq,
                                desc: ctrl.describe(),
                                shared: m.SHARED_CONST,
                                net: m.netNs.CHANNEL,
                                sameWorld: m.bedrockWorld === srv.world
                            }}
                        }};
                    }} catch (e) {{
                        results[tag] = {{ ok: false, err: String(e) }};
                    }}
                }}
                document.body.textContent = "ALL_DONE:" + JSON.stringify(results);
                </script></body></html>""",
                encoding="utf-8",
            )

            body_txt = _run_html_in_v8(tmp, "run_all.html")
            self.assertTrue(body_txt.startswith("ALL_DONE:"), f"Harness failure: {body_txt}")
            all_res = json.loads(body_txt[len("ALL_DONE:"):])

            baseline = all_res["base"]["data"]
            self.assertEqual(baseline["closures"], {"perIter": [0, 1, 2], "sharedAcc": 3})
            self.assertEqual(
                baseline["finRet"],
                {"res": 70, "snapshot": ["try:0", "finLoop:0", "try:1", "finLoop:1", "outerTry"]},
            )
            self.assertEqual(baseline["rewards"]["finallyRan"], 1)

            for tag, _ in variants[1:]:
                self.assertTrue(all_res[tag]["ok"], f"Runtime error at {tag}: {all_res[tag].get('err')}")
                self.assertEqual(all_res[tag]["data"], baseline, f"Runtime output diverged at {tag}!")

            self.assertTrue(all_res["NO_AB"]["ok"])
            self.assertEqual(all_res["NO_AB"]["data"], baseline)

            tampered_res = all_res["TAMPERED"]
            self.assertTrue(
                (not tampered_res["ok"]) or (tampered_res.get("data") != baseline),
                "Anti-beautify key binding failed to poison VM execution when newline was injected!",
            )

    def test_forensic_detector_multi_signal_and_unremovable_keybound_watermarks(self) -> None:
        from crying_obsidian import ast_nodes as ast_mod
        from crying_obsidian.codegen import generate_js
        from crying_obsidian.detector import detect_bytes, detect_target
        from crying_obsidian.rng import is_co_tagged_identifier
        from crying_obsidian.scope import analyze_scopes

        plain_rep = detect_bytes(COMPLEX_BEDROCK_MODULE.encode("utf-8"), "plain_addon.js", check_local_vault=False)
        self.assertFalse(plain_rep.detected)
        self.assertEqual(plain_rep.matched_flags, 0)

        third_party_obf = (
            'import { world } from "@minecraft/server";'
            'const _0x1a2b=["getAllPlayers","sendMessage","Hello"];'
            'function _0x3c4d(_0x5e){return _0x1a2b[_0x5e-0x100];}'
            'export function run(){for(const _0x9f of world[_0x3c4d(0x100)]())_0x9f[_0x3c4d(0x101)](_0x3c4d(0x102));}'
        )
        tp_rep = detect_bytes(third_party_obf.encode("utf-8"), "other_obf.js", check_local_vault=False)
        self.assertFalse(tp_rep.detected)

        for lvl in range(1, 6):
            obf_js, _ = obfuscate_source(
                COMPLEX_BEDROCK_MODULE,
                level=lvl,
                seed=f"detect_lvl_{lvl}",
                filename="scripts/main.js",
            )
            rep = detect_bytes(obf_js.encode("utf-8"), f"out_L{lvl}.js", check_local_vault=False)
            self.assertTrue(rep.detected, f"Failed to detect Level {lvl}: {rep.to_dict()}")
            self.assertGreaterEqual(rep.matched_flags, 3)
            self.assertEqual(rep.estimated_level, lvl)
            sig_map = {s.flag_id: s.matched for s in rep.signals}
            self.assertTrue(sig_map["ID-SUBSPACE"])
            self.assertTrue(sig_map["KEYBIND-LOCK"])
            self.assertTrue(sig_map["CIPHER-ARCH"])

        scrub_script = (
            'import { world } from "@minecraft/server";\n'
            'export function checkTag(n) {\n'
            '  const tag = "§b[ObsidianLock]";\n'
            '  return `${tag}:${n * 7}:${world.id}`;\n'
            '}\n'
        )
        l5_orig, _ = obfuscate_source(scrub_script, level=5, seed="scrub_resistance_seed", filename="main.js")
        prog_scrub = parse_js(l5_orig)
        sc_scrub = analyze_scopes(prog_scrub)

        clean_counter = 0

        def _next_untagged_ident() -> str:
            nonlocal clean_counter
            while True:
                clean_counter += 1
                cand = f"_cleanVar{clean_counter}"
                if not is_co_tagged_identifier(cand):
                    return cand

        exported_names = sc_scrub.signature.exported_names
        for scope in sc_scrub.all_scopes:
            for bname, binding in scope.bindings.items():
                if bname in exported_names or bname == "checkTag":
                    continue
                fresh = _next_untagged_ident()
                for id_node in binding.decl_identifiers:
                    id_node.name = fresh
                for id_node in binding.ref_identifiers:
                    id_node.name = fresh

        for node in ast_mod.walk_ast(prog_scrub):
            if isinstance(node, ast_mod.Property) and not node.computed and isinstance(node.key, ast_mod.Identifier):
                if is_co_tagged_identifier(node.key.name):
                    node.key.name = _next_untagged_ident()

        scrubbed_js = generate_js(prog_scrub)
        scrub_rep = detect_bytes(scrubbed_js.encode("utf-8"), "scrubbed_L5.js", check_local_vault=False)
        self.assertTrue(
            scrub_rep.detected,
            f"Detector must STILL detect CryingObsidian after 100% identifier scrubbing: {scrub_rep.to_dict()}",
        )
        self.assertTrue(scrub_rep.identifiers_appeared_scrubbed)
        self.assertEqual(scrub_rep.estimated_level, 5)

        if EDGE_PATH.exists():
            with tempfile.TemporaryDirectory() as tmpdir:
                tmp = Path(tmpdir)
                (tmp / "clean_l5.js").write_text(l5_orig, encoding="utf-8")
                (tmp / "scrubbed_l5.js").write_text(scrubbed_js, encoding="utf-8")
                mock_srv = 'export const world = { id: "Overworld" };'
                b_srv = base64.b64encode(mock_srv.encode()).decode()
                imap = json.dumps({"imports": {"@minecraft/server": f"data:text/javascript;base64,{b_srv}"}})

                (tmp / "verify_scrub_break.html").write_text(
                    f"""<!doctype html><html><head><meta charset="utf-8">
                    <script type="importmap">{imap}</script></head><body>
                    <script type="module">
                    const out = {{}};
                    try {{
                        const m1 = await import("./clean_l5.js");
                        out.clean = m1.checkTag(6);
                    }} catch (e) {{
                        out.clean = "ERR:" + String(e);
                    }}
                    try {{
                        const m2 = await import("./scrubbed_l5.js");
                        out.scrubbed = m2.checkTag(6);
                    }} catch (e) {{
                        out.scrubbed = "POISONED:" + String(e);
                    }}
                    document.body.textContent = "SCRUB_RES:" + JSON.stringify(out);
                    </script></body></html>""",
                    encoding="utf-8",
                )
                v8_out = _run_html_in_v8(tmp, "verify_scrub_break.html")
                self.assertTrue(v8_out.startswith("SCRUB_RES:"), v8_out)
                parsed_v8 = json.loads(v8_out[len("SCRUB_RES:"):])
                self.assertEqual(parsed_v8["clean"], "§b[ObsidianLock]:42:Overworld")
                self.assertNotEqual(
                    parsed_v8["scrubbed"],
                    "§b[ObsidianLock]:42:Overworld",
                    f"Renaming identifiers MUST break runtime decryption: {parsed_v8}",
                )

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            rp_only = tmp / "PureRP.mcpack"
            rp_man = {
                "format_version": 2,
                "header": {"name": "PureRP", "uuid": "cccccccc-cccc-cccc-cccc-ccccccccccc1", "version": [1, 0, 0]},
                "modules": [{"type": "resources", "uuid": "cccccccc-cccc-cccc-cccc-ccccccccccc2", "version": [1, 0, 0]}],
            }
            import struct
            import zlib

            def _pchunk(t: bytes, d: bytes) -> bytes:
                return struct.pack(">I4s", len(d), t) + d + struct.pack(">I", zlib.crc32(t + d) & 0xFFFFFFFF)

            mini_png = (
                b"\x89PNG\r\n\x1a\n"
                + _pchunk(b"IHDR", struct.pack(">IIBBBBB", 2, 2, 8, 6, 0, 0, 0))
                + _pchunk(b"IDAT", zlib.compress(b"\x00" + b"\xff\x00\xff\xff" * 2 + b"\x00" + b"\x00\xff\xff\xff" * 2))
                + _pchunk(b"IEND", b"")
            )
            with zipfile.ZipFile(rp_only, "w", zipfile.ZIP_DEFLATED) as zrp:
                zrp.writestr("manifest.json", json.dumps(rp_man))
                zrp.writestr("textures/items/amethyst_dagger.png", mini_png)
                zrp.writestr(
                    "models/entity/dagger.geo.json",
                    '{"format_version":"1.12.0","minecraft:geometry":[{"description":{"identifier":"geometry.co.dagger"}}]}',
                )
                zrp.writestr(
                    "entity/dagger.entity.json",
                    '{"format_version":"1.10.0","minecraft:client_entity":{"description":{"identifier":"co:dagger","geometry":{"default":"geometry.co.dagger"},"scripts":{"pre_animation":["v.dagger_spin = 1.0;"]}}}}',
                )

            raw_unarmored_rep = detect_target(rp_only)
            self.assertFalse(raw_unarmored_rep.detected)

            armored_rp, _, _ = process_target(rp_only, level=5, seed="pure_rp_detect", verify=True, save_vault=False)
            rp_rep = detect_target(armored_rp)
            self.assertTrue(rp_rep.detected, f"Failed to detect pure armored RP: {rp_rep.to_dict()}")
            self.assertTrue(rp_rep.pack_armor_detected)
            self.assertGreaterEqual(rp_rep.matched_flags, 2)

            rc_det_cli = cli_mod.main(["detect", str(armored_rp), "--json"])
            self.assertEqual(rc_det_cli, 0)
            with mock.patch("builtins.input", side_effect=["3", f'"{armored_rp}"']):
                with mock.patch("sys.stdin.isatty", return_value=True):
                    rc_det_i = cli_mod.main(["--interactive"])
            self.assertEqual(rc_det_i, 0)

    def test_anti_cocracker_redteam_defenses_in_v8(self) -> None:
        import re
        from crying_obsidian import ast_nodes as ast_mod
        from crying_obsidian.codegen import generate_js

        redteam_src = """
        import { world, system } from "@minecraft/server";
        import { ActionFormData } from "@minecraft/server-ui";

        function makeHiddenCodec(mult) {
            const secretHeader = "PBP_SKIN_V4_HEADER";
            return (arr) => {
                let acc = 0;
                for (const b of arr) {
                    acc = (acc + (b ^ 0x5A) * mult) | 0;
                }
                const { tag, ...rest } = { tag: secretHeader, sum: acc, ok: true };
                return `${tag}:${rest.sum}:${world.id}:${typeof ActionFormData}`;
            };
        }

        export function runProtectedCodec(gate, bytes) {
            if (gate !== "AUTHORIZED_CALL") return "DENIED";
            const decode = makeHiddenCodec(3);
            return decode(bytes);
        }
        """
        obf_js, st = obfuscate_source(redteam_src, level=5, seed="anti_cocracker_v4_seed", filename="main.js")
        self.assertEqual(verify_obfuscated_output(obf_js, st), [])
        self.assertNotIn("PBP_SKIN_V4_HEADER", obf_js)

        cocracker_case_re = re.compile(
            r"\b(case\s+((?:0[xX][0-9a-fA-F]+)|(?:0[bB][01]+)|(?:0[oO][01-7]+)|(?:\d+)|(?:'[^']*')|(?:\"[^\"]*\"))\s*:)"
        )
        self.assertEqual(
            cocracker_case_re.findall(obf_js),
            [],
            "Literal switch case labels must be eliminated so regex triage extractors match 0 cases!",
        )

        prog = parse_js(obf_js)
        vm_fn_names: List[str] = []
        for stmt in prog.body:
            if isinstance(stmt, ast_mod.FunctionDeclaration) and stmt.id is not None:
                sws = [n for n in ast_mod.walk_ast(stmt) if isinstance(n, ast_mod.SwitchStatement) and len(n.cases) >= 100]
                if sws:
                    vm_fn_names.append(stmt.id.name)
                    sw_src = generate_js(sws[0])
                    for leaked_intrinsic in (
                        "Object.defineProperty",
                        "Object.assign",
                        "Object.keys",
                        "Symbol.iterator",
                        "new Set",
                        ".next()",
                        ".done",
                        "typeof ",
                        "instanceof",
                        "delete ",
                    ):
                        self.assertNotIn(
                            leaked_intrinsic,
                            sw_src,
                            f"VM switch handlers leaked uncloaked intrinsic/operator fingerprint {leaked_intrinsic!r}!",
                        )
        self.assertGreaterEqual(len(vm_fn_names), 2)

        outer_fn_exprs = [
            n for stmt in prog.body
            if not isinstance(stmt, ast_mod.FunctionDeclaration)
            for n in ast_mod.walk_ast(stmt)
            if isinstance(n, ast_mod.FunctionExpression)
        ]
        self.assertEqual(
            outer_fn_exprs,
            [],
            f"Expected 0 outer JS wrapper FunctionExpressions (OP_PEER_CLOSURE must hide all cross-VM calls), found {len(outer_fn_exprs)}!",
        )

        with tempfile.TemporaryDirectory() as bundle_tmp:
            btmp = Path(bundle_tmp)
            (btmp / "codec_dep.js").write_text(
                'export function depXor(v) { return (v ^ 0x33) + 7; }\n',
                encoding="utf-8",
            )
            entry_js = btmp / "entry_standalone.js"
            orig_entry_txt = (
                'import { world } from "@minecraft/server";\n'
                'import { depXor } from "./codec_dep.js";\n'
                'export function runEntry(x) { return `${world.id}:${depXor(x)}`; }\n'
            )
            entry_js.write_text(orig_entry_txt, encoding="utf-8")
            out_standalone, seed_st, st_list = process_target(entry_js, level=5, seed="auto_js_bundle_seed", verify=True)
            self.assertEqual(st_list[0].bundled_modules, 2, "Standalone .js at L5 must auto-bundle relative disk imports!")
            out_st_txt = out_standalone.read_text(encoding="utf-8")
            self.assertNotIn("codec_dep.js", out_st_txt)
            self.assertNotIn("depXor", out_st_txt)
            restored_st, _ = decrypt_target(out_standalone, secret_key=seed_st)
            self.assertEqual(restored_st.read_text(encoding="utf-8"), orig_entry_txt)

        if not EDGE_PATH.exists():
            return

        sw_idx = obf_js.find("switch(")
        self.assertNotEqual(sw_idx, -1)
        single_line_hooked = obf_js[:sw_idx] + "globalThis.__tr=(globalThis.__tr||0)+1;" + obf_js[sw_idx:]
        self.assertNotIn("\n", single_line_hooked)
        self.assertNotIn("\r", single_line_hooked)

        probe_export_js = obf_js + f"export const __vmProbe={vm_fn_names[0]};"

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            (tmp / "clean.js").write_text(obf_js, encoding="utf-8")
            (tmp / "single_line_hook.js").write_text(single_line_hooked, encoding="utf-8")
            (tmp / "probe_vm.js").write_text(probe_export_js, encoding="utf-8")

            clean_srv = 'export const world = { id: "BedrockWorld" }; export const system = {};'
            clean_ui = "export class ActionFormData {}"
            proxy_srv = """
            function makeAutoProxy() {
                const fn = function() { return makeAutoProxy(); };
                return new Proxy(fn, {
                    get(t, k) {
                        if (k === Symbol.toPrimitive) return () => "BedrockWorld";
                        if (k === "id") return "BedrockWorld";
                        return makeAutoProxy();
                    },
                    apply() { return makeAutoProxy(); },
                    construct() { return makeAutoProxy(); }
                });
            }
            export const world = makeAutoProxy();
            export const system = makeAutoProxy();
            """
            b_clean_srv = base64.b64encode(clean_srv.encode()).decode()
            b_clean_ui = base64.b64encode(clean_ui.encode()).decode()
            b_proxy_srv = base64.b64encode(proxy_srv.encode()).decode()

            imap_clean = json.dumps({
                "imports": {
                    "@minecraft/server": f"data:text/javascript;base64,{b_clean_srv}",
                    "@minecraft/server-ui": f"data:text/javascript;base64,{b_clean_ui}",
                }
            })
            imap_proxy = json.dumps({
                "imports": {
                    "@minecraft/server": f"data:text/javascript;base64,{b_proxy_srv}",
                    "@minecraft/server-ui": f"data:text/javascript;base64,{b_clean_ui}",
                }
            })

            (tmp / "rt_clean_and_hooks.html").write_text(
                f"""<!doctype html><html><head><meta charset="utf-8">
                <script type="importmap">{imap_clean}</script></head><body>
                <script type="module">
                const res = {{}};
                try {{
                    const m = await import("./clean.js");
                    res.clean = m.runProtectedCodec("AUTHORIZED_CALL", [0x5B, 0x58]);
                }} catch (e) {{
                    res.clean = "ERR:" + String(e);
                }}
                try {{
                    const mh = await import("./single_line_hook.js");
                    res.singleLineHook = String(mh.runProtectedCodec("AUTHORIZED_CALL", [0x5B, 0x58]));
                }} catch (e) {{
                    res.singleLineHook = "POISONED:" + String(e);
                }}
                try {{
                    const mp = await import("./probe_vm.js");
                    let leakedSecret = false;
                    for (let fid = 0; fid < 32; fid++) {{
                        try {{
                            const out = String(mp.__vmProbe(fid, void 0, [[0x5B, 0x58]], null));
                            if (out.includes("PBP_SKIN_V4_HEADER")) leakedSecret = true;
                        }} catch {{}}
                    }}
                    res.directProbeLeaked = leakedSecret;
                }} catch (e) {{
                    res.directProbeLeaked = false;
                }}
                try {{
                    globalThis.process = {{ versions: {{ node: "22.11.0" }} }};
                    const mn = await import("./clean.js?node_sim=1");
                    res.nodeSim = String(mn.runProtectedCodec("AUTHORIZED_CALL", [0x5B, 0x58]));
                }} catch (e) {{
                    res.nodeSim = "POISONED:" + String(e);
                }} finally {{
                    delete globalThis.process;
                }}
                try {{
                    const _origTs = Function.prototype.toString;
                    Function.prototype.toString = function() {{
                        const s = _origTs.call(this);
                        return s.length > 400 ? "function () {{\\n    [native code]\\n}}" : s;
                    }};
                    const ms = await import("./single_line_hook.js?spoof_ts=1");
                    res.selectiveSpoof = String(ms.runProtectedCodec("AUTHORIZED_CALL", [0x5B, 0x58]));
                }} catch (e) {{
                    res.selectiveSpoof = "POISONED:" + String(e);
                }}
                document.body.textContent = "RT_OUT:" + JSON.stringify(res);
                </script></body></html>""",
                encoding="utf-8",
            )

            (tmp / "rt_proxy_mock.html").write_text(
                f"""<!doctype html><html><head><meta charset="utf-8">
                <script type="importmap">{imap_proxy}</script></head><body>
                <script type="module">
                let out;
                try {{
                    const m = await import("./clean.js?proxy=1");
                    out = String(m.runProtectedCodec("AUTHORIZED_CALL", [0x5B, 0x58]));
                }} catch (e) {{
                    out = "POISONED:" + String(e);
                }}
                document.body.textContent = "PX_OUT:" + out;
                </script></body></html>""",
                encoding="utf-8",
            )

            rt_raw = _run_html_in_v8(tmp, "rt_clean_and_hooks.html")
            self.assertTrue(rt_raw.startswith("RT_OUT:"), rt_raw)
            rt_data = json.loads(rt_raw[len("RT_OUT:"):])

            expected_valid = "PBP_SKIN_V4_HEADER:9:BedrockWorld:function"
            self.assertEqual(rt_data["clean"], expected_valid)
            self.assertNotEqual(
                rt_data["singleLineHook"],
                expected_valid,
                "Single-line surgical hook injection (no newlines) MUST silently poison VM execution!",
            )
            self.assertFalse(
                rt_data["directProbeLeaked"],
                "Direct 0..N function-table probing without encrypted OP_CLOSURE capability tokens must never unlock inner functions!",
            )
            self.assertNotEqual(
                rt_data["nodeSim"],
                expected_valid,
                "Node.js harness simulation (process.versions.node) MUST silently poison VM execution!",
            )
            self.assertNotEqual(
                rt_data["selectiveSpoof"],
                expected_valid,
                "Selective Function.prototype.toString spoofing MUST silently poison VM execution!",
            )

            px_raw = _run_html_in_v8(tmp, "rt_proxy_mock.html")
            self.assertTrue(px_raw.startswith("PX_OUT:"), px_raw)
            self.assertNotEqual(
                px_raw[len("PX_OUT:"):],
                expected_valid,
                "Auto-vivifying ES6 Proxy mock on @minecraft/server MUST silently poison VM execution!",
            )


if __name__ == "__main__":
    unittest.main()
