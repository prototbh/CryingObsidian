from __future__ import annotations

import base64
from dataclasses import dataclass
from functools import partial
import hashlib
import hmac
import http.server
import json
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest import mock
import zlib

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from crying_obsidian import ast_nodes as ast
from crying_obsidian.armor import _VANILLA_MOLANG_VARS
from crying_obsidian.codegen import generate_js
from crying_obsidian.detector import detect_bytes
from crying_obsidian.packager import decrypt_target, process_target
from crying_obsidian.parser import parse_js
from crying_obsidian.pipeline import obfuscate_source
from crying_obsidian.rng import BuildRNG
from crying_obsidian.vault import (
    VAULT_MAGIC_V3,
    VAULT_MAGIC_V4,
    VaultDecryptionError,
    _derive_keys_v3,
    chacha20_xor,
    detect_vault_version,
    seal_vault_blob,
    unseal_vault_blob,
)
from crying_obsidian.verifier import verify_obfuscated_output
from tests.test_crying_obsidian import EDGE_PATH, _QuietJSHandler, _run_html_in_v8


@dataclass
class SecurityEvaluation:
    scenario: str
    attack_detected: bool
    attack_prevented: bool
    useful_info_recovered: bool
    program_broken: bool
    false_positive: bool
    legitimate_execution_successful: bool
    error_code: str = ""
    leaked_items: int = 0


REPRESENTATIVE_BEDROCK_SUITE_JS = r"""
import { world, system } from "@minecraft/server";
import { ActionFormData, ModalFormData } from "@minecraft/server-ui";

const SECRET_REALM_BANNER = "§5§l[CO_ADVERSARIAL_SECRET_ALPHA_9941]";
const SECRET_PROP_KEY = "co_adv:vault_checksum";
const FLOAT_THRESHOLD = 0.875;
const U32_MAX_SENTINEL = 0xffffffff;
const BIGINT_MASK = 0x123456789abcdef0n;

let vmOnlyCounter = 100;
let crossVmAccumulator = 7;

function helperInVmA(bytes, scale = 3) {
    const view = new Uint16Array(bytes.length);
    let acc = 0;
    for (let i = 0; i < bytes.length; i++) {
        view[i] = ((bytes[i] ^ 0x5a) * scale) & 0xffff;
        acc = (acc + view[i]) | 0;
    }
    return { acc, len: view.length, overMax: acc > U32_MAX_SENTINEL };
}

function helperInVmB(x) {
    crossVmAccumulator += x;
    return crossVmAccumulator;
}

function CustomPacketBuilder(tag) {
    this.tag = tag;
}

function onPlayerTickHandler(ev) {
    vmOnlyCounter += 1;
    ev.player.setDynamicProperty(SECRET_PROP_KEY, vmOnlyCounter);
}

class ScoreFormatter {
    constructor(prefix) {
        this.prefix = prefix;
    }
    format(score, ratio) {
        const passed = ratio >= FLOAT_THRESHOLD;
        return `${this.prefix}:${score}:${passed}`;
    }
}

export function verifyPeerFunctionIdentity() {
    const ref1 = onPlayerTickHandler;
    const ref2 = onPlayerTickHandler;
    world.afterEvents.playerSpawn.subscribe(ref1);
    const unsubbed = world.afterEvents.playerSpawn.unsubscribe(ref2);
    const pkt = new CustomPacketBuilder("PKT_OK");
    return {
        sameIdentity: ref1 === ref2,
        unsubbed,
        instanceCheck: pkt instanceof CustomPacketBuilder,
        pktTag: pkt.tag,
    };
}

export function runComprehensiveMatrix(inputBytes, mode) {
    const closures = [];
    for (let i = 0; i < 4; i++) {
        closures.push((delta) => (i * 10) + delta);
    }
    const closureSum = closures.reduce((s, fn, idx) => s + fn(idx), 0);

    const mesh = helperInVmA(new Uint8Array(inputBytes), 5);
    const cross = helperInVmB(11);

    let loopAcc = 0;
    let w = 3;
    while (w > 0) {
        loopAcc += w;
        w--;
    }
    do {
        loopAcc += 2;
    } while (w > 0);

    const dict = { alpha: 4, beta: 9, gamma: 16 };
    let keyTotal = 0;
    for (const k in dict) {
        if (k === "beta") continue;
        keyTotal += dict[k];
    }

    let switchOut = "none";
    switch (mode) {
        case 1:
            switchOut = "one";
            break;
        case 2:
            switchOut = "two";
            break;
        default:
            switchOut = "other";
            break;
    }

    let recoveredErr = "";
    let finallyCount = 0;
    try {
        try {
            if (mode === -1) {
                throw new TypeError("expected_inner_error");
            }
            recoveredErr = "no_err";
        } finally {
            finallyCount += 1;
        }
    } catch (err) {
        recoveredErr = `caught:${err.message}`;
    } finally {
        finallyCount += 10;
    }

    const f64 = new Float64Array([0.25, 0.625, 0.125]);
    const dv = new DataView(f64.buffer);
    const fSum = dv.getFloat64(0, true) + dv.getFloat64(8, true) + dv.getFloat64(16, true);
    const negZero = -0.0;
    const isNegZero = Object.is(negZero, -0);
    const bigHex = (BIGINT_MASK ^ 0x0f0f0f0f0f0f0f0fn).toString(16);

    const fmt = new ScoreFormatter(SECRET_REALM_BANNER);
    return {
        closureSum,
        meshAcc: mesh.acc,
        meshOver: mesh.overMax,
        cross,
        loopAcc,
        keyTotal,
        switchOut,
        recoveredErr,
        finallyCount,
        fSum,
        isNegZero,
        bigHex,
        formatted: fmt.format(mesh.acc + closureSum, fSum),
    };
}

export async function runAsyncModalWorkflow(player, selectionIdx = 1) {
    const form = new ActionFormData().title(SECRET_REALM_BANNER).button("OptA").button("OptB");
    const modal = new ModalFormData().title("Config");
    void modal;
    const res = await form.show(player);
    if (res?.canceled) {
        return { ok: false };
    }
    const chosen = await Promise.resolve((res.selection ?? selectionIdx) * 100 + helperInVmB(1));
    const delayed = await new Promise((resolve) => {
        system.runTimeout(() => resolve(chosen + 5), 1);
    });
    player.setDynamicProperty(SECRET_PROP_KEY, delayed);
    return { ok: true, delayed };
}
"""


def _build_bedrock_mock_modules(include_module_tag_override: bool = False) -> Tuple[str, str]:
    srv_js = """
    const _subs = new Set();
    const _player = {
        name: "TestPlayer",
        props: {},
        setDynamicProperty(k, v) {
            if (this !== _player) throw new TypeError("Invalid this on setDynamicProperty");
            this.props[k] = v;
        }
    };
    export const world = {
        id: "Overworld",
        getDynamicProperty(k) { return globalThis.__WORLD_DYN_KEY?.[k]; },
        getAllPlayers() { return [_player]; },
        afterEvents: {
            playerSpawn: {
                subscribe(fn) { _subs.add(fn); return fn; },
                unsubscribe(fn) { return _subs.delete(fn); },
                _fire() { for (const fn of _subs) fn({ player: _player }); }
            }
        }
    };
    export const system = {
        runTimeout(fn, ticks) { fn(); return 1; },
        runInterval(fn, ticks) { return 2; }
    };
    """
    ui_js = """
    export class ActionFormData {
        constructor() { this._t = ""; this._btns = []; }
        title(t) { this._t = t; return this; }
        button(b) { this._btns.push(b); return this; }
        async show(p) { return { canceled: false, selection: 1 }; }
    }
    export class ModalFormData {
        title(t) { this._t = t; return this; }
        async show(p) { return { canceled: false, formValues: ["ok"] }; }
    }
    """
    return srv_js, ui_js


class AdversarialSecurityTests(unittest.TestCase):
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

    def test_csprng_fork_isolation_and_nonce_uniqueness(self) -> None:
        root = BuildRNG("adversarial_csprng_seed", "root")
        nonces = {root.unique_nonce12(f"stream_{i}") for i in range(128)}
        self.assertEqual(len(nonces), 128, "All 96-bit nonces across a build must be unique")

        fork_a = root.fork("vm_0")
        fork_b = root.fork("vm_1")
        key_a = fork_a.derive_domain_key("master", 32)
        key_b = fork_b.derive_domain_key("master", 32)
        self.assertEqual(len(key_a), 32)
        self.assertNotEqual(key_a, key_b)

        child_nonce = fork_a.unique_nonce12("bc")
        self.assertIn(child_nonce, root._nonce_registry)

    def test_vault_v4_and_legacy_v3_recovery_and_tamper_matrix(self) -> None:
        payload = b"export function bedrockMain() { return 'authentic_source'; }\n"
        key = "OwnerVault#RecoveryKey$2026"

        blob_v4 = seal_vault_blob(payload, ".js", key, iterations=60_000)
        self.assertTrue(blob_v4.startswith(VAULT_MAGIC_V4))
        self.assertEqual(detect_vault_version(blob_v4), "COVAULT4")
        self.assertEqual(unseal_vault_blob(blob_v4, key), (payload, ".js"))

        with self.assertRaises(VaultDecryptionError):
            unseal_vault_blob(blob_v4, "WrongRecoveryKey")

        for mutate_offset in (0, 9, 14, 30, 50, len(blob_v4) - 1):
            corrupted = bytearray(blob_v4)
            corrupted[mutate_offset] ^= 0x01
            with self.assertRaises(VaultDecryptionError):
                unseal_vault_blob(bytes(corrupted), key)

        with self.assertRaises(VaultDecryptionError):
            unseal_vault_blob(blob_v4[:20], key)

        salt_v3 = b"L" * 16
        nonce_v3 = b"N" * 12
        enc_v3, mac_v3 = _derive_keys_v3("LegacyOwnerKey#2025", salt_v3)
        inner_v3 = struct.pack("<H", 3) + b".js" + payload
        ct_v3 = chacha20_xor(enc_v3, nonce_v3, zlib.compress(inner_v3, level=9), initial_counter=1)
        hdr_v3 = VAULT_MAGIC_V3 + salt_v3 + nonce_v3
        tag_v3 = hmac.new(mac_v3, hdr_v3 + ct_v3, hashlib.sha256).digest()
        blob_v3 = hdr_v3 + tag_v3 + ct_v3

        self.assertEqual(detect_vault_version(blob_v3), "COVAULT3")
        self.assertEqual(unseal_vault_blob(blob_v3, "LegacyOwnerKey#2025"), (payload, ".js"))
        with self.assertRaises(VaultDecryptionError):
            unseal_vault_blob(blob_v3, "WrongLegacyKey")

        rep_v4 = detect_bytes(blob_v4, "backup.covault", check_local_vault=False)
        rep_v3 = detect_bytes(blob_v3, "legacy.covault", check_local_vault=False)
        self.assertTrue(rep_v4.detected)
        self.assertTrue(rep_v3.detected)

    def test_static_ast_and_constant_extraction_zero_leakage(self) -> None:
        obf_l5, stats = obfuscate_source(
            REPRESENTATIVE_BEDROCK_SUITE_JS,
            level=5,
            seed="static_extraction_audit_seed",
            filename="scripts/main.js",
        )
        self.assertEqual(verify_obfuscated_output(obf_l5, stats), [])
        self.assertGreaterEqual(stats.vm_partitions, 2)

        sensitive_markers = (
            "CO_ADVERSARIAL_SECRET_ALPHA_9941",
            "co_adv:vault_checksum",
            "0.875",
            "123456789abcdef0",
            "4294967295",
            "0xffffffff",
            "helperInVmA",
            "helperInVmB",
            "CustomPacketBuilder",
            "onPlayerTickHandler",
            "vmOnlyCounter",
            "crossVmAccumulator",
            "PKT_OK",
            "expected_inner_error",
            "CO4::",
            "[CO:",
            "E_INTEGRITY",
            "E_AUTH",
            "E_CAP",
        )
        for marker in sensitive_markers:
            self.assertNotIn(marker, obf_l5, f"Static inspection leaked sensitive constant/symbol {marker!r}")

        prog = parse_js(obf_l5)

        float_literals = [
            n for n in ast.walk_ast(prog)
            if isinstance(n, ast.NumericLiteral) and not n.is_int
        ]
        self.assertEqual(float_literals, [], f"Expected 0 outer float literals (OP_IMM_F64 must encrypt all floats), found {float_literals}")

        bigint_literals = [n for n in ast.walk_ast(prog) if isinstance(n, ast.BigIntLiteral)]
        self.assertEqual(bigint_literals, [], "Expected 0 outer BigInt literals (OP_BIGINT must encrypt all BigInts)")

        nested_tuple_tables = [
            n for n in ast.walk_ast(prog)
            if isinstance(n, ast.ArrayExpression)
            and len(n.elements) >= 3
            and all(isinstance(el, ast.ArrayExpression) and len(el.elements) == 4 for el in n.elements)
        ]
        self.assertEqual(
            nested_tuple_tables,
            [],
            "Plaintext/XOR-masked 4-tuple FN_META tables must be eliminated in favor of ChaCha20-HMAC + capability-ARX binary containers!",
        )

        vm_switches = [
            n for n in ast.walk_ast(prog)
            if isinstance(n, ast.SwitchStatement) and len(n.cases) >= 100
        ]
        self.assertGreaterEqual(len(vm_switches), stats.vm_partitions)
        for sw in vm_switches:
            sw_code = generate_js(sw)
            for proto_method in (".push(", ".pop(", ".splice(", ".slice(", ".join("):
                self.assertNotIn(
                    proto_method,
                    sw_code,
                    f"VM switch handlers must not call hookable Array.prototype{proto_method}",
                )

    @unittest.skipUnless(EDGE_PATH.exists(), "Headless Edge V8 runtime not present")
    def test_l1_through_l5_multi_seed_functional_parity_in_v8(self) -> None:
        srv_js, ui_js = _build_bedrock_mock_modules()
        b_srv = base64.b64encode(srv_js.encode("utf-8")).decode("ascii")
        b_ui = base64.b64encode(ui_js.encode("utf-8")).decode("ascii")
        imap = json.dumps({
            "imports": {
                "@minecraft/server": f"data:text/javascript;base64,{b_srv}",
                "@minecraft/server-ui": f"data:text/javascript;base64,{b_ui}",
            }
        })

        variants = [("orig", REPRESENTATIVE_BEDROCK_SUITE_JS)]
        for lvl in (1, 2, 3, 4, 5):
            for seed_idx in range(2):
                code, st = obfuscate_source(
                    REPRESENTATIVE_BEDROCK_SUITE_JS,
                    level=lvl,
                    seed=f"matrix_L{lvl}_s{seed_idx}",
                    filename="scripts/main.js",
                )
                self.assertEqual(verify_obfuscated_output(code, st), [])
                variants.append((f"L{lvl}_s{seed_idx}", code))

        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            for tag, code in variants:
                (tmp / f"m_{tag}.js").write_text(code, encoding="utf-8")

            tags = [t for t, _ in variants]
            (tmp / "parity.html").write_text(
                f"""<!doctype html><html><head><meta charset="utf-8">
                <script type="importmap">{imap}</script></head><body>
                <script type="module">
                const srv = await import("@minecraft/server");
                const out = {{}};
                for (const tag of {json.dumps(tags)}) {{
                    try {{
                        const p = srv.world.getAllPlayers()[0];
                        p.props = {{}};
                        const mod = await import("./m_" + tag + ".js");
                        const idRes = mod.verifyPeerFunctionIdentity();
                        const m1 = mod.runComprehensiveMatrix([0x5b, 0x58, 0x10, 0xff], 2);
                        const mErr = mod.runComprehensiveMatrix([0x5a], -1);
                        const aRes = await mod.runAsyncModalWorkflow(p, 1);
                        out[tag] = {{ ok: true, idRes, m1, mErr, aRes, prop: p.props["co_adv:vault_checksum"] }};
                    }} catch (e) {{
                        out[tag] = {{ ok: false, err: String(e) }};
                    }}
                }}
                document.body.textContent = "PARITY:" + JSON.stringify(out);
                </script></body></html>""",
                encoding="utf-8",
            )
            raw = _run_html_in_v8(tmp, "parity.html")
            self.assertTrue(raw.startswith("PARITY:"), raw)
            data = json.loads(raw[len("PARITY:"):])

            orig = data["orig"]
            self.assertTrue(orig["ok"], orig)
            self.assertEqual(orig["idRes"], {
                "sameIdentity": True,
                "unsubbed": True,
                "instanceCheck": True,
                "pktTag": "PKT_OK",
            })
            self.assertTrue(orig["m1"]["isNegZero"])
            self.assertEqual(orig["mErr"]["recoveredErr"], "caught:expected_inner_error")
            self.assertEqual(orig["mErr"]["finallyCount"], 11)

            for tag in tags[1:]:
                self.assertTrue(data[tag]["ok"], f"Regression at {tag}: {data[tag]}")
                self.assertEqual(data[tag], orig, f"Behavioral divergence at {tag}!")

    @unittest.skipUnless(EDGE_PATH.exists(), "Headless Edge V8 runtime not present")
    def test_adversarial_attack_and_classification_matrix_in_v8(self) -> None:
        srv_js, ui_js = _build_bedrock_mock_modules()
        b_srv = base64.b64encode(srv_js.encode("utf-8")).decode("ascii")
        b_ui = base64.b64encode(ui_js.encode("utf-8")).decode("ascii")
        imap = json.dumps({
            "imports": {
                "@minecraft/server": f"data:text/javascript;base64,{b_srv}",
                "@minecraft/server-ui": f"data:text/javascript;base64,{b_ui}",
            }
        })

        clean_l5, st = obfuscate_source(
            REPRESENTATIVE_BEDROCK_SUITE_JS,
            level=5,
            seed="adv_matrix_seed_2026",
            filename="scripts/main.js",
        )
        self.assertEqual(verify_obfuscated_output(clean_l5, st), [])

        locked_l5, st_lk = obfuscate_source(
            REPRESENTATIVE_BEDROCK_SUITE_JS,
            level=5,
            seed="adv_locked_seed_2026",
            filename="scripts/main.js",
            pack_key="AuthorizedWorldSecret#99",
            key_prop="co_adv:world_key",
        )
        self.assertEqual(verify_obfuscated_output(locked_l5, st_lk), [])

        prog = parse_js(clean_l5)
        vm_names = [
            stmt.id.name
            for stmt in prog.body
            if isinstance(stmt, ast.FunctionDeclaration)
            and stmt.id is not None
            and any(isinstance(n, ast.SwitchStatement) and len(n.cases) >= 100 for n in ast.walk_ast(stmt))
        ]
        self.assertGreaterEqual(len(vm_names), 2)

        b64_matches = list(re.finditer(r'"([A-Za-z0-9!#$%&()*+,\-./:;<=>?@\[\]\^_{|}~]{240,})"', clean_l5))
        self.assertGreaterEqual(len(b64_matches), 3)
        target_span = b64_matches[1].span(1)
        orig_blob_str = clean_l5[target_span[0]:target_span[1]]
        flipped_char = (
            orig_blob_str[10]
            if orig_blob_str[40] != orig_blob_str[10]
            else orig_blob_str[11]
        )
        mutated_ct_js = (
            clean_l5[:target_span[0] + 40]
            + flipped_char
            + clean_l5[target_span[0] + 41:]
        )

        sw_pos = clean_l5.find("switch(")
        in_vm_hooked_js = clean_l5[:sw_pos] + "void 0;" + clean_l5[sw_pos:]

        cap_probe_js = clean_l5 + f";\nexport const __vms=[{','.join(vm_names)}];"

        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            (tmp / "clean.js").write_text(clean_l5, encoding="utf-8")
            (tmp / "locked.js").write_text(locked_l5, encoding="utf-8")
            (tmp / "mutated_ct.js").write_text(mutated_ct_js, encoding="utf-8")
            (tmp / "in_vm_hooked.js").write_text(in_vm_hooked_js, encoding="utf-8")
            (tmp / "cap_probe.js").write_text(cap_probe_js, encoding="utf-8")

            (tmp / "adv_harness.html").write_text(
                f"""<!doctype html><html><head><meta charset="utf-8">
                <script type="importmap">{imap}</script></head><body>
                <script type="module">
                try {{
                const srv = await import("@minecraft/server");
                const p = srv.world.getAllPlayers()[0];
                const report = {{}};

                {{
                    const m = await import("./clean.js?post_hook=1");
                    const intercepted = [];
                    const origPush = Array.prototype.push;
                    const origPop = Array.prototype.pop;
                    const origSplice = Array.prototype.splice;
                    const origFcc = String.fromCharCode;
                    Array.prototype.push = function(...a) {{ origPush.call(intercepted, ["push", ...a]); return origPush.apply(this, a); }};
                    Array.prototype.pop = function() {{ const r = origPop.call(this); origPush.call(intercepted, ["pop", r]); return r; }};
                    Array.prototype.splice = function(...a) {{ origPush.call(intercepted, ["splice", ...a]); return origSplice.apply(this, a); }};
                    String.fromCharCode = function(...a) {{ const s = origFcc(...a); origPush.call(intercepted, ["fcc", s]); return s; }};
                    try {{
                        const out = m.runComprehensiveMatrix([0x5b, 0x58], 1);
                        const leakedSecretInHooks = intercepted.some(
                            entry => entry.some(item => typeof item === "string" && item.includes("CO_ADVERSARIAL_SECRET_ALPHA_9941"))
                        );
                        const leakedFccCalls = intercepted.filter(e => e[0] === "fcc").length;
                        report.postBootPrototypeHook = {{
                            ok: out.formatted.includes("CO_ADVERSARIAL_SECRET_ALPHA_9941"),
                            leakedSecretInHooks,
                            leakedFccCalls,
                        }};
                    }} finally {{
                        Array.prototype.push = origPush;
                        Array.prototype.pop = origPop;
                        Array.prototype.splice = origSplice;
                        String.fromCharCode = origFcc;
                    }}
                }}

                {{
                    p.props = {{}};
                    try {{
                        const mc = await import("./mutated_ct.js");
                        mc.runComprehensiveMatrix([1], 1);
                        report.ciphertextTamper = {{ prevented: false, code: "NONE", propsMutated: Object.keys(p.props).length }};
                    }} catch (e) {{
                        report.ciphertextTamper = {{ prevented: true, code: String(e.message || e), propsMutated: Object.keys(p.props).length }};
                    }}
                }}

                {{
                    p.props = {{}};
                    try {{
                        const mh = await import("./in_vm_hooked.js");
                        mh.runComprehensiveMatrix([1], -1);
                        report.inVmSurgicalHook = {{ prevented: false, code: "NONE" }};
                    }} catch (e) {{
                        report.inVmSurgicalHook = {{ prevented: true, code: String(e.message || e) }};
                    }}
                }}

                {{
                    const mp = await import("./cap_probe.js");
                    let capErrors = 0;
                    let anyLeaked = false;
                    for (const vmFn of mp.__vms) {{
                        for (const guess of [0, 1, 2, 3, 0x10001, 0xdeadbeef, "bad_type"]) {{
                            try {{
                                const r = await vmFn(guess, void 0, [[1], 1], null);
                                if (typeof r === "string" && r.includes("CO_ADVERSARIAL_SECRET_ALPHA_9941")) anyLeaked = true;
                            }} catch (e) {{
                                if (String(e.message || e) === "[CO:E_CAP]") capErrors++;
                            }}
                        }}
                    }}
                    report.capabilityFuzz = {{ capErrors, anyLeaked, expectedErrors: mp.__vms.length * 7 }};
                }}

                {{
                    p.props = {{}};
                    delete globalThis.__WORLD_DYN_KEY;
                    const ml = await import("./locked.js");
                    let missingCode = "";
                    let wrongCode = "";
                    let validOk = false;
                    try {{
                        ml.runComprehensiveMatrix([0x5b], 1);
                    }} catch (e) {{
                        missingCode = String(e.message || e);
                    }}
                    globalThis.__WORLD_DYN_KEY = {{ "co_adv:world_key": "AttackerWrongGuess#00" }};
                    try {{
                        await ml.runAsyncModalWorkflow(p, 1);
                    }} catch (e) {{
                        wrongCode = String(e.message || e);
                    }}
                    const propsAfterFailedAuth = Object.keys(p.props).length;
                    globalThis.__WORLD_DYN_KEY = {{ "co_adv:world_key": "AuthorizedWorldSecret#99" }};
                    const unlockedOut = await ml.runAsyncModalWorkflow(p, 1);
                    validOk = unlockedOut.ok === true && p.props["co_adv:vault_checksum"] === unlockedOut.delayed;
                    delete globalThis.__WORLD_DYN_KEY;
                    report.packKeyLifecycle = {{ missingCode, wrongCode, propsAfterFailedAuth, validOk }};
                }}

                {{
                    const origObjTs = Object.prototype.toString;
                    Object.prototype.toString = function() {{ return "[object QuickJSNativeModule]"; }};
                    try {{
                        const m = await import("./clean.js?plain_check=1");
                        const res = m.verifyPeerFunctionIdentity();
                        report.noModuleTagFalsePositive = {{
                            plainTag: Object.prototype.toString.call(srv),
                            ok: res.sameIdentity && res.unsubbed && res.instanceCheck,
                        }};
                    }} finally {{
                        Object.prototype.toString = origObjTs;
                    }}
                }}

                document.body.textContent = "ADV_REPORT:" + JSON.stringify(report);
                }} catch (topErr) {{
                    document.body.textContent = "TOP_ERR:" + String(topErr && (topErr.stack || topErr));
                }}
                </script></body></html>""",
                encoding="utf-8",
            )

            raw = _run_html_in_v8(tmp, "adv_harness.html")
            self.assertTrue(raw.startswith("ADV_REPORT:"), raw)
            rep = json.loads(raw[len("ADV_REPORT:"):])

            evaluations = [
                SecurityEvaluation(
                    scenario="post_boot_prototype_hooking",
                    attack_detected=False,
                    attack_prevented=(not rep["postBootPrototypeHook"]["leakedSecretInHooks"] and rep["postBootPrototypeHook"]["leakedFccCalls"] == 0),
                    useful_info_recovered=rep["postBootPrototypeHook"]["leakedSecretInHooks"],
                    program_broken=not rep["postBootPrototypeHook"]["ok"],
                    false_positive=False,
                    legitimate_execution_successful=rep["postBootPrototypeHook"]["ok"],
                    leaked_items=rep["postBootPrototypeHook"]["leakedFccCalls"],
                ),
                SecurityEvaluation(
                    scenario="ciphertext_bitflip_integrity",
                    attack_detected=rep["ciphertextTamper"]["code"] in ("[CO:E_INTEGRITY]", "[CO:E_DATA]"),
                    attack_prevented=rep["ciphertextTamper"]["prevented"] and rep["ciphertextTamper"]["propsMutated"] == 0,
                    useful_info_recovered=False,
                    program_broken=False,
                    false_positive=False,
                    legitimate_execution_successful=False,
                    error_code=rep["ciphertextTamper"]["code"],
                ),
                SecurityEvaluation(
                    scenario="in_vm_surgical_hook",
                    attack_detected=(rep["inVmSurgicalHook"]["code"] == "[CO:E_INTEGRITY]"),
                    attack_prevented=rep["inVmSurgicalHook"]["prevented"],
                    useful_info_recovered=False,
                    program_broken=False,
                    false_positive=False,
                    legitimate_execution_successful=False,
                    error_code=rep["inVmSurgicalHook"]["code"],
                ),
                SecurityEvaluation(
                    scenario="capability_token_probing",
                    attack_detected=(rep["capabilityFuzz"]["capErrors"] == rep["capabilityFuzz"]["expectedErrors"]),
                    attack_prevented=(not rep["capabilityFuzz"]["anyLeaked"]),
                    useful_info_recovered=rep["capabilityFuzz"]["anyLeaked"],
                    program_broken=False,
                    false_positive=False,
                    legitimate_execution_successful=False,
                    error_code="[CO:E_CAP]",
                ),
                SecurityEvaluation(
                    scenario="pack_key_auth_and_non_destructive_retry",
                    attack_detected=(
                        rep["packKeyLifecycle"]["missingCode"] == "[CO:E_KEY]"
                        and rep["packKeyLifecycle"]["wrongCode"] == "[CO:E_AUTH]"
                    ),
                    attack_prevented=(rep["packKeyLifecycle"]["propsAfterFailedAuth"] == 0),
                    useful_info_recovered=False,
                    program_broken=not rep["packKeyLifecycle"]["validOk"],
                    false_positive=False,
                    legitimate_execution_successful=rep["packKeyLifecycle"]["validOk"],
                    error_code=f"{rep['packKeyLifecycle']['missingCode']}->{rep['packKeyLifecycle']['wrongCode']}",
                ),
            ]

            for ev in evaluations:
                self.assertTrue(ev.attack_prevented, f"Attack was NOT prevented in {ev}")
                self.assertFalse(ev.useful_info_recovered, f"Useful secret leaked in {ev}")
                self.assertFalse(ev.program_broken, f"Legitimate program broke in {ev}")
                self.assertFalse(ev.false_positive, f"False positive occurred in {ev}")

            self.assertTrue(evaluations[1].attack_detected, evaluations[1])
            self.assertTrue(evaluations[2].attack_detected, evaluations[2])
            self.assertTrue(evaluations[3].attack_detected, evaluations[3])
            self.assertTrue(evaluations[4].attack_detected, evaluations[4])
            self.assertTrue(evaluations[0].legitimate_execution_successful)
            self.assertTrue(evaluations[4].legitimate_execution_successful)
            self.assertTrue(rep["noModuleTagFalsePositive"]["ok"])

    @unittest.skipUnless(EDGE_PATH.exists(), "Headless Edge V8 runtime not present")
    def test_jitless_quickjs_watchdog_throughput_and_offhand_molang_whitelist(self) -> None:
        required_offhand_vars = {
            "first_person_item_rotation_factor",
            "offhand_melee_spear_equipped",
            "melee_spear_equipped",
            "tp_melee_spear_base_arm_rotation_x",
            "tp_melee_spear_attack_item_rotation_x",
            "fp_melee_spear_attack_item_position_x",
            "fp_melee_spear_attack_item_position_y",
            "fp_melee_spear_attack_item_position_z",
            "fp_melee_spear_attack_item_rotation_y",
            "fp_melee_spear_attack_item_rotation_z",
            "short_arm_offset_right",
        }
        self.assertTrue(required_offhand_vars.issubset(_VANILLA_MOLANG_VARS))

        compute_workload_js = r"""
        function quantizeRgb(r, g, b) {
            return (((b * 63 + 127) / 255 | 0) << 12)
                 | (((g * 63 + 127) / 255 | 0) << 6)
                 | ((r * 63 + 127) / 255 | 0);
        }

        function rangeDecodeStream(stream, bitCount) {
            let range = 0xffffffff;
            let code = ((stream[0] << 24) | (stream[1] << 16) | (stream[2] << 8) | stream[3]) >>> 0;
            let rPos = 4;
            const probs = new Uint16Array(64);
            probs.fill(1024);

            const decodeBit = (idx) => {
                if (range < 0x01000000) {
                    range = (range * 256) >>> 0;
                    code = (code * 256 + (rPos < stream.length ? stream[rPos++] : 0)) >>> 0;
                }
                const ttt = probs[idx];
                const bound = ((range >>> 11) * ttt) >>> 0;
                if (code < bound) {
                    range = bound;
                    probs[idx] = ttt + ((2048 - ttt) >>> 5);
                    return 0;
                }
                range = (range - bound) >>> 0;
                code = (code - bound) >>> 0;
                probs[idx] = ttt - (ttt >>> 5);
                return 1;
            };

            const out = [];
            let state = 1;
            for (let i = 0; i < bitCount; i++) {
                const bit = decodeBit((state + i) & 63);
                state = ((state << 1) | bit) & 255;
                if ((i & 7) === 7) out.push(state);
            }
            return out;
        }

        export function runHeavySkinTick(seedByte) {
            const stream = new Uint8Array(512);
            for (let i = 0; i < stream.length; i++) {
                stream[i] = ((i * 73) ^ (seedByte * 37) ^ 0x5a) & 0xff;
            }
            const decoded = rangeDecodeStream(stream, 24000);
            const w = 32, h = 32;
            const grid = new Int32Array(w * h);
            for (let i = 0; i < w * h; i++) {
                const v = decoded[i % decoded.length];
                grid[i] = quantizeRgb(v, (v * 3) & 255, (v * 7) & 255);
            }
            const buckets = Array.from({ length: 16 }, () => []);
            for (let y = 0; y < h; y++) {
                for (let x = 0; x < w; x++) {
                    const c = grid[y * w + x];
                    buckets[c & 15].push({ x, y, c });
                }
            }
            let acc = 0;
            while (buckets.some((q) => q.length > 0)) {
                const order = buckets
                    .map((q, idx) => ({ idx, len: q.length }))
                    .filter((o) => o.len > 0)
                    .sort((a, b) => b.len - a.len);
                for (let i = 0; i < order.length && i < 4; i++) {
                    const item = buckets[order[i].idx].shift();
                    acc = (acc + item.c + item.x * 3 + item.y * 5) | 0;
                }
            }
            return { acc, outLen: decoded.length };
        }
        """

        obf_l5, stats = obfuscate_source(
            compute_workload_js,
            level=5,
            seed="watchdog_jitless_regression_2026",
            filename="scripts/heavy_skin.js",
            anti_beautify=True,
        )
        self.assertEqual(verify_obfuscated_output(obf_l5, stats), [])
        self.assertEqual(stats.vm_fallback_functions, 0, "100% of compute functions must stay virtualized")

        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            (tmp / "orig.js").write_text(compute_workload_js, encoding="utf-8")
            (tmp / "obf.js").write_text(obf_l5, encoding="utf-8")
            (tmp / "jitless.html").write_text(
                """<!doctype html><html><head><meta charset="utf-8">
                <script>Function.prototype.toString = function() { return "function () {\\n    [native code]\\n}"; };</script>
                </head><body><pre id="out"></pre><script type="module">
                import * as orig from "./orig.js";
                import * as obf from "./obf.js";
                const expected = orig.runHeavySkinTick(19);
                const t0 = performance.now();
                const actual = obf.runHeavySkinTick(19);
                const elapsedMs = performance.now() - t0;
                document.getElementById("out").textContent = JSON.stringify({
                    eq: expected.acc === actual.acc && expected.outLen === actual.outLen,
                    elapsedMs,
                    expected,
                    actual,
                });
                </script></body></html>""",
                encoding="utf-8",
            )

            profile_dir = tmp / "edge_jitless"
            handler_cls = partial(_QuietJSHandler, directory=str(tmp))
            httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
            port = httpd.server_address[1]
            threading.Thread(target=httpd.serve_forever, daemon=True).start()
            try:
                proc = subprocess.run(
                    [
                        str(EDGE_PATH),
                        "--headless=new",
                        "--no-sandbox",
                        "--disable-gpu",
                        "--js-flags=--jitless",
                        "--virtual-time-budget=25000",
                        f"--user-data-dir={profile_dir.as_posix()}",
                        "--dump-dom",
                        f"http://127.0.0.1:{port}/jitless.html",
                    ],
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    timeout=35,
                )
            finally:
                httpd.shutdown()
                httpd.server_close()

            dom = proc.stdout
            s_idx = dom.find('<pre id="out">')
            e_idx = dom.find("</pre>")
            self.assertNotEqual(s_idx, -1, dom[:500])
            res = json.loads(dom[s_idx + len('<pre id="out">'):e_idx])
            self.assertTrue(res["eq"], res)
            self.assertLess(
                res["elapsedMs"],
                1500.0,
                f"Non-JIT (--jitless) L5 tight loop exceeded Watchdog budget: {res['elapsedMs']:.1f}ms",
            )


if __name__ == "__main__":
    unittest.main()
