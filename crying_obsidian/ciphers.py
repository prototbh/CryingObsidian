from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
import hmac
import struct
from typing import Dict, List, Optional, Sequence, Tuple

from . import ast_nodes as ast
from .parser import parse_js
from .rng import BuildRNG, NameGenerator, hkdf_expand_sha256
from .vault import chacha20_xor

_SAFE_ALPHABET_POOL = (
    "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
    "abcdefghijklmnopqrstuvwxyz"
    "0123456789"
    "!#$%&()*+,-./:;<=>?@[]^_{|}~"
)

_MARSAGLIA_XORSHIFT_TRIPLES: Tuple[Tuple[int, int, int], ...] = (
    (13, 17, 5), (7, 9, 8), (6, 21, 7), (9, 21, 16),
    (11, 19, 8), (5, 17, 13), (3, 23, 14), (7, 13, 6),
    (9, 5, 14), (15, 19, 6), (11, 5, 12), (2, 19, 15),
    (14, 13, 15), (4, 15, 21), (8, 13, 9), (12, 25, 17),
    (5, 9, 7), (3, 11, 16), (10, 9, 21), (1, 7, 9),
)


def imul32(a: int, b: int) -> int:
    return ((a & 0xFFFFFFFF) * (b & 0xFFFFFFFF)) & 0xFFFFFFFF


def rotl32(val: int, shift: int) -> int:
    shift &= 31
    val &= 0xFFFFFFFF
    if shift == 0:
        return val
    return (((val << shift) & 0xFFFFFFFF) | (val >> (32 - shift))) & 0xFFFFFFFF


def rol8(val: int, shift: int) -> int:
    shift &= 7
    val &= 0xFF
    if shift == 0:
        return val
    return ((val << shift) | (val >> (8 - shift))) & 0xFF


def ror8(val: int, shift: int) -> int:
    shift &= 7
    val &= 0xFF
    if shift == 0:
        return val
    return ((val >> shift) | (val << (8 - shift))) & 0xFF


def random_hull_dobell_lcg(rng: BuildRNG) -> Tuple[int, int]:
    a = (((rng.randint(0x01500000, 0x3EFFFFFF) << 2) + 1) & 0xFFFFFFFF)
    c = (rng.randint(0x05000001, 0x7EFFFFFF) | 1) & 0xFFFFFFFF
    assert a % 4 == 1 and (c & 1) == 1
    return a, c


def random_odd_u32(rng: BuildRNG) -> int:
    return (rng.randint(0x08000101, 0x7EFFFEFF) | 1) & 0xFFFFFFFF


def random_odd_byte(rng: BuildRNG) -> int:
    return rng.choice([x for x in range(3, 255, 2)])


def split_const_js(rng: BuildRNG, val_u32: int) -> str:
    v = val_u32 & 0xFFFFFFFF
    mask = rng.rand_tagged_u32()
    a = (v ^ mask) & 0xFFFFFFFF
    return f"(({hex(a)}^{hex(mask)})>>>0)"


def build_ident_keybind_js(
    rng: BuildRNG,
    names: NameGenerator,
    bound_fn_idents: Sequence[str],
    num_sentinel_props: int = 3,
) -> Tuple[str, str]:
    drift_var = names.next_name("ig")
    obj_var = names.next_name("io")
    cat_var = names.next_name("ic")
    key_var = names.next_name("ik")
    idx_var = names.next_name("ii")

    prop_names = [names.next_name("sp") for _ in range(num_sentinel_props)]
    prop_vals = [rng.randint(1, 251) for _ in range(num_sentinel_props)]
    basis = rng.rand_u32() | 1
    mult = random_odd_u32(rng)

    expected_concat = "".join(bound_fn_idents) + "".join(prop_names)
    h = basis & 0xFFFFFFFF
    for ch in expected_concat:
        h = imul32(h ^ ord(ch), mult)

    obj_props_js = ",".join(f"{pn}:{pv}" for pn, pv in zip(prop_names, prop_vals))
    fn_name_cat_js = "+".join(f"{fn_id}.name" for fn_id in bound_fn_idents) if bound_fn_idents else '""'

    setup_js = (
        f"let {drift_var}={split_const_js(rng, basis)};"
        f"{{const {obj_var}={{{obj_props_js}}};"
        f"let {cat_var}={fn_name_cat_js};"
        f"for(const {key_var} in {obj_var}){cat_var}+={key_var};"
        f"for(let {idx_var}=0;{idx_var}<{cat_var}.length;{idx_var}++)"
        f"{drift_var}=Math.imul({drift_var}^{cat_var}.charCodeAt({idx_var}),{split_const_js(rng, mult)})>>>0;"
        f"{drift_var}=({drift_var}^{split_const_js(rng, h)})>>>0;}}"
    )
    return setup_js, drift_var


def build_ident_keybind_entangled_js(
    rng: BuildRNG,
    names: NameGenerator,
    bound_fn_idents: Sequence[str],
    num_sentinel_props: int = 3,
) -> Tuple[str, str, int]:
    acc_var = names.next_name("ig")
    obj_var = names.next_name("io")
    cat_var = names.next_name("ic")
    key_var = names.next_name("ik")
    idx_var = names.next_name("ii")

    prop_names = [names.next_name("sp") for _ in range(num_sentinel_props)]
    prop_vals = [rng.randint(1, 251) for _ in range(num_sentinel_props)]
    basis = rng.rand_u32() | 1
    mult = random_odd_u32(rng)

    expected_concat = "".join(bound_fn_idents) + "".join(prop_names)
    h = basis & 0xFFFFFFFF
    for ch in expected_concat:
        h = imul32(h ^ ord(ch), mult)

    obj_props_js = ",".join(f"{pn}:{pv}" for pn, pv in zip(prop_names, prop_vals))
    fn_name_cat_js = "+".join(f"{fn_id}.name" for fn_id in bound_fn_idents) if bound_fn_idents else '""'

    setup_js = (
        f"let {acc_var}={split_const_js(rng, basis)};"
        f"{{const {obj_var}={{{obj_props_js}}};"
        f"let {cat_var}={fn_name_cat_js};"
        f"for(const {key_var} in {obj_var}){cat_var}+={key_var};"
        f"for(let {idx_var}=0;{idx_var}<{cat_var}.length;{idx_var}++)"
        f"{acc_var}=Math.imul({acc_var}^{cat_var}.charCodeAt({idx_var}),{split_const_js(rng, mult)})>>>0;}}"
    )
    return setup_js, acc_var, (h & 0xFFFFFFFF)


@dataclass
class _ByteGate:
    kind: str
    p1: int = 0
    p2: int = 0


class SynthesizedByteCircuit:
    _GATE_POOL = (
        "XOR_RK_LO",
        "XOR_RK_HI",
        "ADD_RK_SH",
        "SUB_POS_ODD",
        "XOR_POS_IMUL",
        "ROL_CONST",
        "MUL_ODD",
        "NIBBLE_SWAP",
        "ADD_CONST",
    )

    def __init__(self, rng: BuildRNG, num_gates: Optional[int] = None) -> None:
        k = num_gates if num_gates is not None else rng.randint(4, 6)
        chosen = ["XOR_RK_LO", "XOR_POS_IMUL"]
        remaining = [g for g in self._GATE_POOL if g not in chosen]
        chosen.extend(rng.sample(remaining, k - 2))
        rng.shuffle(chosen)

        self.gates: List[_ByteGate] = []
        for gk in chosen:
            if gk == "ADD_RK_SH":
                self.gates.append(_ByteGate(gk, rng.randint(1, 8)))
            elif gk == "SUB_POS_ODD":
                self.gates.append(_ByteGate(gk, random_odd_byte(rng)))
            elif gk == "XOR_POS_IMUL":
                self.gates.append(_ByteGate(gk, random_odd_byte(rng), rng.randint(0, 7)))
            elif gk == "ROL_CONST":
                self.gates.append(_ByteGate(gk, rng.randint(1, 7)))
            elif gk == "MUL_ODD":
                m = random_odd_byte(rng)
                self.gates.append(_ByteGate(gk, m, pow(m, -1, 256)))
            elif gk == "ADD_CONST":
                self.gates.append(_ByteGate(gk, rng.randint(5, 251)))
            else:
                self.gates.append(_ByteGate(gk))

    def encode_byte(self, plain: int, rk: int, pos: int) -> int:
        b = plain & 0xFF
        rk &= 0xFFFF
        for g in self.gates:
            if g.kind == "XOR_RK_LO":
                b = (b ^ (rk & 0xFF)) & 0xFF
            elif g.kind == "XOR_RK_HI":
                b = (b ^ ((rk >> 8) & 0xFF)) & 0xFF
            elif g.kind == "ADD_RK_SH":
                b = (b + ((rk >> g.p1) & 0xFF)) & 0xFF
            elif g.kind == "SUB_POS_ODD":
                b = (b - (imul32(pos, g.p1) & 0xFF)) & 0xFF
            elif g.kind == "XOR_POS_IMUL":
                b = (b ^ ((imul32(pos, g.p1) >> g.p2) & 0xFF)) & 0xFF
            elif g.kind == "ROL_CONST":
                b = rol8(b, g.p1)
            elif g.kind == "MUL_ODD":
                b = (b * g.p1) & 0xFF
            elif g.kind == "NIBBLE_SWAP":
                b = (((b << 4) | (b >> 4)) & 0xFF)
            elif g.kind == "ADD_CONST":
                b = (b + g.p1) & 0xFF
        return b

    def decode_byte_verify(self, cipher: int, rk: int, pos: int) -> int:
        b = cipher & 0xFF
        rk &= 0xFFFF
        for g in reversed(self.gates):
            if g.kind == "XOR_RK_LO":
                b = (b ^ (rk & 0xFF)) & 0xFF
            elif g.kind == "XOR_RK_HI":
                b = (b ^ ((rk >> 8) & 0xFF)) & 0xFF
            elif g.kind == "ADD_RK_SH":
                b = (b - ((rk >> g.p1) & 0xFF)) & 0xFF
            elif g.kind == "SUB_POS_ODD":
                b = (b + (imul32(pos, g.p1) & 0xFF)) & 0xFF
            elif g.kind == "XOR_POS_IMUL":
                b = (b ^ ((imul32(pos, g.p1) >> g.p2) & 0xFF)) & 0xFF
            elif g.kind == "ROL_CONST":
                b = ror8(b, g.p1)
            elif g.kind == "MUL_ODD":
                b = (b * g.p2) & 0xFF
            elif g.kind == "NIBBLE_SWAP":
                b = (((b << 4) | (b >> 4)) & 0xFF)
            elif g.kind == "ADD_CONST":
                b = (b - g.p1) & 0xFF
        return b

    def emit_decode_statements_js(self, b_var: str, rk_var: str, pos_var: str) -> str:
        stmts: List[str] = []
        for g in reversed(self.gates):
            if g.kind == "XOR_RK_LO":
                stmts.append(f"{b_var}=({b_var}^({rk_var}&255))&255;")
            elif g.kind == "XOR_RK_HI":
                stmts.append(f"{b_var}=({b_var}^(({rk_var}>>>8)&255))&255;")
            elif g.kind == "ADD_RK_SH":
                stmts.append(f"{b_var}=({b_var}-(({rk_var}>>>{g.p1})&255))&255;")
            elif g.kind == "SUB_POS_ODD":
                stmts.append(f"{b_var}=({b_var}+(ViewPos*{hex(g.p1)}&255))&255;".replace("ViewPos", f"({pos_var})"))
            elif g.kind == "XOR_POS_IMUL":
                stmts.append(f"{b_var}=({b_var}^(((({pos_var})*{hex(g.p1)})>>>{g.p2})&255))&255;")
            elif g.kind == "ROL_CONST":
                stmts.append(f"{b_var}=(({b_var}>>>{g.p1})|({b_var}<<{8 - g.p1}))&255;")
            elif g.kind == "MUL_ODD":
                stmts.append(f"{b_var}=(({b_var}*{hex(g.p2)})&255);")
            elif g.kind == "NIBBLE_SWAP":
                stmts.append(f"{b_var}=(({b_var}<<4)|({b_var}>>>4))&255;")
            elif g.kind == "ADD_CONST":
                stmts.append(f"{b_var}=({b_var}-{hex(g.p1)})&255;")
        return "".join(stmts)


class SynthesizedRollingState:
    def __init__(self, rng: BuildRNG) -> None:
        self.topology = rng.randint(0, 3)
        self.m1 = (rng.randint(0x1013, 0x7FFD) | 1) & 0xFFFF
        self.m2 = (rng.randint(0x0105, 0x7FED) | 1) & 0xFFFF
        self.add_c = (rng.randint(0x0031, 0x3FFF) | 1) & 0xFFFF
        self.rot = rng.randint(3, 13)

    def step(self, rk: int, val: int, pc: int) -> int:
        rk &= 0xFFFF
        val &= 0xFF
        pc_lo = pc & 0xFF
        if self.topology == 0:
            return (imul32(rk ^ val, self.m1) + self.add_c + pc_lo) & 0xFFFF
        if self.topology == 1:
            t = ((rk << self.rot) | (rk >> (16 - self.rot))) & 0xFFFF
            return (imul32(t + val + pc_lo, self.m1) ^ self.add_c) & 0xFFFF
        if self.topology == 2:
            lo = rk & 0xFF
            hi = (rk >> 8) & 0xFF
            f = (imul32(hi ^ val, self.m1) + pc_lo + self.add_c) & 0xFF
            return ((hi & 0xFF) | (((lo ^ f) & 0xFF) << 8)) & 0xFFFF
        x = (rk + imul32(val ^ pc_lo, self.m2) + self.add_c) & 0xFFFF
        x ^= (x << 7) & 0xFFFF
        x ^= (x >> 9) & 0xFFFF
        return imul32(x, self.m1) & 0xFFFF

    def emit_step_js(self, rk_var: str, val_var: str, pc_var: str) -> str:
        if self.topology == 0:
            return f"{rk_var}=((({rk_var}^{val_var})*{hex(self.m1)})+{hex(self.add_c)}+({pc_var}&255))&65535;"
        if self.topology == 1:
            return (
                f"{rk_var}=((({rk_var}<<{self.rot})|({rk_var}>>>{16 - self.rot}))&65535);"
                f"{rk_var}=((({rk_var}+{val_var}+({pc_var}&255))*{hex(self.m1)})^{hex(self.add_c)})&65535;"
            )
        if self.topology == 2:
            return (
                f"{rk_var}=((({rk_var}>>>8)&255)|((((({rk_var}&255)^((((({rk_var}>>>8)&255)^{val_var})*{hex(self.m1)}+({pc_var}&255)+{hex(self.add_c)})&255))&255))<<8))&65535;"
            )
        return (
            f"{rk_var}=({rk_var}+(({val_var}^({pc_var}&255))*{hex(self.m2)})+{hex(self.add_c)})&65535;"
            f"{rk_var}^=({rk_var}<<7)&65535;{rk_var}^={rk_var}>>>9;"
            f"{rk_var}=(({rk_var}*{hex(self.m1)})&65535);"
        )


def derive_pack_key_words(passphrase: str, salt_u32: int, mix_m1: int, mix_m2: int) -> Tuple[int, int, int, int]:
    s = salt_u32 & 0xFFFFFFFF
    w0 = s ^ mix_m1
    w1 = rotl32(s, 7) ^ mix_m2
    w2 = rotl32(mix_m1, 13) ^ 0xFFFFFFFF ^ s
    w3 = imul32(s | 1, mix_m2)

    raw_u16 = passphrase.encode("utf-16-le", "surrogatepass")
    units = [raw_u16[i] | (raw_u16[i + 1] << 8) for i in range(0, len(raw_u16), 2)]

    for idx, ch in enumerate(units):
        w0 = (w0 + imul32(ch + idx + 1, mix_m1)) & 0xFFFFFFFF
        w1 = rotl32(w1 ^ w0, 11)
        w2 = (w2 + w1) & 0xFFFFFFFF
        w3 = rotl32(w3 ^ w2, 17)

    for r in range(32):
        w0 = (w0 + w1 + r) & 0xFFFFFFFF
        w3 = rotl32(w3 ^ w0, 16)
        w2 = (w2 + w3) & 0xFFFFFFFF
        w1 = rotl32(w1 ^ w2, 12)
        w0 = (w0 + w1) & 0xFFFFFFFF
        w3 = rotl32(w3 ^ w0, 8)
        w2 = (w2 + w3) & 0xFFFFFFFF
        w1 = rotl32(w1 ^ w2, 7)

    return w0, w1, w2, w3


def emit_pack_key_kdf_js(
    names: NameGenerator,
    rng: BuildRNG,
    out_words_var: str,
    key_expr_js: str,
    salt_u32: int,
    mix_m1: int,
    mix_m2: int,
) -> str:
    v_str = names.next_name("ks")
    v_i = names.next_name("ki")
    v_0 = names.next_name("k0")
    v_1 = names.next_name("k1")
    v_2 = names.next_name("k2")
    v_3 = names.next_name("k3")
    v_rl = names.next_name("kr")
    v_x = names.next_name("kx")
    v_n = names.next_name("kn")

    s = salt_u32 & 0xFFFFFFFF
    init0 = s ^ mix_m1
    init1 = rotl32(s, 7) ^ mix_m2
    init2 = rotl32(mix_m1, 13) ^ 0xFFFFFFFF ^ s
    init3 = imul32(s | 1, mix_m2)

    return (
        f"const {out_words_var}=[0,0,0,0];"
        f"{{const {v_rl}=({v_x},{v_n})=>((({v_x}<<{v_n})|({v_x}>>>(32-{v_n})))>>>0),"
        f"{v_str}=String({key_expr_js});"
        f"let {v_0}={split_const_js(rng, init0)},{v_1}={split_const_js(rng, init1)},"
        f"{v_2}={split_const_js(rng, init2)},{v_3}={split_const_js(rng, init3)};"
        f"for(let {v_i}=0;{v_i}<{v_str}.length;{v_i}++){{"
        f"{v_0}=({v_0}+Math.imul({v_str}.charCodeAt({v_i})+{v_i}+1,{split_const_js(rng, mix_m1)}))>>>0;"
        f"{v_1}={v_rl}({v_1}^{v_0},11);{v_2}=({v_2}+{v_1})>>>0;{v_3}={v_rl}({v_3}^{v_2},17);}}"
        f"for(let {v_i}=0;{v_i}<32;{v_i}++){{"
        f"{v_0}=({v_0}+{v_1}+{v_i})>>>0;{v_3}={v_rl}({v_3}^{v_0},16);"
        f"{v_2}=({v_2}+{v_3})>>>0;{v_1}={v_rl}({v_1}^{v_2},12);"
        f"{v_0}=({v_0}+{v_1})>>>0;{v_3}={v_rl}({v_3}^{v_0},8);"
        f"{v_2}=({v_2}+{v_3})>>>0;{v_1}={v_rl}({v_1}^{v_2},7);}}"
        f"{out_words_var}[0]={v_0};{out_words_var}[1]={v_1};{out_words_var}[2]={v_2};{out_words_var}[3]={v_3};}}"
    )


def string_to_utf16_payload(s: str) -> List[int]:
    raw_u16 = s.encode("utf-16-le", "surrogatepass")
    units = [raw_u16[i] | (raw_u16[i + 1] << 8) for i in range(0, len(raw_u16), 2)]
    if all(u <= 0xFF for u in units):
        return [0] + units
    out = [1]
    for u in units:
        out.append(u & 0xFF)
        out.append((u >> 8) & 0xFF)
    return out


def utf16_payload_to_string(payload: List[int]) -> str:
    mode = payload[0]
    if mode == 0:
        raw = bytearray()
        for b in payload[1:]:
            raw.append(b & 0xFF)
            raw.append(0)
        return bytes(raw).decode("utf-16-le", "surrogatepass")
    return bytes(payload[1:]).decode("utf-16-le", "surrogatepass")


def make_shuffled_alphabet(rng: BuildRNG) -> str:
    chars = list(_SAFE_ALPHABET_POOL[:64])
    rng.shuffle(chars)
    return "".join(chars)


def encode_custom64(data: List[int], alphabet: str) -> str:
    buf = 0
    bits = 0
    out: List[str] = []
    for b in data:
        buf = (buf << 8) | (b & 0xFF)
        bits += 8
        while bits >= 6:
            bits -= 6
            out.append(alphabet[(buf >> bits) & 0x3F])
    if bits > 0:
        out.append(alphabet[(buf << (6 - bits)) & 0x3F])
    return "".join(out)


def decode_custom64(encoded: str, alphabet: str) -> List[int]:
    rev = {ord(ch): idx for idx, ch in enumerate(alphabet)}
    buf = 0
    bits = 0
    out: List[int] = []
    for ch in encoded:
        buf = (buf << 6) | rev[ord(ch)]
        bits += 6
        if bits >= 8:
            bits -= 8
            out.append((buf >> bits) & 0xFF)
    return out


@dataclass
class DynamicKeyScheduleSpec:
    init_seed: int
    mult: int
    rot_r: int
    xs1: int
    xs2: int
    xs3: int
    decoys: List[int]
    klen: int

    @classmethod
    def generate(cls, rng: BuildRNG, klen: int) -> "DynamicKeyScheduleSpec":
        s1, s2, s3 = rng.choice(_MARSAGLIA_XORSHIFT_TRIPLES)
        return cls(
            init_seed=rng.rand_u32() | 1,
            mult=random_odd_u32(rng),
            rot_r=rng.randint(3, 29),
            xs1=s1,
            xs2=s2,
            xs3=s3,
            decoys=[rng.rand_tagged_u32() for _ in range(rng.randint(5, 8))],
            klen=klen,
        )

    def derive(self) -> Tuple[List[int], int]:
        h = self.init_seed & 0xFFFFFFFF
        for d in self.decoys:
            h = imul32(h ^ (d & 0xFFFFFFFF), self.mult)
            h = rotl32(h, self.rot_r)
        key: List[int] = []
        for j in range(self.klen):
            h ^= (h << self.xs1) & 0xFFFFFFFF
            h ^= (h >> self.xs2) & 0xFFFFFFFF
            h ^= (h << self.xs3) & 0xFFFFFFFF
            h &= 0xFFFFFFFF
            key.append((h ^ (self.decoys[j % len(self.decoys)] & 0xFF)) & 0xFF)
        return key, h

    def emit_js(self, rng: BuildRNG, decoy_var: str, key_arr_var: str, h_var: str, i_var: str) -> str:
        decoys_js = ",".join(hex(d) for d in self.decoys)
        return (
            f"const {decoy_var}=[{decoys_js}],{key_arr_var}=[];"
            f"let {h_var}={split_const_js(rng, self.init_seed)};"
            f"for(let {i_var}=0;{i_var}<{decoy_var}.length;{i_var}++){{"
            f"{h_var}=Math.imul({h_var}^{decoy_var}[{i_var}],{split_const_js(rng, self.mult)})>>>0;"
            f"{h_var}=(({h_var}<<{self.rot_r})|({h_var}>>>{32 - self.rot_r}))>>>0;}}"
            f"for(let {i_var}=0;{i_var}<{self.klen};{i_var}++){{"
            f"{h_var}^=({h_var}<<{self.xs1})>>>0;{h_var}^={h_var}>>>{self.xs2};{h_var}^=({h_var}<<{self.xs3})>>>0;{h_var}={h_var}>>>0;"
            f"{key_arr_var}.push(({h_var}^({decoy_var}[{i_var}%{decoy_var}.length]&255))&255);}}"
        )


class Level1StringVault:
    def __init__(self, rng: BuildRNG, names: NameGenerator) -> None:
        self.rng = rng
        self.names = names
        self.table_name = names.next_name("tbl")
        self.cache_name = names.next_name("cac")
        self.decoder_name = names.next_name("dec")
        self.xor_key = rng.randint(0x13, 0xFD)
        self.index_offset = rng.randint(0x10, 0x1FF)
        self._str_to_slot: Dict[str, int] = {}
        self._entries: List[str] = []
        self.encrypted_count = 0

    def register(self, s: str) -> ast.Node:
        self.encrypted_count += 1
        slot = self._str_to_slot.get(s)
        if slot is None:
            slot = len(self._entries)
            self._str_to_slot[s] = slot
            payload = string_to_utf16_payload(s)
            enc = [(b ^ self.xor_key ^ ((pos + slot) & 0xFF)) & 0xFF for pos, b in enumerate(payload)]
            dec = [(c ^ self.xor_key ^ ((pos + slot) & 0xFF)) & 0xFF for pos, c in enumerate(enc)]
            assert utf16_payload_to_string(dec) == s
            self._entries.append("".join(f"{b:02x}" for b in enc))
        ext_idx = slot + self.index_offset
        return ast.CallExpression(
            callee=ast.Identifier(self.decoder_name),
            arguments=[ast.NumericLiteral(value=ext_idx, raw=hex(ext_idx), is_int=True)],
        )

    def build_runtime_ast(self) -> List[ast.Node]:
        if not self._entries:
            return []
        p_idx = self.names.next_name("i")
        p_raw = self.names.next_name("r")
        p_bytes = self.names.next_name("b")
        p_k = self.names.next_name("k")
        p_out = self.names.next_name("o")
        ig_js, ig_var = build_ident_keybind_js(self.rng, self.names, [self.decoder_name], num_sentinel_props=2)
        entries_js = ",".join(f'"{e}"' for e in self._entries)
        js = (
            f"const {self.table_name}=[{entries_js}],{self.cache_name}=[];"
            f"function {self.decoder_name}({p_idx}){{"
            f"{p_idx}-={hex(self.index_offset)};"
            f"let {p_out}={self.cache_name}[{p_idx}];"
            f"if({p_out}!==void 0)return {p_out};"
            f"const {p_raw}={self.table_name}[{p_idx}],{p_bytes}=[];"
            f"for(let {p_k}=0;{p_k}<{p_raw}.length;{p_k}+=2)"
            f"{p_bytes}.push(parseInt({p_raw}.slice({p_k},{p_k}+2),16)^({hex(self.xor_key)}^({ig_var}&255))^(({p_bytes}.length+{p_idx})&255));"
            f"{p_out}=\"\";"
            f"if({p_bytes}[0]===0){{for(let {p_k}=1;{p_k}<{p_bytes}.length;{p_k}++){p_out}+=String.fromCharCode({p_bytes}[{p_k}]);}}"
            f"else{{for(let {p_k}=1;{p_k}<{p_bytes}.length;{p_k}+=2){p_out}+=String.fromCharCode({p_bytes}[{p_k}]|({p_bytes}[{p_k}+1]<<8));}}"
            f"return {self.cache_name}[{p_idx}]={p_out};}}"
            f"{ig_js}"
        )
        return parse_js(js, "<l1_vault>").body


class RollingChunkStringVault:
    def __init__(self, rng: BuildRNG, names: NameGenerator, dynamic_key: bool = False) -> None:
        self.rng = rng
        self.names = names
        self.dynamic_key = dynamic_key

        self.table_name = names.next_name("tbl")
        self.alpha_name = names.next_name("alp")
        self.rev_name = names.next_name("rev")
        self.cache_name = names.next_name("cac")
        self.key_name = names.next_name("key")
        self.decoder_name = names.next_name("dec")
        self.opaque_var_name = names.next_name("opq")

        self.alphabet = make_shuffled_alphabet(rng)
        self.index_offset = rng.randint(0x20, 0x3FF)
        self.rot_amount = rng.randint(1, 7)
        self.pos_salt = random_odd_byte(rng)
        self.klen = rng.randint(7, 11)

        if dynamic_key:
            self.sched = DynamicKeyScheduleSpec.generate(rng, self.klen)
            self.key_bytes, self.final_hash = self.sched.derive()
            self.decoy_arr_name = names.next_name("dcy")
        else:
            self.sched = None
            self.key_bytes = [rng.randint(1, 254) for _ in range(self.klen)]
            self.final_hash = (self.key_bytes[0] | (self.key_bytes[1] << 8)) & 0xFFFF

        self.opaque_value = ((self.key_bytes[0] | ((self.key_bytes[1] & 0x7F) << 8)) | 1) & 0x7FFF

        self._chunk_pool: List[Tuple[str, str]] = []
        self._plain_to_slot: Dict[str, int] = {}
        self._pending_refs: List[Tuple[str, ast.NumericLiteral]] = []
        self.encrypted_count = 0

    def _encrypt_chunk(self, chunk: str, slot_salt: int) -> str:
        payload = string_to_utf16_payload(chunk)
        klen = len(self.key_bytes)
        enc: List[int] = []
        for i, b in enumerate(payload):
            mixed = (b ^ self.key_bytes[(i + slot_salt) % klen] ^ ((i * self.pos_salt) & 0xFF)) & 0xFF
            enc.append(rol8(mixed, self.rot_amount))
        encoded_str = encode_custom64(enc, self.alphabet)
        raw_dec = decode_custom64(encoded_str, self.alphabet)
        dec = [
            (ror8(c, self.rot_amount) ^ self.key_bytes[(i + slot_salt) % klen] ^ ((i * self.pos_salt) & 0xFF)) & 0xFF
            for i, c in enumerate(raw_dec)
        ]
        assert utf16_payload_to_string(dec) == chunk
        return encoded_str

    def _split_string(self, s: str) -> List[str]:
        if len(s) < 6 or self.rng.random() < 0.2:
            return [s]
        num_chunks = min(len(s), self.rng.randint(2, 4))
        cuts = sorted(self.rng.sample(range(1, len(s)), num_chunks - 1))
        chunks: List[str] = []
        prev = 0
        for c in cuts:
            chunks.append(s[prev:c])
            prev = c
        chunks.append(s[prev:])
        return chunks

    def _register_single_chunk(self, chunk: str) -> ast.CallExpression:
        if chunk not in self._plain_to_slot:
            self._plain_to_slot[chunk] = len(self._chunk_pool)
            self._chunk_pool.append((chunk, ""))
        num_lit = ast.NumericLiteral(value=0, raw="0x0", is_int=True)
        self._pending_refs.append((chunk, num_lit))
        return ast.CallExpression(callee=ast.Identifier(self.decoder_name), arguments=[num_lit])

    def register(self, s: str, allow_split: bool = True) -> ast.Node:
        self.encrypted_count += 1
        chunks = self._split_string(s) if allow_split else [s]
        calls: List[ast.Node] = [self._register_single_chunk(ch) for ch in chunks]
        expr = calls[0]
        for nxt in calls[1:]:
            expr = ast.BinaryExpression(operator="+", left=expr, right=nxt)
        return expr

    def finalize_and_build_ast(self) -> List[ast.Node]:
        if not self._chunk_pool and not self.dynamic_key:
            return []

        plains = [p for p, _ in self._chunk_pool]
        self.rng.shuffle(plains)
        final_slot_map: Dict[str, int] = {}
        encrypted_entries: List[str] = []
        for final_idx, plain in enumerate(plains):
            final_slot_map[plain] = final_idx
            encrypted_entries.append(self._encrypt_chunk(plain, final_idx))

        for plain, num_lit in self._pending_refs:
            val = final_slot_map[plain] + self.index_offset
            num_lit.value = val
            num_lit.raw = hex(val)

        v_i = self.names.next_name("i")
        v_h = self.names.next_name("h")
        v_idx = self.names.next_name("x")
        v_out = self.names.next_name("o")
        v_str = self.names.next_name("s")
        v_buf = self.names.next_name("b")
        v_bits = self.names.next_name("t")
        v_arr = self.names.next_name("a")
        v_c = self.names.next_name("c")

        parts: List[str] = []
        if self.dynamic_key and self.sched is not None:
            parts.append(
                self.sched.emit_js(self.rng, self.decoy_arr_name, self.key_name, v_h, v_i)
                + f"const {self.opaque_var_name}=(({self.key_name}[0]|(({self.key_name}[1]&127)<<8))|Uint8Array.BYTES_PER_ELEMENT)&32767;"
            )
        else:
            key_js = ",".join(hex(b) for b in self.key_bytes)
            parts.append(f"const {self.key_name}=[{key_js}],{self.opaque_var_name}={hex(self.opaque_value)};")

        if self._chunk_pool:
            ig_js, ig_var = build_ident_keybind_js(self.rng, self.names, [self.decoder_name], num_sentinel_props=2)
            entries_js = ",".join(f'"{e}"' for e in encrypted_entries)
            if self.dynamic_key:
                parts.append(
                    f"const {self.alpha_name}=\"{self.alphabet}\",{self.rev_name}=[],{self.table_name}=[{entries_js}];"
                    f"for(let {v_i}=0;{v_i}<64;{v_i}++){self.rev_name}[{self.alpha_name}.charCodeAt({v_i})]={v_i};"
                    f"function {self.decoder_name}({v_idx}){{"
                    f"{v_idx}-={hex(self.index_offset)};"
                    f"const {v_str}={self.table_name}[{v_idx}],{v_arr}=[];"
                    f"let {v_buf}=0,{v_bits}=0,{v_out}=\"\";"
                    f"for(let {v_i}=0;{v_i}<{v_str}.length;{v_i}++){{"
                    f"{v_buf}=({v_buf}<<6)|{self.rev_name}[{v_str}.charCodeAt({v_i})];"
                    f"{v_bits}+=6;"
                    f"if({v_bits}>=8){{{v_bits}-=8;"
                    f"const {v_c}=({v_buf}>>{v_bits})&255,{v_h}={v_arr}.length;"
                    f"{v_arr}.push(((({v_c}>>>{self.rot_amount})|({v_c}<<{8 - self.rot_amount}))&255)^({self.key_name}[({v_h}+{v_idx})%{self.klen}]^({ig_var}&255))^(({v_h}*{self.pos_salt})&255));"
                    f"}}}}"
                    f"if({v_arr}[0]===0){{for(let {v_i}=1;{v_i}<{v_arr}.length;{v_i}++){{{v_out}+=String.fromCharCode({v_arr}[{v_i}]);{v_arr}[{v_i}]=0;}}}}"
                    f"else{{for(let {v_i}=1;{v_i}<{v_arr}.length;{v_i}+=2){{{v_out}+=String.fromCharCode({v_arr}[{v_i}]|({v_arr}[{v_i}+1]<<8));{v_arr}[{v_i}]=0;{v_arr}[{v_i}+1]=0;}}}}"
                    f"{v_arr}.length=0;return {v_out};}}"
                    f"{ig_js}"
                )
            else:
                parts.append(
                    f"const {self.alpha_name}=\"{self.alphabet}\",{self.rev_name}=[],{self.table_name}=[{entries_js}],{self.cache_name}=[];"
                    f"for(let {v_i}=0;{v_i}<64;{v_i}++){self.rev_name}[{self.alpha_name}.charCodeAt({v_i})]={v_i};"
                    f"function {self.decoder_name}({v_idx}){{"
                    f"{v_idx}-={hex(self.index_offset)};"
                    f"let {v_out}={self.cache_name}[{v_idx}];"
                    f"if({v_out}!==void 0)return {v_out};"
                    f"const {v_str}={self.table_name}[{v_idx}],{v_arr}=[];"
                    f"let {v_buf}=0,{v_bits}=0;"
                    f"for(let {v_i}=0;{v_i}<{v_str}.length;{v_i}++){{"
                    f"{v_buf}=({v_buf}<<6)|{self.rev_name}[{v_str}.charCodeAt({v_i})];"
                    f"{v_bits}+=6;"
                    f"if({v_bits}>=8){{{v_bits}-=8;"
                    f"const {v_c}=({v_buf}>>{v_bits})&255,{v_h}={v_arr}.length;"
                    f"{v_arr}.push(((({v_c}>>>{self.rot_amount})|({v_c}<<{8 - self.rot_amount}))&255)^({self.key_name}[({v_h}+{v_idx})%{self.klen}]^({ig_var}&255))^(({v_h}*{self.pos_salt})&255));"
                    f"}}}}"
                    f"{v_out}=\"\";"
                    f"if({v_arr}[0]===0){{for(let {v_i}=1;{v_i}<{v_arr}.length;{v_i}++){v_out}+=String.fromCharCode({v_arr}[{v_i}]);}}"
                    f"else{{for(let {v_i}=1;{v_i}<{v_arr}.length;{v_i}+=2){v_out}+=String.fromCharCode({v_arr}[{v_i}]|({v_arr}[{v_i}+1]<<8));}}"
                    f"return {self.cache_name}[{v_idx}]={v_out};}}"
                    f"{ig_js}"
                )

        return parse_js("".join(parts), "<l2_l3_vault>").body


_DECOY_BEDROCK_STRINGS = (
    "minecraft:ender_dragon",
    "minecraft:wither_skeleton",
    "minecraft:command_block_minecart",
    "scoreboard players operation @s",
    "dimension.runCommandAsync",
    "world.beforeEvents.chatSend",
    "minecraft:movement_speed",
    "minecraft:ender_chest_inventory",
    "onPlayerDimensionSyncTick",
    "system.clearJob",
    "minecraft:totem_of_undying",
    "§4§l[AntiCheat]PacketViolation",
    "minecraft:structure_void",
    "setDynamicProperty",
)


@dataclass
class _PolyDecoderUnit:
    recipe_id: int
    rng: BuildRNG
    names: NameGenerator
    fn_name: str = ""
    alphabet: str = ""
    index_offset: int = 0
    index_xor: int = 0
    klen: int = 8
    sched: Optional[DynamicKeyScheduleSpec] = None
    key_bytes: List[int] = field(default_factory=list)
    feistel_mult: int = 37
    feistel_sh1: int = 3
    feistel_sh2: int = 5
    affine_a: int = 3
    affine_a_inv: int = 171
    affine_b: int = 17
    cbc_salt: int = 43
    circuit: Optional[SynthesizedByteCircuit] = None

    chunks: List[str] = field(default_factory=list)
    plain_to_tmp: Dict[str, int] = field(default_factory=dict)
    refs: List[Tuple[str, ast.NumericLiteral]] = field(default_factory=list)

    def __post_init__(self) -> None:
        self.fn_name = self.names.next_name("pdec")
        self.alphabet = make_shuffled_alphabet(self.rng)
        self.index_offset = self.rng.randint(0x30, 0x4FF)
        self.index_xor = self.rng.randint(0x100, 0x7FF)
        self.klen = self.rng.randint(7, 12)
        self.sched = DynamicKeyScheduleSpec.generate(self.rng, self.klen)
        self.key_bytes, _ = self.sched.derive()
        self.cbc_salt = random_odd_byte(self.rng)

        if self.recipe_id == 1:
            self.feistel_mult = random_odd_byte(self.rng)
            self.feistel_sh1 = self.rng.randint(2, 4)
            self.feistel_sh2 = self.rng.randint(3, 6)
        elif self.recipe_id == 2:
            self.affine_a = random_odd_byte(self.rng)
            self.affine_a_inv = pow(self.affine_a, -1, 256)
            self.affine_b = self.rng.randint(5, 250)
        elif self.recipe_id == 4:
            self.circuit = SynthesizedByteCircuit(self.rng, num_gates=5)

    def add_chunk_ref(self, chunk: str) -> ast.CallExpression:
        if chunk not in self.plain_to_tmp:
            self.plain_to_tmp[chunk] = len(self.chunks)
            self.chunks.append(chunk)
        lit = ast.NumericLiteral(value=0, raw="0x0", is_int=True)
        self.refs.append((chunk, lit))
        return ast.CallExpression(callee=ast.Identifier(self.fn_name), arguments=[lit])

    def _feistel_f(self, x: int, rk: int) -> int:
        return (
            (imul32(x & 0xFF, self.feistel_mult) ^ (rk & 0xFF))
            + ((x & 0xFF) >> self.feistel_sh1)
            + (((x & 0xFF) << self.feistel_sh2) & 0xFF)
        ) & 0xFF

    def _encrypt_bytes(self, data: List[int], slot: int) -> List[int]:
        k = self.key_bytes
        kl = len(k)
        if self.recipe_id == 0:
            s = list(range(256))
            j = 0
            for i in range(256):
                j = (j + s[i] + k[i % kl] + (slot & 0xFF)) & 0xFF
                s[i], s[j] = s[j], s[i]
            ii = 0
            jj = 0
            out: List[int] = []
            for b in data:
                ii = (ii + 1) & 0xFF
                jj = (jj + s[ii]) & 0xFF
                s[ii], s[jj] = s[jj], s[ii]
                out.append((b ^ s[(s[ii] + s[jj]) & 0xFF]) & 0xFF)
            return out

        if self.recipe_id == 1:
            out = list(data)
            pair_end = (len(out) // 2) * 2
            for p in range(0, pair_end, 2):
                left, right = out[p], out[p + 1]
                for r in range(4):
                    rk = k[(r + p + slot) % kl]
                    left, right = right, (left ^ self._feistel_f(right, rk)) & 0xFF
                out[p], out[p + 1] = left, right
            if len(out) % 2 == 1:
                last_idx = len(out) - 1
                out[last_idx] = (out[last_idx] ^ self._feistel_f(len(out) & 0xFF, k[slot % kl]) ^ k[last_idx % kl]) & 0xFF
            return out

        if self.recipe_id == 2:
            prev = (slot * self.cbc_salt + k[0]) & 0xFF
            out = []
            for i, b in enumerate(data):
                c = (self.affine_a * b + self.affine_b + prev + k[(i + slot) % kl]) & 0xFF
                out.append(c)
                prev = c
            return out

        if self.recipe_id == 3:
            prev = (slot * self.cbc_salt ^ k[0]) & 0xFF
            out = []
            for i, b in enumerate(data):
                sh = (k[(i + slot) % kl] & 7) or 3
                t = (b ^ prev ^ k[(i + 1 + slot) % kl]) & 0xFF
                c = rol8(t, sh)
                out.append(c)
                prev = c
            return out

        assert self.circuit is not None
        out = []
        for i, b in enumerate(data):
            rk16 = k[(i + slot) % kl] | (k[(i + slot + 1) % kl] << 8)
            out.append(self.circuit.encode_byte(b, rk16, i + slot))
        return out

    def _decrypt_bytes_verify(self, enc: List[int], slot: int) -> List[int]:
        k = self.key_bytes
        kl = len(k)
        if self.recipe_id == 0:
            return self._encrypt_bytes(enc, slot)
        if self.recipe_id == 1:
            out = list(enc)
            pair_end = (len(out) // 2) * 2
            for p in range(0, pair_end, 2):
                left, right = out[p], out[p + 1]
                for r in range(3, -1, -1):
                    rk = k[(r + p + slot) % kl]
                    left, right = (right ^ self._feistel_f(left, rk)) & 0xFF, left
                out[p], out[p + 1] = left, right
            if len(out) % 2 == 1:
                last_idx = len(out) - 1
                out[last_idx] = (out[last_idx] ^ self._feistel_f(len(out) & 0xFF, k[slot % kl]) ^ k[last_idx % kl]) & 0xFF
            return out
        if self.recipe_id == 2:
            prev = (slot * self.cbc_salt + k[0]) & 0xFF
            out = []
            for i, c in enumerate(enc):
                p = (self.affine_a_inv * ((c - self.affine_b - prev - k[(i + slot) % kl]) & 0xFF)) & 0xFF
                out.append(p)
                prev = c
            return out
        if self.recipe_id == 3:
            prev = (slot * self.cbc_salt ^ k[0]) & 0xFF
            out = []
            for i, c in enumerate(enc):
                sh = (k[(i + slot) % kl] & 7) or 3
                t = ror8(c, sh)
                p = (t ^ prev ^ k[(i + 1 + slot) % kl]) & 0xFF
                out.append(p)
                prev = c
            return out
        assert self.circuit is not None
        out = []
        for i, c in enumerate(enc):
            rk16 = k[(i + slot) % kl] | (k[(i + slot + 1) % kl] << 8)
            out.append(self.circuit.decode_byte_verify(c, rk16, i + slot))
        return out

    def build_ast(self) -> List[ast.Node]:
        if not self.chunks or self.sched is None:
            return []
        shuffled = list(self.chunks)
        self.rng.shuffle(shuffled)
        slot_map: Dict[str, int] = {}
        encoded_table: List[str] = []
        for slot, plain in enumerate(shuffled):
            slot_map[plain] = slot
            payload = string_to_utf16_payload(plain)
            cipher_bytes = self._encrypt_bytes(payload, slot)
            assert utf16_payload_to_string(self._decrypt_bytes_verify(cipher_bytes, slot)) == plain
            encoded_table.append(encode_custom64(cipher_bytes, self.alphabet))

        for plain, lit in self.refs:
            masked_arg = (slot_map[plain] + self.index_offset) ^ self.index_xor
            lit.value = masked_arg
            lit.raw = hex(masked_arg)

        n = self.names
        t_decoy = n.next_name("d")
        t_key = n.next_name("k")
        t_alp = n.next_name("a")
        t_rev = n.next_name("r")
        t_tbl = n.next_name("t")
        t_cac = n.next_name("c")
        v_h = n.next_name("h")
        v_i = n.next_name("i")
        v_x = n.next_name("x")
        v_o = n.next_name("o")
        v_s = n.next_name("s")
        v_b = n.next_name("b")
        v_bt = n.next_name("w")
        v_ar = n.next_name("m")
        v_p = n.next_name("p")
        v_q = n.next_name("q")
        v_z = n.next_name("z")

        entries_js = ",".join(f'"{e}"' for e in encoded_table)
        header_js = (
            self.sched.emit_js(self.rng, t_decoy, t_key, v_h, v_i)
            + f"const {t_alp}=\"{self.alphabet}\",{t_rev}=[],{t_tbl}=[{entries_js}];"
            f"for(let {v_i}=0;{v_i}<64;{v_i}++){t_rev}[{t_alp}.charCodeAt({v_i})]={v_i};"
        )

        if self.recipe_id == 0:
            decrypt_body = (
                f"const {v_p}=[];for(let {v_i}=0;{v_i}<256;{v_i}++){v_p}[{v_i}]={v_i};"
                f"let {v_q}=0;"
                f"for(let {v_i}=0;{v_i}<256;{v_i}++){{"
                f"{v_q}=({v_q}+{v_p}[{v_i}]+{t_key}[{v_i}%{self.klen}]+({v_x}&255))&255;"
                f"const {v_z}={v_p}[{v_i}];{v_p}[{v_i}]={v_p}[{v_q}];{v_p}[{v_q}]={v_z};}}"
                f"let {v_h}=0;{v_q}=0;"
                f"for(let {v_i}=0;{v_i}<{v_ar}.length;{v_i}++){{"
                f"{v_h}=({v_h}+1)&255;{v_q}=({v_q}+{v_p}[{v_h}])&255;"
                f"const {v_z}={v_p}[{v_h}];{v_p}[{v_h}]={v_p}[{v_q}];{v_p}[{v_q}]={v_z};"
                f"{v_ar}[{v_i}]^={v_p}[({v_p}[{v_h}]+{v_p}[{v_q}])&255];}}"
            )
        elif self.recipe_id == 1:
            f_fn = n.next_name("ff")
            header_js += (
                f"const {f_fn}=({v_p},{v_q})=>((Math.imul({v_p}&255,{self.feistel_mult})^({v_q}&255))+(({v_p}&255)>>>{self.feistel_sh1})+((({v_p}&255)<<{self.feistel_sh2})&255))&255;"
            )
            decrypt_body = (
                f"const {v_z}=({v_ar}.length>>>1)<<1;"
                f"for(let {v_i}=0;{v_i}<{v_z};{v_i}+=2){{"
                f"let {v_p}={v_ar}[{v_i}],{v_q}={v_ar}[{v_i}+1];"
                f"for(let {v_h}=3;{v_h}>=0;{v_h}--){{"
                f"const {v_bt}=({v_q}^{f_fn}({v_p},{t_key}[({v_h}+{v_i}+{v_x})%{self.klen}]))&255;"
                f"{v_q}={v_p};{v_p}={v_bt};}}"
                f"{v_ar}[{v_i}]={v_p};{v_ar}[{v_i}+1]={v_q};}}"
                f"if({v_ar}.length&1){{const {v_i}={v_ar}.length-1;"
                f"{v_ar}[{v_i}]=({v_ar}[{v_i}]^{f_fn}({v_ar}.length&255,{t_key}[{v_x}%{self.klen}])^{t_key}[{v_i}%{self.klen}])&255;}}"
            )
        elif self.recipe_id == 2:
            decrypt_body = (
                f"let {v_p}=(({v_x}*{self.cbc_salt})+{t_key}[0])&255;"
                f"for(let {v_i}=0;{v_i}<{v_ar}.length;{v_i}++){{"
                f"const {v_q}={v_ar}[{v_i}];"
                f"{v_ar}[{v_i}]=({self.affine_a_inv}*(({v_q}-{self.affine_b}-{v_p}-{t_key}[({v_i}+{v_x})%{self.klen}])&255))&255;"
                f"{v_p}={v_q};}}"
            )
        elif self.recipe_id == 3:
            decrypt_body = (
                f"let {v_p}=(({v_x}*{self.cbc_salt})^{t_key}[0])&255;"
                f"for(let {v_i}=0;{v_i}<{v_ar}.length;{v_i}++){{"
                f"const {v_q}={v_ar}[{v_i}],{v_z}=({t_key}[({v_i}+{v_x})%{self.klen}]&7)||3;"
                f"const {v_h}=(({v_q}>>>{v_z})|({v_q}<<(8-{v_z})))&255;"
                f"{v_ar}[{v_i}]=({v_h}^{v_p}^{t_key}[({v_i}+1+{v_x})%{self.klen}])&255;"
                f"{v_p}={v_q};}}"
            )
        else:
            assert self.circuit is not None
            decrypt_body = (
                f"for(let {v_i}=0;{v_i}<{v_ar}.length;{v_i}++){{"
                f"let {v_q}={v_ar}[{v_i}];"
                f"const {v_p}={t_key}[({v_i}+{v_x})%{self.klen}]|({t_key}[({v_i}+{v_x}+1)%{self.klen}]<<8),"
                f"{v_z}={v_i}+{v_x};"
                f"{self.circuit.emit_decode_statements_js(v_q, v_p, v_z)}"
                f"{v_ar}[{v_i}]={v_q};}}"
            )

        ig_js, ig_var = build_ident_keybind_js(self.rng, n, [self.fn_name], num_sentinel_props=2)
        fn_js = (
            f"function {self.fn_name}({v_x}){{"
            f"{v_x}=({v_x}^{hex(self.index_xor)})-{hex(self.index_offset)};"
            f"const {v_s}={t_tbl}[{v_x}],{v_ar}=[];"
            f"let {v_b}=0,{v_bt}=0,{v_o}=\"\";"
            f"for(let {v_i}=0;{v_i}<{v_s}.length;{v_i}++){{"
            f"{v_b}=({v_b}<<6)|{t_rev}[{v_s}.charCodeAt({v_i})];{v_bt}+=6;"
            f"if({v_bt}>=8){{{v_bt}-=8;{v_ar}.push(({v_b}>>{v_bt})&255);}}}}"
            f"{decrypt_body}"
            f"if({v_ar}[0]===0){{for(let {v_i}=1;{v_i}<{v_ar}.length;{v_i}++){{{v_o}+=String.fromCharCode({v_ar}[{v_i}]);{v_ar}[{v_i}]=0;}}}}"
            f"else{{for(let {v_i}=1;{v_i}<{v_ar}.length;{v_i}+=2){{{v_o}+=String.fromCharCode({v_ar}[{v_i}]|({v_ar}[{v_i}+1]<<8));{v_ar}[{v_i}]=0;{v_ar}[{v_i}+1]=0;}}}}"
            f"{v_ar}.length=0;return {v_o};}}"
            f"{ig_js}"
            f"if({ig_var})for(let {v_i}=0;{v_i}<{self.klen};{v_i}++){t_key}[{v_i}]^={ig_var}&255;"
        )
        return parse_js(header_js + fn_js, f"<l4_poly_{self.recipe_id}>").body


class Level4PolymorphicVault:
    def __init__(self, rng: BuildRNG, names: NameGenerator) -> None:
        self.rng = rng
        self.names = names
        num_decoders = rng.randint(3, 5)
        recipe_ids = rng.sample([0, 1, 2, 3, 4], num_decoders)
        self.units: List[_PolyDecoderUnit] = [
            _PolyDecoderUnit(recipe_id=rid, rng=rng.fork(f"poly_{i}"), names=names)
            for i, rid in enumerate(recipe_ids)
        ]
        self.opaque_var_name = names.next_name("opq")
        self.opaque_value = ((self.units[0].key_bytes[0] | ((self.units[0].key_bytes[1] & 0x7F) << 8)) | 1) & 0x7FFF
        self.encrypted_count = 0

        decoy_sample = rng.sample(list(_DECOY_BEDROCK_STRINGS), rng.randint(5, 9))
        for ds in decoy_sample:
            u = rng.choice(self.units)
            u.add_chunk_ref(ds)

    def _split_string(self, s: str) -> List[str]:
        if len(s) < 5 or self.rng.random() < 0.15:
            return [s]
        num_chunks = min(len(s), self.rng.randint(2, 4))
        cuts = sorted(self.rng.sample(range(1, len(s)), num_chunks - 1))
        chunks: List[str] = []
        prev = 0
        for c in cuts:
            chunks.append(s[prev:c])
            prev = c
        chunks.append(s[prev:])
        return chunks

    def register(self, s: str, allow_split: bool = True) -> ast.Node:
        self.encrypted_count += 1
        chunks = self._split_string(s) if allow_split else [s]
        calls: List[ast.Node] = []
        for ch in chunks:
            unit = self.rng.choice(self.units)
            calls.append(unit.add_chunk_ref(ch))
        expr = calls[0]
        for nxt in calls[1:]:
            expr = ast.BinaryExpression(operator="+", left=expr, right=nxt)
        return expr

    def finalize_and_build_ast(self) -> List[ast.Node]:
        stmts: List[ast.Node] = []
        u0 = self.units[0]
        assert u0.sched is not None
        v_h = self.names.next_name("oh")
        v_i = self.names.next_name("oi")
        v_d = self.names.next_name("od")
        v_k = self.names.next_name("ok")
        opq_js = (
            f"let {self.opaque_var_name}=0;"
            f"{{{u0.sched.emit_js(self.rng, v_d, v_k, v_h, v_i)}"
            f"{self.opaque_var_name}=(({v_k}[0]|(({v_k}[1]&127)<<8))|Uint8Array.BYTES_PER_ELEMENT)&32767;}}"
        )
        stmts.extend(parse_js(opq_js, "<l4_opq>").body)
        order = list(self.units)
        self.rng.shuffle(order)
        for u in order:
            stmts.extend(u.build_ast())
        return stmts


class BytecodeCipher:
    def __init__(
        self,
        rng: BuildRNG,
        names: NameGenerator,
        ext_key_word: int = 0,
    ) -> None:
        self.rng = rng
        self.names = names
        self.ext_key_word = ext_key_word & 0xFFFFFFFF
        self.alphabet = make_shuffled_alphabet(rng)
        self.klen = rng.randint(11, 15)
        self.sched = DynamicKeyScheduleSpec.generate(rng, self.klen)
        base_keys, base_seed = self.sched.derive()

        self.key_bytes = [
            (kb ^ ((self.ext_key_word >> ((idx % 4) * 8)) & 0xFF)) & 0xFF
            for idx, kb in enumerate(base_keys)
        ]
        self.sbox_seed = (base_seed ^ self.ext_key_word) & 0xFFFFFFFF
        self.lcg_a, self.lcg_c = random_hull_dobell_lcg(rng)
        self.round_salt = rng.randint(0x21, 0xDF)
        self.step_stride = rng.randint(3, 9)
        self.round_circuits = [
            SynthesizedByteCircuit(rng.fork("bc_r0"), num_gates=4),
            SynthesizedByteCircuit(rng.fork("bc_r1"), num_gates=4),
        ]
        self.sbox, self.inv_sbox = self._derive_sbox(self.sbox_seed)

    def _derive_sbox(self, seed_u32: int) -> Tuple[List[int], List[int]]:
        sbox = list(range(256))
        st = seed_u32 & 0xFFFFFFFF
        for i in range(255, 0, -1):
            st = (imul32(st, self.lcg_a) + self.lcg_c) & 0xFFFFFFFF
            j = st % (i + 1)
            sbox[i], sbox[j] = sbox[j], sbox[i]
        inv = [0] * 256
        for i, v in enumerate(sbox):
            inv[v] = i
        return sbox, inv

    def encrypt_bytecode(self, raw_bytes: List[int]) -> str:
        buf = list(raw_bytes)
        kl = len(self.key_bytes)
        for rnd in range(2):
            circ = self.round_circuits[rnd]
            prev = (self.key_bytes[rnd] ^ ((rnd + 1) * self.round_salt)) & 0xFF
            for i in range(len(buf)):
                k0 = self.key_bytes[(i + rnd * self.step_stride) % kl]
                k1 = self.key_bytes[(i + 1 + rnd * self.step_stride) % kl]
                rk16 = k0 | (k1 << 8)
                x = circ.encode_byte(buf[i] ^ prev, rk16, i)
                c = self.sbox[x]
                buf[i] = c
                prev = c

        encoded = encode_custom64(buf, self.alphabet)
        assert self._decrypt_verify(encoded) == raw_bytes
        return encoded

    def _decrypt_verify(self, encoded: str) -> List[int]:
        buf = decode_custom64(encoded, self.alphabet)
        kl = len(self.key_bytes)
        for rnd in (1, 0):
            circ = self.round_circuits[rnd]
            prev = (self.key_bytes[rnd] ^ ((rnd + 1) * self.round_salt)) & 0xFF
            for i in range(len(buf)):
                c = buf[i]
                k0 = self.key_bytes[(i + rnd * self.step_stride) % kl]
                k1 = self.key_bytes[(i + 1 + rnd * self.step_stride) % kl]
                rk16 = k0 | (k1 << 8)
                x = self.inv_sbox[c]
                p = (circ.decode_byte_verify(x, rk16, i) ^ prev) & 0xFF
                buf[i] = p
                prev = c
        return buf

    def build_decryptor_js(
        self,
        target_u8_var: str,
        encoded_payload: str,
        ext_key_word_expr: Optional[str] = None,
        declare_let: bool = True,
    ) -> str:
        n = self.names
        v_d = n.next_name("bd")
        v_k = n.next_name("bk")
        v_a = n.next_name("ba")
        v_r = n.next_name("br")
        v_h = n.next_name("bh")
        v_i = n.next_name("bi")
        v_j = n.next_name("bj")
        v_sb = n.next_name("bs")
        v_iv = n.next_name("bv")
        v_st = n.next_name("bt")
        v_s = n.next_name("bp")
        v_ar = n.next_name("bm")
        v_bf = n.next_name("bb")
        v_bw = n.next_name("bw")
        v_pv = n.next_name("bx")
        v_c = n.next_name("bc")
        v_rk = n.next_name("by")
        v_xx = n.next_name("bq")
        v_ew = n.next_name("be")

        ext_mix_js = ""
        seed_expr = f"{v_h}>>>0"
        if ext_key_word_expr is not None:
            ext_mix_js = (
                f"const {v_ew}=({ext_key_word_expr})>>>0;"
                f"for(let {v_i}=0;{v_i}<{self.klen};{v_i}++)"
                f"{v_k}[{v_i}]=({v_k}[{v_i}]^(({v_ew}>>>(({v_i}&3)<<3))&255))&255;"
            )
            seed_expr = f"({v_h}^{v_ew})>>>0"

        rounds_js_parts: List[str] = []
        for rnd in (1, 0):
            circ = self.round_circuits[rnd]
            init_prev_mask = ((rnd + 1) * self.round_salt) & 0xFF
            rounds_js_parts.append(
                f"{{let {v_pv}=({v_k}[{rnd}]^{hex(init_prev_mask)})&255;"
                f"for(let {v_i}=0;{v_i}<{target_u8_var}.length;{v_i}++){{"
                f"const {v_c}={target_u8_var}[{v_i}],"
                f"{v_rk}={v_k}[({v_i}+{rnd * self.step_stride})%{self.klen}]|({v_k}[({v_i}+{1 + rnd * self.step_stride})%{self.klen}]<<8);"
                f"let {v_xx}={v_iv}[{v_c}];"
                f"{circ.emit_decode_statements_js(v_xx, v_rk, v_i)}"
                f"{target_u8_var}[{v_i}]=({v_xx}^{v_pv})&255;"
                f"{v_pv}={v_c};}}}}"
            )

        decl_prefix = f"let {target_u8_var};" if declare_let else ""
        return (
            f"{decl_prefix}"
            f"{{{self.sched.emit_js(self.rng, v_d, v_k, v_h, v_i)}"
            f"{ext_mix_js}"
            f"const {v_a}=\"{self.alphabet}\",{v_r}=[],{v_s}=\"{encoded_payload}\";"
            f"for(let {v_i}=0;{v_i}<64;{v_i}++){v_r}[{v_a}.charCodeAt({v_i})]={v_i};"
            f"const {v_sb}=new Uint8Array(256),{v_iv}=new Uint8Array(256);"
            f"for(let {v_i}=0;{v_i}<256;{v_i}++){v_sb}[{v_i}]={v_i};"
            f"let {v_st}={seed_expr};"
            f"for(let {v_i}=255;{v_i}>0;{v_i}--){{"
            f"{v_st}=(Math.imul({v_st},{split_const_js(self.rng, self.lcg_a)})+{split_const_js(self.rng, self.lcg_c)})>>>0;"
            f"const {v_j}={v_st}%({v_i}+1),{v_c}={v_sb}[{v_i}];"
            f"{v_sb}[{v_i}]={v_sb}[{v_j}];{v_sb}[{v_j}]={v_c};}}"
            f"for(let {v_i}=0;{v_i}<256;{v_i}++){v_iv}[{v_sb}[{v_i}]]={v_i};"
            f"const {v_ar}=[];let {v_bf}=0,{v_bw}=0;"
            f"for(let {v_i}=0;{v_i}<{v_s}.length;{v_i}++){{"
            f"{v_bf}=({v_bf}<<6)|{v_r}[{v_s}.charCodeAt({v_i})];{v_bw}+=6;"
            f"if({v_bw}>=8){{{v_bw}-=8;{v_ar}.push(({v_bf}>>{v_bw})&255);}}}}"
            f"{target_u8_var}=new Uint8Array({v_ar});"
            f"{''.join(rounds_js_parts)}}}"
        )


_SHA256_IV_WORDS: Tuple[int, ...] = (
    0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
    0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
)

_SHA256_K_WORDS: Tuple[int, ...] = (
    0x428A2F98, 0x71374491, 0xB5C0FBCF, 0xE9B5DBA5, 0x3956C25B, 0x59F111F1, 0x923F82A4, 0xAB1C5ED5,
    0xD807AA98, 0x12835B01, 0x243185BE, 0x550C7DC3, 0x72BE5D74, 0x80DEB1FE, 0x9BDC06A7, 0xC19BF174,
    0xE49B69C1, 0xEFBE4786, 0x0FC19DC6, 0x240CA1CC, 0x2DE92C6F, 0x4A7484AA, 0x5CB0A9DC, 0x76F988DA,
    0x983E5152, 0xA831C66D, 0xB00327C8, 0xBF597FC7, 0xC6E00BF3, 0xD5A79147, 0x06CA6351, 0x14292967,
    0x27B70A85, 0x2E1B2138, 0x4D2C6DFC, 0x53380D13, 0x650A7354, 0x766A0ABB, 0x81C2C92E, 0x92722C85,
    0xA2BFE8A1, 0xA81A664B, 0xC24B8B70, 0xC76C51A3, 0xD192E819, 0xD6990624, 0xf40E3585, 0x106AA070,
    0x19A4C116, 0x1E376C08, 0x2748774C, 0x34B0BCB5, 0x391C0CB3, 0x4ED8AA4A, 0x5B9CCA4F, 0x682E6FF3,
    0x748F82EE, 0x78A5636F, 0x84C87814, 0x8CC70208, 0x90BEFFFA, 0xA4506CEB, 0xBEF9A3F7, 0xC67178F2,
)

_CHACHA20_SIGMA_WORDS: Tuple[int, ...] = (
    0x61707865, 0x3320646E, 0x79622D32, 0x6B206574,
)

PACK_KEY_PBKDF2_ITERS = 1024


def arx_prf4(key4: Sequence[int], t0: int, t1: int) -> Tuple[int, int, int, int]:
    k0 = key4[0] & 0xFFFFFFFF
    k1 = key4[1] & 0xFFFFFFFF
    k2 = key4[2] & 0xFFFFFFFF
    k3 = key4[3] & 0xFFFFFFFF
    w0 = t0 & 0xFFFFFFFF
    w1 = t1 & 0xFFFFFFFF

    a = (k0 ^ w0) & 0xFFFFFFFF
    b = (k1 ^ w1) & 0xFFFFFFFF
    c = (k2 + w0) & 0xFFFFFFFF
    d = (k3 + w1 + 1) & 0xFFFFFFFF

    for r in range(6):
        a = (a + b + r) & 0xFFFFFFFF
        d = rotl32(d ^ a, 16)
        c = (c + d) & 0xFFFFFFFF
        b = rotl32(b ^ c, 12)
        a = (a + b) & 0xFFFFFFFF
        d = rotl32(d ^ a, 8)
        c = (c + d) & 0xFFFFFFFF
        b = rotl32(b ^ c, 7)

    return (
        (a + k0) & 0xFFFFFFFF,
        (b + k1) & 0xFFFFFFFF,
        (c + k2) & 0xFFFFFFFF,
        (d + k3) & 0xFFFFFFFF,
    )


def arx_prf_stream_xor(key16_bytes: bytes, tweak_u32: int, data: Sequence[int]) -> List[int]:
    if len(key16_bytes) < 16:
        raise ValueError("ARX PRF key requires at least 16 bytes")
    key4 = struct.unpack("<4I", key16_bytes[:16])
    out: List[int] = []
    total = len(data)
    blk_idx = 0
    pos = 0
    while pos < total:
        words = arx_prf4(key4, tweak_u32 & 0xFFFFFFFF, blk_idx)
        ks_block = struct.pack("<4I", *words)
        take = min(16, total - pos)
        for j in range(take):
            out.append((data[pos + j] ^ ks_block[j]) & 0xFF)
        pos += take
        blk_idx += 1
    return out


def derive_pack_key_root256(passphrase: str, salt16: bytes, iterations: int = PACK_KEY_PBKDF2_ITERS) -> bytes:
    if len(salt16) != 16:
        raise ValueError("Pack key salt must be 16 bytes")
    return hashlib.pbkdf2_hmac(
        "sha256",
        passphrase.encode("utf-8", "surrogatepass"),
        salt16,
        iterations,
        dklen=32,
    )


def seal_authenticated_chacha20_container(
    enc_key32: bytes,
    mac_key32: bytes,
    nonce12: bytes,
    domain_str: str,
    plaintext: bytes,
    alphabet: str,
) -> str:
    if len(enc_key32) != 32 or len(mac_key32) != 32:
        raise ValueError("Container encryption and MAC keys must be 32 bytes")
    if len(nonce12) != 12:
        raise ValueError("Container nonce must be 12 bytes")

    ciphertext = chacha20_xor(enc_key32, nonce12, plaintext, initial_counter=1)
    domain_bytes = domain_str.encode("utf-8")
    mac_input = domain_bytes + struct.pack("<I", len(ciphertext)) + nonce12 + ciphertext
    tag16 = hmac.digest(mac_key32, mac_input, "sha256")[:16]

    verify_plain = chacha20_xor(enc_key32, nonce12, ciphertext, initial_counter=1)
    assert verify_plain == plaintext
    envelope = nonce12 + tag16 + ciphertext
    return encode_custom64(list(envelope), alphabet)


@dataclass
class RuntimeCryptoSuite:
    rng: BuildRNG
    names: NameGenerator

    u8_ctor: str = ""
    u16_ctor: str = ""
    u32_ctor: str = ""
    i32_ctor: str = ""
    ab_ctor: str = ""
    dv_ctor: str = ""
    arr_ctor: str = ""
    err_ctor: str = ""
    wset_ctor: str = ""
    set_ctor: str = ""
    sym_ctor: str = ""
    bi_ctor: str = ""
    imul_fn: str = ""
    fcc_fn: str = ""
    defp_fn: str = ""
    asgn_fn: str = ""
    keys_fn: str = ""
    gopd_fn: str = ""
    ts_call_fn: str = ""
    raw_fts_ref: str = ""

    fatal_set: str = ""
    fault_fn: str = ""
    is_fatal_fn: str = ""
    b64_dec_fn: str = ""
    utf8_enc_fn: str = ""
    sha256_fn: str = ""
    hmac_fn: str = ""
    hkdf_fn: str = ""
    pbkdf2_fn: str = ""
    chacha_fn: str = ""
    auth_dec_fn: str = ""
    prf4_fn: str = ""
    ct_eq16_fn: str = ""
    struct_sig_var: str = ""
    qjs_mode_var: str = ""
    wmap_ctor: str = ""
    wm_get_fn: str = ""
    wm_set_fn: str = ""
    expected_struct_sig: int = 0

    def __post_init__(self) -> None:
        n = self.names
        self.u8_ctor = n.next_name("U8")
        self.u16_ctor = n.next_name("U16")
        self.u32_ctor = n.next_name("U32")
        self.i32_ctor = n.next_name("I32")
        self.ab_ctor = n.next_name("AB")
        self.dv_ctor = n.next_name("DV")
        self.arr_ctor = n.next_name("Ar")
        self.err_ctor = n.next_name("Er")
        self.wset_ctor = n.next_name("WS")
        self.wmap_ctor = n.next_name("WM")
        self.set_ctor = n.next_name("St")
        self.sym_ctor = n.next_name("Sy")
        self.bi_ctor = n.next_name("BI")
        self.imul_fn = n.next_name("im")
        self.fcc_fn = n.next_name("fc")
        self.defp_fn = n.next_name("dp")
        self.asgn_fn = n.next_name("as")
        self.keys_fn = n.next_name("ky")
        self.gopd_fn = n.next_name("gd")
        self.ts_call_fn = n.next_name("tc")
        self.raw_fts_ref = n.next_name("ft")
        self.wm_get_fn = n.next_name("wg")
        self.wm_set_fn = n.next_name("ws")

        self.fatal_set = n.next_name("fs")
        self.fault_fn = n.next_name("fl")
        self.is_fatal_fn = n.next_name("if")
        self.b64_dec_fn = n.next_name("b6")
        self.utf8_enc_fn = n.next_name("u8e")
        self.sha256_fn = n.next_name("sh2")
        self.hmac_fn = n.next_name("hmc")
        self.hkdf_fn = n.next_name("hkd")
        self.pbkdf2_fn = n.next_name("pbk")
        self.chacha_fn = n.next_name("c20")
        self.auth_dec_fn = n.next_name("adc")
        self.prf4_fn = n.next_name("prf")
        self.ct_eq16_fn = n.next_name("ceq")
        self.struct_sig_var = n.next_name("ssg")
        self.qjs_mode_var = n.next_name("qjm")
        self.sync_depth_var = n.next_name("sd")
        self.wipe_hooks_var = n.next_name("wh")
        self.wipe_all_fn = n.next_name("wa")

    def emit_setup_js(self, mc_namespaces: Sequence[Tuple[str, str]]) -> str:
        n = self.names
        rng = self.rng

        sha_iv_var = n.next_name("siv")
        sha_k_var = n.next_name("skw")
        cc_sig_var = n.next_name("csg")

        tbl_alpha = make_shuffled_alphabet(rng)
        tbl_seed = rng.rand_u32() | 1
        tbl_mult = random_odd_u32(rng)
        all_const_words = list(_SHA256_IV_WORDS) + list(_SHA256_K_WORDS) + list(_CHACHA20_SIGMA_WORDS)
        assert len(all_const_words) == 76

        masked_bytes: List[int] = []
        st = tbl_seed & 0xFFFFFFFF
        for w in all_const_words:
            st = (imul32(st, tbl_mult) + 1) & 0xFFFFFFFF
            mw = (w ^ st) & 0xFFFFFFFF
            masked_bytes.extend((mw & 0xFF, (mw >> 8) & 0xFF, (mw >> 16) & 0xFF, (mw >> 24) & 0xFF))
        encoded_consts = encode_custom64(masked_bytes, tbl_alpha)

        def _masked_ascii_js(s: str) -> str:
            mk = rng.randint(0x15, 0xEA)
            args_js = ",".join(f"{hex(ord(ch) ^ mk)}^{hex(mk)}" for ch in s)
            return f"{self.fcc_fn}({args_js})"

        p_enc = n.next_name("e")
        p_alp = n.next_name("a")
        v_rv = n.next_name("r")
        v_i = n.next_name("i")
        v_bf = n.next_name("b")
        v_bt = n.next_name("w")
        v_ln = n.next_name("l")
        v_o = n.next_name("o")
        v_p = n.next_name("p")

        b64_js = (
            f"const {self.b64_dec_fn}=({p_enc},{p_alp})=>{{"
            f"const {v_rv}=new {self.u8_ctor}(128);"
            f"for(let {v_i}=0;{v_i}<64;{v_i}++){v_rv}[{p_alp}.charCodeAt({v_i})]={v_i};"
            f"const {v_ln}=(({p_enc}.length*6)>>>3),{v_o}=new {self.u8_ctor}({v_ln});"
            f"let {v_bf}=0,{v_bt}=0,{v_p}=0;"
            f"for(let {v_i}=0;{v_i}<{p_enc}.length;{v_i}++){{"
            f"{v_bf}=({v_bf}<<6)|{v_rv}[{p_enc}.charCodeAt({v_i})];{v_bt}+=6;"
            f"if({v_bt}>=8){{{v_bt}-=8;{v_o}[{v_p}++]=({v_bf}>>>{v_bt})&255;}}}}"
            f"return {v_o};}};"
        )

        v_cb = n.next_name("cb")
        v_cs = n.next_name("cs")
        v_cw = n.next_name("cw")
        const_unpack_js = (
            f"const {sha_iv_var}=new {self.u32_ctor}(8),{sha_k_var}=new {self.u32_ctor}(64),{cc_sig_var}=new {self.u32_ctor}(4);"
            f"{{const {v_cb}={self.b64_dec_fn}(\"{encoded_consts}\",\"{tbl_alpha}\");"
            f"let {v_cs}={split_const_js(rng, tbl_seed)};"
            f"for(let {v_i}=0;{v_i}<76;{v_i}++){{"
            f"{v_cs}=({self.imul_fn}({v_cs},{split_const_js(rng, tbl_mult)})+1)>>>0;"
            f"const {v_p}={v_i}<<2,"
            f"{v_cw}=(({v_cb}[{v_p}]|({v_cb}[{v_p}+1]<<8)|({v_cb}[{v_p}+2]<<16)|({v_cb}[{v_p}+3]<<24))^{v_cs})>>>0;"
            f"if({v_i}<8){sha_iv_var}[{v_i}]={v_cw};"
            f"else if({v_i}<72){sha_k_var}[{v_i}-8]={v_cw};"
            f"else {cc_sig_var}[{v_i}-72]={v_cw};}}"
            f"{v_cb}.fill(0);}}"
        )

        p_s = n.next_name("s")
        v_ba = n.next_name("ba")
        v_c1 = n.next_name("c1")
        v_c2 = n.next_name("c2")
        v_cp = n.next_name("cp")
        utf8_js = (
            f"const {self.utf8_enc_fn}={p_s}=>{{"
            f"const {v_ba}=[];let {v_p}=0;"
            f"for(let {v_i}=0;{v_i}<{p_s}.length;{v_i}++){{"
            f"const {v_c1}={p_s}.charCodeAt({v_i});"
            f"if({v_c1}<128){v_ba}[{v_p}++]={v_c1};"
            f"else if({v_c1}<2048){{{v_ba}[{v_p}++]=192|({v_c1}>>>6);{v_ba}[{v_p}++]=128|({v_c1}&63);}}"
            f"else if({v_c1}>=55296&&{v_c1}<=56319&&{v_i}+1<{p_s}.length&&({p_s}.charCodeAt({v_i}+1)&64512)===56320){{"
            f"const {v_c2}={p_s}.charCodeAt(++{v_i}),{v_cp}=65536+((({v_c1}&1023)<<10)|({v_c2}&1023));"
            f"{v_ba}[{v_p}++]=240|({v_cp}>>>18);{v_ba}[{v_p}++]=128|(({v_cp}>>>12)&63);"
            f"{v_ba}[{v_p}++]=128|(({v_cp}>>>6)&63);{v_ba}[{v_p}++]=128|({v_cp}&63);}}"
            f"else{{{v_ba}[{v_p}++]=224|({v_c1}>>>12);{v_ba}[{v_p}++]=128|(({v_c1}>>>6)&63);{v_ba}[{v_p}++]=128|({v_c1}&63);}}}}"
            f"return new {self.u8_ctor}({v_ba});}};"
        )

        p_m = n.next_name("m")
        v_ml = n.next_name("ml")
        v_tl = n.next_name("tl")
        v_pd = n.next_name("pd")
        v_w = n.next_name("ww")
        v_h = n.next_name("hh")
        v_bh = n.next_name("bh")
        v_bl = n.next_name("bl")
        v_of = n.next_name("of")
        v_x = n.next_name("xx")
        v_y = n.next_name("yy")
        v_s0 = n.next_name("s0")
        v_s1 = n.next_name("s1")
        va = n.next_name("a")
        vb = n.next_name("b")
        vc = n.next_name("c")
        vd = n.next_name("d")
        ve = n.next_name("e")
        vf = n.next_name("f")
        vg = n.next_name("g")
        vq = n.next_name("q")
        vt1 = n.next_name("t1")
        vt2 = n.next_name("t2")
        sha_js = (
            f"const {self.sha256_fn}={p_m}=>{{"
            f"const {v_ml}={p_m}.length,{v_tl}=({v_ml}+72)&~63,{v_pd}=new {self.u8_ctor}({v_tl}),"
            f"{v_w}=new {self.u32_ctor}(64),{v_h}=new {self.u32_ctor}({sha_iv_var});"
            f"{v_pd}.set({p_m});{v_pd}[{v_ml}]=128;"
            f"const {v_bh}=({v_ml}>>>29)>>>0,{v_bl}=({v_ml}<<3)>>>0;"
            f"{v_pd}[{v_tl}-8]=({v_bh}>>>24)&255;{v_pd}[{v_tl}-7]=({v_bh}>>>16)&255;{v_pd}[{v_tl}-6]=({v_bh}>>>8)&255;{v_pd}[{v_tl}-5]={v_bh}&255;"
            f"{v_pd}[{v_tl}-4]=({v_bl}>>>24)&255;{v_pd}[{v_tl}-3]=({v_bl}>>>16)&255;{v_pd}[{v_tl}-2]=({v_bl}>>>8)&255;{v_pd}[{v_tl}-1]={v_bl}&255;"
            f"for(let {v_of}=0;{v_of}<{v_tl};{v_of}+=64){{"
            f"for(let {v_i}=0;{v_i}<16;{v_i}++){{const {v_p}={v_of}+({v_i}<<2);"
            f"{v_w}[{v_i}]=(({v_pd}[{v_p}]<<24)|({v_pd}[{v_p}+1]<<16)|({v_pd}[{v_p}+2]<<8)|{v_pd}[{v_p}+3])>>>0;}}"
            f"for(let {v_i}=16;{v_i}<64;{v_i}++){{const {v_x}={v_w}[{v_i}-15],{v_y}={v_w}[{v_i}-2],"
            f"{v_s0}=((({v_x}>>>7)|({v_x}<<25))^((({v_x}>>>18)|({v_x}<<14)))^({v_x}>>>3))>>>0,"
            f"{v_s1}=((({v_y}>>>17)|({v_y}<<15))^((({v_y}>>>19)|({v_y}<<13)))^({v_y}>>>10))>>>0;"
            f"{v_w}[{v_i}]=({v_w}[{v_i}-16]+{v_s0}+{v_w}[{v_i}-7]+{v_s1})>>>0;}}"
            f"let {va}={v_h}[0],{vb}={v_h}[1],{vc}={v_h}[2],{vd}={v_h}[3],{ve}={v_h}[4],{vf}={v_h}[5],{vg}={v_h}[6],{vq}={v_h}[7];"
            f"for(let {v_i}=0;{v_i}<64;{v_i}++){{"
            f"const {v_s1}=((({ve}>>>6)|({ve}<<26))^((({ve}>>>11)|({ve}<<21)))^((({ve}>>>25)|({ve}<<7))))>>>0,"
            f"{vt1}=({vq}+{v_s1}+((({ve}&{vf})^((~{ve})&{vg}))>>>0)+{sha_k_var}[{v_i}]+{v_w}[{v_i}])>>>0,"
            f"{v_s0}=((({va}>>>2)|({va}<<30))^((({va}>>>13)|({va}<<19)))^((({va}>>>22)|({va}<<10))))>>>0,"
            f"{vt2}=({v_s0}+((({va}&{vb})^({va}&{vc})^({vb}&{vc}))>>>0))>>>0;"
            f"{vq}={vg};{vg}={vf};{vf}={ve};{ve}=({vd}+{vt1})>>>0;{vd}={vc};{vc}={vb};{vb}={va};{va}=({vt1}+{vt2})>>>0;}}"
            f"{v_h}[0]=({v_h}[0]+{va})>>>0;{v_h}[1]=({v_h}[1]+{vb})>>>0;{v_h}[2]=({v_h}[2]+{vc})>>>0;{v_h}[3]=({v_h}[3]+{vd})>>>0;"
            f"{v_h}[4]=({v_h}[4]+{ve})>>>0;{v_h}[5]=({v_h}[5]+{vf})>>>0;{v_h}[6]=({v_h}[6]+{vg})>>>0;{v_h}[7]=({v_h}[7]+{vq})>>>0;}}"
            f"const {v_o}=new {self.u8_ctor}(32);"
            f"for(let {v_i}=0;{v_i}<8;{v_i}++){{const {v_x}={v_h}[{v_i}],{v_p}={v_i}<<2;"
            f"{v_o}[{v_p}]=({v_x}>>>24)&255;{v_o}[{v_p}+1]=({v_x}>>>16)&255;{v_o}[{v_p}+2]=({v_x}>>>8)&255;{v_o}[{v_p}+3]={v_x}&255;}}"
            f"{v_pd}.fill(0);{v_w}.fill(0);{v_h}.fill(0);return {v_o};}};"
        )

        p_k = n.next_name("k")
        v_kb = n.next_name("kb")
        v_ip = n.next_name("ip")
        v_op = n.next_name("op")
        v_in = n.next_name("in")
        hmac_js = (
            f"const {self.hmac_fn}=({p_k},{p_m})=>{{"
            f"const {v_kb}={p_k}.length>64?{self.sha256_fn}({p_k}):{p_k},"
            f"{v_ip}=new {self.u8_ctor}(64+{p_m}.length),{v_op}=new {self.u8_ctor}(96);"
            f"for(let {v_i}=0;{v_i}<64;{v_i}++){{const {v_x}={v_i}<{v_kb}.length?{v_kb}[{v_i}]:0;"
            f"{v_ip}[{v_i}]={v_x}^54;{v_op}[{v_i}]={v_x}^92;}}"
            f"{v_ip}.set({p_m},64);const {v_in}={self.sha256_fn}({v_ip});{v_ip}.fill(0);"
            f"{v_op}.set({v_in},64);{v_in}.fill(0);const {v_o}={self.sha256_fn}({v_op});{v_op}.fill(0);"
            f"if({v_kb}!=={p_k}){v_kb}.fill(0);return {v_o};}};"
        )

        p_inf = n.next_name("ifn")
        v_ib = n.next_name("ib")
        v_mb = n.next_name("mb")
        hkdf_js = (
            f"const {self.hkdf_fn}=({p_k},{p_inf})=>{{"
            f"const {v_ib}={self.utf8_enc_fn}({p_inf}),{v_mb}=new {self.u8_ctor}({v_ib}.length+1);"
            f"{v_mb}.set({v_ib});{v_mb}[{v_ib}.length]=1;"
            f"const {v_o}={self.hmac_fn}({p_k},{v_mb});{v_mb}.fill(0);return {v_o};}};"
        )

        p_pw = n.next_name("pw")
        p_sl = n.next_name("sl")
        p_it = n.next_name("it")
        v_pb = n.next_name("pb")
        v_sb = n.next_name("sb")
        v_u = n.next_name("uu")
        v_t = n.next_name("tt")
        v_j = n.next_name("jj")
        pbkdf2_js = (
            f"const {self.pbkdf2_fn}=({p_pw},{p_sl},{p_it})=>{{"
            f"const {v_pb}={self.utf8_enc_fn}({p_pw}),{v_sb}=new {self.u8_ctor}({p_sl}.length+4);"
            f"{v_sb}.set({p_sl});{v_sb}[{p_sl}.length+3]=1;"
            f"let {v_u}={self.hmac_fn}({v_pb},{v_sb});{v_sb}.fill(0);"
            f"const {v_t}=new {self.u8_ctor}({v_u});"
            f"for(let {v_i}=1;{v_i}<{p_it};{v_i}++){{"
            f"const {v_in}={self.hmac_fn}({v_pb},{v_u});{v_u}.fill(0);{v_u}={v_in};"
            f"for(let {v_j}=0;{v_j}<32;{v_j}++){v_t}[{v_j}]^={v_u}[{v_j}];}}"
            f"{v_u}.fill(0);{v_pb}.fill(0);return {v_t};}};"
        )

        p_nc = n.next_name("nc")
        p_ct = n.next_name("ct")
        p_ic = n.next_name("ic")
        v_st = n.next_name("st")
        v_wk = n.next_name("wk")
        v_qr = n.next_name("qr")
        v_cr = n.next_name("cr")
        v_lm = n.next_name("lm")
        chacha_js = (
            f"const {self.chacha_fn}=({p_k},{p_nc},{p_ct},{p_ic})=>{{"
            f"const {v_st}=new {self.u32_ctor}(16),{v_wk}=new {self.u32_ctor}(16),{v_o}=new {self.u8_ctor}({p_ct}.length);"
            f"{v_st}.set({cc_sig_var},0);"
            f"for(let {v_i}=0;{v_i}<8;{v_i}++){{const {v_p}={v_i}<<2;"
            f"{v_st}[4+{v_i}]=({p_k}[{v_p}]|({p_k}[{v_p}+1]<<8)|({p_k}[{v_p}+2]<<16)|({p_k}[{v_p}+3]<<24))>>>0;}}"
            f"for(let {v_i}=0;{v_i}<3;{v_i}++){{const {v_p}={v_i}<<2;"
            f"{v_st}[13+{v_i}]=({p_nc}[{v_p}]|({p_nc}[{v_p}+1]<<8)|({p_nc}[{v_p}+2]<<16)|({p_nc}[{v_p}+3]<<24))>>>0;}}"
            f"const {v_qr}=({va},{vb},{vc},{vd})=>{{"
            f"{v_wk}[{va}]=({v_wk}[{va}]+{v_wk}[{vb}])>>>0;{v_wk}[{vd}]^={v_wk}[{va}];{v_wk}[{vd}]=((({v_wk}[{vd}]<<16)|({v_wk}[{vd}]>>>16)))>>>0;"
            f"{v_wk}[{vc}]=({v_wk}[{vc}]+{v_wk}[{vd}])>>>0;{v_wk}[{vb}]^={v_wk}[{vc}];{v_wk}[{vb}]=((({v_wk}[{vb}]<<12)|({v_wk}[{vb}]>>>20)))>>>0;"
            f"{v_wk}[{va}]=({v_wk}[{va}]+{v_wk}[{vb}])>>>0;{v_wk}[{vd}]^={v_wk}[{va}];{v_wk}[{vd}]=((({v_wk}[{vd}]<<8)|({v_wk}[{vd}]>>>24)))>>>0;"
            f"{v_wk}[{vc}]=({v_wk}[{vc}]+{v_wk}[{vd}])>>>0;{v_wk}[{vb}]^={v_wk}[{vc}];{v_wk}[{vb}]=((({v_wk}[{vb}]<<7)|({v_wk}[{vb}]>>>25)))>>>0;}};"
            f"let {v_cr}={p_ic}>>>0;"
            f"for(let {v_of}=0;{v_of}<{p_ct}.length;{v_of}+=64){{"
            f"{v_st}[12]={v_cr};{v_cr}=({v_cr}+1)>>>0;{v_wk}.set({v_st});"
            f"for(let {v_i}=0;{v_i}<10;{v_i}++){{{v_qr}(0,4,8,12);{v_qr}(1,5,9,13);{v_qr}(2,6,10,14);{v_qr}(3,7,11,15);"
            f"{v_qr}(0,5,10,15);{v_qr}(1,6,11,12);{v_qr}(2,7,8,13);{v_qr}(3,4,9,14);}}"
            f"for(let {v_i}=0;{v_i}<16;{v_i}++){v_wk}[{v_i}]=({v_wk}[{v_i}]+{v_st}[{v_i}])>>>0;"
            f"const {v_lm}={p_ct}.length-{v_of}<64?{p_ct}.length-{v_of}:64;"
            f"for(let {v_i}=0;{v_i}<{v_lm};{v_i}++){v_o}[{v_of}+{v_i}]={p_ct}[{v_of}+{v_i}]^(({v_wk}[{v_i}>>>2]>>>(({v_i}&3)<<3))&255);}}"
            f"{v_st}.fill(0);{v_wk}.fill(0);return {v_o};}};"
        )

        p_ek = n.next_name("ek")
        p_mk = n.next_name("mk")
        p_dm = n.next_name("dm")
        p_bl = n.next_name("bl")
        p_ec = n.next_name("ec")
        v_tg = n.next_name("tg")
        v_ad = n.next_name("ad")
        v_mi = n.next_name("mi")
        v_at = n.next_name("at")
        v_df = n.next_name("df")
        s_edat = _masked_ascii_js("E_DATA")
        auth_js = (
            f"const {self.ct_eq16_fn}=({va},{vb})=>{{let {v_df}=0;for(let {v_i}=0;{v_i}<16;{v_i}++){v_df}|={va}[{v_i}]^{vb}[{v_i}];return {v_df}===0;}},"
            f"{self.auth_dec_fn}=({p_ek},{p_mk},{p_dm},{p_bl},{p_ec})=>{{"
            f"if(!{p_bl}||{p_bl}.length<28){{{p_ek}.fill(0);{p_mk}.fill(0);{self.fault_fn}({s_edat});}}"
            f"const {p_nc}={p_bl}.subarray(0,12),{v_tg}={p_bl}.subarray(12,28),{p_ct}={p_bl}.subarray(28),"
            f"{v_ad}={self.utf8_enc_fn}({p_dm}),{v_mi}=new {self.u8_ctor}({v_ad}.length+16+{p_ct}.length);"
            f"{v_mi}.set({v_ad},0);const {v_ln}={p_ct}.length;"
            f"{v_mi}[{v_ad}.length]={v_ln}&255;{v_mi}[{v_ad}.length+1]=({v_ln}>>>8)&255;"
            f"{v_mi}[{v_ad}.length+2]=({v_ln}>>>16)&255;{v_mi}[{v_ad}.length+3]=({v_ln}>>>24)&255;"
            f"{v_mi}.set({p_nc},{v_ad}.length+4);{v_mi}.set({p_ct},{v_ad}.length+16);"
            f"const {v_at}={self.hmac_fn}({p_mk},{v_mi});{v_mi}.fill(0);"
            f"const {vq}={self.ct_eq16_fn}({v_at},{v_tg});{v_at}.fill(0);"
            f"if(!{vq}){{{p_ek}.fill(0);{p_mk}.fill(0);{self.fault_fn}({p_ec});}}"
            f"const {v_o}={self.chacha_fn}({p_ek},{p_nc},{p_ct},1);{p_ek}.fill(0);{p_mk}.fill(0);return {v_o};}};"
        )

        p_k4 = n.next_name("k4")
        p_t0 = n.next_name("t0")
        p_t1 = n.next_name("t1")
        p_o4 = n.next_name("o4")
        prf4_js = (
            f"const {self.prf4_fn}=({p_k4},{p_t0},{p_t1},{p_o4})=>{{"
            f"const {v_x}={p_t0}>>>0,{v_y}={p_t1}>>>0;"
            f"let {va}=({p_k4}[0]^{v_x})>>>0,{vb}=({p_k4}[1]^{v_y})>>>0,{vc}=({p_k4}[2]+{v_x})>>>0,{vd}=({p_k4}[3]+{v_y}+1)>>>0;"
            f"for(let {v_i}=0;{v_i}<6;{v_i}++){{"
            f"{va}=({va}+{vb}+{v_i})>>>0;{vd}^={va};{vd}=((({vd}<<16)|({vd}>>>16)))>>>0;"
            f"{vc}=({vc}+{vd})>>>0;{vb}^={vc};{vb}=((({vb}<<12)|({vb}>>>20)))>>>0;"
            f"{va}=({va}+{vb})>>>0;{vd}^={va};{vd}=((({vd}<<8)|({vd}>>>24)))>>>0;"
            f"{vc}=({vc}+{vd})>>>0;{vb}^={vc};{vb}=((({vb}<<7)|({vb}>>>25)))>>>0;}}"
            f"{p_o4}[0]=({va}+{p_k4}[0])>>>0;{p_o4}[1]=({vb}+{p_k4}[1])>>>0;"
            f"{p_o4}[2]=({vc}+{p_k4}[2])>>>0;{p_o4}[3]=({vd}+{p_k4}[3])>>>0;}};"
        )

        sig_basis = rng.rand_u32() | 1
        sig_mult = random_odd_u32(rng)
        expected_sig = sig_basis & 0xFFFFFFFF
        for s_idx in range(11):
            expected_sig = imul32(expected_sig ^ (s_idx + 29), sig_mult)
        self.expected_struct_sig = expected_sig

        s_proto = _masked_ascii_js("prototype")
        s_nat = _masked_ascii_js("native")
        s_imul = _masked_ascii_js("imul")
        s_fcc = _masked_ascii_js("fromCharCode")
        s_odp = _masked_ascii_js("defineProperty")
        s_tos = _masked_ascii_js("toString")
        s_cal = _masked_ascii_js("call")
        s_proc = _masked_ascii_js("process")
        s_ver = _masked_ascii_js("versions")
        s_node = _masked_ascii_js("node")
        s_deno = _masked_ascii_js("Deno")
        s_bun = _masked_ascii_js("Bun")
        s_buf = _masked_ascii_js("Buffer")

        s_undef = _masked_ascii_js("undefined")
        s_obj = _masked_ascii_js("object")
        s_fnc = _masked_ascii_js("function")
        s_eenv = _masked_ascii_js("E_ENV")
        env_checks: List[str] = [
            f"typeof globalThis[{s_proc}]?.[{s_ver}]?.[{s_node}]!=={s_undef}",
            f"typeof globalThis[{s_deno}]!=={s_undef}",
            f"typeof globalThis[{s_bun}]!=={s_undef}",
            f"typeof globalThis[{s_buf}]!=={s_undef}",
        ]
        has_mc_srv = any(src == "@minecraft/server" for _, src in mc_namespaces)
        w_key_js = _masked_ascii_js("world") if has_mc_srv else ""
        sy_key_js = _masked_ascii_js("system") if has_mc_srv else ""
        for ns_id, ns_src in mc_namespaces:
            gp1 = _masked_ascii_js(n.next_name("gp"))
            gp2 = _masked_ascii_js(n.next_name("gq"))
            env_checks.append(
                f"({ns_id}==null||(typeof {ns_id}!=={s_obj}&&typeof {ns_id}!=={s_fnc})||"
                f"{ns_id}[{gp1}]!==void 0||{ns_id}[{gp2}]!==void 0)"
            )
            if ns_src == "@minecraft/server":
                gw1 = _masked_ascii_js(n.next_name("gw"))
                gs1 = _masked_ascii_js(n.next_name("gs"))
                env_checks.append(
                    f"(({ns_id}[{w_key_js}]!=null&&{ns_id}[{w_key_js}][{gw1}]!==void 0)||"
                    f"({ns_id}[{sy_key_js}]!=null&&{ns_id}[{sy_key_js}][{gs1}]!==void 0))"
                )

        v_pt = n.next_name("pt")
        v_nt = n.next_name("nt")
        v_arw = n.next_name("aw")
        v_d1 = n.next_name("d1")
        v_d2 = n.next_name("d2")
        v_d3 = n.next_name("d3")
        v_d4 = n.next_name("d4")
        v_d5 = n.next_name("d5")
        v_ck = n.next_name("ck")

        integrity_and_env_js = (
            f"let {self.struct_sig_var}={split_const_js(rng, sig_basis)},{self.qjs_mode_var}=0;"
            f"{{const {v_pt}={s_proto},{v_nt}={s_nat};"
            f"if({'||'.join(env_checks)}){self.fault_fn}({s_eenv});"
            f"const {v_d1}={self.gopd_fn}(Math,{s_imul}),{v_d2}={self.gopd_fn}(String,{s_fcc}),"
            f"{v_d3}={self.gopd_fn}(Object,{s_odp}),{v_d4}={self.gopd_fn}(Function.prototype,{s_tos}),"
            f"{v_d5}={self.gopd_fn}(Function.prototype,{s_cal}),"
            f"{v_arw}={self.ts_call_fn}(()=>0);"
            f"{self.qjs_mode_var}=(({v_arw}.indexOf({v_nt})>=0)&(({v_arw}.length>>>8)===0));"
            f"const {v_ck}=["
            f"{self.fcc_fn}.length^1,{self.imul_fn}.length^2,{self.defp_fn}.length^3,{self.raw_fts_ref}.length^0,Function.prototype.call.length^1,"
            f"({v_pt} in {self.fcc_fn})|(({v_pt} in {self.imul_fn})<<1)|(({v_pt} in {self.defp_fn})<<2)|(({v_pt} in Function.prototype.call)<<3),"
            f"((!{v_d1}||!!{v_d1}.enumerable|{v_d1}.value!=={self.imul_fn})&1),"
            f"((!{v_d2}||!!{v_d2}.enumerable|{v_d2}.value!=={self.fcc_fn})&1),"
            f"((!{v_d3}||!!{v_d3}.enumerable|{v_d3}.value!=={self.defp_fn})&1),"
            f"((!{v_d4}||!!{v_d4}.enumerable|{v_d4}.value!=={self.raw_fts_ref})&1),"
            f"((!{v_d5}||!!{v_d5}.enumerable)||({self.ts_call_fn}({self.fcc_fn}).indexOf({v_nt})<0)|"
            f"({self.ts_call_fn}({self.imul_fn}).indexOf({v_nt})<0)|({self.ts_call_fn}({self.defp_fn}).indexOf({v_nt})<0)|"
            f"({self.ts_call_fn}({self.raw_fts_ref}).indexOf({v_nt})<0))&1];"
            f"for(let {v_i}=0;{v_i}<{v_ck}.length;{v_i}++)"
            f"{self.struct_sig_var}={self.imul_fn}({self.struct_sig_var}^(({v_ck}[{v_i}]+{v_i}+29)>>>0),{split_const_js(rng, sig_mult)})>>>0;}}"
        )

        p_cd = n.next_name("cd")
        p_er = n.next_name("er")
        v_fe = n.next_name("fe")
        v_wi = n.next_name("wi")
        mk_co = rng.randint(0x19, 0xE5)
        co_open_args = ",".join(f"{hex(ord(c) ^ mk_co)}^{hex(mk_co)}" for c in "[CO:")
        co_close_arg = f"{hex(ord(']') ^ mk_co)}^{hex(mk_co)}"
        s_fn_str = ",".join(f"{hex(ord(c) ^ mk_co)}^{hex(mk_co)}" for c in "function")
        s_ob_str = ",".join(f"{hex(ord(c) ^ mk_co)}^{hex(mk_co)}" for c in "object")
        capture_and_fault_js = (
            f"let {self.sync_depth_var}=0;"
            f"const {self.u8_ctor}=Uint8Array,{self.u16_ctor}=Uint16Array,{self.u32_ctor}=Uint32Array,{self.i32_ctor}=Int32Array,"
            f"{self.ab_ctor}=ArrayBuffer,{self.dv_ctor}=DataView,{self.arr_ctor}=Array,{self.err_ctor}=Error,"
            f"{self.wset_ctor}=WeakSet,{self.wmap_ctor}=WeakMap,{self.set_ctor}=Set,{self.sym_ctor}=Symbol,"
            f"{self.imul_fn}=Math.imul,{self.fcc_fn}=String.fromCharCode,"
            f"{self.bi_ctor}=typeof BigInt==={self.fcc_fn}({s_fn_str})?BigInt:void 0,"
            f"{self.defp_fn}=Object.defineProperty,{self.asgn_fn}=Object.assign,"
            f"{self.keys_fn}=Object.keys,{self.gopd_fn}=Object.getOwnPropertyDescriptor,"
            f"{self.raw_fts_ref}=Function.prototype.toString,"
            f"{self.ts_call_fn}=Function.prototype.call.bind({self.raw_fts_ref}),"
            f"{self.wm_get_fn}=Function.prototype.call.bind({self.wmap_ctor}.prototype.get),"
            f"{self.wm_set_fn}=Function.prototype.call.bind({self.wmap_ctor}.prototype.set),"
            f"{self.wipe_hooks_var}=[],"
            f"{self.wipe_all_fn}=()=>{{for(let {v_wi}=0;{v_wi}<{self.wipe_hooks_var}.length;{v_wi}++){self.wipe_hooks_var}[{v_wi}]();}},"
            f"{self.fatal_set}=new {self.wset_ctor}(),"
            f"{self.fault_fn}={p_cd}=>{{const {v_fe}=new {self.err_ctor}({self.fcc_fn}({co_open_args})+{p_cd}+{self.fcc_fn}({co_close_arg}));{self.fatal_set}.add({v_fe});throw {v_fe};}},"
            f"{self.is_fatal_fn}={p_er}=>(typeof {p_er}==={self.fcc_fn}({s_ob_str})&&{p_er}!==null&&{self.fatal_set}.has({p_er}));"
        )

        return (
            capture_and_fault_js
            + b64_js
            + const_unpack_js
            + utf8_js
            + sha_js
            + hmac_js
            + hkdf_js
            + pbkdf2_js
            + chacha_js
            + auth_js
            + prf4_js
            + integrity_and_env_js
        )

