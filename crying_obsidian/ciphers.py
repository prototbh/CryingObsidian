from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Optional, Sequence, Tuple

from . import ast_nodes as ast
from .parser import parse_js
from .rng import BuildRNG, NameGenerator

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
                stmts.append(f"{b_var}=({b_var}+(Math.imul({pos_var},{hex(g.p1)})&255))&255;")
            elif g.kind == "XOR_POS_IMUL":
                stmts.append(f"{b_var}=({b_var}^((Math.imul({pos_var},{hex(g.p1)})>>>{g.p2})&255))&255;")
            elif g.kind == "ROL_CONST":
                stmts.append(f"{b_var}=(({b_var}>>>{g.p1})|({b_var}<<{8 - g.p1}))&255;")
            elif g.kind == "MUL_ODD":
                stmts.append(f"{b_var}=(Math.imul({b_var},{hex(g.p2)})&255);")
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
            return f"{rk_var}=(Math.imul({rk_var}^{val_var},{hex(self.m1)})+{hex(self.add_c)}+({pc_var}&255))&65535;"
        if self.topology == 1:
            return (
                f"{rk_var}=((({rk_var}<<{self.rot})|({rk_var}>>>{16 - self.rot}))&65535);"
                f"{rk_var}=(Math.imul({rk_var}+{val_var}+({pc_var}&255),{hex(self.m1)})^{hex(self.add_c)})&65535;"
            )
        if self.topology == 2:
            return (
                f"{rk_var}=((({rk_var}>>>8)&255)|((((({rk_var}&255)^((Math.imul((({rk_var}>>>8)&255)^{val_var},{hex(self.m1)})+({pc_var}&255)+{hex(self.add_c)})&255))&255))<<8))&65535;"
            )
        return (
            f"{rk_var}=({rk_var}+Math.imul({val_var}^({pc_var}&255),{hex(self.m2)})+{hex(self.add_c)})&65535;"
            f"{rk_var}^=({rk_var}<<7)&65535;{rk_var}^={rk_var}>>>9;"
            f"{rk_var}=Math.imul({rk_var},{hex(self.m1)})&65535;"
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
            + f"const {t_alp}=\"{self.alphabet}\",{t_rev}=[],{t_tbl}=[{entries_js}],{t_cac}=[];"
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
            f"let {v_o}={t_cac}[{v_x}];"
            f"if({v_o}!==void 0)return {v_o};"
            f"const {v_s}={t_tbl}[{v_x}],{v_ar}=[];"
            f"let {v_b}=0,{v_bt}=0;"
            f"for(let {v_i}=0;{v_i}<{v_s}.length;{v_i}++){{"
            f"{v_b}=({v_b}<<6)|{t_rev}[{v_s}.charCodeAt({v_i})];{v_bt}+=6;"
            f"if({v_bt}>=8){{{v_bt}-=8;{v_ar}.push(({v_b}>>{v_bt})&255);}}}}"
            f"{decrypt_body}"
            f"{v_o}=\"\";"
            f"if({v_ar}[0]===0){{for(let {v_i}=1;{v_i}<{v_ar}.length;{v_i}++){v_o}+=String.fromCharCode({v_ar}[{v_i}]);}}"
            f"else{{for(let {v_i}=1;{v_i}<{v_ar}.length;{v_i}+=2){v_o}+=String.fromCharCode({v_ar}[{v_i}]|({v_ar}[{v_i}+1]<<8));}}"
            f"return {t_cac}[{v_x}]={v_o};}}"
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
