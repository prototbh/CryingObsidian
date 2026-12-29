from __future__ import annotations

from dataclasses import dataclass, field
from functools import lru_cache
import hashlib
import io
import json
from pathlib import PurePosixPath
import re
import struct
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple
import zipfile
import zlib

from . import ast_nodes as ast
from .parser import parse_js
from .rng import BuildRNG, NameGenerator, is_co_tagged_rp_symbol
from .ui import Palette, _BLOCK_PIXELS
from .vault import EMBEDDED_VAULT_ENTRY

_PNG_SIG = b"\x89PNG\r\n\x1a\n"
_STRIP_PNG_CHUNKS = {b"tEXt", b"zTXt", b"iTXt", b"tIME"}
_ARCHIVE_EXTS = {".mcpack", ".mcaddon", ".zip"}

_SKIP_TGA_PREFIXES = (
    "font/",
    "textures/font/",
    "textures/colormap/",
    "textures/environment/",
    "textures/gui/",
    "textures/map/",
)

_HOMOGLYPH_JSON_DIRS = {
    "entities",
    "entity",
    "items",
    "blocks",
    "recipes",
    "spawn_rules",
    "animations",
    "animation_controllers",
    "render_controllers",
    "models",
    "particles",
    "attachables",
    "fogs",
    "dialogue",
}

_FIXED_JSON_PATHS = {
    "manifest.json",
    "blocks.json",
    "sounds.json",
    "biomes_client.json",
    "splashes.json",
    "contents.json",
    "signatures.json",
    "textures/terrain_texture.json",
    "textures/item_texture.json",
    "textures/flipbook_textures.json",
    "textures/textures_list.json",
    "textures/pbr_fallback.json",
    "sounds/sound_definitions.json",
    "sounds/music_definitions.json",
    "ui/_ui_defs.json",
    "ui/_global_variables.json",
}

_VANILLA_UI_NAMES = {
    "achievements",
    "anvil",
    "beacon",
    "book",
    "boss_health",
    "brewing_stand",
    "chat",
    "chest",
    "command_block",
    "common",
    "common_art",
    "common_buttons",
    "common_dialogs",
    "common_store",
    "common_tabs",
    "common_toggles",
    "crafting",
    "death",
    "debug_screen",
    "disconnect",
    "enchanting",
    "furnace",
    "general_section",
    "horse",
    "how_to_play",
    "how_to_play_common",
    "hud",
    "hud_screen",
    "in_bed",
    "inventory",
    "jigsaw_editor",
    "manifest_validation",
    "npc_interact",
    "online_safety",
    "pause",
    "permissions",
    "persona",
    "play",
    "pocket_containers",
    "popup_dialog",
    "profile",
    "progress",
    "realms_common",
    "realms_pending_invites",
    "realms_settings",
    "realms_slots",
    "realms_whitelist",
    "redstone",
    "safe_zone",
    "scoreboard",
    "seed_picker",
    "server_form",
    "settings",
    "settings_common",
    "sign",
    "skin_picker",
    "start",
    "storage_management",
    "structure_editor",
    "toast",
    "toast_screen",
    "token_faq",
    "trade",
    "trade2",
    "trade_2",
    "ugc_viewer",
    "ui_common",
    "ui_template_buttons",
    "ui_template_dialogs",
    "ui_template_tabs",
    "ui_template_toggles",
    "world_conversion_complete",
    "world_templates",
    "xbl_console_signin",
    "xbl_first_launch",
    "xbl_optional_signin",
    "xbl_report_user",
}

_VANILLA_MOLANG_VARS = {
    "agent",
    "attack_body_rot_y",
    "attack_state",
    "attack_time",
    "banner_patterns",
    "banner_colors",
    "bob_animation",
    "body_rot_y",
    "boot_color",
    "boot_layer_visible",
    "charge_amount",
    "chest_color",
    "chest_layer_visible",
    " crossbow_charge",
    "crossbow_charge",
    "damage_nearby_mobs",
    "eat_anim",
    "emitter_age",
    "emitter_lifetime",
    "emitter_random_1",
    "emitter_random_2",
    "emitter_random_3",
    "emitter_random_4",
    "entity_scale",
    "first_person_item_rotation_factor",
    "first_person_rotation_factor",
    "flash",
    "fp_melee_spear_attack_item_position_x",
    "fp_melee_spear_attack_item_position_y",
    "fp_melee_spear_attack_item_position_z",
    "fp_melee_spear_attack_item_rotation_x",
    "fp_melee_spear_attack_item_rotation_y",
    "fp_melee_spear_attack_item_rotation_z",
    "gliding_speed_value",
    "hand_bob",
    "has_target",
    "head_rot_x",
    "head_rot_y",
    "helmet_color",
    "helmet_layer_visible",
    "is_blinking",
    "is_brandishing_spear",
    "is_first_person",
    "is_holding_left",
    "is_holding_right",
    "is_Holding_spyglass",
    "is_holding_spyglass",
    "is_paperdoll",
    "is_tooting_goat_horn",
    "is_using_brush",
    "item_is_charged",
    "item_use_normalized",
    "last_blink_time",
    "leg_color",
    "leg_layer_visible",
    "mainhand_map_or_photo",
    "map_angle",
    "map_face_icon",
    "melee_spear_equipped",
    "melee_spear_java_to_bedrock_scale",
    "move_speed",
    "offhand_map_or_photo",
    "offhand_melee_spear_equipped",
    "particle_age",
    "particle_lifetime",
    "particle_random_1",
    "particle_random_2",
    "particle_random_3",
    "particle_random_4",
    "player_x_rotation",
    "player_y_rotation",
    "riding_y_offset",
    "shake_power",
    "short_arm_offset_left",
    "short_arm_offset_right",
    "squish_factor",
    "state",
    "swim_amount",
    "tcos0",
    "time_stamp",
    "tp_melee_spear_attack_arm_rotation_x",
    "tp_melee_spear_attack_item_rotation_x",
    "tp_melee_spear_base_arm_rotation_x",
    "two_handed_map",
    "use_item_interval_progress",
    "use_item_startup_progress",
    "worldx",
    "worldy",
    "worldz",
    "x_rot",
    "y_rot",
}

_FONT_5X7: Dict[str, Tuple[int, ...]] = {
    "A": (0b01110, 0b10001, 0b10001, 0b11111, 0b10001, 0b10001, 0b10001),
    "B": (0b11110, 0b10001, 0b10001, 0b11110, 0b10001, 0b10001, 0b11110),
    "C": (0b01110, 0b10001, 0b10000, 0b10000, 0b10000, 0b10001, 0b01110),
    "D": (0b11110, 0b10001, 0b10001, 0b10001, 0b10001, 0b10001, 0b11110),
    "E": (0b11111, 0b10000, 0b10000, 0b11110, 0b10000, 0b10000, 0b11111),
    "F": (0b11111, 0b10000, 0b10000, 0b11110, 0b10000, 0b10000, 0b10000),
    "G": (0b01110, 0b10001, 0b10000, 0b10111, 0b10001, 0b10001, 0b01110),
    "H": (0b10001, 0b10001, 0b10001, 0b11111, 0b10001, 0b10001, 0b10001),
    "I": (0b01110, 0b00100, 0b00100, 0b00100, 0b00100, 0b00100, 0b01110),
    "K": (0b10001, 0b10010, 0b10100, 0b11000, 0b10100, 0b10010, 0b10001),
    "L": (0b10000, 0b10000, 0b10000, 0b10000, 0b10000, 0b10000, 0b11111),
    "M": (0b10001, 0b11011, 0b10101, 0b10101, 0b10001, 0b10001, 0b10001),
    "N": (0b10001, 0b11001, 0b10101, 0b10011, 0b10001, 0b10001, 0b10001),
    "O": (0b01110, 0b10001, 0b10001, 0b10001, 0b10001, 0b10001, 0b01110),
    "P": (0b11110, 0b10001, 0b10001, 0b11110, 0b10000, 0b10000, 0b10000),
    "R": (0b11110, 0b10001, 0b10001, 0b11110, 0b10100, 0b10010, 0b10001),
    "S": (0b01111, 0b10000, 0b10000, 0b01110, 0b00001, 0b00001, 0b11110),
    "T": (0b11111, 0b00100, 0b00100, 0b00100, 0b00100, 0b00100, 0b00100),
    "U": (0b10001, 0b10001, 0b10001, 0b10001, 0b10001, 0b10001, 0b01110),
    "V": (0b10001, 0b10001, 0b10001, 0b10001, 0b10001, 0b01010, 0b00100),
    "Y": (0b10001, 0b10001, 0b01010, 0b00100, 0b00100, 0b00100, 0b00100),
    " ": (0b00000, 0b00000, 0b00000, 0b00000, 0b00000, 0b00000, 0b00000),
}


@dataclass
class PackArmorStats:
    enabled: bool = False
    tga_converted: int = 0
    pngs_relocated: int = 0
    troll_pngs_written: int = 0
    ui_files_colocked: int = 0
    jsons_homoglyphed: int = 0
    rp_symbols_scrambled: int = 0
    jsons_minified: int = 0
    decoy_colocks_injected: int = 0
    pngs_stripped: int = 0
    functions_cleaned: int = 0

    def merge_from(self, other: "PackArmorStats") -> None:
        self.enabled = self.enabled or other.enabled
        self.tga_converted += other.tga_converted
        self.pngs_relocated += other.pngs_relocated
        self.troll_pngs_written += other.troll_pngs_written
        self.ui_files_colocked += other.ui_files_colocked
        self.jsons_homoglyphed += other.jsons_homoglyphed
        self.rp_symbols_scrambled += other.rp_symbols_scrambled
        self.jsons_minified += other.jsons_minified
        self.decoy_colocks_injected += other.decoy_colocks_injected
        self.pngs_stripped += other.pngs_stripped
        self.functions_cleaned += other.functions_cleaned

    def summary_parts(self) -> List[str]:
        parts: List[str] = []
        if self.tga_converted or self.pngs_relocated:
            total_troll = self.troll_pngs_written
            details: List[str] = []
            if self.tga_converted:
                details.append(f"{self.tga_converted} .tga")
            if self.pngs_relocated:
                details.append(f"{self.pngs_relocated} cloaked .png")
            parts.append(f"{' + '.join(details)} ({total_troll} troll .png)")
        if self.rp_symbols_scrambled:
            parts.append(f"{self.rp_symbols_scrambled} RP aliases/Molang scrambled")
        if self.ui_files_colocked:
            parts.append(f"{self.ui_files_colocked} ui/*.colock")
        if self.jsons_homoglyphed:
            parts.append(f"{self.jsons_homoglyphed} JSON names scrambled")
        if self.jsons_minified:
            parts.append(f"{self.jsons_minified} JSONs minified")
        if self.decoy_colocks_injected:
            parts.append(f"{self.decoy_colocks_injected} .colock decoys")
        if self.pngs_stripped:
            parts.append(f"{self.pngs_stripped} PNG meta stripped")
        if self.functions_cleaned:
            parts.append(f"{self.functions_cleaned} .mcfunction cleaned")
        return parts


@dataclass
class PackAssetPlan:
    json_explicit_refs: Set[str] = field(default_factory=set)
    js_template_png_prefixes: Set[str] = field(default_factory=set)
    js_explicit_png_refs: Set[str] = field(default_factory=set)
    code_tokens: Set[str] = field(default_factory=set)
    relocated_png_map: Dict[str, str] = field(default_factory=dict)
    relocated_stem_map: Dict[str, str] = field(default_factory=dict)


def _paeth_predictor(a: int, b: int, c: int) -> int:
    p = a + b - c
    pa = abs(p - a)
    pb = abs(p - b)
    pc = abs(p - c)
    if pa <= pb and pa <= pc:
        return a
    if pb <= pc:
        return b
    return c


def decode_png_to_rgba(data: bytes, max_pixels: int = 512 * 512) -> Optional[Tuple[int, int, bytes]]:
    if len(data) < 33 or not data.startswith(_PNG_SIG):
        return None

    pos = 8
    n = len(data)
    width = height = bit_depth = color_type = interlace = -1
    plte: Optional[bytes] = None
    trns: Optional[bytes] = None
    idat_parts: List[bytes] = []
    saw_iend = False

    while pos + 12 <= n:
        length, ctype = struct.unpack(">I4s", data[pos:pos + 8])
        end_data = pos + 8 + length
        end_crc = end_data + 4
        if end_crc > n:
            return None
        cdata = data[pos + 8:end_data]
        expected_crc = struct.unpack(">I", data[end_data:end_crc])[0]
        if (zlib.crc32(ctype + cdata) & 0xFFFFFFFF) != expected_crc:
            return None

        if ctype == b"IHDR":
            if len(cdata) != 13:
                return None
            width, height, bit_depth, color_type, comp, filt, interlace = struct.unpack(">IIBBBBB", cdata)
            if comp != 0 or filt != 0 or interlace != 0:
                return None
            if width <= 0 or height <= 0 or (width * height) > max_pixels:
                return None
        elif ctype == b"PLTE":
            plte = cdata
        elif ctype == b"tRNS":
            trns = cdata
        elif ctype == b"IDAT":
            idat_parts.append(cdata)
        elif ctype == b"IEND":
            saw_iend = True
            break
        pos = end_crc

    if not saw_iend or width <= 0 or not idat_parts:
        return None

    if color_type == 0 and bit_depth in (1, 2, 4, 8):
        channels = 1
    elif color_type == 2 and bit_depth == 8:
        channels = 3
    elif color_type == 3 and bit_depth in (1, 2, 4, 8):
        if plte is None or len(plte) < 3:
            return None
        channels = 1
    elif color_type == 4 and bit_depth == 8:
        channels = 2
    elif color_type == 6 and bit_depth == 8:
        channels = 4
    else:
        return None

    try:
        raw_idat = zlib.decompress(b"".join(idat_parts))
    except Exception:
        return None

    bits_per_pixel = channels * bit_depth
    stride = (width * bits_per_pixel + 7) // 8
    bpp = max(1, bits_per_pixel // 8)
    expected_len = height * (1 + stride)
    if len(raw_idat) < expected_len:
        return None

    recon_rows: List[bytearray] = []
    prev_row = bytearray(stride)
    offset = 0

    for _ in range(height):
        ftype = raw_idat[offset]
        offset += 1
        cur = bytearray(raw_idat[offset:offset + stride])
        offset += stride

        if ftype == 0:
            pass
        elif ftype == 1:
            for x in range(bpp, stride):
                cur[x] = (cur[x] + cur[x - bpp]) & 0xFF
        elif ftype == 2:
            for x in range(stride):
                cur[x] = (cur[x] + prev_row[x]) & 0xFF
        elif ftype == 3:
            for x in range(stride):
                left = cur[x - bpp] if x >= bpp else 0
                cur[x] = (cur[x] + ((left + prev_row[x]) >> 1)) & 0xFF
        elif ftype == 4:
            for x in range(stride):
                left = cur[x - bpp] if x >= bpp else 0
                up = prev_row[x]
                up_left = prev_row[x - bpp] if x >= bpp else 0
                cur[x] = (cur[x] + _paeth_predictor(left, up, up_left)) & 0xFF
        else:
            return None

        recon_rows.append(cur)
        prev_row = cur

    rgba = bytearray(width * height * 4)
    out_i = 0

    def _unpack_samples(row_bytes: bytearray) -> List[int]:
        if bit_depth == 8:
            return list(row_bytes[:width * channels])
        samples: List[int] = []
        mask = (1 << bit_depth) - 1
        for byte_val in row_bytes:
            shift = 8 - bit_depth
            while shift >= 0 and len(samples) < width:
                samples.append((byte_val >> shift) & mask)
                shift -= bit_depth
            if len(samples) >= width:
                break
        return samples

    if color_type == 6:
        for r in recon_rows:
            end_b = width * 4
            rgba[out_i:out_i + end_b] = r[:end_b]
            out_i += end_b

    elif color_type == 2:
        tr_rgb: Optional[Tuple[int, int, int]] = None
        if trns and len(trns) >= 6:
            tr, tg, tb = struct.unpack(">HHH", trns[:6])
            tr_rgb = (tr & 0xFF, tg & 0xFF, tb & 0xFF)
        for r in recon_rows:
            for x in range(width):
                cr, cg, cb = r[x * 3], r[x * 3 + 1], r[x * 3 + 2]
                ca = 0 if (tr_rgb is not None and (cr, cg, cb) == tr_rgb) else 255
                rgba[out_i] = cr
                rgba[out_i + 1] = cg
                rgba[out_i + 2] = cb
                rgba[out_i + 3] = ca
                out_i += 4

    elif color_type == 3:
        assert plte is not None
        num_entries = len(plte) // 3
        pal_rgba: List[Tuple[int, int, int, int]] = []
        for idx in range(num_entries):
            pr, pg, pb = plte[idx * 3], plte[idx * 3 + 1], plte[idx * 3 + 2]
            pa = trns[idx] if (trns is not None and idx < len(trns)) else 255
            pal_rgba.append((pr, pg, pb, pa))
        for r in recon_rows:
            for s in _unpack_samples(r):
                cr, cg, cb, ca = pal_rgba[s] if s < len(pal_rgba) else (0, 0, 0, 255)
                rgba[out_i] = cr
                rgba[out_i + 1] = cg
                rgba[out_i + 2] = cb
                rgba[out_i + 3] = ca
                out_i += 4

    elif color_type == 0:
        max_v = (1 << bit_depth) - 1
        tr_gray: Optional[int] = None
        if trns and len(trns) >= 2:
            tr_gray = struct.unpack(">H", trns[:2])[0] & max_v
        for r in recon_rows:
            for s in _unpack_samples(r):
                g8 = (s * 255) // max_v
                ca = 0 if (tr_gray is not None and s == tr_gray) else 255
                rgba[out_i] = g8
                rgba[out_i + 1] = g8
                rgba[out_i + 2] = g8
                rgba[out_i + 3] = ca
                out_i += 4

    elif color_type == 4:
        for r in recon_rows:
            for x in range(width):
                g8 = r[x * 2]
                ca = r[x * 2 + 1]
                rgba[out_i] = g8
                rgba[out_i + 1] = g8
                rgba[out_i + 2] = g8
                rgba[out_i + 3] = ca
                out_i += 4

    return width, height, bytes(rgba)


def encode_rgba_to_tga32(width: int, height: int, rgba: bytes) -> bytes:
    header = struct.pack(
        "<BBBHHBHHHHBB",
        0,
        0,
        2,
        0,
        0,
        0,
        0,
        0,
        width,
        height,
        32,
        0x28,
    )
    total = width * height * 4
    bgra = bytearray(total)
    bgra[0::4] = rgba[2::4]
    bgra[1::4] = rgba[1::4]
    bgra[2::4] = rgba[0::4]
    bgra[3::4] = rgba[3::4]
    return header + bytes(bgra)


def _encode_rgb_png(width: int, height: int, rgb_rows: Sequence[bytearray]) -> bytes:
    def _chunk(ctype: bytes, cdata: bytes) -> bytes:
        crc = zlib.crc32(ctype + cdata) & 0xFFFFFFFF
        return struct.pack(">I4s", len(cdata), ctype) + cdata + struct.pack(">I", crc)

    ihdr = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    raw = bytearray()
    for row in rgb_rows:
        raw.append(0)
        raw.extend(row)
    idat = zlib.compress(bytes(raw), level=9)
    return _PNG_SIG + _chunk(b"IHDR", ihdr) + _chunk(b"IDAT", idat) + _chunk(b"IEND", b"")


@lru_cache(maxsize=1)
def build_crying_obsidian_troll_png() -> bytes:
    w, h = 256, 144
    bg = Palette.OBSIDIAN_DARK
    rows = [bytearray(bg * w) for _ in range(h)]

    def _set_px(px: int, py: int, rgb: Tuple[int, int, int]) -> None:
        if 0 <= px < w and 0 <= py < h:
            idx = px * 3
            row = rows[py]
            row[idx] = rgb[0]
            row[idx + 1] = rgb[1]
            row[idx + 2] = rgb[2]

    def _fill_rect(x0: int, y0: int, rw: int, rh: int, rgb: Tuple[int, int, int]) -> None:
        for yy in range(max(0, y0), min(h, y0 + rh)):
            row = rows[yy]
            for xx in range(max(0, x0), min(w, x0 + rw)):
                idx = xx * 3
                row[idx] = rgb[0]
                row[idx + 1] = rgb[1]
                row[idx + 2] = rgb[2]

    for y in range(h):
        for x in range(w):
            if ((x // 8) + (y // 8)) % 2 == 0:
                _set_px(x, y, (24, 15, 38))

    _fill_rect(3, 3, w - 6, 2, Palette.OBSIDIAN_EDGE)
    _fill_rect(3, h - 5, w - 6, 2, Palette.OBSIDIAN_EDGE)
    _fill_rect(3, 3, 2, h - 6, Palette.OBSIDIAN_EDGE)
    _fill_rect(w - 5, 3, 2, h - 6, Palette.OBSIDIAN_EDGE)

    _fill_rect(6, 6, w - 12, 1, Palette.CRYING_GLOW)
    _fill_rect(6, h - 7, w - 12, 1, Palette.CRYING_GLOW)
    _fill_rect(6, 6, 1, h - 12, Palette.CRYING_GLOW)
    _fill_rect(w - 7, 6, 1, h - 12, Palette.CRYING_GLOW)

    for cx, cy in ((6, 6), (w - 9, 6), (6, h - 9), (w - 9, h - 9)):
        _fill_rect(cx, cy, 3, 3, Palette.TEAR_CORE)

    scale = 6
    icon_size = 8 * scale
    icon_x = (w - icon_size) // 2
    icon_y = 18

    _fill_rect(icon_x - 3, icon_y - 3, icon_size + 6, icon_size + 6, Palette.CRYING_DEEP)
    _fill_rect(icon_x - 2, icon_y - 2, icon_size + 4, icon_size + 4, (12, 8, 20))

    for by in range(8):
        for bx in range(8):
            _fill_rect(icon_x + bx * scale, icon_y + by * scale, scale, scale, _BLOCK_PIXELS[by][bx])

    def _draw_text_centered(
        text: str,
        top_y: int,
        font_scale: int,
        stops: Sequence[Tuple[int, int, int]],
    ) -> None:
        char_adv = (5 + 1) * font_scale
        total_w = len(text) * char_adv - font_scale
        start_x = (w - total_w) // 2
        segs = max(1, len(stops) - 1)

        for ci, ch in enumerate(text):
            glyph = _FONT_5X7.get(ch.upper(), _FONT_5X7[" "])
            gx0 = start_x + ci * char_adv
            t = (ci / max(1, len(text) - 1)) * segs if len(stops) > 1 else 0.0
            s_idx = min(int(t), segs - 1)
            frac = t - s_idx
            c0 = stops[s_idx]
            c1 = stops[min(s_idx + 1, len(stops) - 1)]
            color = (
                int(c0[0] + (c1[0] - c0[0]) * frac),
                int(c0[1] + (c1[1] - c0[1]) * frac),
                int(c0[2] + (c1[2] - c0[2]) * frac),
            )
            for row_i, mask in enumerate(glyph):
                for col_i in range(5):
                    if (mask >> (4 - col_i)) & 1:
                        px = gx0 + col_i * font_scale
                        py = top_y + row_i * font_scale
                        _fill_rect(px + 1, py + 1, font_scale, font_scale, (10, 5, 18))
                        _fill_rect(px, py, font_scale, font_scale, color)

    _draw_text_centered(
        "PNG PROTECTED BY",
        top_y=80,
        font_scale=2,
        stops=(Palette.CRYING_BRIGHT, Palette.TEAR_CORE, Palette.CRYING_BRIGHT),
    )
    _draw_text_centered(
        "CRYINGOBSIDIAN",
        top_y=102,
        font_scale=2,
        stops=(Palette.CRYING_GLOW, Palette.TEAR_CORE, Palette.SOUL_CYAN),
    )

    return _encode_rgb_png(w, h, rows)


def strip_png_metadata(data: bytes) -> Tuple[bytes, bool]:
    if len(data) < 33 or not data.startswith(_PNG_SIG):
        return data, False

    pos = 8
    n = len(data)
    kept_chunks: List[Tuple[bytes, bytes]] = []
    stripped_any = False
    saw_iend = False

    while pos + 12 <= n:
        length, ctype = struct.unpack(">I4s", data[pos:pos + 8])
        end_data = pos + 8 + length
        end_crc = end_data + 4
        if end_crc > n:
            return data, False
        cdata = data[pos + 8:end_data]
        if ctype == b"IEND":
            saw_iend = True
            kept_chunks.append((b"IEND", b""))
            break
        if ctype in _STRIP_PNG_CHUNKS:
            stripped_any = True
        else:
            kept_chunks.append((ctype, cdata))
        pos = end_crc

    if not saw_iend or not stripped_any:
        return data, False

    out = bytearray(_PNG_SIG)
    for ctype, cdata in kept_chunks:
        crc = zlib.crc32(ctype + cdata) & 0xFFFFFFFF
        out.extend(struct.pack(">I4s", len(cdata), ctype))
        out.extend(cdata)
        out.extend(struct.pack(">I", crc))
    return bytes(out), True


def strip_jsonc(raw_text: str) -> str:
    out: List[str] = []
    i = 0
    n = len(raw_text)
    in_str = False
    esc = False

    while i < n:
        ch = raw_text[i]
        if in_str:
            out.append(ch)
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
            i += 1
            continue

        if ch == '"':
            in_str = True
            out.append(ch)
            i += 1
            continue

        if ch == "/" and i + 1 < n:
            nxt = raw_text[i + 1]
            if nxt == "/":
                i += 2
                while i < n and raw_text[i] not in ("\n", "\r"):
                    i += 1
                continue
            if nxt == "*":
                i += 2
                while i + 1 < n and not (raw_text[i] == "*" and raw_text[i + 1] == "/"):
                    i += 1
                i += 2
                continue

        out.append(ch)
        i += 1

    no_comments = "".join(out)
    cleaned: List[str] = []
    i = 0
    n = len(no_comments)
    in_str = False
    esc = False

    while i < n:
        ch = no_comments[i]
        if in_str:
            cleaned.append(ch)
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
            i += 1
            continue

        if ch == '"':
            in_str = True
            cleaned.append(ch)
            i += 1
            continue

        if ch == ",":
            j = i + 1
            while j < n and no_comments[j] in (" ", "\t", "\r", "\n"):
                j += 1
            if j < n and no_comments[j] in ("}", "]"):
                i += 1
                continue

        cleaned.append(ch)
        i += 1

    return "".join(cleaned)


def parse_jsonc_bytes(raw_bytes: bytes) -> Optional[Any]:
    try:
        txt = raw_bytes.decode("utf-8-sig")
        return json.loads(strip_jsonc(txt))
    except Exception:
        return None


def _is_custom_colock_eligible_ui(
    rel_low: str,
    ui_obj: Any,
    explicit_ui_defs_for_root: Set[str],
) -> bool:
    if rel_low not in explicit_ui_defs_for_root:
        return False
    posix = PurePosixPath(rel_low)
    stem = posix.stem.lower()
    if (
        stem.startswith("_")
        or stem.startswith("common")
        or stem.startswith("settings")
        or stem.startswith("ui_")
        or stem.endswith("_screen")
        or stem.endswith("_section")
        or stem.endswith("_pocket")
        or stem in _VANILLA_UI_NAMES
    ):
        return False
    if not isinstance(ui_obj, dict):
        return False
    ns = ui_obj.get("namespace")
    if not isinstance(ns, str) or not ns.strip():
        return False
    ns_low = ns.strip().lower()
    if (
        ns_low in _VANILLA_UI_NAMES
        or ns_low.endswith("_screen")
        or ns_low.endswith("_section")
        or ns_low.startswith("common")
        or ns_low.startswith("settings")
    ):
        return False
    return True


def clean_mcfunction_bytes(data: bytes) -> Tuple[bytes, bool]:
    try:
        txt = data.decode("utf-8-sig")
    except Exception:
        return data, False
    lines: List[str] = []
    changed = False
    for raw_ln in txt.splitlines():
        stripped = raw_ln.strip()
        if not stripped or stripped.startswith("#"):
            changed = True
            continue
        lines.append(stripped)
    new_txt = "\n".join(lines) + ("\n" if lines else "")
    new_bytes = new_txt.encode("utf-8")
    return new_bytes, (changed or new_bytes != data)


def build_decoy_colock_blob(seed: str, label: str, target_len: int = 256) -> bytes:
    rng = BuildRNG(seed, salt=f"colock_honeypot::{label}")
    header = b"COLOCK\x03\x01"
    digest = hashlib.sha256(f"{seed}::{label}".encode("utf-8")).digest()
    body_len = max(128, min(4096, target_len // 4))
    body = bytes(rng.randbytes_list(body_len))
    return header + digest[:16] + body


def detect_pack_roots(file_paths: Sequence[str]) -> List[str]:
    roots: Set[str] = set()
    for p in file_paths:
        posix = PurePosixPath(p)
        if posix.name.lower() == "manifest.json":
            parent = "" if str(posix.parent) == "." else posix.parent.as_posix()
            roots.add(parent)
    if not roots:
        roots.add("")
    return sorted(roots, key=len, reverse=True)


def split_pack_root(arc_path: str, pack_roots: Sequence[str]) -> Tuple[str, str]:
    for root in pack_roots:
        if not root:
            return "", arc_path
        prefix = root + "/"
        if arc_path.startswith(prefix):
            return root, arc_path[len(prefix):]
    return "", arc_path


def join_pack_root(root: str, rel_path: str) -> str:
    return f"{root}/{rel_path}" if root else rel_path


def _make_molang_id_generator(rng: BuildRNG, reserved_lower: Optional[Set[str]] = None) -> Any:
    used: Set[str] = set(reserved_lower) if reserved_lower else set()
    heads = ("l", "o")
    chars = ("l", "1", "o", "0")

    def _next(length: int = 9) -> str:
        eff_len = max(9, length)
        for attempt in range(50000):
            grow = attempt // 4096
            cand = rng.choice(heads) + "".join(rng.choice(chars) for _ in range(eff_len + grow - 1))
            if cand not in used and is_co_tagged_rp_symbol(cand):
                used.add(cand)
                return cand
        raise RuntimeError("Exhausted RP symbol subspace")

    return _next


def _collect_string_tokens_from_json(obj: Any, out: Set[str]) -> None:
    if isinstance(obj, str):
        norm = obj.strip().replace("\\", "/").lstrip("./").lstrip("/").lower()
        if norm:
            out.add(norm)
    elif isinstance(obj, list):
        for item in obj:
            _collect_string_tokens_from_json(item, out)
    elif isinstance(obj, dict):
        for k, v in obj.items():
            if isinstance(k, str):
                norm = k.strip().replace("\\", "/").lstrip("./").lstrip("/").lower()
                if norm:
                    out.add(norm)
            _collect_string_tokens_from_json(v, out)


def _scan_archive_for_asset_plan(
    raw_zip_bytes: bytes,
    plan: PackAssetPlan,
    png_candidates: Dict[str, bytes],
    all_rel_lower: Set[str],
) -> None:
    if not zipfile.is_zipfile(io.BytesIO(raw_zip_bytes)):
        return

    with zipfile.ZipFile(io.BytesIO(raw_zip_bytes), "r") as zin:
        infos = [i for i in zin.infolist() if not i.is_dir()]
        names = [i.filename.replace("\\", "/") for i in infos]
        roots = detect_pack_roots(names)

        local_rel_low: Set[str] = set()
        for norm_name in names:
            if norm_name == EMBEDDED_VAULT_ENTRY:
                continue
            _, rel = split_pack_root(norm_name, roots)
            local_rel_low.add(rel.lower())
            all_rel_lower.add(rel.lower())

        for info, norm_name in zip(infos, names):
            if norm_name == EMBEDDED_VAULT_ENTRY:
                continue
            data = zin.read(info.filename)
            ext = PurePosixPath(norm_name).suffix.lower()

            if ext in _ARCHIVE_EXTS and zipfile.is_zipfile(io.BytesIO(data)):
                _scan_archive_for_asset_plan(data, plan, png_candidates, all_rel_lower)
                continue

            _, rel = split_pack_root(norm_name, roots)
            rel_low = rel.lower()

            if ext == ".png":
                tga_sib = PurePosixPath(rel_low).with_suffix(".tga").as_posix()
                if tga_sib not in local_rel_low and rel_low not in png_candidates:
                    png_candidates[rel] = data
                continue

            if rel_low == "textures/textures_list.json":
                continue

            if ext == ".json":
                parsed = parse_jsonc_bytes(data)
                if parsed is not None:
                    _collect_string_tokens_from_json(parsed, plan.json_explicit_refs)
            elif ext == ".mcfunction":
                try:
                    for ln in data.decode("utf-8-sig").splitlines():
                        s = ln.strip()
                        if s and not s.startswith("#"):
                            for tok in s.split():
                                plan.code_tokens.add(tok.strip("\"'").lower())
                except Exception:
                    pass
            elif ext == ".js":
                try:
                    prog = parse_js(data.decode("utf-8-sig"), filename=norm_name)
                    for node in ast.walk_ast(prog):
                        if isinstance(node, ast.StringLiteral):
                            raw_v = node.value.strip()
                            if raw_v:
                                plan.code_tokens.add(raw_v.lower())
                            val = raw_v.replace("\\", "/").lstrip("./").lstrip("/").lower()
                            if val.endswith(".png"):
                                plan.js_explicit_png_refs.add(val)
                        elif isinstance(node, ast.TemplateLiteral) and node.quasis:
                            tail = node.quasis[-1].strip().lower()
                            head = node.quasis[0].strip().replace("\\", "/").lstrip("./").lstrip("/").lower()
                            if tail.endswith(".png") and head:
                                plan.js_template_png_prefixes.add(head)
                except Exception:
                    pass


def build_pack_asset_plan(raw_zip_bytes: bytes, seed: str) -> PackAssetPlan:
    plan = PackAssetPlan()
    png_candidates: Dict[str, bytes] = {}
    all_rel_lower: Set[str] = set()
    _scan_archive_for_asset_plan(raw_zip_bytes, plan, png_candidates, all_rel_lower)

    for rel in sorted(png_candidates.keys(), key=str.lower):
        rel_low = rel.lower()
        posix_rel = PurePosixPath(rel)
        base_low = posix_rel.name.lower()

        if (
            not rel_low.startswith("textures/")
            or base_low in ("pack_icon.png", "world_icon.png")
            or any(rel_low.startswith(pref) for pref in _SKIP_TGA_PREFIXES)
        ):
            continue
        if any(rel_low.startswith(pref) for pref in plan.js_template_png_prefixes):
            continue
        if rel_low in plan.json_explicit_refs or base_low in plan.json_explicit_refs:
            continue
        if rel_low not in plan.js_explicit_png_refs and base_low not in plan.js_explicit_png_refs:
            continue
        if decode_png_to_rgba(png_candidates[rel]) is None:
            continue

        stem_rel = posix_rel.with_suffix("").as_posix()
        plan.relocated_png_map[rel_low] = stem_rel

    return plan


def collect_explicit_extension_references(raw_zip_bytes: bytes) -> Set[str]:
    plan = build_pack_asset_plan(raw_zip_bytes, "compat_refs")
    out = set(plan.json_explicit_refs) | set(plan.js_explicit_png_refs)
    for pref in plan.js_template_png_prefixes:
        out.add(f"prefix:{pref}")
    return out


_MOLANG_ASSIGN_RE = re.compile(
    r"(?<![A-Za-z0-9_.])(?:v|variable)\.([A-Za-z_][A-Za-z0-9_]*)\s*(?:[+\-*/])?=(?!=)",
    re.IGNORECASE,
)
_MOLANG_VAR_REF_RE = re.compile(
    r"(?<![A-Za-z0-9_.])(v|variable)\.([A-Za-z_][A-Za-z0-9_]*)\b",
    re.IGNORECASE,
)
_MOLANG_TEX_GEOM_RE = re.compile(
    r"(?<![A-Za-z0-9_.])(Texture|Geometry)\.([A-Za-z_][A-Za-z0-9_]*)\b"
)


def _split_molang_unquoted_segments(expr: str) -> List[Tuple[bool, str]]:
    segs: List[Tuple[bool, str]] = []
    i = 0
    n = len(expr)
    start = 0
    in_sq = False
    while i < n:
        ch = expr[i]
        if ch == "'":
            if in_sq:
                segs.append((True, expr[start:i + 1]))
                in_sq = False
                start = i + 1
            else:
                if i > start:
                    segs.append((False, expr[start:i]))
                start = i
                in_sq = True
        i += 1
    if start < n:
        segs.append((in_sq, expr[start:n]))
    return segs


def _extract_assigned_molang_vars(obj: Any, out: Set[str]) -> None:
    if isinstance(obj, str):
        for is_q, seg in _split_molang_unquoted_segments(obj):
            if not is_q:
                for m in _MOLANG_ASSIGN_RE.finditer(seg):
                    out.add(m.group(1).lower())
    elif isinstance(obj, list):
        for el in obj:
            _extract_assigned_molang_vars(el, out)
    elif isinstance(obj, dict):
        for v in obj.values():
            _extract_assigned_molang_vars(v, out)


def _rewrite_molang_in_str(
    text: str,
    var_map: Dict[str, str],
    tex_alias_map: Optional[Dict[str, str]] = None,
    geom_alias_map: Optional[Dict[str, str]] = None,
) -> Tuple[str, int]:
    changes = 0
    out_parts: List[str] = []

    def _sub_var(m: re.Match[str]) -> str:
        nonlocal changes
        prefix = m.group(1)
        vname = m.group(2)
        mapped = var_map.get(vname.lower())
        if mapped is None:
            return m.group(0)
        changes += 1
        return f"{prefix}.{mapped}"

    def _sub_tg(m: re.Match[str]) -> str:
        nonlocal changes
        kind = m.group(1)
        aname = m.group(2)
        if kind == "Texture" and tex_alias_map:
            for k_orig, k_new in tex_alias_map.items():
                if k_orig.lower() == aname.lower():
                    changes += 1
                    return f"Texture.{k_new}"
        elif kind == "Geometry" and geom_alias_map:
            for k_orig, k_new in geom_alias_map.items():
                if k_orig.lower() == aname.lower():
                    changes += 1
                    return f"Geometry.{k_new}"
        return m.group(0)

    for is_q, seg in _split_molang_unquoted_segments(text):
        if is_q:
            out_parts.append(seg)
        else:
            s2 = _MOLANG_VAR_REF_RE.sub(_sub_var, seg) if var_map else seg
            if tex_alias_map or geom_alias_map:
                s2 = _MOLANG_TEX_GEOM_RE.sub(_sub_tg, s2)
            out_parts.append(s2)

    return "".join(out_parts), changes


def _rewrite_molang_tree(
    obj: Any,
    var_map: Dict[str, str],
    tex_alias_map: Optional[Dict[str, str]] = None,
    geom_alias_map: Optional[Dict[str, str]] = None,
) -> Tuple[Any, int]:
    if isinstance(obj, str):
        return _rewrite_molang_in_str(obj, var_map, tex_alias_map, geom_alias_map)
    if isinstance(obj, list):
        total = 0
        new_l = []
        for el in obj:
            nel, c = _rewrite_molang_tree(el, var_map, tex_alias_map, geom_alias_map)
            new_l.append(nel)
            total += c
        return new_l, total
    if isinstance(obj, dict):
        total = 0
        new_d: Dict[str, Any] = {}
        for k, v in obj.items():
            nv, c = _rewrite_molang_tree(v, var_map, tex_alias_map, geom_alias_map)
            new_d[k] = nv
            total += c
        return new_d, total
    return obj, 0


def _rewrite_relocated_textures_in_json(
    obj: Any,
    stem_map: Dict[str, str],
    png_map: Dict[str, str],
) -> Any:
    if isinstance(obj, str):
        raw_s = obj.strip()
        prefix = "./" if raw_s.startswith("./") else ""
        norm = raw_s.replace("\\", "/").lstrip("./").lstrip("/").lower()
        if norm in png_map:
            return prefix + png_map[norm]
        if norm in stem_map:
            return prefix + stem_map[norm]
        return obj
    if isinstance(obj, list):
        return [_rewrite_relocated_textures_in_json(el, stem_map, png_map) for el in obj]
    if isinstance(obj, dict):
        return {k: _rewrite_relocated_textures_in_json(v, stem_map, png_map) for k, v in obj.items()}
    return obj


_SKIP_GEOM_PREFIXES = (
    "geometry.humanoid",
    "geometry.player",
    "geometry.cape",
    "geometry.armor",
    "geometry.item",
    "geometry.elytra",
    "geometry.shield",
    "geometry.trident",
    "geometry.bow",
    "geometry.crossbow",
    "geometry.spyglass",
    "geometry.goat_horn",
    "geometry.brush",
)

_SKIP_ANIM_PREFIXES = (
    "animation.player.",
    "animation.humanoid.",
    "animation.common.",
    "animation.armor.",
    "animation.elytra.",
    "animation.bow.",
    "animation.crossbow.",
    "animation.shield.",
    "animation.trident.",
    "animation.react_",
)

_SKIP_AC_PREFIXES = (
    "controller.animation.player.",
    "controller.animation.humanoid.",
    "controller.animation.persona.",
    "controller.animation.armor.",
    "controller.animation.elytra.",
)

_SKIP_RC_PREFIXES = (
    "controller.render.player.",
    "controller.render.armor.",
    "controller.render.default",
    "controller.render.item_",
    "controller.render.bow",
    "controller.render.crossbow",
    "controller.render.shield",
)


def _scramble_rp_json_graph(
    parsed_jsons: Dict[str, Any],
    all_files: Dict[str, bytes],
    pack_roots: Sequence[str],
    code_tokens: Set[str],
    rng: BuildRNG,
) -> int:
    scrambled_symbols = 0
    id_gen = _make_molang_id_generator(rng.fork("rp_symbols"), reserved_lower=_VANILLA_MOLANG_VARS)

    files_by_root: Dict[str, Set[str]] = {}
    jsons_by_root: Dict[str, List[Tuple[str, str]]] = {}
    for arc_p in all_files:
        r, rel = split_pack_root(arc_p, pack_roots)
        files_by_root.setdefault(r, set()).add(rel.lower())
    for arc_p in sorted(parsed_jsons.keys()):
        r, rel = split_pack_root(arc_p, pack_roots)
        jsons_by_root.setdefault(r, []).append((arc_p, rel))

    molang_dirs = {"entity", "attachables", "animations", "animation_controllers", "render_controllers", "particles"}

    for root, root_jsons in sorted(jsons_by_root.items()):
        root_tex_stems: Set[str] = set()
        for rel_low in files_by_root.get(root, set()):
            if rel_low.startswith("textures/") and (rel_low.endswith(".png") or rel_low.endswith(".tga")):
                root_tex_stems.add(rel_low[:-4])

        geom_id_map: Dict[str, str] = {}
        anim_id_map: Dict[str, str] = {}
        ac_id_map: Dict[str, str] = {}
        rc_id_map: Dict[str, str] = {}
        particle_id_map: Dict[str, str] = {}

        for arc_p, rel in root_jsons:
            parts = PurePosixPath(rel.lower()).parts
            if len(parts) < 2:
                continue
            top_dir = parts[0]
            obj = parsed_jsons[arc_p]
            if not isinstance(obj, dict):
                continue

            if top_dir == "models":
                geoms = obj.get("minecraft:geometry")
                if isinstance(geoms, list):
                    for g in geoms:
                        if isinstance(g, dict) and isinstance(g.get("description"), dict):
                            gid = g["description"].get("identifier")
                            if (
                                isinstance(gid, str)
                                and gid.lower().startswith("geometry.")
                                and not any(gid.lower().startswith(p) for p in _SKIP_GEOM_PREFIXES)
                                and gid.lower() not in code_tokens
                            ):
                                if gid not in geom_id_map:
                                    geom_id_map[gid] = f"geometry.{id_gen(8)}"
                                g["description"]["identifier"] = geom_id_map[gid]

            elif top_dir == "animations" and isinstance(obj.get("animations"), dict):
                old_anims = obj["animations"]
                new_anims: Dict[str, Any] = {}
                for aid, aval in old_anims.items():
                    if (
                        isinstance(aid, str)
                        and aid.lower().startswith("animation.")
                        and not any(aid.lower().startswith(p) for p in _SKIP_ANIM_PREFIXES)
                        and aid.lower() not in code_tokens
                    ):
                        if aid not in anim_id_map:
                            anim_id_map[aid] = f"animation.{id_gen(8)}"
                        new_anims[anim_id_map[aid]] = aval
                    else:
                        new_anims[aid] = aval
                obj["animations"] = new_anims

            elif top_dir == "animation_controllers" and isinstance(obj.get("animation_controllers"), dict):
                old_acs = obj["animation_controllers"]
                new_acs: Dict[str, Any] = {}
                for acid, acval in old_acs.items():
                    if (
                        isinstance(acid, str)
                        and acid.lower().startswith("controller.animation.")
                        and not any(acid.lower().startswith(p) for p in _SKIP_AC_PREFIXES)
                        and acid.lower() not in code_tokens
                    ):
                        if acid not in ac_id_map:
                            ac_id_map[acid] = f"controller.animation.{id_gen(8)}"
                        if isinstance(acval, dict) and isinstance(acval.get("states"), dict):
                            state_map = {st_name: id_gen(6) for st_name in acval["states"] if isinstance(st_name, str)}
                            init_st = acval.get("initial_state")
                            if isinstance(init_st, str) and init_st in state_map:
                                acval["initial_state"] = state_map[init_st]
                            rebuilt_states: Dict[str, Any] = {}
                            for st_name, st_body in acval["states"].items():
                                if isinstance(st_body, dict) and isinstance(st_body.get("transitions"), list):
                                    new_trans = []
                                    for tr in st_body["transitions"]:
                                        if isinstance(tr, dict):
                                            new_trans.append({state_map.get(tk, tk): tv for tk, tv in tr.items()})
                                        else:
                                            new_trans.append(tr)
                                    st_body["transitions"] = new_trans
                                rebuilt_states[state_map.get(st_name, st_name)] = st_body
                            acval["states"] = rebuilt_states
                            scrambled_symbols += len(state_map)
                        new_acs[ac_id_map[acid]] = acval
                    else:
                        new_acs[acid] = acval
                obj["animation_controllers"] = new_acs

            elif top_dir == "render_controllers" and isinstance(obj.get("render_controllers"), dict):
                old_rcs = obj["render_controllers"]
                new_rcs: Dict[str, Any] = {}
                for rcid, rcval in old_rcs.items():
                    if (
                        isinstance(rcid, str)
                        and rcid.lower().startswith("controller.render.")
                        and not any(rcid.lower().startswith(p) for p in _SKIP_RC_PREFIXES)
                        and rcid.lower() not in code_tokens
                    ):
                        if rcid not in rc_id_map:
                            rc_id_map[rcid] = f"controller.render.{id_gen(8)}"
                        new_rcs[rc_id_map[rcid]] = rcval
                    else:
                        new_rcs[rcid] = rcval
                obj["render_controllers"] = new_rcs

            elif top_dir == "particles":
                pe = obj.get("particle_effect")
                if isinstance(pe, dict) and isinstance(pe.get("description"), dict):
                    pid = pe["description"].get("identifier")
                    if (
                        isinstance(pid, str)
                        and ":" in pid
                        and not pid.lower().startswith("minecraft:")
                        and pid.lower() not in code_tokens
                    ):
                        if pid not in particle_id_map:
                            particle_id_map[pid] = f"{id_gen(5)}:{id_gen(7)}"
                        pe["description"]["identifier"] = particle_id_map[pid]

        scrambled_symbols += (
            len(geom_id_map) + len(anim_id_map) + len(ac_id_map) + len(rc_id_map) + len(particle_id_map)
        )

        geom_alias_map: Dict[str, str] = {}
        tex_alias_map: Dict[str, str] = {}
        particle_alias_map: Dict[str, str] = {}
        anim_alias_map: Dict[str, str] = {}

        for arc_p, rel in root_jsons:
            parts = PurePosixPath(rel.lower()).parts
            if len(parts) < 2 or parts[0] not in ("entity", "attachables"):
                continue
            obj = parsed_jsons[arc_p]
            if not isinstance(obj, dict):
                continue
            ce = obj.get("minecraft:client_entity") or obj.get("minecraft:attachable")
            if not isinstance(ce, dict) or not isinstance(ce.get("description"), dict):
                continue
            desc = ce["description"]

            if isinstance(desc.get("geometry"), dict):
                new_gdict: Dict[str, Any] = {}
                for gk, gv in desc["geometry"].items():
                    mapped_gv = geom_id_map.get(gv, gv) if isinstance(gv, str) else gv
                    if isinstance(gv, str) and gv in geom_id_map and gk.lower() not in ("default", "cape"):
                        geom_alias_map.setdefault(gk, id_gen(7))
                        new_gdict[geom_alias_map[gk]] = mapped_gv
                    else:
                        new_gdict[gk] = mapped_gv
                desc["geometry"] = new_gdict

            if isinstance(desc.get("textures"), dict):
                new_tdict: Dict[str, Any] = {}
                for tk, tv in desc["textures"].items():
                    norm_tv = tv.strip().replace("\\", "/").lstrip("./").lower() if isinstance(tv, str) else ""
                    if norm_tv.endswith(".png") or norm_tv.endswith(".tga"):
                        norm_tv = norm_tv[:-4]
                    if tk.lower() not in ("default", "cape") and norm_tv in root_tex_stems:
                        tex_alias_map.setdefault(tk, id_gen(7))
                        new_tdict[tex_alias_map[tk]] = tv
                    else:
                        new_tdict[tk] = tv
                desc["textures"] = new_tdict

            if isinstance(desc.get("particle_effects"), dict):
                new_pdict: Dict[str, Any] = {}
                for pk, pv in desc["particle_effects"].items():
                    mapped_pv = particle_id_map.get(pv, pv) if isinstance(pv, str) else pv
                    if isinstance(pv, str) and pv in particle_id_map:
                        particle_alias_map.setdefault(pk, id_gen(7))
                        new_pdict[particle_alias_map[pk]] = mapped_pv
                    else:
                        new_pdict[pk] = mapped_pv
                desc["particle_effects"] = new_pdict

            if isinstance(desc.get("animations"), dict):
                new_adict: Dict[str, Any] = {}
                for ak, av in desc["animations"].items():
                    is_custom_target = isinstance(av, str) and (av in anim_id_map or av in ac_id_map)
                    mapped_av = anim_id_map.get(av, ac_id_map.get(av, av)) if isinstance(av, str) else av
                    if is_custom_target and ak.lower() not in code_tokens:
                        anim_alias_map.setdefault(ak, id_gen(7))
                        new_adict[anim_alias_map[ak]] = mapped_av
                    else:
                        new_adict[ak] = mapped_av
                desc["animations"] = new_adict

            scripts_blk = desc.get("scripts")
            if isinstance(scripts_blk, dict) and isinstance(scripts_blk.get("animate"), list):
                new_anim_list = []
                for item in scripts_blk["animate"]:
                    if isinstance(item, str):
                        new_anim_list.append(anim_alias_map.get(item, item))
                    elif isinstance(item, dict):
                        new_anim_list.append({anim_alias_map.get(ik, ik): iv for ik, iv in item.items()})
                    else:
                        new_anim_list.append(item)
                scripts_blk["animate"] = new_anim_list

            if isinstance(desc.get("render_controllers"), list):
                new_rc_list = []
                for item in desc["render_controllers"]:
                    if isinstance(item, str):
                        new_rc_list.append(rc_id_map.get(item, item))
                    elif isinstance(item, dict):
                        new_rc_list.append({rc_id_map.get(rk, rk): rv for rk, rv in item.items()})
                    else:
                        new_rc_list.append(item)
                desc["render_controllers"] = new_rc_list

        scrambled_symbols += (
            len(geom_alias_map) + len(tex_alias_map) + len(particle_alias_map) + len(anim_alias_map)
        )

        if anim_alias_map or particle_alias_map:
            custom_ac_targets = set(ac_id_map.values())
            for arc_p, rel in root_jsons:
                parts = PurePosixPath(rel.lower()).parts
                if len(parts) < 2:
                    continue
                obj = parsed_jsons[arc_p]
                if not isinstance(obj, dict):
                    continue
                if parts[0] == "animation_controllers" and isinstance(obj.get("animation_controllers"), dict):
                    for acid, acval in obj["animation_controllers"].items():
                        if acid in custom_ac_targets and isinstance(acval, dict) and isinstance(acval.get("states"), dict):
                            for st_body in acval["states"].values():
                                if isinstance(st_body, dict) and isinstance(st_body.get("animations"), list):
                                    upd = []
                                    for a_it in st_body["animations"]:
                                        if isinstance(a_it, str):
                                            upd.append(anim_alias_map.get(a_it, a_it))
                                        elif isinstance(a_it, dict):
                                            upd.append({anim_alias_map.get(k, k): v for k, v in a_it.items()})
                                        else:
                                            upd.append(a_it)
                                    st_body["animations"] = upd
                                if isinstance(st_body, dict) and isinstance(st_body.get("particle_effects"), list):
                                    for pe_it in st_body["particle_effects"]:
                                        if isinstance(pe_it, dict) and isinstance(pe_it.get("effect"), str):
                                            pe_it["effect"] = particle_alias_map.get(pe_it["effect"], pe_it["effect"])
                elif parts[0] == "animations" and isinstance(obj.get("animations"), dict):
                    for aval in obj["animations"].values():
                        if isinstance(aval, dict) and isinstance(aval.get("particle_effects"), dict):
                            for frame_val in aval["particle_effects"].values():
                                items = frame_val if isinstance(frame_val, list) else [frame_val]
                                for pe_it in items:
                                    if isinstance(pe_it, dict) and isinstance(pe_it.get("effect"), str):
                                        pe_it["effect"] = particle_alias_map.get(pe_it["effect"], pe_it["effect"])

        assigned_vars: Set[str] = set()
        for arc_p, rel in root_jsons:
            parts = PurePosixPath(rel.lower()).parts
            if len(parts) >= 2 and parts[0] in molang_dirs:
                _extract_assigned_molang_vars(parsed_jsons[arc_p], assigned_vars)

        molang_var_map: Dict[str, str] = {}
        for vname in sorted(assigned_vars):
            if vname not in _VANILLA_MOLANG_VARS and vname not in code_tokens:
                molang_var_map[vname] = id_gen(8)

        scrambled_symbols += len(molang_var_map)

        if molang_var_map or tex_alias_map or geom_alias_map:
            for arc_p, rel in root_jsons:
                parts = PurePosixPath(rel.lower()).parts
                if len(parts) >= 2 and parts[0] in molang_dirs:
                    t_map = tex_alias_map if parts[0] == "render_controllers" else None
                    g_map = geom_alias_map if parts[0] == "render_controllers" else None
                    parsed_jsons[arc_p], _ = _rewrite_molang_tree(
                        parsed_jsons[arc_p], molang_var_map, t_map, g_map
                    )

    return scrambled_symbols


def apply_pack_armor(
    non_archive_files: Dict[str, bytes],
    js_paths: Set[str],
    absorbed_js_paths: Set[str],
    orig_raw_sizes: Dict[str, int],
    seed: str,
    level: int,
    explicit_refs: Optional[Set[str]] = None,
    asset_plan: Optional[PackAssetPlan] = None,
) -> Tuple[Dict[str, str], Dict[str, bytes], Dict[str, bytes], PackArmorStats]:
    stats = PackArmorStats(enabled=True)
    active_non_js = [p for p in non_archive_files if p not in js_paths and p not in absorbed_js_paths]
    all_known_paths = list(non_archive_files.keys())
    pack_roots = detect_pack_roots(all_known_paths)

    plan = asset_plan or PackAssetPlan(
        json_explicit_refs=set(explicit_refs or set()),
    )
    json_refs = plan.json_explicit_refs
    tmpl_prefixes = set(plan.js_template_png_prefixes)
    if explicit_refs:
        for r in explicit_refs:
            if r.startswith("prefix:"):
                tmpl_prefixes.add(r[7:])

    rng = BuildRNG(seed, salt="pack_armor")
    homoglyph_gen = NameGenerator(rng.fork("json_homoglyphs"), level=max(3, level))

    arc_renames: Dict[str, str] = {}
    out_bytes_map: Dict[str, bytes] = {}
    extra_entries: Dict[str, bytes] = {}
    used_arc_paths: Set[str] = set(non_archive_files.keys())

    parsed_jsons: Dict[str, Any] = {}
    for p in active_non_js:
        if PurePosixPath(p).suffix.lower() == ".json":
            obj = parse_jsonc_bytes(non_archive_files[p])
            if obj is not None:
                parsed_jsons[p] = obj

    stats.rp_symbols_scrambled += _scramble_rp_json_graph(
        parsed_jsons=parsed_jsons,
        all_files=non_archive_files,
        pack_roots=pack_roots,
        code_tokens=plan.code_tokens,
        rng=rng,
    )

    if plan.relocated_stem_map or plan.relocated_png_map:
        for p in list(parsed_jsons.keys()):
            parsed_jsons[p] = _rewrite_relocated_textures_in_json(
                parsed_jsons[p], plan.relocated_stem_map, plan.relocated_png_map
            )

    existing_lower = {p.lower() for p in non_archive_files}
    troll_png_blob = build_crying_obsidian_troll_png()
    tga_converted_rel_by_root: Dict[str, Set[str]] = {}
    all_pack_tex_stems_by_root: Dict[str, List[str]] = {}

    for p in sorted(active_non_js):
        r_tmp, rel_tmp = split_pack_root(p, pack_roots)
        rl_tmp = rel_tmp.lower()
        bl_tmp = PurePosixPath(rl_tmp).name
        if (
            rl_tmp.startswith("textures/")
            and (rl_tmp.endswith(".png") or rl_tmp.endswith(".tga"))
            and bl_tmp not in ("pack_icon.png", "world_icon.png")
        ):
            stem_exact = PurePosixPath(rel_tmp).with_suffix("").as_posix()
            lst = all_pack_tex_stems_by_root.setdefault(r_tmp, [])
            if stem_exact.lower() not in {x.lower() for x in lst}:
                lst.append(stem_exact)

    explicit_ui_defs_by_root: Dict[str, Set[str]] = {}
    for p, obj in parsed_jsons.items():
        root, rel = split_pack_root(p, pack_roots)
        if rel.lower() == "ui/_ui_defs.json" and isinstance(obj, dict):
            raw_defs = obj.get("ui_defs")
            if isinstance(raw_defs, list):
                explicit_ui_defs_by_root[root] = {
                    item.replace("\\", "/").lstrip("./").lower()
                    for item in raw_defs
                    if isinstance(item, str)
                }

    ui_colock_by_root: Dict[str, List[Tuple[str, str]]] = {}

    for p in sorted(active_non_js):
        data = non_archive_files[p]
        posix = PurePosixPath(p)
        ext_low = posix.suffix.lower()
        base_low = posix.name.lower()
        root, rel = split_pack_root(p, pack_roots)
        rel_low = rel.lower()
        rel_posix = PurePosixPath(rel)

        if ext_low == ".png":
            explicit_prefix_hit = any(rel_low.startswith(pref) for pref in tmpl_prefixes)
            js_unhandled_png_ref = (
                (rel_low in plan.js_explicit_png_refs or base_low in plan.js_explicit_png_refs)
                and rel_low not in plan.relocated_png_map
            )
            can_shadow_tga = (
                rel_low.startswith("textures/")
                and base_low not in ("pack_icon.png", "world_icon.png")
                and not any(rel_low.startswith(pref) for pref in _SKIP_TGA_PREFIXES)
                and rel_low not in json_refs
                and base_low not in json_refs
                and not js_unhandled_png_ref
                and not explicit_prefix_hit
                and posix.with_suffix(".tga").as_posix().lower() not in existing_lower
            )
            if can_shadow_tga:
                decoded = decode_png_to_rgba(data)
                if decoded is not None:
                    w, h, rgba = decoded
                    tga_bytes = encode_rgba_to_tga32(w, h, rgba)
                    tga_arc_path = posix.with_suffix(".tga").as_posix()
                    extra_entries[tga_arc_path] = tga_bytes
                    out_bytes_map[p] = troll_png_blob
                    tga_converted_rel_by_root.setdefault(root, set()).add(rel_low)
                    stats.tga_converted += 1
                    stats.troll_pngs_written += 1
                    continue

            stripped_png, did_strip = strip_png_metadata(data)
            if did_strip:
                stats.pngs_stripped += 1
            out_bytes_map[p] = stripped_png
            continue

        if ext_low == ".mcfunction":
            cleaned_fn, did_clean = clean_mcfunction_bytes(data)
            if did_clean:
                stats.functions_cleaned += 1
            out_bytes_map[p] = cleaned_fn
            continue

        if ext_low == ".json" and p in parsed_jsons:
            if base_low in ("contents.json", "signatures.json"):
                out_bytes_map[p] = data
                continue

            if rel_low in ("ui/_ui_defs.json", "textures/textures_list.json"):
                continue

            if len(rel_posix.parts) >= 2 and rel_posix.parts[0].lower() == "ui":
                minified_ui = json.dumps(parsed_jsons[p], separators=(",", ":"), ensure_ascii=True).encode("utf-8")
                if _is_custom_colock_eligible_ui(
                    rel_low,
                    parsed_jsons[p],
                    explicit_ui_defs_by_root.get(root, set()),
                ):
                    new_rel = rel_posix.with_suffix(".colock").as_posix()
                    new_arc = join_pack_root(root, new_rel)
                    arc_renames[p] = new_arc
                    used_arc_paths.add(new_arc)
                    ui_colock_by_root.setdefault(root, []).append((rel, new_rel))
                    out_bytes_map[p] = minified_ui
                    stats.ui_files_colocked += 1
                    stats.jsons_minified += 1
                    continue

                out_bytes_map[p] = minified_ui
                stats.jsons_minified += 1
                continue

            if (
                rel_low not in _FIXED_JSON_PATHS
                and base_low != "manifest.json"
                and len(rel_posix.parts) >= 2
                and rel_posix.parts[0].lower() in _HOMOGLYPH_JSON_DIRS
                and rel_low not in json_refs
                and base_low not in json_refs
                and rel_low not in plan.code_tokens
                and base_low not in plan.code_tokens
            ):
                suffix = ".geo.json" if rel_low.endswith(".geo.json") else ".json"
                while True:
                    cand_rel = rel_posix.with_name(f"{homoglyph_gen.next_name('jf')}{suffix}").as_posix()
                    cand_arc = join_pack_root(root, cand_rel)
                    if cand_arc not in used_arc_paths:
                        used_arc_paths.add(cand_arc)
                        arc_renames[p] = cand_arc
                        stats.jsons_homoglyphed += 1
                        break

            minified = json.dumps(parsed_jsons[p], separators=(",", ":"), ensure_ascii=True).encode("utf-8")
            out_bytes_map[p] = minified
            stats.jsons_minified += 1
            continue

        out_bytes_map[p] = data

    handled_tex_list_roots: Set[str] = set()
    for p in sorted(active_non_js):
        root, rel = split_pack_root(p, pack_roots)
        if rel.lower() == "textures/textures_list.json":
            handled_tex_list_roots.add(root)
            tex_obj = parsed_jsons.get(p)
            if isinstance(tex_obj, list):
                conv_set = tga_converted_rel_by_root.get(root, set())
                new_tex_list: List[Any] = []
                seen_stems: Set[str] = set()
                for item in tex_obj:
                    if isinstance(item, str) and item.replace("\\", "/").lower() in conv_set:
                        norm_stem = item[:-4]
                        new_tex_list.append(norm_stem)
                        seen_stems.add(norm_stem.replace("\\", "/").lower())
                    else:
                        new_tex_list.append(item)
                        if isinstance(item, str):
                            seen_stems.add(item.replace("\\", "/").lower())
                for stem_cand in all_pack_tex_stems_by_root.get(root, []):
                    if (stem_cand.lower() + ".png") in conv_set and stem_cand.lower() not in seen_stems:
                        new_tex_list.append(stem_cand)
                        seen_stems.add(stem_cand.lower())
                out_bytes_map[p] = json.dumps(new_tex_list, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
                stats.jsons_minified += 1
            else:
                out_bytes_map[p] = non_archive_files[p]

    for root, conv_set in sorted(tga_converted_rel_by_root.items()):
        if conv_set and root not in handled_tex_list_roots:
            tex_list_arc = join_pack_root(root, "textures/textures_list.json")
            if tex_list_arc not in non_archive_files and tex_list_arc not in used_arc_paths:
                stems = all_pack_tex_stems_by_root.get(root, [])
                if stems:
                    extra_entries[tex_list_arc] = json.dumps(
                        stems, separators=(",", ":"), ensure_ascii=True
                    ).encode("utf-8")
                    used_arc_paths.add(tex_list_arc)
                    stats.jsons_minified += 1

    all_ui_roots = set(ui_colock_by_root.keys())
    for p in active_non_js:
        root, rel = split_pack_root(p, pack_roots)
        if rel.lower() == "ui/_ui_defs.json":
            all_ui_roots.add(root)

    for root in sorted(all_ui_roots):
        ui_defs_arc = join_pack_root(root, "ui/_ui_defs.json")
        existing_obj = parsed_jsons.get(ui_defs_arc)
        if not isinstance(existing_obj, dict):
            continue
        raw_list = existing_obj.get("ui_defs")
        ui_list: List[str] = [x for x in raw_list if isinstance(x, str)] if isinstance(raw_list, list) else []

        rename_lookup = {
            old_r.replace("\\", "/").lower(): new_r
            for old_r, new_r in ui_colock_by_root.get(root, [])
        }
        updated_ui_list: List[str] = []
        seen_ui: Set[str] = set()
        for entry in ui_list:
            norm_e = entry.replace("\\", "/").lstrip("./")
            mapped = rename_lookup.get(norm_e.lower(), norm_e)
            if mapped.lower() not in seen_ui:
                seen_ui.add(mapped.lower())
                updated_ui_list.append(mapped)

        existing_obj["ui_defs"] = updated_ui_list
        encoded_defs = json.dumps(existing_obj, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
        if ui_defs_arc in non_archive_files:
            out_bytes_map[ui_defs_arc] = encoded_defs
            stats.jsons_minified += 1

    if absorbed_js_paths:
        for abs_p in sorted(absorbed_js_paths):
            decoy_arc = PurePosixPath(abs_p).with_suffix(".colock").as_posix()
            if decoy_arc not in used_arc_paths:
                used_arc_paths.add(decoy_arc)
                extra_entries[decoy_arc] = build_decoy_colock_blob(
                    seed, abs_p, orig_raw_sizes.get(abs_p, 512)
                )
                stats.decoy_colocks_injected += 1
    elif js_paths:
        first_js = sorted(js_paths)[0]
        decoy_arc = PurePosixPath(first_js).with_name("vm_vault.colock").as_posix()
        if decoy_arc not in used_arc_paths:
            used_arc_paths.add(decoy_arc)
            extra_entries[decoy_arc] = build_decoy_colock_blob(seed, decoy_arc, 1024)
            stats.decoy_colocks_injected += 1

    return arc_renames, out_bytes_map, extra_entries, stats
