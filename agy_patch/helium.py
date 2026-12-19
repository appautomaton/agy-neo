"""Auto-retiring built-in Gemini Helium catalog registration for local gateway sessions.

Stock agy v1.6.1 only knows Gemini Helium (`gemini-helium-{low,medium,high,xhigh}`) from
Cloud Code's remote OAuth catalog. Through an enterprise/local gateway (`AGY_LLM_GATEWAY_*`),
it falls back to custom placeholder models (raw IDs, no effort gauge, `thinkingBudget: 4096`,
and skipped prompt-cache keepalive).

This group repurposes the four deprecated Flash donor slots (`gemini-3.6-flash-{low,medium,high}`
and `gemini-3.7-flash-low`, enums `0x431`, `0x430`, `0x42f`, and `0x514`) across `defaultmodels`
and `geminimodels` so local gateway sessions resolve `Gemini Helium (Low..XHigh)` as a built-in
1M-window model sending `models/gemini-helium` + `thinkingLevel` (`LOW`..`XHIGH`).

Retires automatically once upstream ships `defaultmodels.GeminiHelium` or registers
`gemini-helium-*` in `geminimodels.Catalog`.
"""

from __future__ import annotations

import struct

from .asm import (
    NOP,
    VM_BASE,
    PatchSite,
    _adrp_add_at,
    _calls_to,
    _recoverable,
    branch_target,
    decode_adrp_add,
    encode_adrp_add,
    encode_b_cond,
    encode_bl,
)
from .caves import HELIUM_DATA_ROOM, _helium_data_base

_BASE_LABEL = b"Gemini Helium"
_WIRE_MODEL = b"gemini-helium"

# (effort_key, donor_enum, donor_slug, helium_slug, helium_display)
_HELIUM_SLOTS: tuple[tuple[str, int, bytes, bytes, bytes], ...] = (
    ("low", 0x431, b"gemini-3.6-flash-low", b"gemini-helium-low", b"Gemini Helium (Low)"),
    ("medium", 0x430, b"gemini-3.6-flash-medium", b"gemini-helium-medium", b"Gemini Helium (Medium)"),
    ("high", 0x42f, b"gemini-3.6-flash-high", b"gemini-helium-high", b"Gemini Helium (High)"),
    ("xhigh", 0x514, b"gemini-3.7-flash-low", b"gemini-helium-xhigh", b"Gemini Helium (XHigh)"),
)


def _decode_imm_len(insn: int, rd: int) -> int | None:
    """Decode `movz xRd, #imm` or 1-bit/power-of-two `orr xRd, xzr, #imm` used for string lengths."""
    if (insn & 0xFFE0001F) == (0xD2800000 | rd):
        return (insn >> 5) & 0xFFFF
    if insn == (0xB27C03E0 | rd):
        return 16
    return None


def _mid_conv_dev_funcval(data: bytes | bytearray, h_bounds: tuple[int, int]) -> int:
    """Extract the `WithMidConversationDeveloperInstructions.func1` funcval VA from Gemini4Hydrogen."""
    word = lambda o: struct.unpack_from("<I", data, o)[0]
    hits: list[int] = []
    for o in range(h_bounds[0], h_bounds[1] - 12, 4):
        va = _adrp_add_at(data, o, 9)
        if va is None or (word(o + 8) & 0xFFC003FF) != 0xF90003E9:  # str x9, [sp, #slot]
            continue
        off = va - VM_BASE
        if not (0 <= off <= len(data) - 8):
            continue
        fn_va = struct.unpack_from("<Q", data, off)[0]
        fn_off = fn_va - VM_BASE
        if (
            0 <= fn_off <= len(data) - 12
            and struct.unpack_from("<III", data, fn_off) == (0xB24003E1, 0x39000001, 0xD65F03C0)
        ):
            hits.append(va)
    if len(hits) != 1:
        raise RuntimeError(f"defaultmodels.Gemini4Hydrogen: expected 1 mid-conv option funcval, found {len(hits)}")
    return hits[0]


def _resolve_helium_gateway_sites(
    data: bytes | bytearray, funcs: dict[str, tuple[int, int]]
) -> tuple[PatchSite, ...]:
    """Register Gemini Helium (Low..XHigh) in defaultmodels & geminimodels until upstream ships it."""
    if "GeminiHelium" in funcs:
        return ()

    word = lambda o: struct.unpack_from("<I", data, o)[0]
    pack = lambda *ws: b"".join(struct.pack("<I", w) for w in ws)
    movz = lambda rd, imm: 0xD2800000 | (imm << 5) | rd
    movz_w = lambda rd, imm: 0x52800000 | (imm << 5) | rd

    # 1. Pack read-only Helium strings into the reserved tail of dead `halloween.paint`.
    # `"gemini-helium-low"[:13]` doubles as the wire model `"gemini-helium"`.
    data_off = _helium_data_base(funcs)
    data_va = VM_BASE + data_off
    blob = bytearray()

    def put(raw: bytes) -> int:
        va = data_va + len(blob)
        blob.extend(raw)
        return va

    base_label_va = put(_BASE_LABEL)
    slug_vas: dict[str, int] = {}
    disp_vas: dict[str, int] = {}
    for eff, _, _, slug, disp in _HELIUM_SLOTS:
        slug_vas[eff] = put(slug)
        disp_vas[eff] = put(disp)
    wire_va = slug_vas["low"]
    assert bytes(blob[wire_va - data_va : wire_va - data_va + len(_WIRE_MODEL)]) == _WIRE_MODEL
    if len(blob) > HELIUM_DATA_ROOM:
        raise RuntimeError(f"helium-gateway strings ({len(blob)}B) exceed {HELIUM_DATA_ROOM}B reservation")
    data_bytes = bytes(blob).ljust(HELIUM_DATA_ROOM, b"\x00")

    # Auto-retire if stock Catalog already maps `"gemini-helium-*"` outside our halloween.paint table.
    cat = funcs["geminiCatalog"]
    det_off = funcs["geminiDetails"][0]
    det_calls = _calls_to(data, cat, det_off)
    for d in det_calls:
        if d + 0x4C > cat[1]:
            continue
        sva = _adrp_add_at(data, d + 0x40, 2)
        if sva is not None and not (data_va <= sva < data_va + HELIUM_DATA_ROOM):
            soff = sva - VM_BASE
            if 0 <= soff <= len(data) - 14 and bytes(data[soff : soff + 14]) == b"gemini-helium-":
                return ()

    sites: list[PatchSite] = []

    def site(name: str, off: int, patched: bytes) -> None:
        sites.append(PatchSite("helium-gateway", name, VM_BASE + off, off, _recoverable(data, off, patched), patched))

    site("halloween.paint -> Gemini Helium display labels and slugs", data_off, data_bytes)

    # 2. defaultmodels.Gemini36Flash -> Gemini Helium builder (levels 1..3 -> 0x431..0x42f, 7 -> 0x514).
    opt_funcval_va = _mid_conv_dev_funcval(data, funcs["Gemini4Hydrogen"])
    g36 = funcs["Gemini36Flash"]
    g36_gmi = _calls_to(data, g36, funcs["GeminiModelInfo"][0])
    if len(g36_gmi) != 1 or g36_gmi[0] - g36[0] < 0x60:
        raise RuntimeError("defaultmodels.Gemini36Flash: unexpected layout before GeminiModelInfo")
    b_off = g36_gmi[0] - 0x54
    err_off = g36_gmi[0] + 0x18
    b_va = VM_BASE + b_off
    builder = (
        pack(
            0x51000443,               # sub w3, w2, #1
            0x7100087F,               # cmp w3, #2
            movz_w(4, 0x432),         # mov w4, #0x432
            0x4B020084,               # sub w4, w4, w2  (1->0x431, 2->0x430, 3->0x42f)
        )
        + encode_b_cond(b_va + 0x10, b_va + 0x20, 0x9)  # b.ls +0x20
        + pack(0x71001C5F)                              # cmp w2, #7 (XHigh)
        + encode_b_cond(b_va + 0x18, VM_BASE + err_off, 0x1)  # b.ne unsupportedThinkingLevel
        + pack(movz_w(4, 0x514))                        # mov w4, #0x514
        + encode_adrp_add(b_va + 0x20, opt_funcval_va, 9)
        + pack(
            0xF90027E9,               # str x9, [sp, #0x48]
            0x910123E6,               # add x6, sp, #0x48
            0xB24003E7,               # orr x7, xzr, #1
            0xAA0703E8,               # mov x8, x7
            0xAA0203E5,               # mov x5, x2 (thinkingLevel)
            0xAA0003E2,               # mov x2, x0 (modelId.ptr)
            0xAA0103E3,               # mov x3, x1 (modelId.len)
        )
        + encode_adrp_add(b_va + 0x44, base_label_va, 0)
        + pack(movz(1, len(_BASE_LABEL)))
        + NOP
    )
    assert len(builder) == 0x54
    if bytes(data[b_off : b_off + 0x54]) != builder:
        if (
            word(b_off) != 0x7100045F  # cmp w2, #1
            or branch_target(word(g36_gmi[0] - 0x30), g36_gmi[0] - 0x30) != err_off
        ):
            raise RuntimeError("defaultmodels.Gemini36Flash: unexpected stock switch before GeminiModelInfo")
    site("defaultmodels.Gemini36Flash -> build Gemini Helium (Low..XHigh) ModelInfo", b_off, builder)

    # 3. defaultmodels.init -> register gemini-helium-{high,medium,low,xhigh} in the 4 Flash donor slots.
    dinit = funcs["defaultmodelsInit"]
    c36 = _calls_to(data, dinit, g36[0])
    c37 = _calls_to(data, dinit, funcs["Gemini37Flash"][0])
    if len(c36) == 3 and len(c37) == 3:
        donors = [*c36, c37[0]]
    elif len(c36) == 4 and len(c37) == 2:
        donors = c36
    else:
        raise RuntimeError(f"defaultmodels.init: unexpected Gemini36Flash/37Flash call counts ({len(c36)}, {len(c37)})")

    slug_by_eff = {eff: slug for eff, _, _, slug, _ in _HELIUM_SLOTS}
    for call_off, eff, expect_lvl_insn in (
        (donors[0], "high", 0xB24007E2),    # orr x2, xzr, #3
        (donors[1], "medium", 0xB27F03E2),  # orr x2, xzr, #2
        (donors[2], "low", 0xB24003E2),     # orr x2, xzr, #1
    ):
        arg_off = call_off - 16
        if word(call_off - 4) != expect_lvl_insn:
            raise RuntimeError(f"defaultmodels.init: unexpected thinking level before {eff} donor call")
        patched = encode_adrp_add(VM_BASE + arg_off, slug_vas[eff], 0) + pack(movz(1, len(slug_by_eff[eff])))
        site(f"defaultmodels.init -> register gemini-helium-{eff} in ModelInfos", arg_off, patched)

    xh_call = donors[3]
    xh_off = xh_call - 16
    xh_patched = (
        encode_adrp_add(VM_BASE + xh_off, slug_vas["xhigh"], 0)
        + pack(movz(1, len(slug_by_eff["xhigh"])), 0xB2400BE2)  # orr x2, xzr, #7 (XHigh)
        + encode_bl(VM_BASE + xh_call, VM_BASE + g36[0])
    )
    if bytes(data[xh_off : xh_off + 20]) != xh_patched and word(xh_call - 4) != 0xB24003E2:
        raise RuntimeError("defaultmodels.init: unexpected thinking level before 3.7 Flash low donor call")
    site("defaultmodels.init -> register gemini-helium-xhigh in ModelInfos", xh_off, xh_patched)

    # 4. geminimodels.map.init.0 -> map gemini-helium-{high,medium,low,xhigh} to wire model "gemini-helium".
    wmap = funcs["geminiWireMapInit"]
    assign_calls = _calls_to(data, wmap, funcs["mapassignFaststr"][0])
    donor_by_key: dict[bytes, tuple[str, bytes]] = {}
    for eff, _, donor_slug, h_slug, _ in _HELIUM_SLOTS:
        donor_by_key[donor_slug] = (eff, h_slug)
        donor_by_key[h_slug] = (eff, h_slug)

    matched_wire_effs: set[str] = set()
    for call_off in assign_calls:
        key_off = call_off - 12
        kva = _adrp_add_at(data, key_off, 2)
        klen = _decode_imm_len(word(call_off - 4), 3)
        if kva is None or klen is None or not (0 <= kva - VM_BASE <= len(data) - klen):
            continue
        kbytes = bytes(data[kva - VM_BASE : kva - VM_BASE + klen])
        if kbytes not in donor_by_key:
            continue
        eff, h_slug = donor_by_key[kbytes]
        matched_wire_effs.add(eff)

        val_len_off = call_off + 4
        if word(val_len_off + 4) != 0xF9000404:  # str x4, [x0, #8]
            raise RuntimeError(f"geminimodels.map.init.0: unexpected value length store for {eff}")
        val_ptr_hits = [
            o
            for o in range(val_len_off + 8, min(wmap[1] - 12, val_len_off + 0x40), 4)
            if _adrp_add_at(data, o, 4) is not None and word(o + 8) == 0xF9000004  # str x4, [x0]
        ]
        if len(val_ptr_hits) != 1:
            raise RuntimeError(f"geminimodels.map.init.0: expected 1 value ptr store for {eff}, found {len(val_ptr_hits)}")
        val_ptr_off = val_ptr_hits[0]

        site(
            f"geminimodels.map.init.0 -> map key gemini-helium-{eff}",
            key_off,
            encode_adrp_add(VM_BASE + key_off, slug_vas[eff], 2) + pack(movz(3, len(h_slug))),
        )
        site(
            f"geminimodels.map.init.0 -> wire model len for gemini-helium-{eff}",
            val_len_off,
            pack(movz(4, len(_WIRE_MODEL))),
        )
        site(
            f"geminimodels.map.init.0 -> wire model 'gemini-helium' for gemini-helium-{eff}",
            val_ptr_off,
            encode_adrp_add(VM_BASE + val_ptr_off, wire_va, 4),
        )
    if matched_wire_effs != {"low", "medium", "high", "xhigh"}:
        raise RuntimeError(f"geminimodels.map.init.0: expected 4 Helium donor entries, matched {sorted(matched_wire_effs)}")

    # 5. geminimodels.Catalog -> re-label and re-key the 4 donor entries (0x431, 0x430, 0x42f, 0x514).
    slot_by_enum = {enum_id: (eff, donor_slug, h_slug, h_disp) for eff, enum_id, donor_slug, h_slug, h_disp in _HELIUM_SLOTS}
    matched_cat_enums: set[int] = set()
    for d in det_calls:
        enum_w = word(d - 4)
        if (enum_w & 0xFFE0001F) != 0xD2800000:
            continue
        enum_id = (enum_w >> 5) & 0xFFFF
        if enum_id not in slot_by_enum:
            continue
        eff, _, h_slug, h_disp = slot_by_enum[enum_id]
        if (
            word(d + 8) != 0xF9000801  # str x1, [x0, #0x10]
            or _adrp_add_at(data, d + 0x28, 4) is None
            or word(d + 0x30) != 0xF9000404  # str x4, [x0, #0x8]
            or _adrp_add_at(data, d + 0x40, 2) is None
            or _decode_imm_len(word(d + 0x48), 3) is None
        ):
            raise RuntimeError(f"geminimodels.Catalog: unexpected details() block for enum {hex(enum_id)}")
        matched_cat_enums.add(enum_id)
        site(f"geminimodels.Catalog -> display len for Gemini Helium ({eff})", d + 4, pack(movz(1, len(h_disp))))
        site(
            f"geminimodels.Catalog -> display label 'Gemini Helium ({eff})'",
            d + 0x28,
            encode_adrp_add(VM_BASE + d + 0x28, disp_vas[eff], 4),
        )
        site(
            f"geminimodels.Catalog -> catalog key gemini-helium-{eff}",
            d + 0x40,
            encode_adrp_add(VM_BASE + d + 0x40, slug_vas[eff], 2) + pack(movz(3, len(h_slug))),
        )
    if matched_cat_enums != set(slot_by_enum):
        raise RuntimeError(f"geminimodels.Catalog: expected 4 Helium donor enums, matched {sorted(matched_cat_enums)}")

    # 6. geminimodels.Catalog ordered IDs array in __DATA_CONST,__rodata -> replace the 4 contiguous donor slots.
    arr_hits: list[tuple[int, int]] = []
    for o in range(cat[0], cat[1] - 0x40, 4):
        arr_va = _adrp_add_at(data, o, 3)
        if arr_va is None or word(o + 8) != 0xAA0003E1:  # mov x1, x0 (copy destination)
            continue
        for k in range(o + 0x20, min(cat[1] - 8, o + 0x50), 4):
            cnt = _decode_imm_len(word(k), 3)
            if cnt is not None and 10 <= cnt <= 64 and word(k + 8) == 0xA9020C83:  # stp x3, x3, [x4, #0x20]
                arr_hits.append((arr_va - VM_BASE, cnt))
                break
    if len(arr_hits) != 1:
        raise RuntimeError(f"geminimodels.Catalog: expected 1 ordered-IDs table copy, found {len(arr_hits)}")
    arr_off, arr_cnt = arr_hits[0]
    entries: list[bytes] = []
    for i in range(arr_cnt):
        p, ln = struct.unpack_from("<QQ", data, arr_off + i * 16)
        if not (VM_BASE < p < VM_BASE + len(data) - ln and 1 <= ln <= 64):
            raise RuntimeError(f"geminimodels.Catalog: malformed ordered-IDs entry [{i}]")
        entries.append(bytes(data[p - VM_BASE : p - VM_BASE + ln]))

    stock_seq = [
        b"gemini-3.7-flash-low",
        b"gemini-3.6-flash-high",
        b"gemini-3.6-flash-medium",
        b"gemini-3.6-flash-low",
    ]
    patched_seq = [
        b"gemini-helium-high",
        b"gemini-helium-xhigh",
        b"gemini-helium-medium",
        b"gemini-helium-low",
    ]
    seq_idx: int | None = None
    for i in range(arr_cnt - 3):
        if entries[i : i + 4] in (stock_seq, patched_seq):
            seq_idx = i
            break
    if seq_idx is None:
        raise RuntimeError("geminimodels.Catalog: 4 contiguous Flash donor entries not found in ordered-IDs table")
    ordered_off = arr_off + seq_idx * 16
    ordered_patched = b"".join(
        struct.pack("<QQ", slug_vas[eff], len(slug_by_eff[eff]))
        for eff in ("high", "xhigh", "medium", "low")
    )
    site("geminimodels.Catalog -> ordered IDs [high, xhigh, medium, low] for Gemini Helium", ordered_off, ordered_patched)

    return tuple(sites)
