import streamlit as st
import pandas as pd
import struct
from core.decoder import NXU8Decoder
from scanner.gadget_finder import ROPGadgetScanner
from ui.cpu_debugger import NXU8CPUSimulator

st.set_page_config(page_title="nX-U8 / nX-U16 Disasm & ROP Debugger", page_icon="🔍", layout="wide")
st.title("🔍 nX-U8 / nX-U16 Disassembler & Interactive ROP Debugger (v1.1.0)")
st.caption("Công cụ dịch ngược mã máy Casio fx-580VN X / fx-880BTG, lọc Bad-Byte & gỡ lỗi thanh ghi từng bước")

def create_sample_rom() -> bytes:
    words = [
        0xF001, 0xF003, 0x9002, 0xFE01,
        0xF001, 0x8010, 0x8001, 0xFE01,
        0x9000, 0x8002, 0xFE01,
    ]
    return b"".join(struct.pack("<H", w) for w in words)

col1, col2 = st.columns([1, 2.1], gap="large")
with col1:
    st.subheader("1. Nạp Firmware / Dump ROM")
    uploaded = st.file_uploader("Tải lên tệp ROM nhị phân (.bin)", type=["bin"])
    base_hex = st.text_input("Địa chỉ nền (Base Address Hex):", value="0x13B9A")
    max_depth = st.slider("Độ sâu tối đa mỗi Gadget (số lệnh):", min_value=2, max_value=6, value=4)
    clean_only = st.checkbox("🛡️ Chỉ hiển thị Gadget sạch Bad-Byte (Không chứa 0x00)", value=False)
    
    rom_data = uploaded.read() if uploaded else create_sample_rom()
    base_addr = int(base_hex, 16)
    st.info(f"Đang phân tích **{len(rom_data)} Bytes** từ **`0x{base_addr:05X}`**")

disasm = NXU8Decoder.disassemble_chunk(rom_data, base_addr)
gadgets = ROPGadgetScanner.find_gadgets(rom_data, base_addr, max_depth, clean_only=clean_only)

if "dbg_idx" not in st.session_state or st.session_state.get("dbg_base") != base_addr:
    st.session_state.dbg_idx = 0
    st.session_state.dbg_base = base_addr
    st.session_state.cpu_sim = NXU8CPUSimulator(base_addr)

with col2:
    st.subheader("2. Không Gian Dịch Ngược & Gỡ Lỗi CPU")
    tab_dbg, tab_g, tab_d, tab_sdk = st.tabs([
        "🖥️ Gỡ Lỗi Thanh Ghi CPU",
        "🎯 ROP Gadgets Tìm Thấy",
        "📜 Mã Hợp Ngữ (Disassembly)",
        "📦 Xuất Từ Điển SDK"
    ])

    with tab_dbg:
        sim = st.session_state.cpu_sim
        cur_idx = st.session_state.dbg_idx
        
        r1, r2, r3, r4, r5 = st.columns(5)
        r1.metric("ER0", f"0x{sim.regs['ER0']:04X}")
        r2.metric("ER2", f"0x{sim.regs['ER2']:04X}")
        r3.metric("ER4", f"0x{sim.regs['ER4']:04X}")
        r4.metric("SP (Stack)", f"0x{sim.sp:04X}")
        r5.metric("PC (Next)", f"0x{sim.pc:05X}")

        st.success(f"**Trạng thái CPU:** {sim.last_event}")
        
        if cur_idx < len(disasm):
            cur_ins = disasm[cur_idx]
            st.warning(f"👉 **Lệnh kế tiếp tại `{cur_ins['addr_hex']}`:** `{cur_ins['mnemonic']}` — *{cur_ins['description']}*")
        else:
            st.info("🏁 Đã thực thi hết vùng nhớ ROM hiện tại.")

        b_step, b_reset = st.columns(2)
        if b_step.button("⏭️ Step Into (Thực thi 1 lệnh)", type="primary", use_container_width=True, disabled=(cur_idx >= len(disasm))):
            sim.step(disasm[cur_idx])
            st.session_state.dbg_idx += 1
            st.rerun()
        if b_reset.button("🔄 Reset CPU & Stack", use_container_width=True):
            st.session_state.dbg_idx = 0
            sim.reset()
            st.rerun()

        st.markdown("**Ngăn xếp Stack hiện tại (Top -> Bottom):** `" + " | ".join(f"0x{v:04X}" for v in sim.stack) + "`")
        st.markdown("**Vùng nhớ RAM giám sát:** " + ", ".join(f"`[0x{k:04X}] = 0x{v:04X}`" for k, v in sim.ram.items()))

    with tab_g:
        if gadgets:
            st.success(f"Tìm thấy **{len(gadgets)}** ROP Gadget khả dụng!")
            st.dataframe(pd.DataFrame(gadgets)[["start_addr", "bad_byte", "length_bytes", "instructions"]], use_container_width=True, hide_index=True)
        else:
            st.warning("Không tìm thấy gadget phù hợp với bộ lọc hiện tại.")

    with tab_d:
        st.dataframe(pd.DataFrame(disasm)[["addr_hex", "machine_code", "mnemonic", "bad_byte", "description"]], use_container_width=True, hide_index=True)

    with tab_sdk:
        st.markdown("Copy đoạn cấu hình dưới đây dán thẳng vào `VERIFIED_PROFILES` của **`nxu8-rop-compiler-sdk`**:")
        dict_body = "\n    ".join(g["sdk_snippet"] for g in gadgets)
        st.code(f'"map": {{\n    {dict_body}\n}}', language="python")
