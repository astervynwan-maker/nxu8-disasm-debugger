import streamlit as st
import pandas as pd
import struct
from core.decoder import NXU8Decoder
from core.assembler import NXU8Assembler
from scanner.gadget_finder import ROPGadgetScanner
from ui.cpu_debugger import NXU8CPUSimulator

st.set_page_config(page_title="nX-U8 / nX-U16 Disasm & ROP Debugger", page_icon="🔍", layout="wide")
st.title("🔍 nX-U8 / nX-U16 Disassembler, Assembler & ROP Debugger (v1.4.0)")
st.caption("Công cụ dịch ngược mã máy Casio fx-580VN X / fx-880BTG, biên dịch hợp ngữ & gỡ lỗi thanh ghi từng bước")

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
    uploaded = st.file_uploader("Tải lên tệp ROM hoặc Payload (.bin)", type=["bin"])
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
    st.subheader("2. Không Gian Dịch Ngược, Biên Dịch & Gỡ Lỗi CPU")
    tab_dbg, tab_g, tab_d, tab_asm, tab_hex, tab_sdk = st.tabs([
        "🖥️ Gỡ Lỗi CPU & Cờ PSW",
        "🎯 ROP Gadgets",
        "📜 Disassembly",
        "⚙️ Assembler",
        "🔢 Hex Dump",
        "📦 Xuất SDK"
    ])

    with tab_dbg:
        sim = st.session_state.cpu_sim
        cur_idx = st.session_state.dbg_idx
        
        r1, r2, r3, r4, r5, r6 = st.columns(6)
        r1.metric("ER0", f"0x{sim.regs['ER0']:04X}")
        r2.metric("ER2", f"0x{sim.regs['ER2']:04X}")
        r3.metric("ER4", f"0x{sim.regs['ER4']:04X}")
        r4.metric("SP (Stack)", f"0x{sim.sp:04X}")
        r5.metric("PC (Next)", f"0x{sim.pc:05X}")
        psw_z = getattr(sim, "psw", {}).get("Z", 0)
        psw_c = getattr(sim, "psw", {}).get("C", 0)
        r6.metric("PSW (Z / C)", f"Z={psw_z} | C={psw_c}")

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

    with tab_asm:
        st.markdown("##### ⚙️ Trình Biên Dịch Hợp Ngữ nX-U8 / nX-U16 sang Mã Máy Nhị Phân")
        default_asm = "POP ER0\nPOP ER2\nADD ER0, ER2\nST ER0, [ER2]\nRT"
        asm_input = st.text_area("Nhập mã hợp ngữ (mỗi lệnh 1 dòng):", value=default_asm, height=160)
        if st.button("🔨 Biên Dịch Sang Mã Máy (.bin)", type="primary"):
            try:
                bin_out, asm_rep = NXU8Assembler.assemble_lines(asm_input)
                st.success(f"✅ Biên dịch thành công **{len(bin_out)} Bytes** mã máy!")
                st.dataframe(pd.DataFrame(asm_rep), use_container_width=True, hide_index=True)
                st.code(bin_out.hex(" ").upper(), language="text")
                st.download_button(
                    label="⬇️ Tải Tệp Nhị Phân Đã Biên Dịch (custom_gadget.bin)",
                    data=bytes(bin_out),
                    file_name="custom_gadget.bin",
                    mime="application/octet-stream"
                )
            except Exception as ex:
                st.error(f"❌ Lỗi cú pháp hợp ngữ: {ex}")


    with tab_hex:
        st.markdown("##### 🔢 Sơ Đồ Byte Thô Vùng Nhớ ROM (16 Bytes / Dòng)")
        dump_lines = []
        for off in range(0, len(rom_data), 16):
            chunk = rom_data[off:off+16]
            hex_part = " ".join(f"{b:02X}" for b in chunk).ljust(47)
            ascii_part = "".join(chr(b) if 32 <= b <= 126 else "." for b in chunk)
            dump_lines.append(f"0x{base_addr + off:05X} | {hex_part} | {ascii_part}")
        st.code("\n".join(dump_lines), language="text")

    with tab_sdk:
        st.markdown("Copy đoạn cấu hình dưới đây dán thẳng vào `VERIFIED_PROFILES` của **`nxu8-rop-compiler-sdk`**:")
        dict_body = "\n    ".join(g["sdk_snippet"] for g in gadgets)
        st.code(f'"map": {{\n    {dict_body}\n}}', language="python")
