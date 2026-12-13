from core.decoder import NXU8Decoder

class ROPGadgetScanner:
    """Quét tự động các chuỗi lệnh kết thúc bằng RT (0xFE01) trong dump ROM."""

    @staticmethod
    def find_gadgets(rom_bytes: bytes, base_addr: int = 0x0000, max_depth: int = 4) -> list[dict]:
        disasm = NXU8Decoder.disassemble_chunk(rom_bytes, base_addr)
        gadgets = []

        for idx, ins in enumerate(disasm):
            if ins["is_ret"]:
                start_idx = max(0, idx - max_depth + 1)
                seq = disasm[start_idx : idx + 1]
                # Chỉ giữ các gadget có chứa ít nhất 1 lệnh hợp lệ trước RT
                if len(seq) >= 2 and any(not s["mnemonic"].startswith("DW") for s in seq[:-1]):
                    chain_str = " ; ".join(s["mnemonic"] for s in seq)
                    gadgets.append({
                        "start_addr": seq[0]["addr_hex"],
                        "raw_addr": seq[0]["addr"],
                        "length_bytes": len(seq) * 2,
                        "instructions": chain_str,
                        "sdk_snippet": f'"{seq[0]["mnemonic"].replace(" ", "_").replace(",", "").replace("[", "").replace("]", "")}": {seq[0]["addr_hex"]},'
                    })
        return gadgets
