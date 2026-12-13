from core.decoder import NXU8Decoder

class ROPGadgetScanner:
    @staticmethod
    def find_gadgets(rom_bytes: bytes, base_addr: int = 0x0000, max_depth: int = 4, clean_only: bool = False) -> list[dict]:
        disasm = NXU8Decoder.disassemble_chunk(rom_bytes, base_addr)
        gadgets = []

        for idx, ins in enumerate(disasm):
            if ins["is_ret"]:
                start_idx = max(0, idx - max_depth + 1)
                seq = disasm[start_idx : idx + 1]
                if len(seq) >= 2 and any(not s["mnemonic"].startswith("DW") for s in seq[:-1]):
                    if clean_only and "⚠️" in seq[0]["bad_byte"]:
                        continue
                    chain_str = " ; ".join(s["mnemonic"] for s in seq)
                    clean_key = seq[0]["mnemonic"].replace(" ", "_").replace(",", "").replace("[", "").replace("]", "").replace("#", "")
                    gadgets.append({
                        "start_addr": seq[0]["addr_hex"],
                        "raw_addr": seq[0]["addr"],
                        "bad_byte": seq[0]["bad_byte"],
                        "length_bytes": len(seq) * 2,
                        "instructions": chain_str,
                        "sdk_snippet": f'"{clean_key}": {seq[0]["addr_hex"]},'
                    })
        return gadgets
