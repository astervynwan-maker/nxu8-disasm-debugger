import struct

class NXU8Decoder:
    """Bộ giải mã mã máy 16-bit nX-U8 / nX-U16 (LAPIS Semiconductor) sang hợp ngữ."""
    
    OPCODES = {
        0xFE01: ("RT", "Return from subroutine (Kết thúc Gadget)"),
        0xFE09: ("RTI", "Return from interrupt"),
        0xF001: ("POP ER0", "Lấy 16-bit từ Stack vào thanh ghi ER0"),
        0xF003: ("POP ER2", "Lấy 16-bit từ Stack vào thanh ghi ER2"),
        0xF005: ("POP ER4", "Lấy 16-bit từ Stack vào thanh ghi ER4"),
        0xF011: ("PUSH ER0", "Đẩy thanh ghi ER0 vào Stack"),
        0x9002: ("ST ER0, [ER2]", "Ghi giá trị ER0 vào địa chỉ RAM trỏ bởi ER2"),
        0x9000: ("LD ER0, [ER2]", "Đọc dữ liệu từ địa chỉ RAM ER2 vào ER0"),
        0x8001: ("ADD ER0, ER2", "Cộng thanh ghi ER0 = ER0 + ER2"),
        0x8002: ("SUB ER0, ER2", "Trừ thanh ghi ER0 = ER0 - ER2"),
        0x0000: ("NOP", "No operation"),
    }

    @classmethod
    def disassemble_chunk(cls, rom_bytes: bytes, base_addr: int = 0x0000) -> list[dict]:
        instructions = []
        for offset in range(0, len(rom_bytes) - 1, 2):
            word = struct.unpack("<H", rom_bytes[offset:offset+2])[0]
            addr = base_addr + offset
            mnemonic, desc = cls.OPCODES.get(word, (f"DW 0x{word:04X}", "Dữ liệu hoặc lệnh mở rộng"))
            instructions.append({
                "addr": addr,
                "addr_hex": f"0x{addr:05X}",
                "machine_code": f"{rom_bytes[offset]:02X} {rom_bytes[offset+1]:02X}",
                "mnemonic": mnemonic,
                "description": desc,
                "is_ret": word in (0xFE01, 0xFE09)
            })
        return instructions
