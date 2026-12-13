import struct

class NXU8Decoder:
    """Bộ giải mã tập lệnh mở rộng nX-U8 / nX-U16 (LAPIS Semiconductor)."""
    
    OPCODES = {
        0xFE01: ("RT", "Return from subroutine (Kết thúc Gadget)"),
        0xFE09: ("RTI", "Return from interrupt"),
        0xF001: ("POP ER0", "Lấy 16-bit từ Stack vào thanh ghi ER0"),
        0xF003: ("POP ER2", "Lấy 16-bit từ Stack vào thanh ghi ER2"),
        0xF005: ("POP ER4", "Lấy 16-bit từ Stack vào thanh ghi ER4"),
        0xF011: ("PUSH ER0", "Đẩy thanh ghi ER0 vào Stack"),
        0xF013: ("PUSH ER2", "Đẩy thanh ghi ER2 vào Stack"),
        0x9002: ("ST ER0, [ER2]", "Ghi giá trị ER0 vào địa chỉ RAM trỏ bởi ER2"),
        0x9000: ("LD ER0, [ER2]", "Đọc dữ liệu từ địa chỉ RAM ER2 vào ER0"),
        0x8001: ("ADD ER0, ER2", "Cộng thanh ghi ER0 = ER0 + ER2"),
        0x8002: ("SUB ER0, ER2", "Trừ thanh ghi ER0 = ER0 - ER2"),
        0x8003: ("MUL ER0, ER2", "Nhân không dấu ER0 = (ER0 * ER2) & 0xFFFF"),
        0x8004: ("CMP ER0, ER2", "So sánh ER0 và ER2, cập nhật cờ Zero (Z) & Carry (C)"),
        0x8005: ("DIV ER0, ER2", "Chia nguyên ER0 = ER0 // ER2"),
        0x8006: ("AND ER0, ER2", "Phép toán bit AND: ER0 = ER0 & ER2"),
        0x8007: ("OR ER0, ER2", "Phép toán bit OR: ER0 = ER0 | ER2"),
        0x8008: ("XOR ER0, ER2", "Phép toán bit XOR: ER0 = ER0 ^ ER2 (Dùng giải mã 0x55)"),
        0x8010: ("SLL ER0, #1", "Dịch trái logic ER0 1 bit (Nhân 2)"),
        0x8011: ("SRL ER0, #1", "Dịch phải logic ER0 1 bit (Chia 2)"),
        0xF100: ("BL <ROM_FPU>", "Gọi hàm toán học dấu phẩy động trong ROM"),
        0xF201: ("BEQ +4", "Nhảy nếu cờ Zero Z=1 (Bằng nhau)"),
        0xF202: ("BNE +4", "Nhảy nếu cờ Zero Z=0 (Khác nhau)"),
        0x0000: ("NOP", "No operation"),
    }

    @classmethod
    def disassemble_chunk(cls, rom_bytes: bytes, base_addr: int = 0x0000) -> list[dict]:
        instructions = []
        for offset in range(0, len(rom_bytes) - 1, 2):
            word = struct.unpack("<H", rom_bytes[offset:offset+2])[0]
            addr = base_addr + offset
            mnemonic, desc = cls.OPCODES.get(word, (f"DW 0x{word:04X}", "Dữ liệu hoặc lệnh mở rộng"))
            raw_addr_bytes = struct.pack("<I", addr)[:3]
            has_null = 0x00 in raw_addr_bytes
            instructions.append({
                "addr": addr,
                "addr_hex": f"0x{addr:05X}",
                "machine_code": f"{rom_bytes[offset]:02X} {rom_bytes[offset+1]:02X}",
                "mnemonic": mnemonic,
                "description": desc,
                "is_ret": word in (0xFE01, 0xFE09),
                "bad_byte": "⚠️ Có 0x00" if has_null else "✅ Sạch"
            })
        return instructions
