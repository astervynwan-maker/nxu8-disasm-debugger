import struct
from core.decoder import NXU8Decoder

class NXU8Assembler:
    """Biên dịch mã hợp ngữ nX-U8 / nX-U16 sang mã máy nhị phân 16-bit (Little-Endian)."""

    REVERSE_MAP = {
        mnemonic.upper(): opcode
        for opcode, (mnemonic, _) in NXU8Decoder.OPCODES.items()
    }

    @classmethod
    def assemble_lines(cls, asm_text: str) -> tuple[bytearray, list[dict]]:
        binary = bytearray()
        report = []
        for line_no, raw_line in enumerate(asm_text.splitlines(), 1):
            clean = raw_line.split(";")[0].strip().upper()
            if not clean:
                continue
            if clean in cls.REVERSE_MAP:
                word = cls.REVERSE_MAP[clean]
                packed = struct.pack("<H", word)
                binary.extend(packed)
                report.append({
                    "Dòng": line_no,
                    "Lệnh Hợp Ngữ": clean,
                    "Mã Máy (Hex)": packed.hex(" ").upper(),
                    "Trạng Thái": "✅ Hợp lệ"
                })
            elif clean.startswith("DW "):
                val = int(clean.split()[1], 16)
                packed = struct.pack("<H", val & 0xFFFF)
                binary.extend(packed)
                report.append({
                    "Dòng": line_no,
                    "Lệnh Hợp Ngữ": clean,
                    "Mã Máy (Hex)": packed.hex(" ").upper(),
                    "Trạng Thái": "✅ Dữ liệu thô"
                })
            else:
                raise ValueError(f"Dòng {line_no}: Không nhận diện được lệnh hợp ngữ '{clean}'")
        return binary, report
