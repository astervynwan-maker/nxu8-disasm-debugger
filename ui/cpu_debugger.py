class NXU8CPUSimulator:
    def __init__(self, base_addr: int = 0x13B9A):
        self.base_addr = base_addr
        self.reset()

    def reset(self, stack_values: list[int] | None = None):
        self.regs = {"ER0": 0x0000, "ER2": 0xD100, "ER4": 0x0000}
        self.psw = {"Z": 0, "C": 0}
        self.sp = 0x8F00
        self.pc = self.base_addr
        self.stack = list(stack_values) if stack_values else [0x0055, 0x00AA, 0xD104]
        self.ram = {0xD100: 0x0000, 0xD102: 0x0000, 0xD104: 0x0000}
        self.last_event = "CPU sẵn sàng thực thi."

    def _update_z(self, val: int):
        self.psw["Z"] = 1 if (val & 0xFFFF) == 0 else 0

    def step(self, ins: dict):
        mnem = ins["mnemonic"]
        self.pc = ins["addr"] + 2
        if mnem == "POP ER0":
            val = self.stack.pop(0) if self.stack else 0x0000
            self.regs["ER0"] = val
            self.sp += 2
            self.last_event = f"POP ER0 <- 0x{val:04X}"
        elif mnem == "POP ER2":
            val = self.stack.pop(0) if self.stack else 0x0000
            self.regs["ER2"] = val
            self.sp += 2
            self.last_event = f"POP ER2 <- 0x{val:04X}"
        elif mnem == "POP ER4":
            val = self.stack.pop(0) if self.stack else 0x0000
            self.regs["ER4"] = val
            self.sp += 2
            self.last_event = f"POP ER4 <- 0x{val:04X}"
        elif mnem == "PUSH ER0":
            self.stack.insert(0, self.regs["ER0"])
            self.sp -= 2
            self.last_event = f"PUSH ER0 (0x{self.regs['ER0']:04X})"
        elif mnem == "ST ER0, [ER2]":
            self.ram[self.regs["ER2"]] = self.regs["ER0"]
            self.last_event = f"Ghi RAM[0x{self.regs['ER2']:04X}] = 0x{self.regs['ER0']:04X}"
        elif mnem == "LD ER0, [ER2]":
            self.regs["ER0"] = self.ram.get(self.regs["ER2"], 0x0000)
            self._update_z(self.regs["ER0"])
            self.last_event = f"Đọc ER0 <- RAM[0x{self.regs['ER2']:04X}]"
        elif mnem == "ADD ER0, ER2":
            res = self.regs["ER0"] + self.regs["ER2"]
            self.psw["C"] = 1 if res > 0xFFFF else 0
            self.regs["ER0"] = res & 0xFFFF
            self._update_z(self.regs["ER0"])
            self.last_event = f"ADD: ER0 = 0x{self.regs['ER0']:04X}"
        elif mnem == "SUB ER0, ER2":
            self.psw["C"] = 1 if self.regs["ER0"] < self.regs["ER2"] else 0
            self.regs["ER0"] = (self.regs["ER0"] - self.regs["ER2"]) & 0xFFFF
            self._update_z(self.regs["ER0"])
            self.last_event = f"SUB: ER0 = 0x{self.regs['ER0']:04X}"
        elif mnem == "MUL ER0, ER2":
            self.regs["ER0"] = (self.regs["ER0"] * self.regs["ER2"]) & 0xFFFF
            self._update_z(self.regs["ER0"])
            self.last_event = f"MUL: ER0 = 0x{self.regs['ER0']:04X}"
        elif mnem == "DIV ER0, ER2":
            if self.regs["ER2"] != 0:
                self.regs["ER0"] = (self.regs["ER0"] // self.regs["ER2"]) & 0xFFFF
                self._update_z(self.regs["ER0"])
                self.last_event = f"DIV: ER0 = 0x{self.regs['ER0']:04X}"
            else:
                self.last_event = "⚠️ Lỗi chia cho 0"
        elif mnem == "CMP ER0, ER2":
            diff = (self.regs["ER0"] - self.regs["ER2"]) & 0xFFFF
            self.psw["C"] = 1 if self.regs["ER0"] < self.regs["ER2"] else 0
            self._update_z(diff)
            self.last_event = f"CMP: Z={self.psw['Z']}, C={self.psw['C']}"
        elif mnem == "AND ER0, ER2":
            self.regs["ER0"] &= self.regs["ER2"]
            self._update_z(self.regs["ER0"])
            self.last_event = f"AND: ER0 = 0x{self.regs['ER0']:04X}"
        elif mnem == "OR ER0, ER2":
            self.regs["ER0"] |= self.regs["ER2"]
            self._update_z(self.regs["ER0"])
            self.last_event = f"OR: ER0 = 0x{self.regs['ER0']:04X}"
        elif mnem == "XOR ER0, ER2":
            self.regs["ER0"] ^= self.regs["ER2"]
            self._update_z(self.regs["ER0"])
            self.last_event = f"XOR: ER0 = 0x{self.regs['ER0']:04X}"
        elif mnem == "SLL ER0, #1":
            self.regs["ER0"] = (self.regs["ER0"] << 1) & 0xFFFF
            self._update_z(self.regs["ER0"])
            self.last_event = f"SLL: ER0 = 0x{self.regs['ER0']:04X}"
        elif mnem == "SRL ER0, #1":
            self.regs["ER0"] = (self.regs["ER0"] >> 1) & 0xFFFF
            self._update_z(self.regs["ER0"])
            self.last_event = f"SRL: ER0 = 0x{self.regs['ER0']:04X}"
        elif mnem in ("RT", "RTI"):
            next_pc = self.stack.pop(0) if self.stack else 0x0000
            self.pc = next_pc
            self.sp += 2
            self.last_event = f"RT -> Nhảy tới 0x{next_pc:04X}"
        else:
            self.last_event = f"Thực thi {mnem}"
