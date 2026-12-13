class NXU8CPUSimulator:
    def __init__(self, base_addr: int = 0x13B9A):
        self.base_addr = base_addr
        self.reset()

    def reset(self, stack_values: list[int] | None = None):
        self.regs = {"ER0": 0x0000, "ER2": 0xD100, "ER4": 0x0000}
        self.sp = 0x8F00
        self.pc = self.base_addr
        self.stack = list(stack_values) if stack_values else [0x1234, 0xD104, 0x0048]
        self.ram = {0xD100: 0x0000, 0xD102: 0x0000, 0xD104: 0x0000}
        self.last_event = "CPU sẵn sàng thực thi."

    def step(self, ins: dict):
        mnem = ins["mnemonic"]
        self.pc = ins["addr"] + 2
        if mnem == "POP ER0":
            val = self.stack.pop(0) if self.stack else 0x0000
            self.regs["ER0"] = val
            self.sp += 2
            self.last_event = f"POP ER0 <- 0x{val:04X} (SP = 0x{self.sp:04X})"
        elif mnem == "POP ER2":
            val = self.stack.pop(0) if self.stack else 0x0000
            self.regs["ER2"] = val
            self.sp += 2
            self.last_event = f"POP ER2 <- 0x{val:04X} (SP = 0x{self.sp:04X})"
        elif mnem == "ST ER0, [ER2]":
            self.ram[self.regs["ER2"]] = self.regs["ER0"]
            self.last_event = f"Ghi RAM[0x{self.regs['ER2']:04X}] = 0x{self.regs['ER0']:04X}"
        elif mnem == "ADD ER0, ER2":
            self.regs["ER0"] = (self.regs["ER0"] + self.regs["ER2"]) & 0xFFFF
            self.last_event = f"Cộng ER0 = 0x{self.regs['ER0']:04X}"
        elif mnem in ("RT", "RTI"):
            next_pc = self.stack.pop(0) if self.stack else 0x0000
            self.pc = next_pc
            self.sp += 2
            self.last_event = f"RT -> Nhảy tới 0x{next_pc:04X}"
        else:
            self.last_event = f"Thực thi {mnem}"
