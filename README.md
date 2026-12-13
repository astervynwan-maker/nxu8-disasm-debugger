# 🔍 nxu8-disasm-debugger (v1.2.0)

Trình dịch ngược hợp ngữ **nX-U8 / nX-U16**, Trình biên dịch hợp ngữ (Assembler), Máy quét **ROP Gadget** tự động và Bộ gỡ lỗi thanh ghi CPU từng bước dành cho dòng máy tính **Casio fx-580VN X** và **fx-880BTG**.

## ✨ Tính năng chính
* **Interactive CPU & Register Debugger:** Mô phỏng trực tiếp thanh ghi `ER0`, `ER2`, `ER4`, con trỏ ngăn xếp `SP`, bộ đếm chương trình `PC` và vùng nhớ RAM qua từng lệnh `Step Into`.
* **Automated ROP Gadget Scanner & Bad-Byte Filter:** Tự động phát hiện các chuỗi lệnh kết thúc bằng `RT` (`0xFE01`), lọc địa chỉ chứa ký tự null `0x00` và xuất trực tiếp cấu hình từ điển cho **`nxu8-rop-compiler-sdk`**.
* **Two-Way Disassembler & Assembler:** Dịch ngược qua lại giữa mã máy nhị phân 16-bit (Little-Endian) và hợp ngữ chuẩn LAPIS Semiconductor.

```bash
pip install -r requirements.txt
streamlit run app.py
```
