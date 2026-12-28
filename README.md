# Token Expiry Checker (Python)

เช็กวันหมดอายุใบรับรองใน SafeNet eToken ผ่าน PKCS#11 ไม่ต้องใส่ PIN และไม่ออกเน็ต

![หน้าตาโปรแกรม (minimal)](docs/screenshot-minimal.png)

> ภาพจากหน้าจำลอง หน้าตาจริงบน Windows อาจต่างเล็กน้อย (checkbox และฟอนต์ของระบบ)

## ไฟล์
- `token_checker_gui.py` — โปรแกรมหน้าต่าง (หน้าตา minimal, ธีมสว่าง/มืด, เลือกใบที่จะตรวจได้,
  ปุ่ม "ดูใบรับรอง" เปิดหน้าต่าง Certificate ของ Windows)
- `check_token_expiry.py` — แบบ command line ไว้ใช้กับ Task Scheduler
  - exit code 0 = ปกติ, 1 = ใกล้หมดอายุ, 2 = หมดอายุแล้ว

## ติดตั้ง
1. ติดตั้ง SafeNet Authentication Client (SAC)
2. `pip install PyKCS11 cryptography`

## ใช้งาน
```
python token_checker_gui.py
python check_token_expiry.py
```
ถ้าหาไฟล์ DLL ไม่เจอ: กด "ตั้งค่า" ในโปรแกรมแล้วใส่ path เอง
(ลองดูที่ `C:\Program Files\SafeNet\Authentication\SAC\x64\eTPKCS11.dll`)

## แพ็กเป็น .exe (ไม่ต้องลง Python ในเครื่องที่จะใช้)
```
pip install pyinstaller
pyinstaller --onefile --windowed --name TokenChecker token_checker_gui.py
```
ได้ไฟล์ `dist\TokenChecker.exe` (เครื่องที่ใช้ยังต้องลง SAC ไว้)
