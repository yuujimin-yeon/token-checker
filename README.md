# Token Expiry Checker (Python)

เช็กวันหมดอายุใบรับรองใน SafeNet eToken ผ่าน PKCS#11 ไม่ต้องใส่ PIN และไม่ออกเน็ต

![หน้าตาโปรแกรม (minimal)](docs/screenshot-minimal.png)

> ภาพจากโปรแกรมที่รันบน Linux กับ token จำลองและข้อมูลตัวอย่าง บน Windows ฟอนต์และ checkbox อาจต่างเล็กน้อย

## ไฟล์
- `token_checker_gui.py` — โปรแกรมหน้าต่าง (หน้าตา minimal, ธีมสว่าง/มืด, เลือกใบที่จะตรวจได้,
  ปุ่ม "ดูใบรับรอง" เปิดหน้าต่าง Certificate ของ Windows)
- `check_token_expiry.py` — แบบ command line ไว้ใช้กับ Task Scheduler
  - exit code 0 = ปกติ, 1 = ใกล้หมดอายุ, 2 = หมดอายุแล้ว

## ติดตั้ง
1. ติดตั้ง SafeNet Authentication Client (SAC)
2. `pip install -r requirements.txt`

### ใช้โดยไม่มี SAC หรือ token
ถ้าแค่อยากดูวันหมดอายุ กด **"เปิดไฟล์ .cer"** แล้วเลือกไฟล์ใบรับรอง (`.cer` `.crt` `.pem` `.der` เลือกได้หลายไฟล์)
ไฟล์นี้ export จากเครื่องที่มี SAC ได้ โดยไม่ต้องเลือก private key เมื่อต่ออายุแล้วต้อง export ใหม่

### ทำไมต้องติดตั้ง SAC
โปรแกรมคุยกับ token ผ่านไฟล์ `eTPKCS11.dll` ซึ่งมากับ SAC ถ้าไม่มีไฟล์นี้จะอ่านใบรับรองไม่ได้

```
โปรแกรม → eTPKCS11.dll (มากับ SAC) → USB token
```

- **เครื่องที่ใช้ไฟล์ .exe ก็ต้องลง SAC** เพราะใน .exe ไม่มี DLL ตัวนี้
- **ไม่ได้แนบ DLL มาใน repo** เพราะเป็นลิขสิทธิ์ของ Thales ให้ขอตัวติดตั้ง SAC จาก CA ที่ออกใบรับรองให้
- **token ยี่ห้ออื่น** ให้ลงไดรเวอร์ของยี่ห้อนั้นแทน แล้วใส่ path ของไฟล์ PKCS#11 ในช่อง "ตั้งค่า"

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
