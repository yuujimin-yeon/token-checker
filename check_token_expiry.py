"""
เช็กวันหมดอายุใบรับรองใน SafeNet eToken (ผ่าน PKCS#11)
ติดตั้งก่อน:  pip install PyKCS11 cryptography
ต้องติดตั้ง SafeNet Authentication Client (SAC) ไว้ในเครื่องแล้ว
"""
import sys
import platform
from datetime import datetime, timezone

from PyKCS11 import PyKCS11Lib, CKA_CLASS, CKO_CERTIFICATE, CKA_VALUE, CKA_LABEL
from cryptography import x509

WARN_DAYS = 30  # แจ้งเตือนเมื่อเหลือน้อยกว่ากี่วัน

# path ของ PKCS#11 library ของ SafeNet แยกตาม OS
LIB_PATHS = {
    "Windows": r"C:\Windows\System32\eTPKCS11.dll",
    "Linux": "/usr/lib/libeToken.so",
    "Darwin": "/usr/local/lib/libeTPkcs11.dylib",
}


def main():
    lib_path = sys.argv[1] if len(sys.argv) > 1 else LIB_PATHS.get(platform.system())
    lib = PyKCS11Lib()
    lib.load(lib_path)

    slots = lib.getSlotList(tokenPresent=True)
    if not slots:
        print("ไม่พบ token กรุณาเสียบ USB token ก่อน")
        return 1

    now = datetime.now(timezone.utc)
    exit_code = 0

    for slot in slots:
        info = lib.getTokenInfo(slot)
        print(f"=== Token: {info.label.strip()}  (S/N {info.serialNumber.strip()}) ===")
        session = lib.openSession(slot)  # อ่าน cert ได้โดยไม่ต้อง login/PIN
        try:
            certs = session.findObjects([(CKA_CLASS, CKO_CERTIFICATE)])
            if not certs:
                print("  ไม่พบใบรับรองใน token นี้")
            for obj in certs:
                der, label = session.getAttributeValue(obj, [CKA_VALUE, CKA_LABEL])
                cert = x509.load_der_x509_certificate(bytes(der))
                expiry = cert.not_valid_after_utc
                days_left = (expiry - now).days

                try:
                    cn = cert.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)[0].value
                except IndexError:
                    cn = cert.subject.rfc4514_string()

                if days_left < 0:
                    status = "❌ หมดอายุแล้ว"
                    exit_code = 2
                elif days_left < WARN_DAYS:
                    status = "⚠️ ใกล้หมดอายุ"
                    exit_code = max(exit_code, 1)
                else:
                    status = "✅ ปกติ"

                print(f"  ชื่อ        : {cn}")
                print(f"  Label       : {label}")
                print(f"  ออกโดย      : {cert.issuer.rfc4514_string()}")
                print(f"  หมดอายุ     : {expiry.astimezone().strftime('%d/%m/%Y %H:%M')}")
                print(f"  เหลืออีก    : {days_left} วัน  {status}")
                print()
        finally:
            session.closeSession()

    return exit_code


if __name__ == "__main__":
    sys.exit(main())
