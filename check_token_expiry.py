"""
Command-line check of certificate expiry dates in a SafeNet eToken (over PKCS#11).

Install first:  pip install PyKCS11 cryptography
Also requires SafeNet Authentication Client (SAC) on this machine.
Usage:          python check_token_expiry.py [path to PKCS#11 library]

Exit codes: 0 = all valid, 1 = expiring soon or no token found, 2 = at least one expired
"""
import sys
import platform
from datetime import datetime, timezone

from PyKCS11 import PyKCS11Lib, CKA_CLASS, CKO_CERTIFICATE, CKA_VALUE, CKA_LABEL
from cryptography import x509

WARN_DAYS = 30  # warn when fewer than this many days are left

# Default location of the SafeNet PKCS#11 library on each OS
LIB_PATHS = {
    "Windows": r"C:\Windows\System32\eTPKCS11.dll",
    "Linux": "/usr/lib/libeToken.so",
    "Darwin": "/usr/local/lib/libeTPkcs11.dylib",
}


def main():
    """Print every certificate on every connected token and return the exit code."""
    # An optional command-line argument overrides the default library path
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
        session = lib.openSession(slot)  # certificates are public objects, so no login or PIN is needed
        try:
            certs = session.findObjects([(CKA_CLASS, CKO_CERTIFICATE)])
            if not certs:
                print("  ไม่พบใบรับรองใน token นี้")
            for obj in certs:
                der, label = session.getAttributeValue(obj, [CKA_VALUE, CKA_LABEL])
                cert = x509.load_der_x509_certificate(bytes(der))
                expiry = cert.not_valid_after_utc
                days_left = (expiry - now).days

                # Prefer the Common Name; fall back to the full distinguished name
                try:
                    cn = cert.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)[0].value
                except IndexError:
                    cn = cert.subject.rfc4514_string()

                # Keep the most severe result as the exit code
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
