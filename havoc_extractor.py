#!/usr/bin/env python3
"""
Havoc C2 Demon Configuration Extractor (Standalone)

Extracts C2 configuration from Havoc Demon payloads wrapped in Headlace loaders.

Pipeline: Outer PE .data → AES-128-CBC decrypt → shellcode →
          embedded Demon DLL → .data section → UTF-16LE config strings.

Usage:
    havoc_extractor.exe <payload.bin>
    havoc_extractor.exe <payload1.bin> <payload2.bin> ...

Build (PyInstaller):
    pip install pyinstaller pefile cryptography
    pyinstaller --onefile --name havoc_extractor havoc_extractor.py
"""

import argparse
import json
import math
import os
import struct
import sys
from collections import Counter

try:
    import pefile
except ImportError:
    print("[!] Missing dependency: pip install pefile", file=sys.stderr)
    sys.exit(1)

try:
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    HAS_CRYPTO = True
except ImportError:
    HAS_CRYPTO = False
    try:
        from Crypto.Cipher import AES as _PyCryptoAES
    except ImportError:
        print("[!] Missing dependency: pip install cryptography  (or pycryptodome)", file=sys.stderr)
        sys.exit(1)


def aes_cbc_decrypt(key: bytes, iv: bytes, data: bytes) -> bytes | None:
    """AES-128-CBC decrypt. Returns None on failure."""
    try:
        if HAS_CRYPTO:
            cipher = Cipher(algorithms.AES(key), modes.CBC(iv))
            dec = cipher.decryptor()
            return dec.update(data) + dec.finalize()
        else:
            cipher = _PyCryptoAES.new(key, _PyCryptoAES.MODE_CBC, iv)
            return cipher.decrypt(data)
    except Exception:
        return None


def extract_havoc_config(filepath: str) -> dict | None:
    """Extract Havoc C2 Demon config from a Headlace-wrapped PE.

    Returns a config dict with IOCs or None if extraction fails.
    """
    try:
        pe = pefile.PE(filepath, fast_load=True)
    except Exception:
        return None

    # Step 1: Find .data section in outer PE
    data_section_raw = None
    for section in pe.sections:
        name = section.Name.rstrip(b'\x00').decode('ascii', errors='replace')
        if name == '.data':
            data_section_raw = section.get_data()
            break
    pe.close()

    if not data_section_raw or len(data_section_raw) < 0x100:
        return None

    # Step 2: Extract AES key/IV from Headlace layout
    # Layout: [0x00-0x1F] null pad, [0x20-0x2F] key, [0x30-0x3F] IV,
    #         [0x40-0x47] size (LE u64), [0x60+] encrypted blob
    key = None
    iv = None
    size_offset = None
    payload_offset = None

    if data_section_raw[:0x20] == b'\x00' * 0x20:
        key = data_section_raw[0x20:0x30]
        iv = data_section_raw[0x30:0x40]
        size_offset = 0x40
        payload_offset = 0x60
    else:
        # Scan for alternate layout: null block -> non-null key -> non-null IV
        for i in range(0, min(len(data_section_raw) - 64, 0x200), 16):
            if (data_section_raw[i:i+16] == b'\x00' * 16 and
                data_section_raw[i+16:i+32] != b'\x00' * 16 and
                data_section_raw[i+32:i+48] != b'\x00' * 16):
                key = data_section_raw[i+16:i+32]
                iv = data_section_raw[i+32:i+48]
                size_offset = i + 48
                payload_offset = i + 80
                break

    if not key or not iv:
        return None
    if key == b'\x00' * 16 or iv == b'\x00' * 16:
        return None

    # Read payload size and validate
    if size_offset + 8 > len(data_section_raw):
        return None
    payload_size = struct.unpack_from('<Q', data_section_raw, size_offset)[0]
    if payload_size < 0x100 or payload_offset + payload_size > len(data_section_raw):
        return None

    encrypted_blob = data_section_raw[payload_offset:payload_offset + payload_size]

    # Entropy check — encrypted data should be ~7.5-8.0
    if len(encrypted_blob) > 64:
        counts = Counter(encrypted_blob[:4096])
        length = min(len(encrypted_blob), 4096)
        ent = -sum((c / length) * math.log2(c / length) for c in counts.values())
        if ent < 7.0:
            return None

    # Step 3: AES-128-CBC decrypt
    decrypted = aes_cbc_decrypt(key, iv, encrypted_blob)
    if not decrypted:
        return None

    # Step 4: Find embedded Demon DLL (MZ -> PE sig -> DLL flag)
    dll_offset = None
    dll_sections = None
    search_pos = 0
    while True:
        pos = decrypted.find(b'MZ', search_pos)
        if pos == -1 or pos + 0x40 > len(decrypted):
            break
        try:
            e_lfanew = struct.unpack_from('<I', decrypted, pos + 0x3c)[0]
            if 0 < e_lfanew < 0x1000 and pos + e_lfanew + 4 <= len(decrypted):
                if decrypted[pos + e_lfanew:pos + e_lfanew + 4] == b'PE\x00\x00':
                    coff = pos + e_lfanew + 4
                    chars = struct.unpack_from('<H', decrypted, coff + 18)[0]
                    if chars & 0x2000:  # IMAGE_FILE_DLL
                        num_sec = struct.unpack_from('<H', decrypted, coff + 2)[0]
                        opt_sz = struct.unpack_from('<H', decrypted, coff + 16)[0]
                        sec_start = coff + 20 + opt_sz
                        sections = []
                        for si in range(num_sec):
                            so = sec_start + si * 40
                            sname = decrypted[so:so+8].rstrip(b'\x00').decode('ascii', errors='replace')
                            rawsz = struct.unpack_from('<I', decrypted, so + 16)[0]
                            rawptr = struct.unpack_from('<I', decrypted, so + 20)[0]
                            sections.append({'name': sname, 'raw_size': rawsz, 'raw_offset': rawptr})
                        dll_offset = pos
                        dll_sections = sections
                        break
        except (struct.error, IndexError):
            pass
        search_pos = pos + 1

    if dll_offset is None or not dll_sections:
        return None

    # Step 5: Extract .data section from Demon DLL
    demon_data = None
    for sec in dll_sections:
        if sec['name'] == '.data':
            start = dll_offset + sec['raw_offset']
            demon_data = decrypted[start:start + sec['raw_size']]
            break

    if not demon_data or len(demon_data) < 0x100:
        return None

    # Step 6: Parse config pointer table (16-byte entries at start of .data)
    table_entries = []
    for idx in range(0, min(0x200, len(demon_data)), 16):
        val = struct.unpack_from('<I', demon_data, idx)[0]
        ptr = struct.unpack_from('<Q', demon_data, idx + 8)[0]
        if val == 0 and ptr == 0:
            if demon_data[idx:idx+32] == b'\x00' * 32:
                break
        table_entries.append(val)

    # Step 7: Extract UTF-16LE strings from Demon .data
    strings = []
    i = 0
    while i < len(demon_data) - 1:
        if 0x20 <= demon_data[i] < 0x7f and demon_data[i+1] == 0:
            end = i
            while end < len(demon_data) - 1:
                if demon_data[end] == 0 and demon_data[end+1] == 0:
                    break
                end += 2
            if end - i >= 4:
                try:
                    s = demon_data[i:end].decode('utf-16-le')
                    if len(s) >= 2:
                        strings.append(s)
                except (UnicodeDecodeError, ValueError):
                    pass
            i = end + 2
        else:
            i += 1

    if not strings:
        return None

    # Step 8: Classify strings into config fields
    config = {}
    c2_hosts = []
    c2_ips = []

    for s in strings:
        val = s.lower()
        if ':\\windows\\' in val and '.exe' in val:
            if 'system32' in val:
                config.setdefault("Injection_x64", s)
            elif 'syswow64' in val:
                config.setdefault("Injection_x86", s)
        elif val in ('get', 'post', 'put', 'patch', 'delete'):
            config.setdefault("HTTP_Method", s)
        elif val.startswith('mozilla/') or val.startswith('opera/'):
            config.setdefault("User_Agent", s)
        elif val.startswith('content-type') or val.startswith('accept') or val.startswith('cookie'):
            config.setdefault("HTTP_Headers", config.get("HTTP_Headers", "") + "; " + s
                              if "HTTP_Headers" in config else s)
        elif val.startswith('http://') or val.startswith('https://'):
            c2_hosts.append(s)
        elif '.' in val and '\\' not in val and '/' not in val and len(val) < 64:
            parts = val.split('.')
            if all(p.isdigit() for p in parts) and len(parts) == 4:
                c2_ips.append(s)
            elif len(parts) >= 2:
                c2_hosts.append(s)

    # Heuristic port/sleep/jitter from pointer table integers
    candidate_ports = []
    candidate_sleep = []
    for v in table_entries:
        if v == 0:
            continue
        if v in (443, 80, 8080, 8443, 4443):
            candidate_ports.append(v)
        elif 50 <= v <= 60000 and v not in (443, 80, 8080, 4443):
            candidate_sleep.append(v)

    if c2_hosts:
        config["C2_Host"] = c2_hosts if len(c2_hosts) > 1 else c2_hosts[0]
    if c2_ips:
        config["C2_IP"] = c2_ips if len(c2_ips) > 1 else c2_ips[0]
    if candidate_ports:
        config["C2_Port"] = str(candidate_ports[0])
    if candidate_sleep:
        config["Sleep"] = str(candidate_sleep[0])
        jitter = next((v for v in table_entries
                       if 1 <= v <= 100 and v not in candidate_sleep
                       and v not in (443, 80, 8080)), None)
        if jitter is not None:
            config["Jitter"] = str(jitter)

    config["Framework"] = "Havoc C2"
    config["Agent_Type"] = "Demon"
    config["Encryption"] = "AES-128-CBC (Headlace)"
    config["AES_Key"] = key.hex()
    config["AES_IV"] = iv.hex()

    # Only return if we found meaningful IOCs
    if c2_hosts or c2_ips or config.get("User_Agent"):
        return config

    return None


def print_config(filepath: str, config: dict) -> None:
    """Pretty-print extracted config to stdout."""
    print(f"\n{'=' * 60}")
    print(f"  Havoc C2 Demon Config — {os.path.basename(filepath)}")
    print(f"{'=' * 60}")

    # Display order
    field_order = [
        "Framework", "Agent_Type",
        "C2_Host", "C2_IP", "C2_Port",
        "HTTP_Method", "User_Agent", "HTTP_Headers",
        "Sleep", "Jitter",
        "Injection_x64", "Injection_x86",
        "Encryption", "AES_Key", "AES_IV",
    ]

    printed = set()
    for field in field_order:
        if field in config:
            value = config[field]
            if isinstance(value, list):
                value = ", ".join(value)
            print(f"  {field:20s}: {value}")
            printed.add(field)

    # Any remaining fields
    for k, v in config.items():
        if k not in printed:
            if isinstance(v, list):
                v = ", ".join(v)
            print(f"  {k:20s}: {v}")

    print(f"{'=' * 60}\n")


def main():
    parser = argparse.ArgumentParser(
        description="Havoc C2 Demon Configuration Extractor",
        epilog="Extracts C2 config from Headlace-wrapped Havoc Demon payloads."
    )
    parser.add_argument("files", nargs="+", metavar="PAYLOAD",
                        help="Path to Havoc Demon payload(s)")
    parser.add_argument("--json", action="store_true",
                        help="Output as JSON instead of formatted text")
    args = parser.parse_args()

    results = {}
    exit_code = 0

    for filepath in args.files:
        if not os.path.isfile(filepath):
            print(f"[!] File not found: {filepath}", file=sys.stderr)
            exit_code = 1
            continue

        config = extract_havoc_config(filepath)
        if config:
            results[filepath] = config
            if not args.json:
                print_config(filepath, config)
        else:
            if not args.json:
                print(f"[!] No Havoc config found in: {filepath}", file=sys.stderr)
            exit_code = 1

    if args.json:
        if len(results) == 1:
            print(json.dumps(list(results.values())[0], indent=2))
        elif results:
            print(json.dumps(results, indent=2))
        else:
            print("{}")

    sys.exit(exit_code if not results else 0)


if __name__ == "__main__":
    main()
