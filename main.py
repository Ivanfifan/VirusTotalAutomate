import os
import sys
import hashlib
import vt
from pathlib import Path
from dotenv import load_dotenv

load_dotenv(Path(__file__).resolve().parent / ".env")
api_key = os.getenv("VT_API_KEY")


if not api_key:
    print("Error: VT_API_KEY not found...")
    sys.exit()

if len(sys.argv) < 2:
    print("Error, no argument(file)")
    input("Натисніть Enter, щоб вийти...")
    sys.exit()
file_path_check = sys.argv[1]

def get_file_hash(file_path):
    print('Calculating hash')
    sha256_hash = hashlib.sha256()
    with open(file_path, "rb") as f:
        for byte_block in iter(lambda: f.read(4096), b""):
            sha256_hash.update(byte_block)

    return sha256_hash.hexdigest()

with vt.Client(api_key) as client:
    file_hash = get_file_hash(file_path_check)
    print(f'SHA_-256: {file_hash}')
    try:
        file = client.get_object(f"/files/{file_hash}")
        stats = file.last_analysis_stats
        print('Hash was found')
        print('RESULT:')
        print(f"Harmless: {stats['harmless']}")
        print(f"Malicious: {stats['malicious']}")
        print(f"Suspicious: {stats['suspicious']}")
    except vt.APIError as e:
        print(f"Scanning file: {file_path_check}")
        with open(file_path_check, "rb") as f:
            analysis = client.scan_file(f, wait_for_completion=True)
            stats = analysis.stats
            print('RESULT:')
            print(f"Harmless: {stats['harmless']}")
            print(f"Malicious: {stats['malicious']}")
            print(f"Suspicious: {stats['suspicious']}")

input('Type enter to exit')
