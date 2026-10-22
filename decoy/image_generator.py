import os
import struct
import zlib

try:
    from PIL import Image, ImageDraw
    HAS_PIL = True
except (ImportError, Exception):
    HAS_PIL = False


def _create_pure_python_png(filepath: str, width: int = 400, height: int = 250) -> str:
    """
    Generate a 100% binary-valid PNG file in pure Python using built-in zlib.
    Guarantees decoy image creation even if Windows AppLocker blocks PIL's C-DLLs.
    """
    os.makedirs(os.path.dirname(os.path.abspath(filepath)), exist_ok=True)

    # Generate RGB raw scanlines
    raw_data = bytearray()
    for y in range(height):
        raw_data.append(0)  # Filter byte: None
        for x in range(width):
            # Create a stylized security badge pattern (dark blue header, grey body)
            if y < 40:
                raw_data.extend([31, 73, 125])  # Navy blue header
            elif x < 10 or x > width - 10 or y > height - 10:
                raw_data.extend([50, 50, 50])   # Dark border
            elif 50 < y < 140 and 20 < x < 100:
                raw_data.extend([200, 210, 225]) # Photo placeholder
            elif 160 < y < 200 and 20 < x < width - 20:
                # Barcode lines
                color = 20 if (x % 6 < 3) else 240
                raw_data.extend([color, color, color])
            else:
                raw_data.extend([245, 247, 250]) # Off-white background

    compressed = zlib.compress(bytes(raw_data), level=6)

    def png_chunk(chunk_type: bytes, data: bytes) -> bytes:
        length = struct.pack(">I", len(data))
        crc = struct.pack(">I", zlib.crc32(chunk_type + data) & 0xffffffff)
        return length + chunk_type + data + crc

    # PNG Signature
    png_bytes = b"\x89PNG\r\n\x1a\n"
    # IHDR
    ihdr = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    png_bytes += png_chunk(b"IHDR", ihdr)
    # IDAT
    png_bytes += png_chunk(b"IDAT", compressed)
    # IEND
    png_bytes += png_chunk(b"IEND", b"")

    with open(filepath, "wb") as f:
        f.write(png_bytes)

    return os.path.abspath(filepath)


def create_decoy_image(filepath: str, title: str = "CONFIDENTIAL EMPLOYEE ID & ACCESS CLEARANCE") -> str:
    """
    Generate an authentic, realistic image decoy (PNG/JPG).
    """
    if HAS_PIL:
        try:
            os.makedirs(os.path.dirname(os.path.abspath(filepath)), exist_ok=True)
            width, height = 800, 500
            img = Image.new("RGB", (width, height), color=(248, 249, 250))
            draw = ImageDraw.Draw(img)

            draw.rectangle([(10, 10), (width - 10, height - 10)], outline=(33, 37, 41), width=3)
            draw.rectangle([(10, 10), (width - 10, 70)], fill=(31, 73, 125))
            draw.text((25, 25), "ENTERPRISE SECURITY ACCESS CARD - RESTRICTED", fill=(255, 255, 255))
            draw.rectangle([(40, 100), (200, 300)], fill=(220, 224, 230), outline=(100, 100, 100), width=2)
            draw.text((70, 190), "[PHOTO ID]", fill=(80, 80, 80))

            info_lines = [
                ("CARDHOLDER:", "ALEXANDER CHEN"),
                ("ROLE:", "VP OF CLOUD ARCHITECTURE"),
                ("CLEARANCE:", "TOP SECRET // LEVEL 5"),
                ("FACILITY ACCESS:", "BUILDING 4 & CORE DATA CENTER"),
                ("CARD ID:", "SEC-90812-AC"),
                ("EXPIRATION:", "2028-12-31"),
            ]

            y_pos = 105
            for label, val in info_lines:
                draw.text((230, y_pos), label, fill=(100, 100, 100))
                draw.text((380, y_pos), val, fill=(20, 20, 20))
                y_pos += 30

            draw.rectangle([(40, 340), (width - 40, 420)], fill=(255, 255, 255), outline=(200, 200, 200))
            for x in range(60, width - 60, 8):
                bar_width = 2 if (x % 3 == 0) else (4 if x % 5 == 0 else 1)
                draw.rectangle([(x, 350), (x + bar_width, 410)], fill=(20, 20, 20))

            draw.text((50, 450), "PROPERTY OF ENTERPRISE CORP. TAMPERING OR EXTRACTION MONITORED.", fill=(180, 40, 40))
            img.save(filepath)
            return os.path.abspath(filepath)
        except Exception:
            return _create_pure_python_png(filepath)
    else:
        return _create_pure_python_png(filepath)
