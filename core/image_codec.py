"""Bounded, in-memory image decoding for the privacy tools."""
from pathlib import Path
import struct

import piexif
import pyvips


def read_image(path, max_bytes, max_pixels):
    with Path(path).open("rb") as stream:
        data = stream.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise OverflowError("Image exceeds size limit")
    # Restrict libvips to raster loaders. Never interpret paths as loader options.
    if data[:2] == b"BM":
        width, height, planes, bits, compression = struct.unpack_from("<iiHHI", data, 18)
        offset = struct.unpack_from("<I", data, 10)[0]
        if (planes != 1 or width <= 0 or not height or bits not in (1, 4, 8, 16, 24, 32)
                or compression not in (0, 3) or offset < 54
                or offset + ((width * bits + 31) // 32) * 4 * abs(height) > len(data)):
            raise ValueError("Invalid BMP")
        if width * abs(height) > max_pixels:
            raise OverflowError("Image exceeds pixel limit")
        return data, None, "BMP", width, abs(height), "RGB"
    if not (data.startswith((b"\xff\xd8", b"\x89PNG\r\n\x1a\n", b"GIF87a", b"GIF89a",
                             b"II*\x00", b"MM\x00*", b"II+\x00", b"MM\x00+"))
            or data[:4] == b"RIFF" and data[8:12] == b"WEBP"
            or data[4:8] == b"ftyp"):
        raise ValueError("Unsupported raster format")
    image = pyvips.Image.new_from_buffer(data, "", fail_on="error")
    fmt = image.get("vips-loader").split("load")[0].upper()
    if fmt == "HEIF" and data[8:12] in (b"avif", b"avis"):
        fmt = "AVIF"
    if image.width * image.height > max_pixels:
        raise OverflowError("Image exceeds pixel limit")
    mode = "CMYK" if image.interpretation == "cmyk" else {1: "L", 2: "LA", 3: "RGB", 4: "RGBA"}.get(image.bands, image.interpretation)
    return data, image, fmt, image.width, image.height, mode


def exif_groups(data, image, fmt):
    if fmt == "TIFF":
        return piexif.load(data)
    if image is not None and image.get_typeof("exif-data"):
        return piexif.load(image.get("exif-data"))
    return {group: {} for group in ("0th", "Exif", "GPS", "Interop", "1st")}


def tag_name(group, key):
    return piexif.TAGS[group].get(key, {}).get("name", str(key))


def value_of(value):
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace").rstrip("\0")
    if isinstance(value, tuple):
        if len(value) == 2 and all(isinstance(v, int) for v in value):
            return value[0] / value[1] if value[1] else None
        return tuple(value_of(v) for v in value)
    return value


def clean_copy(data, image, fmt, strategy):
    if fmt == "BMP":
        # Drop trailing profiles and clear the BITMAPV5 profile pointers.
        offset = struct.unpack_from("<I", data, 10)[0]
        width, height, _, bits = struct.unpack_from("<iiHH", data, 18)
        result = bytearray(data[:offset + ((width * bits + 31) // 32) * 4 * abs(height)])
        struct.pack_into("<I", result, 2, len(result))
        if struct.unpack_from("<I", data, 14)[0] == 124:
            result[126:134] = bytes(8)
        return bytes(result)
    if strategy in ("gps", "camera", "copyright"):
        groups = exif_groups(data, image, fmt)
        if strategy == "gps":
            groups["GPS"].clear()
        else:
            names = ("make", "model", "lens", "serial") if strategy == "camera" else ("artist", "copyright", "owner")
            for group in ("0th", "Exif", "1st"):
                for key in list(groups.get(group, {})):
                    if any(name in tag_name(group, key).lower() for name in names):
                        del groups[group][key]
        blob = piexif.dump(groups)
        if fmt in ("JPEG", "WEBP"):
            from io import BytesIO
            out = BytesIO()
            piexif.insert(blob, data, out)
            return out.getvalue()
        image = image.copy()
        for field in image.get_fields():
            if field.startswith("exif-"):
                image.remove(field)
        image.set_type(pyvips.GValue.blob_type, "exif-data", blob)
        keep = "exif"
    elif strategy in ("xmp", "iptc"):
        keep = "exif"
    else:
        keep = "none"
    suffix = {"JPEG": ".jpg", "TIFF": ".tif", "HEIF": ".heif", "AVIF": ".avif"}.get(fmt, "." + fmt.lower())
    return image.write_to_buffer(suffix, keep=keep)
