#!/usr/bin/env python3
"""Smoke test for alldavd-preview: drive the socketpair protocol
exactly as the daemon does (header line + bytes in, status byte
+ JPEG out) against generated fixtures, including the failure
shapes (unsupported format, undecodable bytes).

Codec coverage depends on the build probes: formats without a
probed library must answer 'U', never crash. Exit 0 iff every
check passes.
"""
import base64
import os
import subprocess
import sys
import tempfile

HELPER = sys.argv[1] if len(sys.argv) > 1 else "build/alldavd-preview"
fails = []


def check(cond, msg):
    print(("PASS " if cond else "FAIL ") + msg)
    if not cond:
        fails.append(msg)


def run_helper_video(payload, ffmpeg, w=32, h=32, mode=0, max_pixels=100000000):
    # kind=1 protocol: header line only on fd 3 (with the kind
    # field), source file open on fd 5, ffmpeg path in argv[1];
    # the helper pumps fd 5 into its ffmpeg grandchild itself.
    in_r, in_w = os.pipe()
    out_r, out_w = os.pipe()
    src_r, src_w = os.pipe()
    os.write(src_w, payload)
    os.close(src_w)

    def preexec():
        os.dup2(in_r, 3)
        os.dup2(out_w, 4)
        os.dup2(src_r, 5)

    proc = subprocess.Popen([HELPER, ffmpeg], stdin=subprocess.DEVNULL,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                            pass_fds=(3, 4, 5), preexec_fn=preexec)
    os.close(in_r)
    os.close(out_w)
    os.close(src_r)
    hdr = f"ALLDAV-PV1 {w} {h} {mode} {max_pixels} {len(payload)} 1\n".encode()
    os.write(in_w, hdr)
    os.close(in_w)
    out = b""
    os.set_blocking(out_r, False)
    import time as _time
    deadline = _time.time() + 30
    while _time.time() < deadline:
        try:
            chunk = os.read(out_r, 65536)
        except BlockingIOError:
            _time.sleep(0.05)
            continue
        if not chunk:
            break
        out += chunk
        if proc.poll() is not None:
            try:
                while True:
                    chunk = os.read(out_r, 65536)
                    if not chunk:
                        break
                    out += chunk
            except BlockingIOError:
                pass
            break
    else:
        proc.kill()
        check(False, "video helper answered within timeout")
        return b"?"
    os.close(out_r)
    proc.wait(timeout=10)
    return out


def run_helper(payload, w=32, h=32, mode=0, max_pixels=100000000):
    # the helper protocol expects its input pipe on fd 3 and its
    # output pipe on fd 4, matching the daemon's posix_spawn dup2;
    # subprocess pass_fds keeps the fd numbers only when we dup
    # them in a preexec hook.
    in_r, in_w = os.pipe()
    out_r, out_w = os.pipe()

    def preexec():
        os.dup2(in_r, 3)
        os.dup2(out_w, 4)

    proc = subprocess.Popen([HELPER], stdin=subprocess.DEVNULL,
                            stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL,
                            pass_fds=(3, 4), preexec_fn=preexec)
    os.close(in_r)
    os.close(out_w)
    hdr = f"ALLDAV-PV1 {w} {h} {mode} {max_pixels} {len(payload)}\n".encode()
    # the helper drains its input before writing, so a plain
    # write-then-read sequence cannot deadlock at these sizes
    os.write(in_w, hdr + payload)
    os.close(in_w)
    out = b""
    os.set_blocking(out_r, False)
    import time as _time
    deadline = _time.time() + 20
    while _time.time() < deadline:
        try:
            chunk = os.read(out_r, 65536)
        except BlockingIOError:
            _time.sleep(0.05)
            continue
        if not chunk:
            break
        out += chunk
        if proc.poll() is not None:
            # drain what is already buffered, then stop
            try:
                while True:
                    chunk = os.read(out_r, 65536)
                    if not chunk:
                        break
                    out += chunk
            except BlockingIOError:
                pass
            break
    else:
        proc.kill()
        check(False, "helper answered within timeout")
        return b"?"
    os.close(out_r)
    proc.wait(timeout=10)
    return out


def is_jpeg(b):
    return len(b) > 4 and b[0] == 0xFF and b[1] == 0xD8 and b[-2] == 0xFF and b[-1] == 0xD9


def jpeg_size(b):
    # walk markers to SOF0/SOF2 for dimensions
    i = 2
    while i + 9 < len(b):
        if b[i] != 0xFF:
            i += 1
            continue
        marker = b[i + 1]
        if marker in (0xC0, 0xC1, 0xC2):
            h = int.from_bytes(b[i + 5:i + 7], "big")
            w = int.from_bytes(b[i + 7:i + 9], "big")
            return w, h
        if marker == 0xD9 or marker == 0xDA:
            break
        seg = int.from_bytes(b[i + 2:i + 4], "big")
        if seg < 2:
            break
        i += 2 + seg
    return None


def make_images(tmp):
    try:
        from PIL import Image
    except ImportError:
        return None, None, None
    jpg = os.path.join(tmp, "in.jpg")
    png = os.path.join(tmp, "in.png")
    webp = os.path.join(tmp, "in.webp")
    im = Image.new("RGB", (64, 48))
    px = im.load()
    for yy in range(48):
        for xx in range(64):
            px[xx, yy] = (xx * 4 % 256, yy * 5 % 256, 128)
    im.save(jpg, "JPEG", quality=90)
    im.save(png, "PNG")
    try:
        im.save(webp, "WEBP")
    except Exception:
        webp = None
    return jpg, png, webp


# Tiny 64x48 gradient fixtures (same pattern as the PIL images
# above), base64-embedded so the smoke needs no AV1/HEVC
# encoder at test time. Builds without libheif answer "U".
AVIF_B64 = (
    "AAAAIGZ0eXBhdmlmAAAAAGF2aWZtaWYxbWlhZk1BMUEAAADrbWV0YQAAAAAAAAAhaGRscgAAAAAA"
    "AAAAcGljdAAAAAAAAAAAAAAAAAAAAAAOcGl0bQAAAAAAAQAAAB5pbG9jAAAAAEQAAAEAAQAAAAEA"
    "AAETAAAA6AAAAChpaW5mAAAAAAABAAAAGmluZmUCAAAAAAEAAGF2MDFDb2xvcgAAAABqaXBycAAA"
    "AEtpcGNvAAAAFGlzcGUAAAAAAAAAQAAAADAAAAAQcGl4aQAAAAADCAgIAAAADGF2MUOBIAAAAAAA"
    "E2NvbHJuY2x4AAEADQAGgAAAABdpcG1hAAAAAAAAAAEAAQQBAoMEAAAA8G1kYXQSAAoJOBV/vaQE"
    "NBpAMtgBF4JjBMJJJJMggADdbV8fTlpuRgY1ILRqaHBskSzNEBun1GhymrNbd85m9o92FVyBY8gd"
    "30SQIM1YSWaPnMrR0n/NVTcb0vRpQVPlir/cF+bNNRmv4PeM83fO8P7/bfgdTbOUS7gFG/MywwSb"
    "C3t5B8apM2sW2Kjq2i5XCaAmW6BXvxK3xPCjERsXvfh/lNM2MxMsl2jv8kna9YIu2Sjv2jAE6+5z"
    "RbcKFyMfw7HrGA1EyAR+h9BSD8+XU2q0U/GjGS5eSFq5OOf+9IYnbpgsmxTJGiKJc9yA"
)

HEIC_B64 = (
    "AAAAHGZ0eXBoZWljAAAAAG1pZjFoZWljbWlhZgAAAX1tZXRhAAAAAAAAACFoZGxyAAAAAAAAAABw"
    "aWN0AAAAAAAAAAAAAAAAAAAAACJpbG9jAAAAAERAAAEAAQAAAAABoQABAAAAAAAAAagAAAAjaWlu"
    "ZgAAAAAAAQAAABVpbmZlAgAAAAABAABodmMxAAAAAA5waXRtAAAAAAABAAAA/WlwcnAAAADdaXBj"
    "bwAAAHZodmNDAQNwAAAAkAAAAAAAHvAA/P34+AAADwNgAAEAGEABDAH//wNwAAADAJAAAAMAAAMA"
    "HroCQGEAAQAqQgEBA3AAAAMAkAAAAwAAAwAeoCCBBZbq5Ka5uAhoMCAAAAMDIAAAAwAhYgABAAZE"
    "AcFzwIkAAAATY29scm5jbHgAAQANAAaAAAAAFGlzcGUAAAAAAAAAQAAAAEAAAAAoY2xhcAAAAEAA"
    "AAABAAAAMAAAAAEAAAAAAAAAAv////AAAAACAAAAEHBpeGkAAAAAAwgICAAAABhpcG1hAAAAAAAA"
    "AAEAAQWBAgMFhAAAAbBtZGF0AAABpCgBrwW44zUyid8VvBDZirhS/k7aFHH+sKiW2uEALfBfDxOY"
    "rkN3yX1CExv8xoy++XQu8+P9XP+mECzdOf/0uOeVZE5PiO8xenYPQ/w50NFf5Kn68tNBoRCGFZAk"
    "zLxpPjU2Msa4xP6MNHUZxgikhLpn1kPO6rH7ajZpfLUQ5aYE/V4Vv9eOf/f/UVdVbCgxAngTfQg0"
    "2qyVC3MNksTQk43KFzG08eqkcS0VdwQMBl9QZxB/B2G/HP/svD7VxJOiXjsd49nC7dfs/fItVNlB"
    "IY048bcMF6roFXLK1LzjXe84GqBTLit3KDvTKfoic1t6pJru7AY45VRmikHR/H7wfvUfc02FbCT7"
    "YShM2ppoxgDbqriuwwJliUev+WxOjLpqoVSNfobx5XhYjnq4KkUWITFa/0NBSINA7Zejs+CiOSPz"
    "gloaxSBA6EexLuJXrF7fh2R4zMyc+6ChkNeLi0lhngAOq1tJVfX3+3VM/t/2wVpJoPE9OVG9yhYi"
    "GgAF37L6v41sJXCNafLk9dcu1GVG4+g2PmOP7dS33nPzW7QyfM3JQqPZXw=="
)


# Tiny 64x48 1s H.264 MP4 (moov at end - the pipe pump must
# stream the whole file before ffmpeg can decode frame 1).
# Base64-embedded like the still fixtures above.
# Oriented stills: 64x48 dark frame, white 6x6 block at
# stored top-left, EXIF orientation tag set (6 = rotate
# 90 CW: block lands top-right; 3 = 180: bottom-right).
JPG_ROT6_B64 = (
    "/9j/4AAQSkZJRgABAQAAAQABAAD/4QAiRXhpZgAATU0AKgAAAAgAAQESAAMAAAABAAYAAAAAAAD/"
    "2wBDAAIBAQEBAQIBAQECAgICAgQDAgICAgUEBAMEBgUGBgYFBgYGBwkIBgcJBwYGCAsICQoKCgoK"
    "BggLDAsKDAkKCgr/2wBDAQICAgICAgUDAwUKBwYHCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoK"
    "CgoKCgoKCgoKCgoKCgoKCgoKCgoKCgr/wAARCAAwAEADASIAAhEBAxEB/8QAHwAAAQUBAQEBAQEA"
    "AAAAAAAAAAECAwQFBgcICQoL/8QAtRAAAgEDAwIEAwUFBAQAAAF9AQIDAAQRBRIhMUEGE1FhByJx"
    "FDKBkaEII0KxwRVS0fAkM2JyggkKFhcYGRolJicoKSo0NTY3ODk6Q0RFRkdISUpTVFVWV1hZWmNk"
    "ZWZnaGlqc3R1dnd4eXqDhIWGh4iJipKTlJWWl5iZmqKjpKWmp6ipqrKztLW2t7i5usLDxMXGx8jJ"
    "ytLT1NXW19jZ2uHi4+Tl5ufo6erx8vP09fb3+Pn6/8QAHwEAAwEBAQEBAQEBAQAAAAAAAAECAwQF"
    "BgcICQoL/8QAtREAAgECBAQDBAcFBAQAAQJ3AAECAxEEBSExBhJBUQdhcRMiMoEIFEKRobHBCSMz"
    "UvAVYnLRChYkNOEl8RcYGRomJygpKjU2Nzg5OkNERUZHSElKU1RVVldYWVpjZGVmZ2hpanN0dXZ3"
    "eHl6goOEhYaHiImKkpOUlZaXmJmaoqOkpaanqKmqsrO0tba3uLm6wsPExcbHyMnK0tPU1dbX2Nna"
    "4uPk5ebn6Onq8vP09fb3+Pn6/9oADAMBAAIRAxEAPwD0/wD4Lr/8F1/+CVf7ZP8AwSr+Kf7N37N3"
    "7Uv/AAkfjTxH/Yf9jaL/AMIRrln9o+z65p91N++urKOJNsMEr/M4ztwMsQD/ADsUUUAFFFFABRRR"
    "QAUUUUAFFFFABRRRQAUUUUAFFFFABRRRQAUUUUAFFFFABRRRQB//2Q=="
)

JPG_ROT3_B64 = (
    "/9j/4AAQSkZJRgABAQAAAQABAAD/4QAiRXhpZgAATU0AKgAAAAgAAQESAAMAAAABAAMAAAAAAAD/"
    "2wBDAAIBAQEBAQIBAQECAgICAgQDAgICAgUEBAMEBgUGBgYFBgYGBwkIBgcJBwYGCAsICQoKCgoK"
    "BggLDAsKDAkKCgr/2wBDAQICAgICAgUDAwUKBwYHCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoK"
    "CgoKCgoKCgoKCgoKCgoKCgoKCgoKCgr/wAARCAAwAEADASIAAhEBAxEB/8QAHwAAAQUBAQEBAQEA"
    "AAAAAAAAAAECAwQFBgcICQoL/8QAtRAAAgEDAwIEAwUFBAQAAAF9AQIDAAQRBRIhMUEGE1FhByJx"
    "FDKBkaEII0KxwRVS0fAkM2JyggkKFhcYGRolJicoKSo0NTY3ODk6Q0RFRkdISUpTVFVWV1hZWmNk"
    "ZWZnaGlqc3R1dnd4eXqDhIWGh4iJipKTlJWWl5iZmqKjpKWmp6ipqrKztLW2t7i5usLDxMXGx8jJ"
    "ytLT1NXW19jZ2uHi4+Tl5ufo6erx8vP09fb3+Pn6/8QAHwEAAwEBAQEBAQEBAQAAAAAAAAECAwQF"
    "BgcICQoL/8QAtREAAgECBAQDBAcFBAQAAQJ3AAECAxEEBSExBhJBUQdhcRMiMoEIFEKRobHBCSMz"
    "UvAVYnLRChYkNOEl8RcYGRomJygpKjU2Nzg5OkNERUZHSElKU1RVVldYWVpjZGVmZ2hpanN0dXZ3"
    "eHl6goOEhYaHiImKkpOUlZaXmJmaoqOkpaanqKmqsrO0tba3uLm6wsPExcbHyMnK0tPU1dbX2Nna"
    "4uPk5ebn6Onq8vP09fb3+Pn6/9oADAMBAAIRAxEAPwD0/wD4Lr/8F1/+CVf7ZP8AwSr+Kf7N37N3"
    "7Uv/AAkfjTxH/Yf9jaL/AMIRrln9o+z65p91N++urKOJNsMEr/M4ztwMsQD/ADsUUUAFFFFABRRR"
    "QAUUUUAFFFFABRRRQAUUUUAFFFFABRRRQAUUUUAFFFFABRRRQB//2Q=="
)

PNG_ROT6_B64 = (
    "iVBORw0KGgoAAAANSUhEUgAAAEAAAAAwCAIAAAAuKetIAAAAGmVYSWZNTQAqAAAACAABARIAAwAA"
    "AAEABgAAAAAAANZnS2kAAABeSURBVHic7dGxDcAgAAPBkBL2n5fUqSlOSH8T+OWx937+1lrPPV49"
    "4FQBWgHamHPqDUeuf6AArQCtAK0ArQCtAK0ArQCtAK0ArQCtAK0ArQCtAK0ArQCtAK0ArQDtA099"
    "A5v81n9wAAAAAElFTkSuQmCC"
)

WEBP_ROT6_B64 = (
    "UklGRogAAABXRUJQVlA4WAoAAAAIAAAAPwAALwAAVlA4IEgAAACQAwCdASpAADAAPhkMhUIhBFUA"
    "BABhLSAAAh+p6me8xB9Y8zAAAP7//pSRH/8xPT/3uGmB//mJ63/73LPXFmbI1cdNBCAAAABFWElG"
    "GgAAAE1NACoAAAAIAAEBEgADAAAAAQAGAAAAAAAA"
)


MP4_B64 = (
    "AAAAIGZ0eXBpc29tAAACAGlzb21pc28yYXZjMW1wNDEAAAAIZnJlZQAAA1RtZGF0AAACoAYF//+c"
    "3EXpvebZSLeWLNgg2SPu73gyNjQgLSBjb3JlIDE2NSAtIEguMjY0L01QRUctNCBBVkMgY29kZWMg"
    "LSBDb3B5bGVmdCAyMDAzLTIwMjUgLSBodHRwOi8vd3d3LnZpZGVvbGFuLm9yZy94MjY0Lmh0bWwg"
    "LSBvcHRpb25zOiBjYWJhYz0xIHJlZj0zIGRlYmxvY2s9MTowOjAgYW5hbHlzZT0weDM6MHgxMTMg"
    "bWU9aGV4IHN1Ym1lPTcgcHN5PTEgcHN5X3JkPTEuMDA6MC4wMCBtaXhlZF9yZWY9MSBtZV9yYW5n"
    "ZT0xNiBjaHJvbWFfbWU9MSB0cmVsbGlzPTEgOHg4ZGN0PTEgY3FtPTAgZGVhZHpvbmU9MjEsMTEg"
    "ZmFzdF9wc2tpcD0xIGNocm9tYV9xcF9vZmZzZXQ9LTIgdGhyZWFkcz0xIGxvb2thaGVhZF90aHJl"
    "YWRzPTEgc2xpY2VkX3RocmVhZHM9MCBucj0wIGRlY2ltYXRlPTEgaW50ZXJsYWNlZD0wIGJsdXJh"
    "eV9jb21wYXQ9MCBjb25zdHJhaW5lZF9pbnRyYT0wIGJmcmFtZXM9MyBiX3B5cmFtaWQ9MiBiX2Fk"
    "YXB0PTEgYl9iaWFzPTAgZGlyZWN0PTEgd2VpZ2h0Yj0xIG9wZW5fZ29wPTAgd2VpZ2h0cD0yIGtl"
    "eWludD0yNTAga2V5aW50X21pbj0xMCBzY2VuZWN1dD00MCBpbnRyYV9yZWZyZXNoPTAgcmNfbG9v"
    "a2FoZWFkPTQwIHJjPWNyZiBtYnRyZWU9MSBjcmY9MjMuMCBxY29tcD0wLjYwIHFwbWluPTAgcXBt"
    "YXg9NjkgcXBzdGVwPTQgaXBfcmF0aW89MS40MCBhcT0xOjEuMDAAgAAAACRliIQAEf/+5+P8Cmsr"
    "EcS/TVAozem13Ki6Nce2KM2pLx924T8AAAAKQZokbEEP/qpysAAAAAhBnkJ4h38K+QAAAAgBnmF0"
    "Q38N6AAAAAgBnmNqQ38N6QAAABBBmmhJqEFomUwId//+qdOhAAAACkGehkURLDv/CvkAAAAIAZ6l"
    "dEN/DekAAAAIAZ6nakN/DegAAAAQQZqpSahBbJlMCG///qfuQAAAA7Jtb292AAAAbG12aGQAAAAA"
    "AAAAAAAAAAAAAAPoAAAD6AABAAABAAAAAAAAAAAAAAAAAQAAAAAAAAAAAAAAAAAAAAEAAAAAAAAA"
    "AAAAAAAAAEAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAACAAAC3HRyYWsAAABcdGtoZAAA"
    "AAMAAAAAAAAAAAAAAAEAAAAAAAAD6AAAAAAAAAAAAAAAAAAAAAAAAQAAAAAAAAAAAAAAAAAAAAEA"
    "AAAAAAAAAAAAAAAAAEAAAAAAQAAAADAAAAAAACRlZHRzAAAAHGVsc3QAAAAAAAAAAQAAA+gAAAgA"
    "AAEAAAAAAlRtZGlhAAAAIG1kaGQAAAAAAAAAAAAAAAAAACgAAAAoAFXEAAAAAAAtaGRscgAAAAAA"
    "AAAAdmlkZQAAAAAAAAAAAAAAAFZpZGVvSGFuZGxlcgAAAAH/bWluZgAAABR2bWhkAAAAAQAAAAAA"
    "AAAAAAAAJGRpbmYAAAAcZHJlZgAAAAAAAAABAAAADHVybCAAAAABAAABv3N0YmwAAAC/c3RzZAAA"
    "AAAAAAABAAAAr2F2YzEAAAAAAAAAAQAAAAAAAAAAAAAAAAAAAAAAQAAwAEgAAABIAAAAAAAAAAEV"
    "TGF2YzYwLjMxLjEwMiBsaWJ4MjY0AAAAAAAAAAAAAAAY//8AAAA1YXZjQwFkAAr/4QAYZ2QACqzZ"
    "RHsBEAAAAwAQAAADAUDxIllgAQAGaOvjyyLA/fj4AAAAABBwYXNwAAAAAQAAAAEAAAAUYnRydAAA"
    "AAAAABpgAAAaYAAAABhzdHRzAAAAAAAAAAEAAAAKAAAEAAAAABRzdHNzAAAAAAAAAAEAAAABAAAA"
    "YGN0dHMAAAAAAAAACgAAAAEAAAgAAAAAAQAAFAAAAAABAAAIAAAAAAEAAAAAAAAAAQAABAAAAAAB"
    "AAAUAAAAAAEAAAgAAAAAAQAAAAAAAAABAAAEAAAAAAEAAAgAAAAAHHN0c2MAAAAAAAAAAQAAAAEA"
    "AAAKAAAAAQAAADxzdHN6AAAAAAAAAAAAAAAKAAACzAAAAA4AAAAMAAAADAAAAAwAAAAUAAAADgAA"
    "AAwAAAAMAAAAFAAAABRzdGNvAAAAAAAAAAEAAAAwAAAAYnVkdGEAAABabWV0YQAAAAAAAAAhaGRs"
    "cgAAAAAAAAAAbWRpcmFwcGwAAAAAAAAAAAAAAAAtaWxzdAAAACWpdG9vAAAAHWRhdGEAAAABAAAA"
    "AExhdmY2MC4xNi4xMDE="
)

def main():
    if not os.path.exists(HELPER):
        print(f"SKIP helper not built: {HELPER}")
        return 0
    with tempfile.TemporaryDirectory() as tmp:
        jpg_p, png_p, webp_p = make_images(tmp)
        if jpg_p is None:
            print("NOTE no PIL: skipping jpeg/png/webp fixture cases")
        for label, path in (("jpeg", jpg_p), ("png", png_p), ("webp", webp_p)):
            if not path or not os.path.exists(path):
                continue
            data = open(path, "rb").read()
            out = run_helper(data, 32, 32, 0)
            if out[:1] == b"U":
                check(True, f"{label}: unsupported in this build (answers U)")
                continue
            check(out[:1] == b"O", f"{label}: status O (got {out[:1]!r})")
            check(is_jpeg(out[1:]), f"{label}: JPEG magic + EOI")
            sz = jpeg_size(out[1:])
            check(sz is not None and sz[0] <= 32 and sz[1] <= 32,
                  f"{label}: fits 32x32 box (got {sz})")
            # cover-crop hits the box exactly
            out2 = run_helper(data, 32, 32, 1)
            if out2[:1] == b"O":
                sz2 = jpeg_size(out2[1:])
                check(sz2 == (32, 32), f"{label}: cover-crop exactly 32x32 (got {sz2})")
        # libheif-backed formats (HEIF/HEIC via HEVC, AVIF via AV1):
        # decode to JPEG where the library is probed in, else "U".
        for label, blob in (("avif", AVIF_B64), ("heic", HEIC_B64)):
            data = base64.b64decode(blob)
            out = run_helper(data, 32, 32, 0)
            if out[:1] == b"U":
                check(True, f"{label}: unsupported in this build (answers U)")
                continue
            check(out[:1] == b"O", f"{label}: status O (got {out[:1]!r})")
            check(is_jpeg(out[1:]), f"{label}: JPEG magic + EOI")
            sz = jpeg_size(out[1:])
            check(sz is not None and sz[0] <= 32 and sz[1] <= 32,
                  f"{label}: fits 32x32 box (got {sz})")
        # EXIF orientation: the bright block's corner identifies
        # the applied rotation (stretch mode removes the
        # resample scaling from the geometry). Fit-mode dims
        # assert the dimension swap without PIL.
        def corner_bright(jpeg_bytes):
            from PIL import Image as _Im
            import io as _io
            im = _Im.open(_io.BytesIO(jpeg_bytes)).convert("RGB")
            W, H = im.size

            def avg(cx, cy):
                return sum(im.getpixel((cx + dx, cy + dy))[0]
                           for dx in (-1, 0, 1) for dy in (-1, 0, 1)) // 9
            vals = {"TL": avg(3, 3), "TR": avg(W - 4, 3),
                    "BL": avg(3, H - 4), "BR": avg(W - 4, H - 4)}
            return max(vals, key=vals.get)
        for label, blob, want in (("jpeg rot6", JPG_ROT6_B64, "TR"),
                                  ("jpeg rot3", JPG_ROT3_B64, "BR"),
                                  ("png rot6", PNG_ROT6_B64, "TR"),
                                  ("webp rot6", WEBP_ROT6_B64, "TR")):
            data = base64.b64decode(blob)
            out = run_helper(data, 32, 32, 0)
            if out[:1] == b"U":
                check(True, f"{label}: unsupported in this build (answers U)")
                continue
            check(out[:1] == b"O", f"{label}: status O (got {out[:1]!r})")
            if out[:1] != b"O":
                continue
            if want == "TR":  # dimension-swapping orientations
                sz = jpeg_size(out[1:])
                check(sz == (24, 32), f"{label}: fit dims swapped (got {sz})")
            if jpg_p is not None:  # PIL available (same gate as fixtures)
                out2 = run_helper(data, 64, 64, 2)
                if out2[:1] == b"O":
                    got = corner_bright(out2[1:])
                    check(got == want, f"{label}: block at {want} (got {got})")
            # garbled EXIF degrades to unrotated, never crashes
            g = bytearray(data)
            i = g.find(b"Exif")
            if i >= 0:
                g[i + 10:i + 12] = b"\xff\xff"  # IFD entry count lie
                out3 = run_helper(bytes(g), 32, 32, 0)
                check(out3[:1] == b"O", f"{label}: garbled EXIF still decodes (got {out3[:1]!r})")
        # video posters (kind=1, ffmpeg grandchild inside the
        # helper): decode where an ffmpeg binary is configured,
        # else "U"; garbage/truncated/capped refuse cleanly.
        import shutil as _shutil
        ffmpeg = _shutil.which("ffmpeg")
        mp4 = base64.b64decode(MP4_B64)
        if ffmpeg:
            out = run_helper_video(mp4, ffmpeg, 32, 32, 0)
            check(out[:1] == b"O", f"mp4: status O (got {out[:1]!r})")
            if out[:1] == b"O":
                check(is_jpeg(out[1:]), "mp4: JPEG magic + EOI")
                sz = jpeg_size(out[1:])
                check(sz is not None and sz[0] <= 32 and sz[1] <= 32,
                      f"mp4: fits 32x32 box (got {sz})")
            out = run_helper_video(b"not a video at all" * 4, ffmpeg, 32, 32, 0)
            check(out[:1] in (b"E", b"U"), f"mp4 garbage: refused cleanly (got {out[:1]!r})")
            out = run_helper_video(mp4[:200], ffmpeg, 32, 32, 0)
            check(out[:1] in (b"E", b"U"), f"mp4 truncated: refused cleanly (got {out[:1]!r})")
            out = run_helper_video(mp4, ffmpeg, 32, 32, 0, max_pixels=1000)
            check(out[:1] == b"E", f"mp4 pixel cap: refused (got {out[:1]!r})")
        else:
            print("NOTE no ffmpeg on PATH: mp4 decode cases skipped")
        out = run_helper_video(mp4, "/nonexistent/ffmpeg", 32, 32, 0)
        check(out[:1] == b"U", f"mp4 no ffmpeg binary: unsupported (got {out[:1]!r})")
        # unsupported format answers U, garbage answers E or U but never crashes/hangs
        out = run_helper(b"GIF89a" + b"\x00" * 64, 32, 32, 0)
        check(out[:1] in (b"U", b"E"), f"gif: refused cleanly (got {out[:1]!r})")
        out = run_helper(b"not an image at all", 32, 32, 0)
        check(out[:1] in (b"U", b"E"), f"garbage: refused cleanly (got {out[:1]!r})")
        # truncated jpeg answers E (decoder failure), not a crash
        if jpg_p:
            data = open(jpg_p, "rb").read()[:40]
            out = run_helper(data, 32, 32, 0)
            check(out[:1] in (b"E", b"U"), f"truncated jpeg: refused cleanly (got {out[:1]!r})")
    print(f"\n{len(fails)} failure(s)")
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
