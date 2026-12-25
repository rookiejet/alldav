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
    # field), source file open on fd 5, ffmpeg path in argv[1].
    # The source rides a real (seekable) temp file, mirroring
    # the daemon: the helper hands ffmpeg /dev/fd/5, which a
    # pipe would defeat for moov-at-end containers.
    in_r, in_w = os.pipe()
    out_r, out_w = os.pipe()
    src_fd, src_path = tempfile.mkstemp(prefix="pvsrc-", dir="/tmp")
    os.write(src_fd, payload)
    os.lseek(src_fd, 0, os.SEEK_SET)

    def preexec():
        os.dup2(in_r, 3)
        os.dup2(out_w, 4)
        os.dup2(src_fd, 5)

    proc = subprocess.Popen([HELPER, ffmpeg], stdin=subprocess.DEVNULL,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                            pass_fds=(3, 4, 5), preexec_fn=preexec)
    os.close(in_r)
    os.close(out_w)
    os.close(src_fd)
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
        os.unlink(src_path)
        return b"?"
    os.close(out_r)
    proc.wait(timeout=10)
    os.unlink(src_path)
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

# 40x24 two-frame animated WebP (frame 1 solid red): the still
# decoder rejects ANIM files; the demux first-frame path must
# poster frame 1. Only decodable when libwebpdemux is probed in.
ANIM_WEBP_B64 = (
    "UklGRuwAAABXRUJQVlA4WAoAAAACAAAAJwAAFwAAQU5JTQYAAAAAAAAAAABBTk1GXgAAAAAAAAAA"
    "ACcAABcAAGQAAAJWUDggRgAAAJADAJ0BKigAGAA+bTaXSKQjIiElaACADYlnAND6gAKnDIMXDAAA"
    "/vA4Q/62kzQpkP/9pZ/9Sz/6ln+PL/URqRv+Lx/vgABBTk1GWgAAAAAAAAAAACcAABcAAGQAAABW"
    "UDggQgAAANQCAJ0BKigAGAA+bS6RSIJWAADYlnANDM7FXdsvwQAA/vY/3//aWf/9pZ//2ln+PL9V"
    "U9fjd/yX1Qz/1lPj22gAAA=="
)

# 32x32 GIF, 2-color pseudo-random pattern (seed 7): exercises
# LZW growth across many codes; decoded first frame only.
GIF_B64 = (
    "R0lGODdhIAAgAIEAAAAAAP///wAAAAAAACwAAAAAIAAgAEAI5QADABAIYGDBggEIGjyocCBBgQob"
    "Lkx4cCJCiBQxXkxI0aBGjhUdWuTYEaFIhx0/Zmz4MGRElA9XLjSJMeXFijJR6gRJkyRDmz1nMjwZ"
    "cyjJojA1WtS5kydNjy1Vfmwq0SZIoBBP7jQZEurKrBNlRlS69ebNqT7Dgo2J9SxXqE+ZGjVrluVR"
    "uzyzpvxa0iXRvWnlRtU7VKREuH6f5s3olWvUsD+tvtXbdyZjw5DTriX70zLYpjglO/VJWjBf0pVr"
    "VlXb9TDZ12sxE8UZuTPhljBzhw4MuDRtzmUxj0WN9bNxrUYTBgQAOw=="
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

# Tiny HEVC MP4 (64x48, hvc1): exercises the large-frame /
# high-AS-footprint decoder path the H.264 fixture misses.
MP4_HEVC_B64 = (
    "AAAAHGZ0eXBpc29tAAACAGlzb21pc28ybXA0MQAAAAhmcmVlAAAAtm1kYXQAAAAXKAGvEYDqldx/"
    "/s76/xogL1rJecOekMAAAAAMAgHQIUnhDGIw+SqSAAAACwIB4ESVeGKQkPDAAAAADAAB4CT9fosZ"
    "gI1/gAAAAAsAAeBmtf1GMY1/gAAAAA4CAdBIktV9xDAYjPkqkgAAAA0CAeDiJ1VfcYpAkPDAAAAA"
    "DQAB4Kb1VfSLGICNf4AAAAANAAHgxtV19IsZgI1/gAAAAAwAAeECLdf3GMSNf4AAAA0VbW9vdgAA"
    "AGxtdmhkAAAAAAAAAAAAAAAAAAAD6AAAA+gAAQAAAQAAAAAAAAAAAAAAAAEAAAAAAAAAAAAAAAAA"
    "AAABAAAAAAAAAAAAAAAAAABAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAgAADD90cmFr"
    "AAAAXHRraGQAAAADAAAAAAAAAAAAAAABAAAAAAAAA+gAAAAAAAAAAAAAAAAAAAAAAAEAAAAAAAAA"
    "AAAAAAAAAAABAAAAAAAAAAAAAAAAAABAAAAAAEAAAAAwAAAAAAAkZWR0cwAAABxlbHN0AAAAAAAA"
    "AAEAAAPoAAAIAAABAAAAAAu3bWRpYQAAACBtZGhkAAAAAAAAAAAAAAAAAAAoAAAAKABVxAAAAAAA"
    "LWhkbHIAAAAAAAAAAHZpZGUAAAAAAAAAAAAAAABWaWRlb0hhbmRsZXIAAAALYm1pbmYAAAAUdm1o"
    "ZAAAAAEAAAAAAAAAAAAAACRkaW5mAAAAHGRyZWYAAAAAAAAAAQAAAAx1cmwgAAAAAQAACyJzdGJs"
    "AAAKFHN0c2QAAAAAAAAAAQAACgRodmMxAAAAAAAAAAEAAAAAAAAAAAAAAAAAAAAAAEAAMABIAAAA"
    "SAAAAAAAAAABFUxhdmM2MC4zMS4xMDIgbGlieDI2NQAAAAAAAAAAAAAAGP//AAAJgGh2Y0MBAWAA"
    "AACQAAAAAAAe8AD8/fj4AAAPBKAAAQAYQAEMAf//AWAAAAMAkAAAAwAAAwAelZgJoQABAClCAQEB"
    "YAAAAwCQAAADAAADAB6gIIMWWVmuTK8BaAgAAAMACAAAAwBQQKIAAQAGRAHBc9CJJwABCQZOAQX/"
    "//////////8BLKLeCbUXR9u7VaT+f8L8TngyNjUgKGJ1aWxkIDIxNikgLSB1bmtub3duOltMaW51"
    "eF1bR0NDIDE0LjIuMV1bNjQgYml0XSA4Yml0KzEwYml0KzEyYml0IC0gSC4yNjUvSEVWQyBjb2Rl"
    "YyAtIENvcHlyaWdodCAyMDEzLTIwMTggKGMpIE11bHRpY29yZXdhcmUsIEluYyAtIGh0dHA6Ly94"
    "MjY1Lm9yZyAtIG9wdGlvbnM6IGNwdWlkPTExMTEwMzkgZnJhbWUtdGhyZWFkcz0xIG5vLXdwcCBu"
    "by1wbW9kZSBuby1wbWUgbm8tcHNuciBuby1zc2ltIGxvZy1sZXZlbD0yIGJpdGRlcHRoPTggaW5w"
    "dXQtY3NwPTEgZnBzPTEwLzEgaW5wdXQtcmVzPTY0eDQ4IGludGVybGFjZT0wIHRvdGFsLWZyYW1l"
    "cz0wIGxldmVsLWlkYz0wIGhpZ2gtdGllcj0xIHVoZC1iZD0wIHJlZj0zIG5vLWFsbG93LW5vbi1j"
    "b25mb3JtYW5jZSBuby1yZXBlYXQtaGVhZGVycyBhbm5leGIgbm8tYXVkIG5vLWVvYiBuby1lb3Mg"
    "bm8taHJkIGluZm8gaGFzaD0wIHRlbXBvcmFsLWxheWVycz0wIG9wZW4tZ29wIG1pbi1rZXlpbnQ9"
    "MTAga2V5aW50PTI1MCBnb3AtbG9va2FoZWFkPTAgYmZyYW1lcz00IGItYWRhcHQ9MiBiLXB5cmFt"
    "aWQgYmZyYW1lLWJpYXM9MCByYy1sb29rYWhlYWQ9MjAgbG9va2FoZWFkLXNsaWNlcz0wIHNjZW5l"
    "Y3V0PTQwIG5vLWhpc3Qtc2NlbmVjdXQgcmFkbD0wIG5vLXNwbGljZSBuby1pbnRyYS1yZWZyZXNo"
    "IGN0dT0zMiBtaW4tY3Utc2l6ZT04IG5vLXJlY3Qgbm8tYW1wIG1heC10dS1zaXplPTMyIHR1LWlu"
    "dGVyLWRlcHRoPTEgdHUtaW50cmEtZGVwdGg9MSBsaW1pdC10dT0wIHJkb3EtbGV2ZWw9MCBkeW5h"
    "bWljLXJkPTAuMDAgbm8tc3NpbS1yZCBzaWduaGlkZSBuby10c2tpcCBuci1pbnRyYT0wIG5yLWlu"
    "dGVyPTAgbm8tY29uc3RyYWluZWQtaW50cmEgc3Ryb25nLWludHJhLXNtb290aGluZyBtYXgtbWVy"
    "Z2U9MyBsaW1pdC1yZWZzPTEgbm8tbGltaXQtbW9kZXMgbWU9MSBzdWJtZT0yIG1lcmFuZ2U9NTcg"
    "dGVtcG9yYWwtbXZwIG5vLWZyYW1lLWR1cCBuby1obWUgd2VpZ2h0cCBuby13ZWlnaHRiIG5vLWFu"
    "YWx5emUtc3JjLXBpY3MgZGVibG9jaz0wOjAgc2FvIG5vLXNhby1ub24tZGVibG9jayByZD0zIHNl"
    "bGVjdGl2ZS1zYW89NCBlYXJseS1za2lwIHJza2lwIG5vLWZhc3QtaW50cmEgbm8tdHNraXAtZmFz"
    "dCBuby1jdS1sb3NzbGVzcyBiLWludHJhIG5vLXNwbGl0cmQtc2tpcCByZHBlbmFsdHk9MCBwc3kt"
    "cmQ9Mi4wMCBwc3ktcmRvcT0wLjAwIG5vLXJkLXJlZmluZSBuby1sb3NzbGVzcyBjYnFwb2Zmcz0w"
    "IGNycXBvZmZzPTAgcmM9Y3JmIGNyZj0yOC4wIHFjb21wPTAuNjAgcXBzdGVwPTQgc3RhdHMtd3Jp"
    "dGU9MCBzdGF0cy1yZWFkPTAgaXByYXRpbz0xLjQwIHBicmF0aW89MS4zMCBhcS1tb2RlPTIgYXEt"
    "c3RyZW5ndGg9MS4wMCBjdXRyZWUgem9uZS1jb3VudD0wIG5vLXN0cmljdC1jYnIgcWctc2l6ZT0z"
    "MiBuby1yYy1ncmFpbiBxcG1heD02OSBxcG1pbj0wIG5vLWNvbnN0LXZidiBzYXI9MSBvdmVyc2Nh"
    "bj0wIHZpZGVvZm9ybWF0PTUgcmFuZ2U9MCBjb2xvcnByaW09MiB0cmFuc2Zlcj0yIGNvbG9ybWF0"
    "cml4PTIgY2hyb21hbG9jPTAgZGlzcGxheS13aW5kb3c9MCBjbGw9MCwwIG1pbi1sdW1hPTAgbWF4"
    "LWx1bWE9MjU1IGxvZzItbWF4LXBvYy1sc2I9OCB2dWktdGltaW5nLWluZm8gdnVpLWhyZC1pbmZv"
    "IHNsaWNlcz0xIG5vLW9wdC1xcC1wcHMgbm8tb3B0LXJlZi1saXN0LWxlbmd0aC1wcHMgbm8tbXVs"
    "dGktcGFzcy1vcHQtcnBzIHNjZW5lY3V0LWJpYXM9MC4wNSBuby1vcHQtY3UtZGVsdGEtcXAgbm8t"
    "YXEtbW90aW9uIG5vLWhkcjEwIG5vLWhkcjEwLW9wdCBuby1kaGRyMTAtb3B0IG5vLWlkci1yZWNv"
    "dmVyeS1zZWkgYW5hbHlzaXMtcmV1c2UtbGV2ZWw9MCBhbmFseXNpcy1zYXZlLXJldXNlLWxldmVs"
    "PTAgYW5hbHlzaXMtbG9hZC1yZXVzZS1sZXZlbD0wIHNjYWxlLWZhY3Rvcj0wIHJlZmluZS1pbnRy"
    "YT0wIHJlZmluZS1pbnRlcj0wIHJlZmluZS1tdj0xIHJlZmluZS1jdHUtZGlzdG9ydGlvbj0wIG5v"
    "LWxpbWl0LXNhbyBjdHUtaW5mbz0wIG5vLWxvd3Bhc3MtZGN0IHJlZmluZS1hbmFseXNpcy10eXBl"
    "PTAgY29weS1waWM9MSBtYXgtYXVzaXplLWZhY3Rvcj0xLjAgbm8tZHluYW1pYy1yZWZpbmUgbm8t"
    "c2luZ2xlLXNlaSBuby1oZXZjLWFxIG5vLXN2dCBuby1maWVsZCBxcC1hZGFwdGF0aW9uLXJhbmdl"
    "PTEuMDAgc2NlbmVjdXQtYXdhcmUtcXA9MGNvbmZvcm1hbmNlLXdpbmRvdy1vZmZzZXRzIHJpZ2h0"
    "PTAgYm90dG9tPTAgZGVjb2Rlci1tYXgtcmF0ZT0wIG5vLXZidi1saXZlLW11bHRpLXBhc3Mgbm8t"
    "bWNzdGYgbm8tc2JyYyBuby1mcmFtZS1yY4AAAAAKZmllbAEAAAAAEHBhc3AAAAABAAAAAQAAABRi"
    "dHJ0AAAAAAAABXAAAAVwAAAAGHN0dHMAAAAAAAAAAQAAAAoAAAQAAAAAFHN0c3MAAAAAAAAAAQAA"
    "AAEAAAAWc2R0cAAAAAAgEBAYGBAQGBgYAAAAWGN0dHMAAAAAAAAACQAAAAEAAAgAAAAAAQAAFAAA"
    "AAABAAAIAAAAAAEAAAAAAAAAAQAABAAAAAABAAAYAAAAAAEAAAwAAAAAAgAAAAAAAAABAAAEAAAA"
    "ABxzdHNjAAAAAAAAAAEAAAABAAAACgAAAAEAAAA8c3RzegAAAAAAAAAAAAAACgAAABsAAAAQAAAA"
    "DwAAABAAAAAPAAAAEgAAABEAAAARAAAAEQAAABAAAAAUc3RjbwAAAAAAAAABAAAALAAAAGJ1ZHRh"
    "AAAAWm1ldGEAAAAAAAAAIWhkbHIAAAAAAAAAAG1kaXJhcHBsAAAAAAAAAAAAAAAALWlsc3QAAAAl"
    "qXRvbwAAAB1kYXRhAAAAAQAAAABMYXZmNjAuMTYuMTAx"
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
        # animated WebP: still decoder rejects ANIM; the demux
        # first-frame path decodes where libwebpdemux is probed
        # in. Without demux the still path answers E on ANIM
        # input - accept either, but never a crash/hang.
        data = base64.b64decode(ANIM_WEBP_B64)
        out = run_helper(data, 32, 32, 0)
        if out[:1] == b"O":
            check(is_jpeg(out[1:]), "anim-webp: JPEG magic + EOI")
            sz = jpeg_size(out[1:])
            check(sz is not None and sz[0] <= 32 and sz[1] <= 32,
                  f"anim-webp: fits 32x32 box (got {sz})")
        else:
            check(out[:1] in (b"E", b"U"),
                  f"anim-webp: no demux in this build (got {out[:1]!r})")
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
            # HEVC variant: decoder reservations exceed the
            # still-image address-space limit (regression guard)
            out = run_helper_video(base64.b64decode(MP4_HEVC_B64), ffmpeg, 32, 32, 0)
            check(out[:1] == b"O", f"mp4-hevc: status O (got {out[:1]!r})")
            if out[:1] == b"O":
                check(is_jpeg(out[1:]), "mp4-hevc: JPEG magic + EOI")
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
            # moov-at-end regression: phone MOV/MP4 files put the
            # moov atom last; ffmpeg needs a seekable input for
            # those once the file outgrows pipe buffering (the
            # helper used to pump through stdin and failed with
            # "partial file" on multi-MiB iPhone MOVs). Generate
            # a several-MiB moov-at-end MP4 (no +faststart) and
            # require a poster.
            gen = subprocess.run(
                [ffmpeg, "-y", "-hide_banner", "-loglevel", "error",
                 "-f", "lavfi", "-i", "testsrc2=s=640x480:r=10:d=12",
                 "-c:v", "libx264", "-preset", "veryfast", "-b:v", "8M",
                 "-pix_fmt", "yuv420p", "-g", "30", "/tmp/pv-moovend.mp4"],
                capture_output=True)
            if gen.returncode == 0 and os.path.getsize("/tmp/pv-moovend.mp4") > 2 * 1024 * 1024:
                big = open("/tmp/pv-moovend.mp4", "rb").read()
                out = run_helper_video(big, ffmpeg, 32, 32, 0)
                check(out[:1] == b"O",
                      f"mp4 moov-at-end multi-MiB: status O (got {out[:1]!r})")
                os.unlink("/tmp/pv-moovend.mp4")
            else:
                print("NOTE moov-at-end fixture generation skipped")
        else:
            print("NOTE no ffmpeg on PATH: mp4 decode cases skipped")
        out = run_helper_video(mp4, "/nonexistent/ffmpeg", 32, 32, 0)
        check(out[:1] == b"U", f"mp4 no ffmpeg binary: unsupported (got {out[:1]!r})")
        # GIF: hand-rolled first-frame decoder (always built);
        # valid GIF decodes, garbage-headed/truncated refuse.
        gif = base64.b64decode(GIF_B64)
        out = run_helper(gif, 32, 32, 0)
        check(out[:1] == b"O", f"gif: status O (got {out[:1]!r})")
        if out[:1] == b"O":
            check(is_jpeg(out[1:]), "gif: JPEG magic + EOI")
            sz = jpeg_size(out[1:])
            check(sz is not None and sz[0] <= 32 and sz[1] <= 32,
                  f"gif: fits 32x32 box (got {sz})")
        out = run_helper(b"GIF89a" + b"\x00" * 64, 32, 32, 0)
        check(out[:1] in (b"U", b"E"), f"gif garbage: refused cleanly (got {out[:1]!r})")
        out = run_helper(gif[:40], 32, 32, 0)
        check(out[:1] in (b"U", b"E"), f"gif truncated: refused cleanly (got {out[:1]!r})")
        # unsupported format answers U, garbage answers E or U but never crashes/hangs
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
