#!/usr/bin/env python3
"""Smoke test for alldavd-preview: drive the socketpair protocol
exactly as the daemon does (header line + bytes in, status byte
+ JPEG out) against generated fixtures, including the failure
shapes (unsupported format, undecodable bytes).

Codec coverage depends on the build probes: formats without a
probed library must answer 'U', never crash. Exit 0 iff every
check passes.
"""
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
    from PIL import Image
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


def main():
    if not os.path.exists(HELPER):
        print(f"SKIP helper not built: {HELPER}")
        return 0
    with tempfile.TemporaryDirectory() as tmp:
        jpg_p, png_p, webp_p = make_images(tmp)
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
        # unsupported format answers U, garbage answers E or U but never crashes/hangs
        out = run_helper(b"GIF89a" + b"\x00" * 64, 32, 32, 0)
        check(out[:1] in (b"U", b"E"), f"gif: refused cleanly (got {out[:1]!r})")
        out = run_helper(b"not an image at all", 32, 32, 0)
        check(out[:1] in (b"U", b"E"), f"garbage: refused cleanly (got {out[:1]!r})")
        # truncated jpeg answers E (decoder failure), not a crash
        data = open(jpg_p, "rb").read()[:40]
        out = run_helper(data, 32, 32, 0)
        check(out[:1] in (b"E", b"U"), f"truncated jpeg: refused cleanly (got {out[:1]!r})")
    print(f"\n{len(fails)} failure(s)")
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
