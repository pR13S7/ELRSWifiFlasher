try:
    Import("env")
except NameError:
    env = None

import gzip
import os
import shutil


def export_bridge_firmware(source, target, env):
    src_bin = str(target[0])
    if not os.path.isfile(src_bin):
        return

    project_dir = env.subst("$PROJECT_DIR")
    pio_env = env.subst("$PIOENV")

    chip_dir = os.path.join(project_dir, "firmware", pio_env)
    bridge_dir = os.path.join(chip_dir, "bridge")
    targets_dir = os.path.join(chip_dir, "targets")
    os.makedirs(bridge_dir, exist_ok=True)
    os.makedirs(targets_dir, exist_ok=True)

    out_bin = os.path.join(bridge_dir, "ota_bridge.bin")
    out_gz = os.path.join(bridge_dir, "ota_bridge.bin.gz")
    tmp_bin = out_bin + ".tmp"
    tmp_gz = out_gz + ".tmp"

    try:
        shutil.copy2(src_bin, tmp_bin)
        os.replace(tmp_bin, out_bin)
    except Exception:
        if os.path.exists(tmp_bin):
            os.remove(tmp_bin)
        raise

    with open(src_bin, "rb") as f_in:
        raw = f_in.read()

    try:
        with open(tmp_gz, "wb") as f_raw:
            with gzip.GzipFile(filename="ota_bridge.bin", mode="wb", fileobj=f_raw, compresslevel=9, mtime=0) as f_gz:
                f_gz.write(raw)
        os.replace(tmp_gz, out_gz)
    except Exception:
        if os.path.exists(tmp_gz):
            os.remove(tmp_gz)
        raise

    raw_size = os.path.getsize(out_bin)
    gz_size = os.path.getsize(out_gz)
    print(f"[export_firmware] {pio_env}: {out_bin} ({raw_size} B) | {out_gz} ({gz_size} B)")


if env is not None:
    env.AddPostAction("$BUILD_DIR/${PROGNAME}.bin", export_bridge_firmware)
