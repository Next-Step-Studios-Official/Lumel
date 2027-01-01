#!/usr/bin/env python3
import os
import shutil
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "learn" / "tools"))
import test_setup


def main():
    engine_src = Path(sys.argv[1]).resolve()
    base = Path(sys.argv[2]).resolve()
    shutil.rmtree(base, ignore_errors=True)
    work = base / "fake"
    home = work / "home"
    install = work / "LUMEL Apps" / "LUMEL Learn.app"
    engine = work / "LUMEL Learn Setup.app" / "Contents" / "MacOS" / "runtime" / "LumelLearnEngine"
    engine.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(engine_src, engine)
    os.chmod(engine, 0o755)
    payload = work / "payload"
    (payload / "app").mkdir(parents=True, exist_ok=True)
    (payload / "app" / "Info.plist").write_text("x", encoding="utf-8")
    home.mkdir(parents=True, exist_ok=True)
    e = test_setup.SetupEngine(engine, payload, install, home, test_mode=False)
    try:
        h = e.nav("/setup/terms")
        print("STAGE1 nav_terms terms=" + str("Terms of Service" in h))
        h = e.post("/setup/terms", {"accept": "yes"})
        print("STAGE1 post options_label=" + str("Add LUMEL Learn to ~/Applications" in h)
              + " folder_h1=" + str("Folder and options" in h)
              + " terms_h1=" + str("Terms of Service" in h)
              + " must_accept=" + str("must accept the terms" in h)
              + " win_label=" + str("Create desktop and Start menu shortcuts" in h)
              + " linux_label=" + str("Create a desktop shortcut" in h)
              + " stage_options=" + str("action='/setup/options'" in h))
        i = h.find("setup-error")
        if i >= 0:
            print("STAGE1 err=" + h[i:i+160].replace("\n", " "))
        j = h.find("<h1>")
        if j >= 0:
            print("STAGE1 h1=" + h[j:j+120].replace("\n", " "))
        e.quit()
    except Exception:
        e.kill()
        raise


main()
