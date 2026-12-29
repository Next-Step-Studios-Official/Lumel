import os
import shutil
import sys
from pathlib import Path

sys.path.insert(0, str(Path("learn/tools").resolve()))
import test_setup

base = Path(sys.argv[1]).resolve()
engine_src = Path(sys.argv[2]).resolve()
shutil.rmtree(base, ignore_errors=True)
work = base / "fake"
home = work / "home"
install = work / "LUMEL Apps" / "LUMEL Learn.app"
engine = work / "LUMEL Learn Setup.app" / "Contents" / "MacOS" / "runtime" / "LumelLearnEngine"
engine.parent.mkdir(parents=True, exist_ok=True)
shutil.copy2(engine_src, engine)
os.chmod(engine, 0o755)
payload = work / "payload"
for rel in ["app/LumelLearn", "app/runtime/LumelLearnEngine", "app/Info.plist", "app/AppIcon.icns", "bin/lumel", "editors/lumel-2.0.0.vsix", "docs/README.md", "docs/LICENSE", "docs/NOTICE.txt", "docs/TERMS_OF_SERVICE.md", "docs/RELEASE_NOTES.md", "docs/INSTALL.txt", "docs/UNSIGNED.txt"]:
    p = payload / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text("test\n", encoding="utf-8")
home.mkdir(parents=True)
(home / ".lumel" / "old").mkdir(parents=True)
(home / ".zshrc").write_text("# existing\n", encoding="utf-8")
e = test_setup.SetupEngine(engine, payload, install, home, test_mode=False)
h = e.nav("/setup/terms")
print("TERMS len", len(h), "has_tos", "Terms of Service" in h)
h = e.post("/setup/terms", {"accept": "yes"})
print("OPTIONS len", len(h), "has_label", "Add LUMEL Learn to ~/Applications" in h, "has_ide", "Install the Lumel editor extension" in h, "has_path_opt", "Add lumel to PATH" in h)
i = h.find("opt_shortcut")
print("AROUND_SHORTCUT", repr(h[max(0, i - 120):i + 260]) if i >= 0 else "opt_shortcut NOT FOUND")
print("HEAD", repr(h[:260]))
print("TAIL", repr(h[-260:]))
try:
    e.quit()
except Exception as ex:
    print("quit error", repr(ex))
try:
    e.p.kill()
except Exception:
    pass
try:
    e.p.wait(timeout=5)
except Exception:
    pass
err = e.p.stderr.read().decode("utf-8", "replace")
print("ENGINE_STDERR_TAIL", repr(err[-1200:]))
