"""Build leon.music.exe and the custom installer (dist/leon.music-setup.exe).

    python installer/build.py

Needs: pip install pyinstaller (plus leon.music's own requirements).
"""
import re, shutil, subprocess, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
HERE = ROOT / "installer"
BUILD = ROOT / "build" / "installer"
DIST = ROOT / "dist"

def run(*a):
    print(">", " ".join(map(str, a)))
    subprocess.run([sys.executable, "-m", "PyInstaller", "--noconfirm", "--log-level", "WARN", *map(str, a)], check=True, cwd=ROOT)

def main():
    version = re.search(r'APP_VERSION = "([^"]+)"', (ROOT / "leon_music.py").read_text(encoding="utf-8")).group(1)
    BUILD.mkdir(parents=True, exist_ok=True)
    (BUILD / "_build_info.py").write_text(f'VERSION = "{version}"\n', encoding="utf-8")

    # icon: the same red circle + note as the tray icon
    from PIL import Image, ImageDraw
    big = 256
    img = Image.new("RGBA", (big, big), (0, 0, 0, 0)); d = ImageDraw.Draw(img); s = big / 64
    d.ellipse([2 * s, 2 * s, big - 2 * s, big - 2 * s], fill=(229, 40, 42, 255))
    d.rectangle([36 * s, 14 * s, 41 * s, 46 * s], fill="white")
    d.polygon([(36 * s, 14 * s), (52 * s, 20 * s), (52 * s, 28 * s), (36 * s, 24 * s)], fill="white")
    d.ellipse([22 * s, 40 * s, 38 * s, 52 * s], fill="white")
    ico = BUILD / "icon.ico"
    img.save(ico, sizes=[(16, 16), (24, 24), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)])

    # 1) the app
    run("--onefile", "--windowed", "--name", "leon.music", "--icon", ico,
        "--distpath", BUILD / "app", "--workpath", BUILD / "work-app", "--specpath", BUILD, ROOT / "leon_music.py")
    app = BUILD / "app" / "leon.music.exe"

    # 2) the installer, carrying the app, the player page and the icon
    sep = ";"
    run("--onefile", "--windowed", "--name", "leon.music-setup", "--icon", ico,
        "--add-data", f"{app}{sep}.", "--add-data", f"{ROOT / 'frontend.html'}{sep}.", "--add-data", f"{ico}{sep}.",
        "--paths", BUILD, "--hidden-import", "_build_info",
        "--distpath", DIST, "--workpath", BUILD / "work-setup", "--specpath", BUILD, HERE / "leon_installer.py")
    out = DIST / "leon.music-setup.exe"
    print(f"\nBuilt {out} ({out.stat().st_size / 1e6:.1f} MB), leon.music {version}")

if __name__ == "__main__":
    main()
