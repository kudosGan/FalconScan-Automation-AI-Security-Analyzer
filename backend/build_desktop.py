"""Build the Windows desktop download: ../dist-desktop/FalconScan-Desktop.zip

    pip install pyinstaller
    (in frontend/)  npm run build
    python build_desktop.py

The public licence key (license_public.txt, made by 'python make_license.py init') is built in, so the program needs a
licence. The private key is never included.
"""
import argparse
import os
import pathlib
import shutil
import subprocess
import sys

import licensing

HERE = pathlib.Path(__file__).resolve().parent
WEB = HERE.parent / "frontend" / "dist"
OUT = HERE.parent / "dist-desktop"

README = """Falcon Scan - desktop

1. Unzip the download (right-click, Extract All).
2. Save the licence key file from your email (licence-key.txt) in this folder, next to FalconScan.exe.
3. Run Setup.exe. It installs Falcon Scan and adds Desktop and Start menu icons.
   To pin it to the taskbar: right-click the desktop icon, Show more options, Pin to taskbar.
4. Open Falcon Scan from the icon. Your browser opens. Keep the Falcon Scan window open (it may be minimised) while you work.
   (You can also paste the key under Trial and Premium at the top of the first page.)

Falcon Scan reminds you before the licence ends. After it ends you can still read saved results, but new scans stop.
Your data is kept in %LOCALAPPDATA%\\FalconScan and stays when you replace this folder with a newer one.
"""


def main() -> None:
    ap = argparse.ArgumentParser(description="Build the Falcon Scan desktop download.")
    ap.add_argument("--public-key", type=pathlib.Path, default=licensing.PUBLIC_KEY_FILE, help="default: license_public.txt")
    ap.add_argument("--out", type=pathlib.Path, default=OUT)
    a = ap.parse_args()
    if not a.public_key.is_file():
        sys.exit("No licence public key. Run 'python make_license.py init' first; without it the program would be unrestricted.")
    if not (WEB / "index.html").is_file():
        sys.exit("Build the website first: npm run build (in frontend/).")
    work = a.out / "work"
    shutil.rmtree(work, ignore_errors=True)
    work.mkdir(parents=True)
    shutil.copy(a.public_key, work / "license_public.txt")
    data = [(WEB, "web"), (work / "license_public.txt", "."), (HERE / "prices.json", ".")]
    cmd = [sys.executable, "-m", "PyInstaller", "--noconfirm", "--clean", "--console", "--name", "FalconScan", "--icon", str(HERE / "falconscan.ico"),
           "--distpath", str(work / "dist"), "--workpath", str(work / "build"), "--specpath", str(work), "--paths", str(HERE),
           "--collect-submodules", "uvicorn", "--collect-all", "sqlcipher3"]
    for source, dest in data:
        cmd += ["--add-data", f"{source}{os.pathsep}{dest}"]
    if licensing.ACCESS_KEYS_FILE.is_file():
        cmd += ["--add-data", f"{licensing.ACCESS_KEYS_FILE}{os.pathsep}."]
    subprocess.run(cmd + [str(HERE / "desktop.py")], check=True, cwd=HERE)
    folder = work / "dist" / "FalconScan"
    subprocess.run([sys.executable, "-m", "PyInstaller", "--noconfirm", "--clean", "--onefile", "--windowed", "--name", "Setup",
                    "--icon", str(HERE / "falconscan.ico"), "--distpath", str(folder), "--workpath", str(work / "setup"),
                    "--specpath", str(work), str(HERE / "installer.py")], check=True, cwd=HERE)
    (folder / "README.txt").write_text(README, encoding="utf-8")
    zipped = shutil.make_archive(str(a.out / "FalconScan-Desktop"), "zip", work / "dist", "FalconScan")
    shutil.rmtree(work)
    print(f"Built {zipped} ({pathlib.Path(zipped).stat().st_size // (1024 * 1024)} MB)")


if __name__ == "__main__":
    main()
