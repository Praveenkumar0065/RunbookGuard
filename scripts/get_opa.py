"""Download the OPA binary for this machine into bin/."""
import platform
import stat
import urllib.request
from pathlib import Path

osname = {"Linux": "linux", "Darwin": "darwin", "Windows": "windows"}[platform.system()]
arch = "arm64" if platform.machine().lower() in ("arm64", "aarch64") else "amd64"
suffix = ".exe" if osname == "windows" else ("_static" if osname == "linux" or arch == "arm64" else "")
url = f"https://github.com/open-policy-agent/opa/releases/download/v1.23.3/opa_{osname}_{arch}{suffix}"
dest = Path(__file__).resolve().parent.parent / "bin" / ("opa.exe" if osname == "windows" else "opa")
dest.parent.mkdir(exist_ok=True)
print("Downloading", url)
urllib.request.urlretrieve(url, dest)
dest.chmod(dest.stat().st_mode | stat.S_IEXEC)
print("Saved", dest)
