"""Verify that WebGuard is running inside .venv with all dependencies installed.

Usage:
    source .venv/bin/activate
    python verify_deps.py
"""

from __future__ import annotations

import importlib.metadata
import importlib.util
import shutil
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent
VENV_DIR = PROJECT_ROOT / ".venv"
EXPECTED_PYTHON = VENV_DIR / "bin" / "python"

PACKAGES = {
    "flask": "Flask",
    "requests": "requests",
    "reportlab": "ReportLab",
    "pytest": "pytest",
}


def is_inside_venv() -> bool:
    """Check the active environment without dereferencing .venv/bin/python.

    On Ubuntu, .venv/bin/python is commonly a symlink to /usr/bin/python3,
    so Path.resolve() would incorrectly report the system interpreter. The
    interpreter symlink is fine because it is launched through the venv; the
    active prefix and the unresolved executable path identify the environment.
    """
    try:
        if Path(sys.prefix).resolve() == VENV_DIR.resolve():
            return True
        executable = Path(sys.executable).absolute()
        return VENV_DIR.resolve() in executable.parents
    except (OSError, AttributeError):
        return False


def install_instructions() -> str:
    return (
        f"  cd {PROJECT_ROOT}\n"
        "  source .venv/bin/activate\n"
        "  python -m pip install --upgrade pip\n"
        "  python -m pip install -r requirements.txt\n"
        "  python verify_deps.py"
    )


def main() -> int:
    print("WebGuard dependency verification")
    print("=" * 34)
    print(f"Project:  {PROJECT_ROOT}")
    print(f"Python:   {sys.version.split()[0]}")
    print(f"Executable: {sys.executable}")
    print(f"Expected:   {EXPECTED_PYTHON}")
    print()

    if not VENV_DIR.exists():
        print("[ERROR] The project virtual environment .venv does not exist.")
        print("Create it with:")
        print("  cd", PROJECT_ROOT)
        print("  python3 -m venv .venv")
        print("  source .venv/bin/activate")
        print("  python -m pip install --upgrade pip")
        print("  python -m pip install -r requirements.txt")
        return 1

    if not is_inside_venv():
        print("[ERROR] Wrong Python interpreter. WebGuard must run inside .venv.")
        print(f"Current interpreter: {sys.executable}")
        print(f"Required interpreter: {EXPECTED_PYTHON}")
        print()
        print("Run these commands from the project directory:")
        print(install_instructions())
        return 1

    print("[OK] Running inside the project virtual environment.")
    pip_path = shutil.which("pip")
    if pip_path and not Path(pip_path).resolve().is_relative_to(VENV_DIR.resolve()):
        print("[WARN] The 'pip' command on PATH is not the virtual environment's pip.")
        print("       Activate .venv before installing packages:")
        print("       source .venv/bin/activate")
    elif pip_path:
        print(f"[OK] pip resolves inside .venv: {pip_path}")
    else:
        print("[WARN] 'pip' is not on PATH. Activate .venv first: source .venv/bin/activate")
    print()

    missing: list[str] = []
    for import_name, distribution_name in PACKAGES.items():
        if importlib.util.find_spec(import_name) is None:
            missing.append(distribution_name)
            print(f"[MISSING] {distribution_name}")
            continue
        try:
            version = importlib.metadata.version(distribution_name)
        except importlib.metadata.PackageNotFoundError:
            version = "unknown"
        print(f"[OK] {distribution_name} {version}")

    print()
    if missing:
        print("[ERROR] Missing dependencies: " + ", ".join(missing))
        print("Install them inside the activated virtual environment:")
        print("  python -m pip install -r requirements.txt")
        return 1

    print("[OK] All required dependencies are installed inside .venv.")
    print("You can now run: python app.py")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
