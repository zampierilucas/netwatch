# netwatch task runner. List recipes with: just

default:
    @just --list

# Run the test suite
test:
    python3 -m pytest test_netwatch.py -v

# Run the scripted demo (no root, no network)
demo:
    python3 netwatch.py --demo

# Fast iteration: builds with local PyInstaller in a project-local .venv/,
# avoiding PEP 668 issues on modern Fedora / Debian 12+ / Ubuntu 23.10+.
# The resulting binary's glibc requirement matches the build host's.

# Build a single-file binary with local PyInstaller (host-glibc only).
build:
    uv sync --quiet
    uv pip install --quiet pyinstaller
    uv run pyinstaller --onefile --name netwatch netwatch.py
    @echo "Binary: dist/netwatch"

PBS_RELEASE := "20260414"
PBS_PYTHON := "3.11.15"
PBS_URL := "https://github.com/astral-sh/python-build-standalone/releases/download/" + PBS_RELEASE + "/cpython-" + PBS_PYTHON + "%2B" + PBS_RELEASE + "-x86_64-unknown-linux-gnu-install_only_stripped.tar.gz"

# Uses Astral's python-build-standalone (libpython3.11.so built against
# glibc 2.17), so the resulting PyInstaller binary runs on RHEL 7+, Ubuntu
# 14.04+, Debian 8+, Fedora. Matches CI exactly.

# Build a portable binary using python-build-standalone (glibc >= 2.17).
build-release:
    test -d .python-standalone || (mkdir -p .python-standalone && curl -fsSL "{{PBS_URL}}" | tar -xz -C .python-standalone --strip-components=1)
    uv pip install --quiet --python .python-standalone/bin/python pyinstaller .
    .python-standalone/bin/python -m PyInstaller --onefile --name netwatch netwatch.py
    @echo "Binary: dist/netwatch (portable, glibc >= 2.17)"

# Regenerate the demo GIF (requires vhs)
gif:
    vhs demo.tape

# Remove build artefacts (keeps .venv/)
clean:
    rm -rf build dist *.spec
