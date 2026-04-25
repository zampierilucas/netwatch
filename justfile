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
    test -d .venv || python3 -m venv .venv
    .venv/bin/pip install --quiet --upgrade pip
    .venv/bin/pip install --quiet pyinstaller .
    .venv/bin/pyinstaller --onefile --name netwatch netwatch.py
    @echo "Binary: dist/netwatch"

# Builds inside quay.io/pypa/manylinux2014_x86_64 so the binary runs on
# glibc >= 2.17 (RHEL 7+, Ubuntu 14.04+, Debian 8+, Fedora). Matches CI.

# Build a portable manylinux binary with Docker (glibc >= 2.17).
build-release:
    docker run --rm --user "$(id -u):$(id -g)" -v "$(pwd):/io" -w /io quay.io/pypa/manylinux2014_x86_64 \
        bash -c "/opt/python/cp311-cp311/bin/pip install --user pyinstaller . && \
                 PATH=/io/.local/bin:\$PATH /opt/python/cp311-cp311/bin/pyinstaller --onefile --name netwatch netwatch.py"
    @echo "Binary: dist/netwatch (portable, glibc >= 2.17)"

# Regenerate the demo GIF (requires vhs)
gif:
    vhs demo.tape

# Remove build artefacts (keeps .venv/)
clean:
    rm -rf build dist *.spec
