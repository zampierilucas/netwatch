# netwatch task runner. List recipes with: just

default:
    @just --list

# Run the test suite
test:
    python3 -m pytest test_netwatch.py -v

# Run the scripted demo (no root, no network)
demo:
    python3 netwatch.py --demo

# Build a single-file binary using local PyInstaller (fast iteration; binary
# only runs on hosts with the same or newer glibc as the build host).
# Uses a project-local .venv/ so it works on PEP 668 systems (modern Fedora,
# Debian 12+, Ubuntu 23.10+, etc).
build:
    test -d .venv || python3 -m venv .venv
    .venv/bin/pip install --quiet --upgrade pip
    .venv/bin/pip install --quiet pyinstaller .
    .venv/bin/pyinstaller --onefile --name netwatch netwatch.py
    @echo "Binary: dist/netwatch"

# Build a portable manylinux binary using Docker (matches CI exactly).
# Output runs on glibc >= 2.17: RHEL 7+, Ubuntu 14.04+, Debian 8+, Fedora.
build-release:
    docker run --rm -v "$(pwd):/io" -w /io quay.io/pypa/manylinux2014_x86_64 \
        bash -c "/opt/python/cp311-cp311/bin/pip install pyinstaller . && \
                 /opt/python/cp311-cp311/bin/pyinstaller --onefile --name netwatch netwatch.py"
    @echo "Binary: dist/netwatch (portable, glibc >= 2.17)"

# Regenerate the demo GIF (requires vhs)
gif:
    vhs demo.tape

# Remove build artefacts (keeps .venv/)
clean:
    rm -rf build dist *.spec
