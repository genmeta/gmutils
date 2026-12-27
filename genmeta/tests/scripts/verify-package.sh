#!/usr/bin/env bash
# Inspect every requested archive. Exercise the extracted native executable before upload.
set -euo pipefail
shopt -s nullglob

format=${1:?specify deb, rpm or brew}
shift
host=$(rustc -vV | sed -n 's/^host: //p')
staging=$(mktemp -d)
trap 'rm -rf "$staging"' EXIT
native=""
for target in "$@"; do
    dir="${CARGO_TARGET_DIR:-target}/$target/release/$format"
    case "$format" in
        brew) packages=("$dir"/gmutils-*-"$target".tar.gz) ;;
        deb)  packages=("$dir"/gmutils_*.deb) ;;
        rpm)  packages=("$dir"/gmutils-[0-9]*.rpm) ;;
        *) echo "Unknown package format: $format" >&2; exit 1 ;;
    esac
    if (( ${#packages[@]} != 1 )); then
        echo "Expected one gmutils package under $dir, found ${#packages[@]}" >&2
        exit 1
    fi
    package=${packages[0]}
    root="$staging/$target"
    mkdir "$root"
    bin="$root/usr/bin"
    case "$format" in
        brew)
            tar -xzf "$package" -C "$root"
            bin="$root"
            ;;
        deb)
            test "$(dpkg-deb --field "$package" Package)" = gmutils
            dpkg-deb --extract "$package" "$root"
            ;;
        rpm)
            test "$(rpm -qp --queryformat '%{NAME}' "$package")" = gmutils
            rpm2cpio "$package" | (cd "$root" && cpio -idm --quiet './usr/bin/genmeta')
            ;;
    esac
    test -x "$bin/genmeta"
    if [[ "$format" != rpm ]]; then
        test -x "$bin/jade"
    fi
    if [[ "$target" == "$host" ]]; then
        native="$bin/genmeta"
    fi
done
if [[ -z "$native" ]]; then
    echo "Missing native $format package for $host" >&2
    exit 1
fi
echo "Testing $native"
GMUTILS_PACKAGED_GENMETA="$native" cargo test --locked -p genmeta --test nslookup
