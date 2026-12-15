#!/bin/sh

main() (
  set -eu
  umask 077

  fail() {
    echo "$1" >&2
    exit 1
  }

  version=
  prefix=${HOME:+$HOME/.local}
  while [ "$#" -gt 0 ]; do
    case "$1" in
      --version) [ "$#" -ge 2 ] || fail "Missing version"; version=$2; shift 2 ;;
      --prefix) [ "$#" -ge 2 ] || fail "Missing prefix"; prefix=$2; shift 2 ;;
      *) fail "Usage: install.sh [--version vYYYY.MDD.N] [--prefix DIRECTORY]" ;;
    esac
  done
  case "$prefix" in ''|-*) fail "HOME or a valid --prefix is required" ;; esac

  for command in curl tar gzip awk grep mktemp; do
    command -v "$command" >/dev/null 2>&1 || fail "A required installation tool is missing"
  done
  if command -v sha256sum >/dev/null 2>&1; then
    checksum=sha256sum
  elif command -v shasum >/dev/null 2>&1; then
    checksum=shasum
  else
    fail "A SHA-256 checksum tool is required"
  fi

  case "$(uname -s)/$(uname -m)" in
    Darwin/arm64) target=darwin_arm64 ;;
    Linux/x86_64) target=linux_amd64 ;;
    Linux/aarch64|Linux/arm64) target=linux_arm64 ;;
    *) fail "Unsupported platform" ;;
  esac

  release=https://github.com/soulbah/douve/releases
  if [ -z "$version" ]; then
    if ! resolved=$(curl -q -fsSLI --proto '=https' --proto-redir '=https' --max-time 60 \
      -o /dev/null -w '%{url_effective}' "$release/latest" 2>/dev/null); then
      fail "Unable to determine the latest release"
    fi
    case "$resolved" in
      "$release"/tag/*) version=${resolved#"$release"/tag/} ;;
      *) fail "Unexpected latest release location" ;;
    esac
  fi
  if ! printf '%s\n' "$version" | LC_ALL=C grep -Eq \
    '^v[1-9][0-9]{3}\.(1[0-2]|[1-9])(0[1-9]|[12][0-9]|3[01])\.[1-9][0-9]*$'; then
    fail "Invalid release version"
  fi
  calendar=${version#v}
  year=${calendar%%.*}
  monthday=${calendar#*.}
  monthday=${monthday%%.*}
  month=${monthday%??}
  day=${monthday#"$month"}
  day=${day#0}
  case "$month" in
    1|3|5|7|8|10|12) max_day=31 ;;
    4|6|9|11) max_day=30 ;;
    2)
      max_day=28
      if [ "$((year % 4))" -eq 0 ] && { [ "$((year % 100))" -ne 0 ] || [ "$((year % 400))" -eq 0 ]; }; then
        max_day=29
      fi ;;
  esac
  [ "$day" -le "$max_day" ] || fail "Invalid release date"

  name="douve_${version#v}_${target}.tar.gz"
  tmp=$(mktemp -d "${TMPDIR:-/tmp}/douve-install.XXXXXXXX" 2>/dev/null) || fail "Unable to create temporary directory"
  archive_tmp=
  binary_tmp=
  # Invoked by the exit trap.
  # shellcheck disable=SC2329
  cleanup() {
    cleanup_failed=
    if [ -n "$archive_tmp" ] && ! rm -f "$archive_tmp" 2>/dev/null; then cleanup_failed=1; fi
    if [ -n "$binary_tmp" ] && ! rm -f "$binary_tmp" 2>/dev/null; then cleanup_failed=1; fi
    if ! rm -rf "$tmp" 2>/dev/null; then cleanup_failed=1; fi
    if [ -n "$cleanup_failed" ]; then
      echo "Unable to remove installation temporary files" >&2
    fi
  }
  trap cleanup 0
  trap 'exit 1' 1 2 15

  for asset in SHA256SUMS "$name"; do
    if ! (ulimit -f 262144 && curl -q -fsSL --proto '=https' --proto-redir '=https' --max-time 120 \
      --max-filesize 134217728 -o "$tmp/$asset" "$release/download/$version/$asset") 2>/dev/null; then
      fail "Unable to download the release assets"
    fi
  done
  [ -f "$tmp/SHA256SUMS" ] && [ -f "$tmp/$name" ] || fail "Missing release assets"
  sums_size=$(wc -c < "$tmp/SHA256SUMS" 2>/dev/null) || fail "Unable to inspect release assets"
  archive_size=$(wc -c < "$tmp/$name" 2>/dev/null) || fail "Unable to inspect release assets"
  [ "$sums_size" -le 65536 ] && [ "$archive_size" -le 134217728 ] || fail "Download exceeds size limit"
  if ! expected=$(LC_ALL=C awk -v file="$name" '
    $2 == file { count++; hash = $1; if ($0 != $1 "  " file) invalid = 1 }
    END {
      if (invalid || count != 1 || length(hash) != 64 || hash !~ /^[[:xdigit:]]+$/) exit 1
      print tolower(hash)
    }' < "$tmp/SHA256SUMS" 2>/dev/null); then
    fail "Missing or duplicate archive checksum"
  fi
  if [ "$checksum" = sha256sum ]; then
    actual=$(sha256sum "$tmp/$name" 2>/dev/null) || fail "Unable to calculate archive checksum"
  else
    actual=$(shasum -a 256 "$tmp/$name" 2>/dev/null) || fail "Unable to calculate archive checksum"
  fi
  actual=${actual%% *}
  [ "$actual" = "$expected" ] || fail "Archive checksum mismatch"

  if ! (ulimit -f 262144 && gzip -dc "$tmp/$name" > "$tmp/archive.tar") 2>/dev/null; then
    fail "Unable to decompress archive within size limit"
  fi
  if ! (ulimit -f 262144 && tar -tf "$tmp/archive.tar" > "$tmp/entries") 2>/dev/null; then
    fail "Unable to inspect archive"
  fi
  if ! awk 'NR > 10000 { bad = 1; exit } $0 == "douve" { count++ }
    END { if (bad || count != 1) exit 1 }' "$tmp/entries"; then
    fail "Invalid binary entry"
  fi
  if ! (ulimit -f 262144 && tar -xOf "$tmp/archive.tar" douve > "$tmp/douve") 2>/dev/null; then
    fail "Unable to extract binary"
  fi
  [ -s "$tmp/douve" ] || fail "Archive does not contain a binary"

  bin_dir=$prefix/bin
  share_dir=$prefix/share/douve
  mkdir -p "$bin_dir" "$share_dir" 2>/dev/null || fail "Unable to create installation directories"
  [ ! -d "$bin_dir/douve" ] && [ ! -d "$share_dir/$name" ] || fail "Invalid installation destination"
  archive_tmp=$(mktemp "$share_dir/.douve-XXXXXXXX" 2>/dev/null) || fail "Unable to prepare archive installation"
  binary_tmp=$(mktemp "$bin_dir/.douve-XXXXXXXX" 2>/dev/null) || fail "Unable to prepare binary installation"
  if ! cp "$tmp/$name" "$archive_tmp" 2>/dev/null || ! chmod 644 "$archive_tmp" 2>/dev/null; then
    fail "Unable to prepare archive"
  fi
  if ! cp "$tmp/douve" "$binary_tmp" 2>/dev/null || ! chmod 755 "$binary_tmp" 2>/dev/null; then
    fail "Unable to prepare binary"
  fi
  mv -f "$archive_tmp" "$share_dir/$name" 2>/dev/null || fail "Unable to retain archive"
  archive_tmp=
  mv -f "$binary_tmp" "$bin_dir/douve" 2>/dev/null || fail "Unable to install binary"
  binary_tmp=
  echo "Douve installed successfully"
)

main "$@"
