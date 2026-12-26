#!/usr/bin/env bash
# Profile-guided build of zword and zword-mcp.
#
#   scripts/pgo-build.sh                    # dist profile for the host target
#   PGO_PROFILE=release scripts/pgo-build.sh
#   PGO_TARGET=x86_64-unknown-linux-gnu scripts/pgo-build.sh
#
# Steps:
#   1. build zword instrumented (-Cprofile-generate) with the chosen profile;
#   2. train it: whole-binary sweeps (import, sweep-prepare, sweep-run --all --workers 1) of the
#      training set below, every input from this checkout, nothing downloaded;
#   3. merge the raw profiles with the toolchain's llvm-profdata (rustup component llvm-tools);
#   4. build zword and zword-mcp with -Cprofile-use.
#
# Training set, recorded in <work>/training.txt with each input's SHA-256:
#   - the instrumented zword executable itself: a large native binary of this platform's format
#     (ELF on Linux, PE on Windows, Mach-O on macOS), built from this checkout, so the profile is
#     trained on code that is ours to redistribute. Its sweep is bounded by PGO_CANDIDATES;
#   - the committed fixtures under tests/fixtures/relocatable and tests/fixtures/macho_fixups,
#     built from the C sources next to them: ELF, Mach-O and COFF objects for x86-64 and AArch64;
#   - where the build orders its functions (PGO_ORDER_CODE), every other executable fixture too.
#     They are small, so they hardly move the profile, but they run the code for PE, Mach-O,
#     32-bit x86 and ARM images that a sweep of an ELF x86-64 binary does not reach.
# No corpus binary (system DLLs, distribution executables, firmware) is used, and no profile is
# committed: the profile is regenerated from the code it optimises on every build.
#
# PGO changes code layout and inlining only; analysis output is the same as a plain build's. The
# script checks this on the fixtures: it sweeps them with the plain and the PGO build and compares
# every result row (rows pin the content digest of every stored graph and decompilation).
#
# Environment:
#   PGO_PROFILE     cargo profile of the final build (default dist)
#   PGO_TARGET      target triple (default: the host's)
#   PGO_WORK        scratch directory (default target/pgo)
#   PGO_STORE_DIR   directory of the training and check stores and of the state directory the
#                   trained builds use (ZWORD_STATE_DIR). Default: <work>, with the user's own
#                   state directory. On Windows zword refuses a store whose folder, or a folder
#                   above it, lets another account write (a checkout on a second drive, a CI
#                   workspace), so the default there is a new folder under %LOCALAPPDATA%, removed
#                   when the script ends
#   PGO_CANDIDATES  candidates of the zword self-sweep (default 4000)
#   PGO_JOBS        cargo -j (default: cargo's)
#   PGO_CHECK       1 (default) compares plain and PGO rows on the fixtures; 0 skips it
#   PGO_FEATURES    cargo features of every build, for example mimalloc, or bench-switches
#                   for a benchmark build that reads the ZWORD_BENCH_* switches (default
#                   none; release builds set none)
#   PGO_REMAP_PATHS 1 remaps build-directory sources in every build (default 0)
#   PGO_PYTHON      Python 3 executable for PGO_REMAP_PATHS=1 (default python3)
#   PGO_PACK_RELOCS 1 (default) links Linux GNU targets with -z pack-relative-relocs (RELR): the
#                   loader reads about 0.5 MiB less relocation table at every start
#                   (benchmarks/results/speed-batch11-floor). Needs binutils 2.38 or lld 15 to link
#                   and glibc 2.36 to run; 0 leaves it out. Other targets are not affected
#   PGO_PAGE_ALIGN  1 (default) links Linux GNU targets with -z max-page-size=65536, so every
#                   segment's addresses and file offsets agree modulo 64 KiB. Linux maps code
#                   around a fault 64 KiB at a time (fault-around), aligned by address, and keeps
#                   the file in the page cache in folios aligned by offset: with the 4 KiB default
#                   the two disagree and each fault maps the two folios a window overlaps. The
#                   file is the same size and the code the same; the load address becomes a
#                   multiple of 64 KiB. 0 leaves the linker's default (AArch64 linkers already
#                   use 64 KiB). Other targets are not affected
#   PGO_ORDER_CODE  native Linux x86-64 GNU dist builds group the functions used in training with
#                   the pinned toolchain's lld: first what sweep-run uses, last what only the
#                   commands around it use. Set to 0 when using a different linker.
#   PGO_INSTALL_DIR when set, zword and zword-mcp are copied there with build-info.json (profile,
#                   PGO, features, commit, training set), the layout the benchmark harnesses read
#                   through ZWORD_BIN_DIR (peer and mainstream comparisons) or ZWORD_BIN and
#                   ZWORD_MCP_BIN (Borer gate, Ghidra comparison)
set -Eeuo pipefail
trap 'echo "pgo-build.sh: line $LINENO: command failed with exit code $?" >&2' ERR

root=$(cd "$(dirname "$0")/.." && pwd)
cd "$root"
profile=${PGO_PROFILE:-dist}
host=$(rustc -vV | sed -n 's/^host: //p')
target=${PGO_TARGET:-$host}
work=${PGO_WORK:-$root/target/pgo}
candidates=${PGO_CANDIDATES:-4000}
check=${PGO_CHECK:-1}
jobs=()
[ -n "${PGO_JOBS:-}" ] && jobs=(-j "$PGO_JOBS")
features=${PGO_FEATURES:-}
linkflags=""
case "$target" in
  *-linux-gnu*)
    [ "${PGO_PACK_RELOCS:-1}" = 1 ] && linkflags="-Clink-arg=-Wl,-z,pack-relative-relocs"
    if [ "${PGO_PAGE_ALIGN:-1}" = 1 ]; then
      linkflags="${linkflags:+$linkflags }-Clink-arg=-Wl,-z,max-page-size=65536"
    fi
    ;;
esac
[ -n "$features" ] && jobs+=(--features "$features")
exe=""
case "$target" in *windows*) exe=".exe" ;; esac
# Encode each argument independently so spaces in PGO and source paths survive.
flag_separator=$'\x1f'
base_flags=${CARGO_ENCODED_RUSTFLAGS:-}
if [ -z "${CARGO_ENCODED_RUSTFLAGS+x}" ]; then
  IFS=$' \t\n' read -r -d '' -a inherited_flags <<< "${RUSTFLAGS:-}" || true
  for flag in "${inherited_flags[@]+"${inherited_flags[@]}"}"; do
    base_flags="${base_flags:+$base_flags$flag_separator}$flag"
  done
fi
if [ -n "$linkflags" ]; then
  # One argument per flag; build-info.json lists them separated by spaces.
  base_flags="${base_flags:+$base_flags$flag_separator}${linkflags// /$flag_separator}"
fi
if [ "${PGO_REMAP_PATHS:-0}" = 1 ]; then
  path_flags=$("${PGO_PYTHON:-python3}" scripts/release-build-paths.py flags)
  base_flags="${base_flags:+$base_flags$flag_separator}$path_flags"
fi
if [ "$exe" = .exe ] && [ "${MSYS2_ENV_CONV_EXCL:-}" != '*' ]; then
  # The encoded string already contains native PGO paths and Rust remap arguments.
  export MSYS2_ENV_CONV_EXCL="${MSYS2_ENV_CONV_EXCL:+$MSYS2_ENV_CONV_EXCL;}CARGO_ENCODED_RUSTFLAGS"
fi

order_file=""
order_digest=""
cargo_build() {
  local phase_flag=$1 flags=$base_flags
  shift
  if [ -n "$phase_flag" ]; then
    flags="${flags:+$flags$flag_separator}$phase_flag"
  fi
  if [ -n "$order_file" ] && [ "$phase_flag" = "-Cprofile-use=$work/zword.profdata" ]; then
    # LTO inlines or removes many functions named by the instrumented build.
    flags+="$flag_separator-Clink-arg=-Xlinker$flag_separator-Clink-arg=--symbol-ordering-file=$order_file"
    flags+="$flag_separator-Clink-arg=-Wl,--no-warn-symbol-ordering"
  fi
  # --target keeps rustflags off build scripts and proc macros.
  CARGO_ENCODED_RUSTFLAGS="$flags" cargo build --locked --profile "$profile" --target "$target" \
    "${jobs[@]+"${jobs[@]}"}" "$@"
}

# Cargo puts the dev profile in target/<triple>/debug.
outdir=$profile
[ "$profile" = dev ] && outdir=debug

sysroot=$(rustc --print sysroot)
profdata=$(ls "$sysroot"/lib/rustlib/*/bin/llvm-profdata"$exe" 2>/dev/null | head -n1 || true)
if [ -z "$profdata" ]; then
  echo "llvm-profdata not found under $sysroot; install it with: rustup component add llvm-tools" >&2
  exit 2
fi

case "$work" in /*|[A-Za-z]:*) ;; *) work="$root/$work" ;; esac
rm -rf "$work/raw" "$work/raw-run" "$work/train" "$work/check"
mkdir -p "$work/raw" "$work/train"

order=0
if [ "$profile" = dist ] && [ "$host" = x86_64-unknown-linux-gnu ] &&
  [ "$target" = "$host" ] && [ "${PGO_ORDER_CODE:-1}" = 1 ]; then
  order=1
fi

stores=${PGO_STORE_DIR:-}
if [ -n "$stores" ]; then
  case "$stores" in /*|[A-Za-z]:*) ;; *) stores="$root/$stores" ;; esac
  rm -rf "$stores/train" "$stores/check" "$stores/state"
  mkdir -p "$stores"
  export ZWORD_STATE_DIR="$stores/state"
elif [ "$exe" = .exe ] && [ -n "${LOCALAPPDATA:-}" ] && command -v cygpath > /dev/null; then
  # %LOCALAPPDATA% gives write access to its owner, SYSTEM and Administrators only.
  stores=$(mktemp -d "$(cygpath -u "$LOCALAPPDATA")/zword-pgo-XXXXXXXX")
  stores=$(cygpath -am "$stores")
  trap 'rm -rf "$stores"' EXIT
  export ZWORD_STATE_DIR="$stores/state"
else
  stores=$work
fi
mkdir -p "$stores/train"
echo "stores: $stores"

# Runs a zword command and prints its standard output. A failing command is shown with both of
# its output streams on standard error; zword reports most errors as JSON on standard output.
# With --sweep first, exit status 1 with a reply whose status is unsupported or failed is not a
# failure: sweep-prepare and sweep-run exit 1 when the sweep is failed or unsupported (a Mach-O
# relocatable object has nothing to analyze), and that reply is printed and read like any other.
zword_reply() {
  local status=0 sweep=0
  if [ "$1" = --sweep ]; then
    sweep=1
    shift
  fi
  "$@" > "$work/command.out" 2> "$work/command.err" || status=$?
  if [ "$status" = 1 ] && [ "$sweep" = 1 ] &&
    grep -Eq '"status": *"(unsupported|failed)"' "$work/command.out"; then
    status=0
  fi
  if [ "$status" != 0 ]; then
    {
      echo "command failed with exit code $status: $*"
      echo "-- standard output"
      cat "$work/command.out"
      echo "-- standard error"
      cat "$work/command.err"
    } >&2
    return "$status"
  fi
  cat "$work/command.out"
}

echo "== instrumented build ($profile, $target)"
cargo_build "-Cprofile-generate=$work/raw" --target-dir "$work/gen" --bin zword
gen="$work/gen/$target/$outdir/zword$exe"

inputs=("$gen")
for f in tests/fixtures/relocatable/*.o tests/fixtures/relocatable/*.obj tests/fixtures/macho_fixups/*.dylib; do
  [ -f "$f" ] && inputs+=("$root/$f")
done
if [ "$order" = 1 ]; then
  while IFS= read -r f; do
    case "$f" in tests/fixtures/fuzz/*|tests/fixtures/relocatable/*|tests/fixtures/macho_fixups/*) continue ;; esac
    # ELF, PE and Mach-O files by their first bytes. A universal file is swept
    # as one of its slices, under another id, which `sweep` does not follow.
    case "$(head -c 4 "$f" | od -An -tx1 | tr -d ' \n')" in
      7f454c46|4d5a*|cffaedfe|cefaedfe) inputs+=("$root/$f") ;;
    esac
  done < <(find tests/fixtures -type f | LC_ALL=C sort)
fi

sweep() { # zword, input, store, extra prepare args...
  local z=$1 input=$2 store=$3; shift 3
  local id sweep_id reply run
  run="$work/train/$(basename "$store").run.json"
  reply=$(zword_reply "$z" import "$input" --store "$store")
  id=$(printf '%s\n' "$reply" | sed -n 's/.*"binary_id": *"\([0-9a-f]*\)".*/\1/p' | head -n1)
  [ -n "$id" ] || { printf 'import of %s printed no binary_id:\n%s\n' "$input" "$reply" >&2; return 1; }
  # sweep-prepare and sweep-run exit 1 when the sweep is failed or unsupported (a Mach-O
  # relocatable object has nothing to analyze). The reply is still read, and such an input trains
  # import and discovery only.
  reply=$(zword_reply --sweep "$z" sweep-prepare "$id" --store "$store" "$@")
  sweep_id=$(printf '%s\n' "$reply" | sed -n 's/.*"sweep_id": *"\([^"]*\)".*/\1/p' | head -n1)
  if [ -z "$sweep_id" ] || printf '%s\n' "$reply" | grep -Eq '"status": *"(unsupported|failed)"'; then
    # Inputs without native code to sweep train import and discovery only.
    echo "  $(basename "$input"): no sweep"
    return 0
  fi
  if [ "$order" = 1 ]; then
    # What the sweep itself runs is kept apart, for the function order, one
    # file per training input (numbered like its store).
    LLVM_PROFILE_FILE="$work/raw-run/$(printf %04d "${store##*/s}")-%m-%p.profraw" \
      zword_reply --sweep "$z" sweep-run "$id" "$sweep_id" --store "$store" --all --workers 1 > "$run"
  else
    zword_reply --sweep "$z" sweep-run "$id" "$sweep_id" --store "$store" --all --workers 1 > "$run"
  fi
  zword_reply "$z" sweep-page "$id" "$sweep_id" --store "$store" --limit 128 > /dev/null
  echo "  $(basename "$input"): $(sed -n 's/.*"complete": *\([0-9]*\).*/complete \1/p' "$run" | head -n1)"
}

echo "== training"
: > "$work/training.txt"
n=0
for input in "${inputs[@]}"; do
  n=$((n + 1))
  sum=$( (sha256sum "$input" 2>/dev/null || shasum -a 256 "$input") | cut -d' ' -f1)
  if [ "$input" = "$gen" ]; then
    echo "$sum zword$exe (the instrumented build itself, sweep-prepare --max-candidates $candidates)" >> "$work/training.txt"
    sweep "$gen" "$input" "$stores/train/s$n" --max-candidates "$candidates"
  else
    echo "$sum ${input#"$root"/}" >> "$work/training.txt"
    sweep "$gen" "$input" "$stores/train/s$n"
  fi
done

echo "== merge"
if [ "$order" = 1 ]; then
  "$profdata" merge -o "$work/run.profdata" "$work/raw-run"
  "$profdata" merge -o "$work/zword.profdata" "$work/raw" "$work/run.profdata"
else
  "$profdata" merge -o "$work/zword.profdata" "$work/raw"
fi
ls -l "$work/zword.profdata"

if [ "$order" = 1 ]; then
  # A page of code that is touched brings its neighbours into memory, so
  # the functions that run together are placed together:
  #   1. what sweep-run uses on the training set;
  #   2. never run in training, but part of analysis and decompilation or
  #      of the arm64 and Mach-O paths: a real binary uses some of them;
  #   3. what only the other commands use (import, planning, the parser).
  # Group 1 is ordered by the training inputs whose sweep ran each function,
  # then by symbol: code that only some inputs run (one image format, one
  # architecture, one compiler's idioms) lies together, and an input of
  # another kind leaves those pages alone. Group 3 is ordered by symbol.
  # Neither depends on counts, so small variations in them do not reshuffle
  # the order. Group 2 is ordered by the kind of input its code serves (PE,
  # then arm64, Mach-O and Go, then the x86 decoder, then the rest) and
  # inside a kind by module path: an input uses a few of these functions,
  # and by symbol they lay spread over the whole group, each one bringing in
  # the pages around it. LLVM prefixes local names with the compilation unit
  # and a semicolon.
  used() {
    "$profdata" show --all-functions --value-cutoff=1 "$1" |
      sed -nE 's/^  ([^;]*;)?([^ :]+):$/\2/p' | LC_ALL=C sort -u
  }
  used "$work/run.profdata" > "$work/sweep-run.txt"
  used "$work/zword.profdata" > "$work/trained.txt"
  test -s "$work/sweep-run.txt"
  # Each function's signature: the numbers of the training inputs whose
  # sweep-run used it, in training order.
  : > "$work/sweep-run-inputs.txt"
  last=""
  for raw in "$work"/raw-run/*.profraw; do
    input=${raw##*/}
    input=${input%%-*}
    [ "$input" = "$last" ] && continue
    last=$input
    "$profdata" merge -o "$work/input.profdata" "$work/raw-run/$input"-*.profraw
    used "$work/input.profdata" | sed "s/\$/ $input/" >> "$work/sweep-run-inputs.txt"
  done
  rm -f "$work/input.profdata"
  LC_ALL=C awk 'NR == FNR { inputs[$1] = inputs[$1] " " $2; next }
    { print (($0 in inputs) ? inputs[$0] : "~") "\t" $0 }' \
    "$work/sweep-run-inputs.txt" "$work/sweep-run.txt" |
    LC_ALL=C sort -t "$(printf '\t')" -k1,1 -k2,2 | cut -f2 > "$work/sweep-run-order.txt"
  "$profdata" show --list-below-cutoff --value-cutoff=1 "$work/zword.profdata" |
    sed -nE 's/^  ([^;]*;)?([^ :]+): \(Max = 0 .*$/\2/p' |
    LC_ALL=C awk 'tolower($0) ~ /aarch64|arm64|yaxpeax|macho|darwin|pe_eh|go_recovery|iced_x86/ ||
      /decompile|8analysis|5image|2ir|3ssa|decomp_store|5sweep|callee/' |
    LC_ALL=C sort -u |
    LC_ALL=C awk '{ lower = tolower($0)
      kind = lower ~ /pe_|coff|seh|fh4/ ? 0 :
        lower ~ /aarch64|arm64|yaxpeax|macho|darwin|objc|go_|5go/ ? 1 : lower ~ /iced/ ? 2 : 3
      path = index($0, "5zword")
      print kind "\t" (path ? substr($0, path) : "~" $0) "\t" $0 }' |
    LC_ALL=C sort -t "$(printf '\t')" -k1,1n -k2,2 -k3,3 | cut -f3 > "$work/untrained.txt"
  LC_ALL=C awk '!seen[$0]++' "$work/sweep-run-order.txt" "$work/untrained.txt" "$work/trained.txt" \
    > "$work/symbols.txt"
  order_digest=$(sha256sum < "$work/symbols.txt" | cut -d' ' -f1)
  order_file="$work/$order_digest.order"
  cp "$work/symbols.txt" "$order_file"
fi

echo "== optimized build ($profile, $target)"
cargo_build "-Cprofile-use=$work/zword.profdata" --bin zword --bin zword-mcp
out="$root/target/$target/$outdir"
echo "built $out/zword$exe and $out/zword-mcp$exe"


if [ "$check" = 1 ]; then
  echo "== plain build for the output check"
  cargo_build "" --target-dir "$work/plain" --bin zword
  plain="$work/plain/$target/$outdir/zword$exe"
  mkdir -p "$work/check" "$stores/check"
  status=0
  for input in "${inputs[@]}"; do
    [ "$input" = "$gen" ] && continue
    name=$(basename "$input")
    for build in plain pgo; do
      z=$plain; [ $build = pgo ] && z="$out/zword$exe"
      store="$stores/check/$build-$name"
      rows="$work/check/$build-$name.rows.json"
      reply=$(zword_reply "$z" import "$input" --store "$store")
      id=$(printf '%s\n' "$reply" | sed -n 's/.*"binary_id": *"\([0-9a-f]*\)".*/\1/p' | head -n1)
      [ -n "$id" ] || { printf 'import of %s printed no binary_id:\n%s\n' "$input" "$reply" >&2; exit 1; }
      # A failed or unsupported sweep exits 1; its rows are compared all the same.
      reply=$(zword_reply --sweep "$z" sweep-prepare "$id" --store "$store")
      sweep_id=$(printf '%s\n' "$reply" | sed -n 's/.*"sweep_id": *"\([^"]*\)".*/\1/p' | head -n1)
      if [ -n "$sweep_id" ]; then
        zword_reply --sweep "$z" sweep-run "$id" "$sweep_id" --store "$store" --all --workers 1 > /dev/null
        zword_reply "$z" sweep-page "$id" "$sweep_id" --store "$store" --limit 128 > "$rows"
      else
        : > "$rows"
      fi
    done
    if cmp -s "$work/check/plain-$name.rows.json" "$work/check/pgo-$name.rows.json"; then
      echo "  $name: rows identical"
    else
      echo "  $name: ROWS DIFFER" >&2
      status=1
    fi
  done
  [ $status = 0 ] || exit $status
fi

if [ -n "${PGO_INSTALL_DIR:-}" ]; then
  mkdir -p "$PGO_INSTALL_DIR"
  cp "$out/zword$exe" "$out/zword-mcp$exe" "$PGO_INSTALL_DIR/"
  cp "$work/training.txt" "$PGO_INSTALL_DIR/pgo-training.txt"
  version=$("$out/zword$exe" --version | head -n1)
  training=$( (sha256sum "$work/training.txt" 2>/dev/null || shasum -a 256 "$work/training.txt") | cut -d' ' -f1)
  cat > "$PGO_INSTALL_DIR/build-info.json" <<JSON
{"schema": "zword-build-info-v1", "version": "$version", "profile": "$profile", "pgo": true,
 "features": "$features", "target": "$target", "link_flags": "$linkflags", "rustc": "$(rustc -V)",
 "training_record_sha256": "$training", "symbol_order_sha256": "$order_digest", "built_by": "scripts/pgo-build.sh"}
JSON
  echo "installed into $PGO_INSTALL_DIR"
fi
