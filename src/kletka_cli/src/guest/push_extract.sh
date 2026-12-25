target=$1 mode=$2 stage=$3
trap 'rm -rf "$stage"' EXIT
trap 'exit 1' HUP INT TERM

new=
if [ ! -d "$target" ]; then
    parent=${target%/*}
    mkdir -p "${parent:-/}" && mkdir "$target" || fail command "cannot create '$target'"
    new=1
fi

keep=
tar_has --no-overwrite-dir && keep=--no-overwrite-dir
if ! tar $keep -xpmof "$stage/archive" -C "$target"; then
    if [ -n "$new" ]; then
        rm -rf "$target"
        fail command "cannot unpack into '$target'"
    fi
    fail command "cannot unpack into '$target'; some files may already have been replaced"
fi
if [ -n "$new" ]; then
    chmod "$mode" "$target" || fail command "cannot set the mode of '$target'"
fi
say "ok|"
