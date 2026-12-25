resolve "$1"
stage=$2 limit=$3

[ -e "$path" ] || fail missing "'$path' does not exist"
[ -r "$path" ] || fail denied "cannot read '$path': permission denied"
if [ ! -d "$path" ]; then
    say "file|0|0|$path"
    exit 0
fi
[ -x "$path" ] || fail denied "cannot read '$path': permission denied"
[ "$path" != / ] || fail conflict "the whole root filesystem cannot be copied"
command -v tar >/dev/null || fail notar "the VM has no 'tar' command"

used=$(du -sk --apparent-size "$path" 2>/dev/null | tail -n 1 | cut -f 1)
if [ "${used:-0}" -gt "$((limit / 1024))" ]; then
    fail large "'$path' is larger than the 2 GiB transfer limit"
fi

trap 'rm -rf "$stage"' EXIT
trap 'exit 1' HUP INT TERM
mkdir -m 700 "$stage" || fail command "cannot create the temporary folder '$stage'"

deref=
tar_has --hard-dereference && deref=--hard-dereference
tar $deref --exclude="${stage##*/}" -cf "$stage/archive" -C "$path" .
code=$?
if [ "$code" -gt 1 ] || { [ "$code" -eq 1 ] && [ -z "$deref" ]; }; then
    fail command "cannot archive '$path'"
fi

mode=$(stat -L -c %a "$path") && size=$(stat -c %s "$stage/archive") ||
    fail command "cannot archive '$path'"
if [ "$size" -gt "$limit" ]; then
    fail large "'$path' is larger than the 2 GiB transfer limit"
fi
trap - EXIT
say "dir|$mode|$size|$path"
