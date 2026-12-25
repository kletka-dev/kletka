resolve "$1"
name=$2 kind=$3 stage=$4

[ -d "$path" ] && into=1
target=$path
if [ -n "$name" ] && [ -n "$into" ]; then
    if exists "$path" && [ ! -d "$path" ]; then
        fail conflict "'$path' is not a directory"
    fi
    target=${path%/}/$name
fi

if [ "$kind" = dir ]; then
    if exists "$target" && [ ! -d "$target" ]; then
        fail conflict "'$target' exists and is not a directory"
    fi
    command -v tar >/dev/null || fail notar "the VM has no 'tar' command"
elif [ -d "$target" ]; then
    fail conflict "'$target' is a directory"
fi

near=$target
until exists "$near"; do
    near=${near%/*}
    [ -n "$near" ] || near=/
done
if [ "$near" != "$target" ] && [ ! -d "$near" ]; then
    fail conflict "'$near' is not a directory"
fi
if [ -e "$near" ] && [ ! -w "$near" ]; then
    fail denied "cannot write '$near': permission denied"
fi

if [ "$kind" = dir ]; then
    mkdir -m 700 "$stage" || fail command "cannot create the temporary folder '$stage'"
else
    parent=${target%/*}
    mkdir -p "${parent:-/}" || fail command "cannot create '$parent'"
fi
say "ok|$target"
