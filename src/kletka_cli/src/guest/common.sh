exec 2>&1 </dev/null
tag=$1 home=$2
shift 2

say() { printf '%s|%s|%s' "$tag" "$1" "$tag"; }

fail() {
    say "$1|$2"
    exit 1
}

exists() { [ -e "$1" ] || [ -L "$1" ]; }

tar_has() { tar --help 2>&1 | grep -q -- "$1"; }

resolve() {
    case $1 in
        /*) path=$1 ;;
        '~') path=$home/ ;;
        '~/'*) path=$home/${1#??} ;;
        *) path=$home/$1 ;;
    esac
    into=
    case $path in */ | */.) into=1 ;; esac
    while :; do
        case $path in
            */) path=${path%/} ;;
            */.) path=${path%/.} ;;
            *) break ;;
        esac
    done
    [ -n "$path" ] || path=/
}
