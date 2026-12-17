# Invoked with an explicit bootstrap request, under the owning service UID.
set -eu
umask 077
kind=$1
target=$2
shift 2
marker="${target}.bootstrap-started"

remember_bootstrap() {
    mkdir "$marker" && sync "$marker" "${target%/*}"
}

if [ -L "$target" ] || [ -L "$marker" ] || { [ -e "$marker" ] && [ ! -d "$marker" ]; }; then
    echo "invalid bootstrap path for $kind" >&2
    exit 1
fi

if [ -e "$target" ]; then
    # Existing state, including an incomplete or corrupt store, must be
    # opened by the service. It can never be replaced by a fresh seed.
    case "$kind" in
        journal) test -f "$target" ;;
        backend) test -d "$target" ;;
        *) exit 1 ;;
    esac
    if [ ! -d "$marker" ]; then remember_bootstrap; fi
    if [ "$kind" = backend ]; then exec "$@"; fi
    exit 0
fi

# Mark the attempt before initializing. State lost later, or an interrupted
# bootstrap, requires operator recovery on this claim.
if ! remember_bootstrap; then
    echo "$kind is missing after bootstrap started; inspect the retained volume" >&2
    exit 1
fi
case "$kind" in
    journal) exec "$@" init-journal --journal "$target" ;;
    backend) exec "$@" --seed /seed/records.json ;;
    *) exit 1 ;;
esac
