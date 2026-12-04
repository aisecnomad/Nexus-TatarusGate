#!/usr/bin/env bash
# read_lock <file> <PREFIX_>: set each PREFIX_NAME=value line of a lock file as
# a shell variable. A lock file is data and is never sourced, so nothing in it
# can run. Each line is blank, a comment (a `#` after spaces and tabs only, as
# bash reads one), or PREFIX_NAME=value with no blank around `=` and a value
# made of letters, digits and . _ / : @ + = -. Any other line, a NUL byte
# anywhere in the file, a name without the prefix (so a lock cannot set PATH or
# BASH_ENV) or a name set twice fails the read. Release_gate.py's read_lock
# reads release.lock by the same rules.
read_lock() {
  # Ranges such as [A-Z] and the blanks trimmed below are read byte by byte,
  # whatever the caller's locale.
  local LC_ALL=C
  local file="${1:?read_lock: lock file}" prefix="${2:?read_lock: name prefix}"
  local line name value seen=" "
  if [[ ! "$prefix" =~ ^[A-Z][A-Z0-9_]*_$ ]]; then
    echo "read_lock: bad prefix: $prefix" >&2
    return 2
  fi
  # `read` drops a NUL byte, so a line with one would be read as the line without it, and git
  # shows a file that has one as binary, with no diff for a reviewer to read.
  if IFS= read -r -d '' _ < "$file"; then
    echo "$file: refused: the file has a NUL byte" >&2
    return 1
  fi
  while IFS= read -r line || [ -n "$line" ]; do
    line="${line#"${line%%[!$' \t']*}"}"
    line="${line%"${line##*[!$' \t']}"}"
    case "$line" in ''|'#'*) continue ;; esac
    if [[ "$line" =~ ^([A-Z][A-Z0-9_]*)=([A-Za-z0-9._/:@+=-]+)$ ]]; then
      name="${BASH_REMATCH[1]}" value="${BASH_REMATCH[2]}"
    else
      echo "$file: refused line: $line" >&2
      return 1
    fi
    case "$name" in "$prefix"?*) ;; *)
      echo "$file: refused name: $name does not start with $prefix" >&2
      return 1 ;;
    esac
    case "$seen" in *" $name "*)
      echo "$file: refused: $name is set twice" >&2
      return 1 ;;
    esac
    seen="$seen$name "
    printf -v "$name" '%s' "$value"
  done < "$file"
}
