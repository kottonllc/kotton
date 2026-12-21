#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# Which pull requests change text alone, and so do not run `windows` and `suite`.
#
# A change to text alone cannot change what a build or a test does, so the two long checks have
# nothing to say about it. `lint` and `signoff` still run on every pull request: they are the
# checks that read text. "Text alone" fails closed:
#
#   - The list (`.github/text-only.txt`) names pages by exact path: no pattern, so nothing joins
#     it without being named, and a file added later is not on it until someone lists it.
#   - A pull request is text alone when every path its whole diff touches (from the merge base
#     with its base to its head, so a merge of `main` into the branch is judged by everything
#     the branch brings, not by its last commit) is on the list, as a plain file both before
#     and after. A rename counts as both its paths. No path, or any doubt, runs everything.
#   - The rule that judges a pull request is the base's: the workflows read this script and the
#     list from the base commit, never from the pull request, so a change to either is judged
#     by the rule it is changing (and, being under `.github/`, runs everything).
#   - `check` (in `just lint`) holds the list to the tree: each entry an exact, tracked, plain
#     `.md` file under no directory a build, test or check reads as input, and named by no line
#     of the tree's code, scripts or settings that is not a comment.
#
# `check` finds a reader by the page's name, and a test that walks a directory is not one it
# finds, so whoever adds a page reads the tree for walks over its directory.
#
# Usage:
#   text-only.sh decide BASE HEAD   exit 0 when the change is text alone, 1 when everything runs
#   text-only.sh check [LIST]       exit 1 naming each entry of the list that is not text
#   text-only.sh self-test          the planted forms, each answered as it must be

set -u

LIST=.github/text-only.txt

# A path with one of these as a directory is an input to a build, a test or a check, or ships in
# a release: never text, whatever its extension.
INPUT_DIRS="xtask .github tests fixtures schemas vectors release"

# The list's entries: comments and blank lines dropped, carriage returns removed, nothing else
# changed (an entry with a space in it is refused by `check`, not trimmed into another).
entries() {
    tr -d '\r' | sed -e '/^[[:space:]]*#/d' -e '/^[[:space:]]*$/d'
}

# decide BASE HEAD: 0 when every path the change touches is on BASE's list; 1 otherwise, or
# when anything cannot be read.
decide() {
    local base=${1:-} head=${2:-} list tmp meta path old new n=0 why=""
    if [ -z "$base" ] || [ -z "$head" ]; then
        echo "not a pull request (no base or no head): everything runs"
        return 1
    fi
    if ! git cat-file -e "$base:$LIST" 2>/dev/null; then
        echo "the base ($base) has no $LIST: everything runs"
        return 1
    fi
    list=$(git show "$base:$LIST" | entries)
    tmp=$(mktemp) || return 1
    if ! git diff --no-renames --no-ext-diff --no-textconv --raw -z "$base...$head" >"$tmp"; then
        rm -f "$tmp"
        echo "cannot diff $base...$head: everything runs"
        return 1
    fi
    while IFS= read -r -d '' meta && IFS= read -r -d '' path; do
        n=$((n + 1))
        old=${meta%% *}
        old=${old#:}
        new=${meta#* }
        new=${new%% *}
        case "$path" in
            *$'\n'*) why="a path with a line break in it"; break ;;
        esac
        if ! { [ "$old" = 100644 ] || [ "$old" = 000000 ]; } || ! { [ "$new" = 100644 ] || [ "$new" = 000000 ]; }; then
            why="$path is not a plain file (mode $old -> $new)"
            break
        fi
        if ! printf '%s\n' "$list" | grep -qxF -e "$path"; then
            why="$path is not on the base's $LIST"
            break
        fi
    done <"$tmp"
    rm -f "$tmp"
    if [ -n "$why" ]; then
        echo "not text alone: $why: everything runs"
        return 1
    fi
    if [ "$n" = 0 ]; then
        echo "no path changed: everything runs"
        return 1
    fi
    echo "text alone: each of the $n path(s) the change touches is on the base's $LIST:"
    git diff --no-renames --name-only "$base...$head" | sed 's/^/  /'
    return 0
}

# Why an entry is not text, or nothing.
refuse_entry() {
    local e=$1 seg mode rest
    case "$e" in
        *[\*\?\[]*) echo "a pattern: the list names exact paths, so nothing joins it unnamed"; return ;;
        *[[:space:]\\]*) echo "holds a space or a backslash: an entry is one exact path"; return ;;
        /* | ./* | ../* | */./* | */../* | */. | */.. | */) echo "not a plain path from the root of the tree"; return ;;
    esac
    case "$e" in
        *.md) ;;
        *) echo "not a .md page"; return ;;
    esac
    rest=$e
    while [ "${rest#*/}" != "$rest" ]; do
        seg=${rest%%/*}
        rest=${rest#*/}
        case " $INPUT_DIRS " in
            *" $seg "*) echo "under a $seg/ directory, which a build, test or check reads as input"; return ;;
        esac
    done
    mode=$(git ls-files -s -- ":(literal)$e" | awk -v p="$e" '{ m = $1; sub(/^[^\t]*\t/, ""); if ($0 == p) print m }')
    if [ -z "$mode" ]; then
        echo "not a file the tree tracks"
    elif [ "$mode" != 100644 ]; then
        echo "not a plain file (mode $mode)"
    fi
}

# The lines that name an entry's file and are not comments: in every tracked file but the pages
# (*.md), this list and this script, and xtask (whose checks run in `lint` alone, which runs on
# every pull request), plus xtask's `include_str!`/`include_bytes!`, which every build of it
# reads. A file's name, not its path: `include_str!("../README.md")` names no directory.
readers() {
    local b=${1##*/}
    git grep -I -n -F -e "$b" -- . ':(exclude,glob)**/*.md' ':(exclude)xtask' \
        ":(exclude,literal)$LIST" ':(exclude,literal).github/text-only.sh' |
        awk '{
            i = index($0, ":"); path = substr($0, 1, i - 1); rest = substr($0, i + 1)
            j = index(rest, ":"); text = substr(rest, j + 1)
            sub(/^[ \t]+/, "", text)
            if (path ~ /\.rs$/) { if (text ~ /^\/\//) next }
            else if (text ~ /^#/) next
            print
        }'
    git grep -I -n -F -e "$b" -- xtask | grep -E 'include_(str|bytes)!'
    return 0
}

# check [LIST]: 0 when every entry is text; 1 naming each that is not.
check() {
    local list=${1:-$LIST} e why hits seen="" bad=0 n=0
    cd "$(git rev-parse --show-toplevel)" || return 1
    if [ ! -f "$list" ]; then
        echo "text-only: there is no $list"
        return 1
    fi
    while IFS= read -r e; do
        n=$((n + 1))
        why=$(refuse_entry "$e")
        if [ -z "$why" ] && printf '%s\n' "$seen" | grep -qxF -e "$e"; then
            why="listed twice"
        fi
        if [ -n "$why" ]; then
            echo "  $e: $why"
            bad=1
            continue
        fi
        seen="$seen
$e"
        hits=$(readers "$e")
        if [ -n "$hits" ]; then
            echo "  $e: named by a line a build or test may read, so not text:"
            printf '%s\n' "$hits" | sed 's/^/      /'
            bad=1
        fi
    done < <(entries <"$list")
    if [ "$bad" != 0 ]; then
        echo "text-only: $list names a path that is not text (above). A pull request touching only"
        echo "listed paths skips windows and suite, so the list holds only pages no build or test reads:"
        echo "take the entry off the list, or stop the code naming it."
        return 1
    fi
    echo "text-only: OK - $n page(s) on $list, each an exact, tracked, plain .md file that no build or test names"
    return 0
}

# self-test: the planted forms, in a repository of their own.
self_test() {
    local me dir fails=0
    me=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/$(basename "${BASH_SOURCE[0]}")
    dir=$(mktemp -d) || return 1
    # shellcheck disable=SC2064
    trap "rm -rf '$dir'" RETURN
    g() { git -C "$dir" -c user.name=t -c user.email=t@example.invalid -c commit.gpgsign=false "$@" >/dev/null 2>&1; }
    want() { # want NAME EXPECTED-EXIT COMMAND...
        local name=$1 expected=$2 got out
        shift 2
        out=$("$@" 2>&1)
        got=$?
        if [ "$got" = "$expected" ]; then
            echo "  ok    $name (exit $got)"
        else
            echo "  FAIL  $name: exit $got, wanted $expected"
            printf '%s\n' "$out" | sed 's/^/          /'
            fails=$((fails + 1))
        fi
    }
    in_dir() { (cd "$dir" && "$@"); }

    g init -q -b main
    mkdir -p "$dir/src" "$dir/docs" "$dir/tests/fixtures" "$dir/.github/workflows"
    printf '[package]\nname = "t"\n' >"$dir/Cargo.toml"
    printf '// a comment may name docs/note.md\n#![doc = include_str!("../docs/read.md")]\n' >"$dir/src/lib.rs"
    printf '# a comment may name README.md\nlint:\n    true\n' >"$dir/Justfile"
    for f in README.md docs/note.md docs/read.md docs/also.md tests/fixtures/case.md; do
        echo "a page" >"$dir/$f"
    done
    echo "on: pull_request" >"$dir/.github/workflows/w.yml"
    cp "$me" "$dir/.github/text-only.sh"
    printf '# pages\nREADME.md\ndocs/note.md\ndocs/also.md\n' >"$dir/$LIST"
    g add -A
    g commit -q -m base

    echo "check: the list as written"
    want "README.md, docs/note.md and docs/also.md are text" 0 in_dir bash .github/text-only.sh check
    echo "check: planted entries, each refused"
    local planted
    for planted in Cargo.toml src/lib.rs 'docs/*.md' 'docs/*' '*.md' docs docs/ docs/read.md \
        tests/fixtures/case.md .github/workflows/w.yml docs/missing.md ./README.md ' README.md' docs/note.md; do
        cp "$dir/$LIST" "$dir/list.keep"
        printf '%s\n' "$planted" >>"$dir/$LIST"
        want "planted \`$planted\`" 1 in_dir bash .github/text-only.sh check
        mv "$dir/list.keep" "$dir/$LIST"
    done
    echo "check: a listed page that code starts to read"
    cp "$dir/src/lib.rs" "$dir/lib.keep"
    echo 'pub fn f() { let _ = std::fs::read("docs/note.md"); }' >>"$dir/src/lib.rs"
    want "docs/note.md read by src/lib.rs" 1 in_dir bash .github/text-only.sh check
    mv "$dir/lib.keep" "$dir/src/lib.rs"

    local base
    base=$(git -C "$dir" rev-parse HEAD)
    case_of() { # case_of NAME EXPECTED SETUP: SETUP runs on a branch off base; decide base..branch
        local name=$1 expected=$2
        shift 2
        g checkout -q -B "c" "$base"
        (cd "$dir" && "$@") >/dev/null 2>&1
        g add -A
        g commit -q -m change
        want "$name" "$expected" in_dir bash .github/text-only.sh decide "$base" "$(git -C "$dir" rev-parse HEAD)"
    }
    echo "decide: sample changes"
    case_of "a docs-only change skips" 0 sh -c 'echo more >> docs/note.md; echo more >> README.md'
    case_of "a Rust change runs everything" 1 sh -c 'echo "// x" >> src/lib.rs'
    case_of "a workflow change runs everything" 1 sh -c 'echo "# x" >> .github/workflows/w.yml'
    case_of "a docs and Rust change runs everything" 1 sh -c 'echo more >> docs/note.md; echo "// x" >> src/lib.rs'
    case_of "a page that is not listed runs everything" 1 sh -c 'echo more >> docs/read.md'
    case_of "a new page runs everything" 1 sh -c 'echo new > docs/new.md'
    case_of "a new page listed in the same change runs everything" 1 sh -c 'echo new > docs/new.md; echo docs/new.md >> .github/text-only.txt'
    case_of "a change to this script runs everything" 1 sh -c 'echo "# x" >> .github/text-only.sh'
    case_of "a listed page deleted skips" 0 sh -c 'rm docs/also.md'
    case_of "Rust moved onto a listed path runs everything" 1 sh -c 'rm docs/also.md; mv src/lib.rs docs/also.md'
    case_of "a listed page made executable runs everything" 1 sh -c 'chmod +x docs/note.md'
    case_of "a listed page made a link runs everything" 1 sh -c 'rm docs/note.md; ln -s ../src/lib.rs docs/note.md'
    case_of "no change runs everything" 1 true
    g checkout -q -B c "$base"
    g commit -q --allow-empty -m nothing
    want "an empty commit runs everything" 1 in_dir bash .github/text-only.sh decide "$base" "$(git -C "$dir" rev-parse HEAD)"

    echo "decide: a merge of main into a branch is judged by the branch's whole diff"
    g checkout -q -B main "$base"
    echo "// on main" >>"$dir/src/lib.rs"
    g commit -q -am "main moves"
    local main1
    main1=$(git -C "$dir" rev-parse HEAD)
    g checkout -q -B docs "$base"
    echo more >>"$dir/docs/note.md"
    g commit -q -am "a page"
    g merge -q --no-ff -m "merge main" main
    want "docs branch with main merged in skips" 0 in_dir bash .github/text-only.sh decide "$main1" "$(git -C "$dir" rev-parse HEAD)"
    g checkout -q -B mixed "$base"
    echo "// x" >>"$dir/src/lib.rs"
    g commit -q -am "code"
    echo more >>"$dir/docs/note.md"
    g commit -q -am "then a page"
    want "code then a page, judged by the whole diff, runs everything" 1 in_dir bash .github/text-only.sh decide "$base" "$(git -C "$dir" rev-parse HEAD)"

    echo "decide: what it cannot read"
    want "no base runs everything" 1 in_dir bash .github/text-only.sh decide "" "$main1"
    want "a base that is not a commit runs everything" 1 in_dir bash .github/text-only.sh decide 0000000000000000000000000000000000000000 "$main1"
    g checkout -q --orphan bare
    g rm -q -rf .
    echo x >"$dir/README.md"
    g add -A
    g commit -q -m "no list"
    local bare
    bare=$(git -C "$dir" rev-parse HEAD)
    echo more >>"$dir/README.md"
    g commit -q -am "a page"
    want "a base with no list runs everything" 1 in_dir bash "$me" decide "$bare" "$(git -C "$dir" rev-parse HEAD)"

    if [ "$fails" != 0 ]; then
        echo "text-only self-test: $fails case(s) answered wrongly"
        return 1
    fi
    echo "text-only self-test: OK - every planted form answered as it must be"
    return 0
}

case "${1:-}" in
    decide) shift; decide "$@" ;;
    check) shift; check "$@" ;;
    self-test) self_test ;;
    *) echo "usage: text-only.sh decide BASE HEAD | check [LIST] | self-test" >&2; exit 2 ;;
esac
