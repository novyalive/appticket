#!/usr/bin/env bash
# Checks that what builds the product is fixed to exact versions, so that a tag moved by someone
# else changes nothing here and two builds of a commit start from the same:
# - each action, and each reusable workflow of another repository, that a workflow or a local action
#   uses, to a commit, with its version alone in a comment beside it (# v1.2.3): Dependabot keeps
#   the comment up to date only when it ends with the version;
# - each image a Dockerfile starts from or takes files from (FROM, COPY and ADD --from, a mount's
#   from, a "# syntax=" line), each docker:// action and the container a job runs in, to a digest,
#   with its tag (name:tag@sha256:...). The digest is that of the image for every platform, which
#   this cannot tell: docs/development.md (Updates) says how to read it.
#
# It reads the workflows in .github/workflows, every action.yml and every file named as a Dockerfile
# or Containerfile, as git lists them. A stage of the same Dockerfile and an action of this
# repository are fixed by the commit they are in. An image or an action named through a variable is
# refused: what it stands for cannot be read here, nor updated by Dependabot. So is a `uses` written
# between braces.
#
# It leaves out the images that only run beside the tests, a job's services and those that a step or
# a script starts with docker run, and those the installs run (compose.yaml, deploy/compose and the
# chart): nothing of theirs goes into what is published.
#
# Usage:
#   bash scripts/fixed-versions.sh
#
# Environment: REPO, the repository to read (this one). Needs bash, a POSIX awk and git. It prints a
# line per file and exits with 1 when something is not fixed. scripts/test-fixed-versions.sh tests
# it.
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
# shellcheck source=scripts/cases.sh
source "$root/scripts/cases.sh"
cd "${REPO:-$root}"

# What both readers share: what is wrong with an image, or nothing.
image_check='
  function is_hex(text, long) { return length(text) == long && text ~ /^[0-9a-f]+$/ }
  function image_problem(image,   at, name) {
    if (image ~ /\$/) return image " goes through a variable: write the image itself"
    at = index(image, "@sha256:")
    if (!at || !is_hex(substr(image, at + 8), 64))
      return image " is not fixed to its digest: write name:tag@sha256:..."
    name = substr(image, 1, at - 1)
    # A colon before the last slash is that of the registry and its port.
    sub(/^.*\//, "", name)
    if (name !~ /^[^:]+:[^:]+$/) return image " does not say its tag: write name:tag@sha256:..."
    return ""
  }
  function found(line, what) { if (what != "") print FILENAME ":" line ": " what }
'

# workflow_problems FILE: what FILE, a workflow or an action, does not fix, a line each.
workflow_problems() {
  awk "$image_check"'
    # The value of the key on this line, without its comment, which is left in comment, and quotes.
    function value_of(text,   at) {
      comment = ""
      sub(/^[^:]*:[ \t]*/, "", text)
      if (text ~ /^#/) { comment = text; text = "" }
      at = match(text, /[ \t]+#/)
      if (at) { comment = substr(text, at); text = substr(text, 1, at - 1) }
      sub(/[ \t]+$/, "", text)
      if (text ~ /^".*"$/ || text ~ /^\047.*\047$/) text = substr(text, 2, length(text) - 2)
      return text
    }
    function action_problem(action,   at) {
      if (action ~ /^docker:\/\//) return image_problem(substr(action, 10))
      # Whether an action of this repository is there is seen after awk.
      if (action ~ /^\.\//) { print FILENAME ":" NR "\tlocal\t" action; return "" }
      at = index(action, "@")
      if (action !~ /^[A-Za-z0-9_.-]+\/[^@ ]+@[0-9a-f]+$/ || !is_hex(substr(action, at + 1), 40))
        return (action == "" ? "uses" : action) \
          " is not fixed by its commit: write owner/name@<commit> # <version>"
      if (comment !~ /^[ \t]+#[ \t]*v?[0-9]+(\.[0-9]+)*(-[0-9A-Za-z.-]+)?[ \t]*$/)
        return action " does not say its version: write it alone in a comment beside it, as # v1.2.3"
      return ""
    }
    { sub(/\r$/, "") }
    /^[ \t]*$/ { next }
    {
      match($0, /^ */)
      indent = RLENGTH
      # The text of a block (run: |) goes on while its lines are indented more than its key.
      if (block != "" && indent > block) next
      block = ""
      if ($0 ~ /^ *#/) next
      key = $0
      # A key after a dash is as deep as its first letter.
      while (match(key, /^ *- +/)) key = sprintf("%" RLENGTH "s", "") substr(key, RLENGTH + 1)
      match(key, /^ */)
      indent = RLENGTH
      key = substr(key, indent + 1)
      bare = key
      sub(/[ \t]+(#.*)?$/, "", bare)
      if (bare ~ /:[ \t]+[|>][0-9+-]*$/) block = indent
      if (container != "" && indent <= container) container = ""

      if (key ~ /^["\047]?uses["\047]?[ \t]*:([ \t]|$)/) {
        found(NR, action_problem(value_of(key)))
      } else if (key ~ /[{,][ \t]*["\047]?uses["\047]?[ \t]*:/) {
        found(NR, "uses is to be on a line of its own, for this check to read it")
      } else if (key ~ /^["\047]?container["\047]?[ \t]*:([ \t]|$)/) {
        value = value_of(key)
        if (value == "") container = indent
        else found(NR, image_problem(value))
      } else if (container != "" && key ~ /^["\047]?image["\047]?[ \t]*:/) {
        found(NR, image_problem(value_of(key)))
      } else if (FILENAME ~ /(^|\/)action\.ya?ml$/ && key ~ /^["\047]?image["\047]?[ \t]*:/) {
        value = value_of(key)
        sub(/^docker:\/\//, "", value)
        # A Dockerfile, by the names that are checked, is read as such.
        if (value !~ /(^|\/)(Dockerfile|Containerfile)(\.[^\/:]*)?$/) found(NR, image_problem(value))
      }
    }
  ' "$1"
}

# dockerfile_problems FILE: what the Dockerfile FILE does not fix, a line each.
dockerfile_problems() {
  awk "$image_check"'
    # A stage before this one, by its name or its number, needs no digest.
    function source_problem(name) {
      if (tolower(name) in stage || (name ~ /^[0-9]+$/ && name + 0 < stages - 1)) return ""
      return image_problem(name)
    }
    function instruction(text, line,   words, word, i, option, name) {
      words = split(text, word, /[ \t]+/)
      i = 1
      if (toupper(word[i]) == "ONBUILD") i++
      name = toupper(word[i++])
      if (name == "FROM") {
        while (i <= words && word[i] ~ /^--/) i++
        if (word[i] != "scratch" && !(tolower(word[i]) in stage)) found(line, image_problem(word[i]))
        stages++
        if (toupper(word[i + 1]) == "AS") stage[tolower(word[i + 2])] = 1
        return
      }
      for (; i <= words && word[i] ~ /^--/; i++) {
        option = word[i]
        if (option ~ /^--from=/) found(line, source_problem(substr(option, 8)))
        else if (option ~ /^--mount=/ && match(option, /[=,]from=[^,]*/))
          found(line, source_problem(substr(option, RSTART + 6, RLENGTH - 6)))
      }
    }
    { sub(/\r$/, "") }
    /^[ \t]*#/ {
      if (started == "" && match(tolower($0), /^[ \t]*#[ \t]*syntax[ \t]*=[ \t]*/)) {
        value = substr($0, RLENGTH + 1)
        sub(/[ \t]+$/, "", value)
        found(NR, image_problem(value))
      }
      next
    }
    /^[ \t]*$/ { next }
    {
      sub(/^[ \t]+/, "")
      if (started == "" || !continued) { started = NR; text = "" }
      text = text $0
      continued = sub(/[ \t]*\\[ \t]*$/, " ", text)
      if (!continued) instruction(text, started)
    }
    END { if (continued) instruction(text, started) }
  ' "$1"
}

mapfile -t files < <(git ls-files --cached --others --exclude-standard --deduplicate)

# is_local_action PATH: whether ./PATH is a workflow or an action git lists here.
is_local_action() {
  local path=${1#./} file
  path=${path%/}
  for file in "${files[@]}"; do
    case "$file" in
      "$path"|"${path:+$path/}action.yml"|"${path:+$path/}action.yaml") return 0 ;;
    esac
  done
  return 1
}

workflows=0
dockerfiles=0
for file in "${files[@]}"; do
  [ -f "$file" ] || continue
  if [[ "$file" =~ ^\.github/workflows/[^/]+\.ya?ml$ || "$file" =~ (^|/)action\.ya?ml$ ]]; then
    [[ "$file" != .github/workflows/* ]] || workflows=$((workflows + 1))
    output=$(workflow_problems "$file")
  elif [[ "$file" =~ (^|/)(Dockerfile|Containerfile)(\.[^/]*)?$ \
    || "$file" =~ \.([Dd]ockerfile|[Cc]ontainerfile)$ ]]; then
    dockerfiles=$((dockerfiles + 1))
    output=$(dockerfile_problems "$file")
  else
    continue
  fi
  while IFS= read -r line; do
    [ -n "$line" ] || continue
    if [[ "$line" =~ ^(.*)$'\tlocal\t'(.*)$ ]]; then
      is_local_action "${BASH_REMATCH[2]}" \
        || problem "${BASH_REMATCH[1]}: ${BASH_REMATCH[2]} is not in this repository, so it is not fixed"
    else
      problem "$line"
    fi
  done <<< "$output"
  finish "$file"
done

[ "$workflows" -gt 0 ] || problem "there is no workflow in .github/workflows"
[ "$dockerfiles" -gt 0 ] || problem "there is no Dockerfile"
finish "$workflows workflows and $dockerfiles Dockerfiles read"

summary
