#!/usr/bin/env bash
# Checks that what builds the product is fixed to exact versions, so that a tag moved by someone
# else changes nothing here and two builds of a commit start from the same:
# - each action, and each reusable workflow of another repository, that a workflow or a local action
#   uses, to a commit, with its version alone in a comment beside it (# v1.2.3): Dependabot keeps
#   the comment up to date only when it ends with the version;
# - each image a Dockerfile starts from or takes files from (FROM, COPY and ADD --from, a mount's
#   from, a "# syntax=" line), each docker:// action and the container a job runs in, to a digest,
#   with its tag (name:tag@sha256:...). The digest is that of the image for every platform, which
#   this cannot tell: docs/development.md (Updates) says how to read it. So is an image named as
#   docker-image://, wherever a workflow has it;
# - each file a Dockerfile downloads (ADD of an address), to a checksum (--checksum=sha256:...), since what
#   an address gives can change;
# - the tools that three of the actions used here fetch, by what the step gives the action: the
#   emulator of docker/setup-qemu-action (image) and the builder of docker/setup-buildx-action
#   (driver-opts) to a digest, the Helm of azure/setup-helm (version) to a version;
# - an image that a script in scripts/ runs on what is published, as the scanner of
#   scripts/scan-images.sh, which the script names in a variable of its own, <name>_image=, to a
#   digest; so is the one of a default, ${NAME:-image}. One that whoever runs the script has to give,
#   ${1:?...}, is theirs;
# - a tool that such a script downloads, as the one of scripts/check-bills-of-materials.sh, which the
#   script names in a variable of its own, <name>_url=, to a checksum beside it, <name>_sha256=. That the
#   script compares it, this cannot tell.
#
# It reads the workflows in .github/workflows, every action.yml and every file named as a Dockerfile
# or Containerfile, as git lists them. A stage of the same Dockerfile and an action of this
# repository are fixed by the commit they are in. An image or an action named through a variable is
# refused: what it stands for cannot be read here, nor updated by Dependabot. So is what this does
# not read: in a workflow a line that starts with an anchor, an alias, a tag or a ?, a name with
# escapes, a uses, an image or a container between braces, and the append of
# docker/setup-buildx-action; in a Dockerfile a here-document, another escape character and a first
# line in JSON. It reads a workflow line by line and not as YAML, for the way the files here are
# written: one written on purpose to mislead it may, and is for whoever reviews the change to see.
#
# It leaves out what the runner itself brings, and the images that only run beside the tests, a job's services and those that a step or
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
  # Files are read as ./name, since awk would take a name with a = for an assignment.
  function found(line, what) { if (what != "") print substr(FILENAME, 3) ":" line ": " what }
  # A byte order mark, which the readers of these files skip.
  FNR == 1 { sub(/^\357\273\277/, "") }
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
      if (action ~ /^\.\//) { print substr(FILENAME, 3) ":" NR "\tlocal\t" action; return "" }
      at = index(action, "@")
      if (action !~ /^[A-Za-z0-9_.-]+\/[^@ ]+@[0-9a-f]+$/ || !is_hex(substr(action, at + 1), 40))
        return (action == "" ? "uses" : action) \
          " is not fixed by its commit: write owner/name@<commit> # <version>"
      if (comment !~ /^[ \t]+#[ \t]*v?[0-9]+(\.[0-9]+)*(-[0-9A-Za-z.-]+)?[ \t]*$/)
        return action " does not say its version: write it alone in a comment beside it, as # v1.2.3"
      return ""
    }
    # What a step has to give the action it uses for the tool it fetches to be fixed: missing says
    # it, until the step gives it.
    function tool_of(action) {
      sub(/@.*$/, "", action)
      # GitHub takes the name in any case.
      action = tolower(action)
      if (action == "docker/setup-qemu-action")
        missing = "does not fix its image: give it after uses, in with, image: name:tag@sha256:..."
      else if (action == "docker/setup-buildx-action")
        missing = "does not fix its builder: give it after uses, in with, " \
          "driver-opts: image=name:tag@sha256:..."
      else if (action == "azure/setup-helm")
        missing = "does not fix its version: give it after uses, in with, version: v1.2.3"
      else return
      tool = action
      tool_line = NR
      tool_indent = indent
      in_with = 0
    }
    function tool_input(key,   value) {
      if (tool ~ /qemu/ && key ~ /^image:/) found(NR, image_problem(value_of(key)))
      else if (tool ~ /buildx/ && key ~ /^driver-opts:.*image=/) {
        value = value_of(key)
        sub(/^(.*,)?image=/, "", value)
        sub(/,.*$/, "", value)
        found(NR, image_problem(value))
      } else if (tool ~ /helm/ && key ~ /^version:/ && value_of(key) ~ /^v[0-9]+\.[0-9]+\.[0-9]+$/) ;
      else return
      missing = ""
    }
    function tool_ends() {
      if (missing != "") found(tool_line, tool " " missing)
      missing = ""
    }
    { sub(/\r$/, "") }
    /\r/ { found(NR, "a carriage return within a line, which this check does not read") }
    /^[ \t]*$/ { next }
    {
      match($0, /^ */)
      indent = RLENGTH
      if ($0 !~ /^ *#/) {
        text = $0
        while (match(text, /docker-image:\/\/[^ \t"\047,}]*/)) {
          found(NR, image_problem(substr(text, RSTART + 15, RLENGTH - 15)))
          text = substr(text, RSTART + RLENGTH)
        }
      }
      # The text of a block (run: |) goes on while its lines are indented more than its key.
      if (block != "" && indent > block) next
      block = ""
      if ($0 ~ /^ *#/) next
      if (missing != "" && indent < tool_indent) tool_ends()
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

      if (missing != "" && indent == tool_indent) in_with = key ~ /^with:/
      else if (missing != "" && in_with) tool_input(key)

      if (key ~ /^([&*!]|\?([ \t]|$))/ || key ~ /(^|[{,[][ \t]*)"[^"]*\\[^"]*"[ \t]*:/) {
        found(NR, "starts with an anchor, an alias, a tag or a ?, or has a name with escapes, " \
          "which this check does not read")
      } else if (key ~ /^(uses[ \t]*:([ \t]|$)|["\047]uses["\047][ \t]*:)/) {
        value = value_of(key)
        found(NR, action_problem(value))
        tool_of(value)
      } else if (key ~ /^append[ \t]*:/) {
        found(NR, "append adds builders of its own, which this check does not read")
      } else if (key ~ /[{,[][ \t]*["\047]?(uses|image|container)["\047]?[ \t]*:/) {
        found(NR, "each uses, image or container is to be on a line of its own, for this check to read it")
      } else if (key ~ /^(container[ \t]*:([ \t]|$)|["\047]container["\047][ \t]*:)/) {
        value = value_of(key)
        if (value == "") container = indent
        else found(NR, image_problem(value))
      } else if (container != "" && key ~ /^["\047]?image["\047]?[ \t]*:/) {
        found(NR, image_problem(value_of(key)))
      } else if (FILENAME ~ /(^|\/)action\.ya?ml$/ && key ~ /^["\047]?image["\047]?[ \t]*:/) {
        value = value_of(key)
        sub(/^docker:\/\//, "", value)
        # A Dockerfile, by the names that are checked, is read as such.
        if (value ~ /[:@]/ || tolower(value) !~ /(^|\/)(dockerfile|containerfile)([._-][^\/]*)?$/) found(NR, image_problem(value))
      }
    }
    END { tool_ends() }
  ' "./$1"
}

# dockerfile_problems FILE: what the Dockerfile FILE does not fix, a line each.
dockerfile_problems() {
  awk "$image_check"'
    # A stage before this one, by its name or its number, needs no digest.
    function source_problem(name) {
      if (tolower(name) in stage || (name ~ /^[0-9]+$/ && name + 0 < stages - 1)) return ""
      return image_problem(name)
    }
    function instruction(text, line,   words, word, i, option, name, checksum) {
      if (text ~ /(^|[^<])<<[^<]/)
        found(line, "has a here-document, which this check does not read: copy a file instead")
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
      checksum = 0
      for (; i <= words && word[i] ~ /^--/; i++) {
        option = word[i]
        if (option ~ /^--checksum=sha256:/ && is_hex(substr(option, 19), 64)) checksum = 1
        if (option ~ /^--from=/) found(line, source_problem(substr(option, 8)))
        else if (option ~ /^--mount=/) {
          gsub(/["\047]/, "", option)
          if (match(tolower(option), /[=,]from=[^,]*/))
            found(line, source_problem(substr(option, RSTART + 6, RLENGTH - 6)))
        }
      }
      if (name != "ADD") return
      # The last is where the files go.
      for (; i < words; i++) {
        option = word[i]
        gsub(/[]["\047,]/, "", option)
        if (option ~ /\$/) found(line, option " goes through a variable: write what it adds itself")
        else if (option ~ /(:\/\/|^git@)/ && !checksum)
          found(line, option " is not fixed to its checksum: write ADD --checksum=sha256:...")
      }
    }
    { sub(/\r$/, "") }
    /^[ \t]*#/ || (started == "" && /^\/\//) {
      if (started == "" && tolower($0) ~ /^[ \t]*#[ \t]*escape[ \t]*=/)
        found(NR, "sets another escape character, which this check does not read")
      if (started == "" && match(tolower($0), /^[ \t]*(#|\/\/)[ \t]*syntax[ \t]*=[ \t]*/)) {
        value = substr($0, RLENGTH + 1)
        sub(/[ \t]+$/, "", value)
        found(NR, image_problem(value))
      }
      next
    }
    /^[ \t]*$/ { next }
    started == "" && /^[ \t]*\{/ { found(NR, "a first line in JSON, which this check does not read") }
    {
      if (!continued) { sub(/^[ \t]+/, ""); started = NR; text = "" }
      # As Docker does, with nothing between the two lines: a word can go on in the next.
      text = text $0
      continued = sub(/\\[ \t]*$/, "", text)
      if (!continued) instruction(text, started)
    }
    END { if (continued) instruction(text, started) }
  ' "./$1"
}

mapfile -d '' -t files < <(git ls-files -z --cached --others --exclude-standard --deduplicate)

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
  elif [[ "${file,,}" =~ (^|/)(dockerfile|containerfile)([._-][^/]*)?$ \
    || "${file,,}" =~ [._-](dockerfile|containerfile|docker)$ ]] \
    && [[ "$file" != *.dockerignore ]]; then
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

for file in "${files[@]}"; do
  [[ "$file" =~ ^scripts/[^/]+\.sh$ && "$file" != scripts/test-* && -f "$file" ]] || continue
  grep -qE '^ *((readonly|local|export) +)?[a-z_]+_(image|url)=' "$file" || continue
  output=$(awk "$image_check"'
    { sub(/\r$/, "") }
    /^ *((readonly|local|export) +)?[a-z_]+_image=/ {
      sub(/^[^=]*=["\047]?/, "")
      # Whoever runs the script gives it.
      if ($0 ~ /^\$\{[A-Za-z0-9_]+:?\?/) next
      # The image that is taken when none is given.
      if (match($0, /^\$\{[A-Za-z0-9_]+:?[-=]/)) { $0 = substr($0, RLENGTH + 1); sub(/\}.*$/, "") }
      sub(/["\047 \t;].*$/, "")
      found(FNR, image_problem($0))
    }
    /^ *((readonly|local|export) +)?[a-z_]+_(url|sha256)=/ {
      name = $0
      sub(/=.*$/, "", name)
      sub(/^.* /, "", name)
      value = substr($0, index($0, "=") + 1)
      gsub(/["\047]/, "", value)
      sub(/[ \t;].*$/, "", value)
      if (sub(/_url$/, "", name)) address[name] = FNR
      else if (sub(/_sha256$/, "", name) && is_hex(value, 64)) checksum[name] = 1
    }
    END { for (name in address) if (!(name in checksum))
      found(address[name], name "_url is not fixed to its checksum: write " name "_sha256=... beside it") }
  ' "./$file")
  while IFS= read -r line; do
    [ -z "$line" ] || problem "$line"
  done <<< "$output"
  finish "$file"
done

[ "$workflows" -gt 0 ] || problem "there is no workflow in .github/workflows"
[ "$dockerfiles" -gt 0 ] || problem "there is no Dockerfile"
finish "$workflows workflows and $dockerfiles Dockerfiles read"

summary
