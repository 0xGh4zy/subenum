#!/usr/bin/env bash
set -uo pipefail

VERSION="2.0"
OUT_BASE="subenum_results"
THREADS="50"
RATE_LIMIT="150"
TIMEOUT="10"
TOOL_TIMEOUT="300"
AMASS_MINUTES="5"
CRTSH_TIMEOUT="60"
DNSX_TIMEOUT="900"
PERMUTE_LIMIT="20000"
BRUTE="false"
AGGRESSIVE="false"
NO_RESOLVE="false"
QUIET="false"
NO_COLOR="${NO_COLOR:-false}"
DOMAINS=()
RESOLVERS=""
WORDLIST=""
HTTPX_BIN=""
DNSX=""
SUBFINDER=""
ASSETFINDER=""
AMASS=""
ANEW=""
CHAOS=""
CHAOS_API_KEY=""
FINDOMAIN=""
ALTERX=""
AMASS_ENGINE_WAS_RUNNING="true"
GAU=""
WAYBACK=""
DIG=""
CURL=""
JQ=""
COLUMN=""

c_reset=""; c_red=""; c_green=""; c_yellow=""; c_blue=""; c_magenta=""; c_cyan=""; c_bold=""

setup_colors() {
  if [ "$NO_COLOR" = "true" ] || [ ! -t 2 ]; then
    return
  fi
  c_reset=$'\033[0m'; c_red=$'\033[1;31m'; c_green=$'\033[1;32m'
  c_yellow=$'\033[1;33m'; c_blue=$'\033[1;34m'; c_magenta=$'\033[1;35m'
  c_cyan=$'\033[1;36m'; c_bold=$'\033[1m'
}

log_step() { [ "$QUIET" = "true" ] && return; printf '%b[>]%b %s\n' "$c_blue" "$c_reset" "$*" >&2; }
log_info() { [ "$QUIET" = "true" ] && return; printf '%b[*]%b %s\n' "$c_cyan" "$c_reset" "$*" >&2; }
log_ok()   { [ "$QUIET" = "true" ] && return; printf '%b[+]%b %s\n' "$c_green" "$c_reset" "$*" >&2; }
log_warn() { printf '%b[!]%b %s\n' "$c_yellow" "$c_reset" "$*" >&2; }
log_err()  { printf '%b[-]%b %s\n' "$c_red" "$c_reset" "$*" >&2; }

have() { command -v "$1" >/dev/null 2>&1; }

usage() {
  cat <<EOF
${c_bold}subenum.sh v${VERSION}${c_reset} - advanced subdomain enumeration pipeline

${c_bold}USAGE${c_reset}
  ./subenum.sh -d <domain> [options]
  ./subenum.sh -l <domains.txt> [options]

${c_bold}TARGET${c_reset}
  -d, --domain <domain>     target domain (repeatable / comma separated)
  -l, --list <file>         file containing one domain per line

${c_bold}OUTPUT${c_reset}
  -o, --output <dir>        base output directory (default: $OUT_BASE)
  -q, --quiet               print only alive subdomains to stdout
      --no-color            disable colored output

${c_bold}SCAN OPTIONS${c_reset}
  -a, --aggressive          amass active, gau, waybackurls, subdomain.center
                            and alterx permutations
      --amass-time <min>    minutes amass may run, 0 disables it (default: $AMASS_MINUTES)
  -b, --brute               enable DNS bruteforce (uses -w or built-in wordlist)
  -w, --wordlist <file>     wordlist for DNS bruteforce (implies -b)
  -r, --resolvers <file>    resolver list for dnsx
      --no-resolve          skip DNS resolution (feed passive results to httpx)
  -t, --threads <n>         httpx concurrency hint (default: $THREADS)
      --rate-limit <n>      httpx max requests/second (default: $RATE_LIMIT)
      --timeout <n>         httpx per-request timeout seconds (default: $TIMEOUT)

${c_bold}PIPELINE${c_reset}
  in parallel: subfinder, assetfinder, findomain, amass, chaos, crt.sh,
  certspotter, hackertarget, anubisdb, rapiddns, urlscan, wayback
        -> anew (dedupe) -> dnsx (resolve + wildcard filter) -> httpx (live)

${c_bold}API KEYS${c_reset}
  chaos: PDCP_API_KEY, CHAOS_KEY or ~/.pdcp/credentials.yaml
  subfinder: ~/.config/subfinder/provider-config.yaml
  a source that fails prints the reason; full errors are in <output>/<domain>/logs/

${c_bold}EXAMPLES${c_reset}
  ./subenum.sh -d example.com
  ./subenum.sh -d example.com -a -b -o results
  ./subenum.sh -l scope.txt -q > all_alive.txt
EOF
}

parse_args() {
  while [ $# -gt 0 ]; do
    case "$1" in
      -o|--output|-w|--wordlist|-r|--resolvers|-t|--threads|--rate-limit|--timeout|--amass-time)
        [ -n "${2:-}" ] || { log_err "missing value for $1"; exit 1; } ;;
    esac
    case "$1" in
      -d|--domain)
        [ -n "${2:-}" ] || { log_err "missing value for $1"; exit 1; }
        IFS=',' read -r -a parts <<< "$2"
        for p in "${parts[@]}"; do DOMAINS+=("$p"); done
        shift 2 ;;
      -l|--list)
        [ -n "${2:-}" ] || { log_err "missing value for $1"; exit 1; }
        [ -r "$2" ] || { log_err "cannot read file: $2"; exit 1; }
        while IFS= read -r line || [ -n "$line" ]; do
          line="$(printf '%s' "$line" | tr -d '\r')"
          [ -n "$line" ] && DOMAINS+=("$line")
        done < "$2"
        shift 2 ;;
      -o|--output)    OUT_BASE="${2:-}"; shift 2 ;;
      -w|--wordlist)  WORDLIST="${2:-}"; BRUTE="true"; shift 2 ;;
      -r|--resolvers) RESOLVERS="${2:-}"; shift 2 ;;
      -t|--threads)   THREADS="${2:-}"; shift 2 ;;
      --rate-limit)   RATE_LIMIT="${2:-}"; shift 2 ;;
      --timeout)      TIMEOUT="${2:-}"; shift 2 ;;
      --amass-time)   AMASS_MINUTES="$2"
                      [[ "$2" =~ ^[0-9]+$ ]] || { log_err "--amass-time needs whole minutes"; exit 1; }
                      shift 2 ;;
      -b|--brute)     BRUTE="true"; shift ;;
      -a|--aggressive) AGGRESSIVE="true"; shift ;;
      --no-resolve)   NO_RESOLVE="true"; shift ;;
      -q|--quiet)     QUIET="true"; shift ;;
      --no-color)     NO_COLOR="true"; shift ;;
      -h|--help)      setup_colors; usage; exit 0 ;;
      *) log_err "unknown option: $1"; setup_colors; usage; exit 1 ;;
    esac
  done
}

find_httpx() {
  local cand help
  for cand in "$HOME/go/bin/httpx" "$(command -v httpx-toolkit 2>/dev/null)" "/usr/local/bin/httpx" "$(command -v httpx 2>/dev/null)"; do
    [ -n "$cand" ] && [ -x "$cand" ] || continue
    help="$("$cand" -h 2>&1 || true)"
    case "$help" in
      *"-status-code"*) printf '%s' "$cand"; return 0 ;;
    esac
  done
  return 1
}

resolve_tools() {
  SUBFINDER="$(command -v subfinder 2>/dev/null || true)"
  ASSETFINDER="$(command -v assetfinder 2>/dev/null || true)"
  AMASS="$(command -v amass 2>/dev/null || true)"
  DNSX="$(command -v dnsx 2>/dev/null || true)"
  ANEW="$(command -v anew 2>/dev/null || true)"
  CHAOS="$(command -v chaos 2>/dev/null || true)"
  FINDOMAIN="$(command -v findomain 2>/dev/null || true)"
  ALTERX="$(command -v alterx 2>/dev/null || true)"
  CHAOS_API_KEY="${PDCP_API_KEY:-${CHAOS_KEY:-}}"
  if [ -z "$CHAOS_API_KEY" ] && [ -r "$HOME/.pdcp/credentials.yaml" ]; then
    CHAOS_API_KEY="$(sed -nE 's/^[- ]*api-key:[[:space:]]*"?([^"[:space:]]+).*/\1/p' "$HOME/.pdcp/credentials.yaml" | head -n 1)"
  fi
  GAU="$(command -v gau 2>/dev/null || true)"
  WAYBACK="$(command -v waybackurls 2>/dev/null || true)"
  DIG="$(command -v dig 2>/dev/null || true)"
  CURL="$(command -v curl 2>/dev/null || true)"
  JQ="$(command -v jq 2>/dev/null || true)"
  COLUMN="$(command -v column 2>/dev/null || true)"
  HTTPX_BIN="$(find_httpx || true)"

  if [ "$BRUTE" = "true" ] && [ -z "$WORDLIST" ]; then
    local wl
    for wl in "/usr/share/wordlists/SecLists/Discovery/DNS/subdomains-top1million-5000.txt" \
              "/usr/share/wordlists/SecLists/Discovery/DNS/bitquark-subdomains-top100000.txt" \
              "/usr/share/wordlists/SecLists/Discovery/DNS/subdomains-top1million-20000.txt"; do
      [ -r "$wl" ] && { WORDLIST="$wl"; break; }
    done
  fi
}

check_requirements() {
  [ -n "$SUBFINDER$ASSETFINDER$AMASS" ] || { log_err "no passive enumeration tool found (subfinder/assetfinder/amass)"; exit 1; }
  [ -n "$HTTPX_BIN" ] || { log_err "no projectdiscovery httpx binary found (install httpx-toolkit)"; exit 1; }
  if [ "$NO_RESOLVE" != "true" ] && [ -z "$DNSX" ]; then
    log_warn "dnsx not found, falling back to --no-resolve (passive results sent straight to httpx)"
    NO_RESOLVE="true"
  fi
  [ -n "$CURL" ] || log_warn "curl not found: web sources disabled"
  [ -n "$JQ" ] || log_warn "jq not found: JSON web sources disabled"
  if [ "$BRUTE" = "true" ] && [ -z "$WORDLIST" ]; then
    log_warn "bruteforce requested but no wordlist found: skipping bruteforce"
    BRUTE="false"
  fi
}

clean_domain() {
  printf '%s' "$1" \
    | tr 'A-Z' 'a-z' \
    | sed -E 's#^[a-z]+://##; s#/.*$##; s#:[0-9]+$##; s#^\*\.##; s#^\.##' \
    | tr -d '[:space:]'
}

clean_stream() {
  local d="$1"
  tr 'A-Z' 'a-z' \
    | sed -E 's#^[a-z]+://##; s#/.*$##; s#:[0-9]+$##; s#^\*\.##; s#^\.##' \
    | grep -E '^[a-z0-9][a-z0-9._-]*$' \
    | grep -E "(^|\.)${d//./\\.}$" \
    | sort -u
}

# A wildcard answers for every random name. Only count real addresses: dig +short
# also prints its own timeout errors on stdout.
detect_wildcard() {
  local d r hits=0
  for r in 1 2 3; do
    d="sbenum-wc-${RANDOM}${RANDOM}.$1"
    if [ -n "$DIG" ]; then
      "$DIG" +short "$d" A 2>/dev/null | grep -qE '^[0-9]+(\.[0-9]+){3}$' && hits=$((hits + 1))
    else
      getent hosts "$d" >/dev/null 2>&1 && hits=$((hits + 1))
    fi
  done
  [ "$hits" -ge 2 ]
}

fetch() {
  "$CURL" -fsSL -A "Mozilla/5.0" --connect-timeout 10 -m "$CRTSH_TIMEOUT" \
    --retry 2 --retry-delay 3 --retry-all-errors --retry-max-time "$CRTSH_TIMEOUT" "$@"
}

src_subfinder()   { timeout "$TOOL_TIMEOUT" "$SUBFINDER" -d "$1" -all -silent -duc; }
src_assetfinder() { timeout 120 "$ASSETFINDER" --subs-only "$1"; }
src_findomain()   { timeout 120 "$FINDOMAIN" -t "$1" -q; }
src_chaos()       { PDCP_API_KEY="$CHAOS_API_KEY" timeout 120 "$CHAOS" -d "$1" -silent -duc; }
src_gau()         { timeout 180 "$GAU" --threads 5 --subs "$1"; }
src_waybackurls() { timeout 180 "$WAYBACK" "$1"; }

# amass v5 prints no names: "enum" stores them in its database and "subs" reads them back.
src_amass() {
  local args=(enum -d "$1" -timeout "$AMASS_MINUTES" -nocolor) rc
  [ "$AGGRESSIVE" = "true" ] && args+=(-active)
  timeout -k 15 "$((AMASS_MINUTES * 60 + 30))" "$AMASS" "${args[@]}" >/dev/null
  rc=$?
  timeout 60 "$AMASS" subs -names -d "$1" -nocolor || return
  [ "$rc" -eq 124 ] && rc=0   # reaching the time limit is normal, the names are already saved
  return "$rc"
}

src_crtsh()       { fetch "https://crt.sh/?q=%25.$1&output=json" | "$JQ" -r '.[].name_value? // empty'; }
src_anubis()      { fetch "https://anubisdb.com/anubis/subdomains/$1" | "$JQ" -r '.[]'; }
src_subcenter()   { fetch "https://api.subdomain.center/?domain=$1" | "$JQ" -r '.[]'; }
src_urlscan()     { fetch "https://urlscan.io/api/v1/search/?q=domain:$1&size=1000" | "$JQ" -r '.results[] | .page.domain, .task.domain | strings'; }
src_rapiddns()    { fetch "https://rapiddns.io/subdomain/$1?full=1" | sed -nE 's#.*<td>([^<]+)</td>.*#\1#p'; }
src_wayback()     { fetch "https://web.archive.org/cdx/search/cdx?url=*.$1/*&output=text&fl=original&collapse=urlkey&limit=100000"; }

src_hackertarget() {
  local body
  body="$(fetch "https://api.hackertarget.com/hostsearch/?q=$1")" || return
  case "$body" in *"API count exceeded"*) echo "daily free quota exceeded" >&2; return 1 ;; esac
  printf '%s\n' "$body" | cut -d, -f1
}

src_certspotter() {
  local after="" body page
  for page in 1 2 3 4 5; do
    body="$(fetch "https://api.certspotter.com/v1/issuances?domain=$1&include_subdomains=true&expand=dns_names${after:+&after=$after}")" || return
    printf '%s' "$body" | "$JQ" -r '.[].dns_names[]' || return
    after="$(printf '%s' "$body" | "$JQ" -r '.[-1].id // empty')"
    [ -n "$after" ] || break
  done
}

# run_source <name> <file number> <domain> <dir>: one source, with its errors kept in logs/
run_source() {
  local name="$1" num="$2" domain="$3" dir="$4"
  local raw="$dir/.tmp/$name.raw" out="$dir/Subs$num-$name.txt" log="$dir/logs/$name.log"
  local start=$SECONDS rc count reason label
  "src_$name" "$domain" > "$raw" 2> "$log"
  rc=$?
  clean_stream "$domain" < "$raw" > "$out"
  count=$(wc -l < "$out")
  label="$(printf '%-13s %6s  %4ss' "$name" "$count" "$((SECONDS - start))")"
  if [ "$rc" -eq 0 ]; then
    log_ok "$label"
    return
  fi
  if [ "$rc" -eq 124 ]; then
    reason="timed out"
  else
    reason="$(sed -E 's/\x1b\[[0-9;]*m//g' "$log" | grep -vE 'libpostal|address.?parser' | grep -E '[[:alnum:]]' | tail -n 1 | cut -c1-90)"
  fi
  log_warn "$label  ${reason:-exit code $rc}"
}

# "name:number" for every source that can run with the current tools and options
list_sources() {
  local s=()
  [ -n "$SUBFINDER" ]   && s+=(subfinder:01)
  [ -n "$ASSETFINDER" ] && s+=(assetfinder:02)
  [ -n "$AMASS" ] && [ "$AMASS_MINUTES" -gt 0 ] && s+=(amass:03)
  [ -n "$CHAOS" ] && [ -n "$CHAOS_API_KEY" ]    && s+=(chaos:05)
  [ -n "$FINDOMAIN" ]   && s+=(findomain:09)
  if [ -n "$CURL" ]; then
    s+=(hackertarget:10 rapiddns:11 wayback:12)
    [ -n "$JQ" ] && s+=(crtsh:04 certspotter:13 anubis:14 urlscan:15)
  fi
  if [ "$AGGRESSIVE" = "true" ]; then
    [ -n "$GAU" ]     && s+=(gau:06)
    [ -n "$WAYBACK" ] && s+=(waybackurls:07)
    [ -n "$CURL" ] && [ -n "$JQ" ] && s+=(subcenter:16)
  fi
  printf '%s\n' "${s[@]}"
}

collect_sources() {
  local domain="$1" dir="$2" entry pids=()
  local sources
  mapfile -t sources < <(list_sources)
  log_step "querying ${#sources[@]} sources in parallel"
  for entry in "${sources[@]}"; do
    run_source "${entry%%:*}" "${entry##*:}" "$domain" "$dir" &
    pids+=("$!")
  done
  wait "${pids[@]}"
}

# resolve_list <domain> <input> <wildcard true|false>: print the names that resolve
resolve_list() {
  local args=(-silent -duc -l "$2")
  [ "$3" = "true" ] && args+=(-wd "$1")
  [ -n "$RESOLVERS" ] && args+=(-r "$RESOLVERS")
  timeout -k 10 "$DNSX_TIMEOUT" "$DNSX" "${args[@]}" 2>>"$OUT_BASE/$1/logs/dnsx.log" | clean_stream "$1"
  [ "${PIPESTATUS[0]}" -ne 124 ] || log_warn "dnsx hit its ${DNSX_TIMEOUT}s limit, results are partial"
}

# Names guessed from a wordlist, and from permutations of what already resolved (-a)
guess_subs() {
  local domain="$1" dir="$2" wildcard="$3" count
  if [ "$BRUTE" = "true" ]; then
    log_step "bruteforce ($WORDLIST)"
    sed -E "s/\r\$//; /^[[:space:]]*(#|\$)/d; s/\$/.$domain/" "$WORDLIST" > "$dir/.tmp/brute.txt"
    resolve_list "$domain" "$dir/.tmp/brute.txt" "$wildcard" > "$dir/Subs08-brute.txt"
    count=$(wc -l < "$dir/Subs08-brute.txt")
    log_ok "bruteforce: $count"
  fi
  if [ "$AGGRESSIVE" = "true" ] && [ -n "$ALTERX" ] && [ "$wildcard" = "false" ] && [ -s "$dir/ResolvedSubs.txt" ]; then
    log_step "alterx permutations (max $PERMUTE_LIMIT)"
    "$ALTERX" -l "$dir/ResolvedSubs.txt" -enrich -limit "$PERMUTE_LIMIT" -silent -duc \
      > "$dir/.tmp/permute.txt" 2> "$dir/logs/alterx.log"
    resolve_list "$domain" "$dir/.tmp/permute.txt" "$wildcard" > "$dir/Subs17-permute.txt"
    count=$(wc -l < "$dir/Subs17-permute.txt")
    log_ok "permutations: $count"
  fi
}

merge_subs() {
  local dir="$1"
  touch "$dir/AllSubs.txt"
  cat "$dir"/Subs*.txt 2>/dev/null | sort -u > "$dir/.tmp/passive.txt"
  if [ -n "$ANEW" ]; then
    cat "$dir/.tmp/passive.txt" | "$ANEW" "$dir/AllSubs.txt" >/dev/null 2>&1
  else
    cat "$dir/AllSubs.txt" "$dir/.tmp/passive.txt" 2>/dev/null | sort -u > "$dir/.tmp/merged.txt"
    mv "$dir/.tmp/merged.txt" "$dir/AllSubs.txt"
  fi
}

resolve_subs() {
  local domain="$1" dir="$2" wildcard="false"
  if [ "$NO_RESOLVE" = "true" ]; then
    cp "$dir/AllSubs.txt" "$dir/ResolvedSubs.txt"
    return
  fi
  : > "$dir/logs/dnsx.log"
  if detect_wildcard "$domain"; then
    wildcard="true"
    log_warn "wildcard DNS detected on $domain, filtering wildcard hosts"
  fi
  log_step "dnsx resolution"
  resolve_list "$domain" "$dir/AllSubs.txt" "$wildcard" > "$dir/ResolvedSubs.txt"
  guess_subs "$domain" "$dir" "$wildcard"
  merge_subs "$dir"
  cat "$dir/ResolvedSubs.txt" "$dir"/Subs08-brute.txt "$dir"/Subs17-permute.txt 2>/dev/null \
    | sort -u > "$dir/.tmp/resolved.txt"
  mv "$dir/.tmp/resolved.txt" "$dir/ResolvedSubs.txt"
}

probe_subs() {
  local dir="$1"
  local help hx=()
  help="$("$HTTPX_BIN" -h 2>&1 || true)"
  hx=("$HTTPX_BIN" -silent -l "$dir/ResolvedSubs.txt")
  hx_supports() { case "$help" in *"$1"*) return 0 ;; *) return 1 ;; esac; }
  hx_supports "-duc"      && hx+=(-duc)
  hx_supports "-sc"       && hx+=(-sc)
  hx_supports "-title"    && hx+=(-title)
  hx_supports "-td"       && hx+=(-td)
  hx_supports "-cl"       && hx+=(-cl)
  hx_supports "-ip"       && hx+=(-ip)
  hx_supports "-location" && hx+=(-location)
  hx_supports "-rl"       && hx+=(-rl "$RATE_LIMIT")
  hx_supports "-timeout"  && hx+=(-timeout "$TIMEOUT")
  if hx_supports "-threads"; then hx+=(-threads "$THREADS"); elif hx_supports "-t "; then hx+=(-t "$THREADS"); fi
  if hx_supports "-nc"; then hx+=(-nc); elif hx_supports "-no-color"; then hx+=(-no-color); fi

  log_step "httpx probing live hosts"
  "${hx[@]}" > "$dir/AliveSubs-full.txt" 2>"$dir/logs/httpx.log"

  awk '{print $1}' "$dir/AliveSubs-full.txt" \
    | sed -E 's#^[a-z]+://##; s#/.*$##; s#:[0-9]+$##' \
    | grep -E '^[a-z0-9][a-z0-9._-]*$' \
    | sort -u > "$dir/AliveSubs.txt"

  if [ -n "$COLUMN" ] && [ -s "$dir/AliveSubs-full.txt" ]; then
    "$COLUMN" -t -s $'\t' < "$dir/AliveSubs-full.txt" > "$dir/.tmp/alive_fmt.txt" 2>/dev/null \
      && mv "$dir/.tmp/alive_fmt.txt" "$dir/AliveSubs-full.txt" || true
  fi
}

enumerate() {
  local domain="$1"
  local dir="$OUT_BASE/$domain"
  local start=$SECONDS
  mkdir -p "$dir/.tmp" "$dir/logs"
  # results of guesses from an earlier run stay in AllSubs.txt and are resolved again from there
  rm -f "$dir/Subs08-brute.txt" "$dir/Subs17-permute.txt"

  [ "$QUIET" = "true" ] || printf '\n' >&2
  log_info "target: ${c_bold}${domain}${c_reset}"
  collect_sources "$domain" "$dir"
  merge_subs "$dir"
  resolve_subs "$domain" "$dir"

  local total resolved
  total=$(wc -l < "$dir/AllSubs.txt" 2>/dev/null || echo 0)
  resolved=$(wc -l < "$dir/ResolvedSubs.txt" 2>/dev/null || echo 0)
  log_info "unique: $total | resolving: $resolved"

  if [ "$resolved" -eq 0 ]; then
    : > "$dir/AliveSubs.txt"
    : > "$dir/AliveSubs-full.txt"
    log_warn "no resolving subdomains found for $domain"
  else
    probe_subs "$dir"
  fi

  local alive
  alive=$(wc -l < "$dir/AliveSubs.txt" 2>/dev/null || echo 0)
  log_ok "live: $alive -> $dir/AliveSubs.txt ($((SECONDS - start))s)"
  rm -rf "$dir/.tmp"

  if [ "$QUIET" = "true" ]; then
    cat "$dir/AliveSubs.txt"
  fi
}

show_banner() {
  local sources mode="normal" amass_note="off"
  [ "$AGGRESSIVE" = "true" ] && mode="aggressive"
  [ "$BRUTE" = "true" ] && mode="$mode + bruteforce"
  [ -n "$AMASS" ] && [ "$AMASS_MINUTES" -gt 0 ] && amass_note="up to ${AMASS_MINUTES} min per domain"
  mapfile -t sources < <(list_sources)
  {
    printf '%b' "$c_magenta"
    cat <<'BANNER'

   ___ _   _| |__   ___ _ __  _   _ _ __ ___
  / __| | | | '_ \ / _ \ '_ \| | | | '_ ` _ \
  \__ \ |_| | |_) |  __/ | | | |_| | | | | | |
  |___/\__,_|_.__/ \___|_| |_|\__,_|_| |_| |_|
BANNER
    printf '%b  v%s - subdomain enumeration%b\n\n' "$c_reset$c_bold" "$VERSION" "$c_reset"
    printf '  %-10s %s\n' "targets"  "${#DOMAINS[@]} (${DOMAINS[*]:0:3}$([ "${#DOMAINS[@]}" -gt 3 ] && printf ' ...'))"
    printf '  %-10s %s\n' "mode"     "$mode"
    printf '  %-10s %s\n' "sources"  "${#sources[@]}: $(printf '%s ' "${sources[@]%%:*}" | fold -s -w 60 | sed '2,$s/^/             /')"
    printf '  %-10s %s\n' "amass"    "$amass_note"
    printf '  %-10s %s\n' "resolvers" "${RESOLVERS:-dnsx default}"
    printf '  %-10s %s\n' "output"   "$OUT_BASE/"
    printf '\n'
  } >&2
  if [ -n "$CHAOS" ] && [ -z "$CHAOS_API_KEY" ]; then
    log_warn "chaos skipped: no API key (set PDCP_API_KEY)"
  fi
}

kill_tree() {
  local child
  for child in $(pgrep -P "$1" 2>/dev/null); do kill_tree "$child"; done
  [ "$1" = "$$" ] || kill "$1" 2>/dev/null
}

# amass enum leaves its engine running in the background; stop it only if this run
# started it and no other scan is using it
stop_amass_engine() {
  [ "$AMASS_ENGINE_WAS_RUNNING" = "true" ] || pgrep -f 'amass enum ' >/dev/null || pkill -u "$(id -u)" -f 'amass engine$' 2>/dev/null
}

on_interrupt() {
  trap - INT TERM
  log_warn "interrupted, stopping running tools"
  kill_tree "$$"
  exit 130
}

main() {
  parse_args "$@"
  # dnsx and httpx wait for stdin to close even with -l, which hangs the script when
  # stdin is an open pipe or socket (ssh, cron, read loops)
  exec </dev/null
  setup_colors
  if [ "${#DOMAINS[@]}" -eq 0 ]; then
    log_err "no target specified"
    usage
    exit 1
  fi

  resolve_tools
  check_requirements
  [ "$QUIET" = "true" ] || show_banner

  if [ -n "$AMASS" ] && [ "$AMASS_MINUTES" -gt 0 ] && ! pgrep -f 'amass engine$' >/dev/null; then
    AMASS_ENGINE_WAS_RUNNING="false"
  fi
  trap on_interrupt INT TERM
  trap stop_amass_engine EXIT

  mkdir -p "$OUT_BASE"

  for d in "${DOMAINS[@]}"; do
    local clean
    clean="$(clean_domain "$d")"
    [ -n "$clean" ] || { log_warn "skipping invalid domain: $d"; continue; }
    enumerate "$clean"
  done

  if [ "${#DOMAINS[@]}" -gt 1 ]; then
    cat "$OUT_BASE"/*/AliveSubs.txt 2>/dev/null | sort -u > "$OUT_BASE/AllDomains-AliveSubs.txt"
    cat "$OUT_BASE"/*/AllSubs.txt 2>/dev/null | sort -u > "$OUT_BASE/AllDomains-AllSubs.txt"
    log_ok "combined alive list -> $OUT_BASE/AllDomains-AliveSubs.txt"
  fi

  [ "$QUIET" = "true" ] || log_ok "done. results in: $OUT_BASE"
}

main "$@"
