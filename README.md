# subenum

A Bash subdomain enumeration pipeline. It queries many passive sources in parallel, removes duplicates, resolves the names with wildcard filtering, and probes for live web hosts.

```
sources (parallel) -> anew (dedupe) -> dnsx (resolve + wildcard filter) -> httpx (live)
```

## Sources

- **Tools:** subfinder, assetfinder, findomain, amass, chaos
- **Web:** crt.sh, certspotter, hackertarget, anubisdb, rapiddns, urlscan, Wayback Machine
- **With `-a`:** amass active mode, gau, waybackurls, subdomain.center, alterx permutations
- **With `-b`:** DNS bruteforce from a wordlist

Tools that are not installed are skipped. A source that fails prints the reason, and its full errors are kept in `logs/`.

## Requirements

- Bash and standard Linux utilities
- [httpx](https://github.com/projectdiscovery/httpx) from ProjectDiscovery (`httpx-toolkit` on Kali)
- At least one of [subfinder](https://github.com/projectdiscovery/subfinder), [assetfinder](https://github.com/tomnomnom/assetfinder) or [amass](https://github.com/owasp-amass/amass)

Recommended: [dnsx](https://github.com/projectdiscovery/dnsx) (without it, DNS resolution is skipped), `curl` and `jq` (needed for the web sources).

Optional: anew, findomain, chaos, alterx, gau, waybackurls, dig.

## Install

```bash
git clone https://github.com/0xGh4zy/subenum.git
cd subenum
./subenum.sh -h
```

## Usage

```bash
./subenum.sh -d example.com                    # normal scan
./subenum.sh -d example.com -a -b -o results   # aggressive + bruteforce
./subenum.sh -l scope.txt -q > all_alive.txt   # list of domains, print only live hosts
```

| Option | Description | Default |
|---|---|---|
| `-d, --domain` | Target domain (repeatable or comma separated) | |
| `-l, --list` | File with one domain per line | |
| `-o, --output` | Base output directory | `subenum_results` |
| `-q, --quiet` | Print only live subdomains to stdout | |
| `--no-color` | Disable colored output | |
| `-a, --aggressive` | Enable the extra sources and permutations | |
| `--amass-time` | Minutes amass may run, `0` disables it | `5` |
| `-b, --brute` | DNS bruteforce | |
| `-w, --wordlist` | Bruteforce wordlist (implies `-b`) | SecLists, if installed |
| `-r, --resolvers` | Resolver list for dnsx | dnsx default |
| `--no-resolve` | Skip DNS resolution | |
| `-t, --threads` | httpx concurrency | `50` |
| `--rate-limit` | httpx max requests per second | `150` |
| `--timeout` | httpx timeout in seconds | `10` |

## Output

Each domain gets its own folder, `<output>/<domain>/`:

| File | Content |
|---|---|
| `AllSubs.txt` | Every unique subdomain found, kept across runs |
| `ResolvedSubs.txt` | Subdomains that resolve |
| `AliveSubs.txt` | Hosts with a live web server |
| `AliveSubs-full.txt` | Live hosts with status, title, technologies and IP |
| `Subs*-<source>.txt` | Results from each source |
| `logs/` | Errors from each tool |

## API keys

- **chaos:** set `PDCP_API_KEY` or `CHAOS_KEY`, or use `~/.pdcp/credentials.yaml`
- **subfinder:** `~/.config/subfinder/provider-config.yaml`

## Contributing

Contributions are welcome! Found a bug, or want to add a new source? Open an issue or a pull request.

You can also DM me on [LinkedIn](https://www.linkedin.com/in/youssef-wael-mohamed/) :)

## Disclaimer

Only scan domains you own or have permission to test.

## License

[MIT](LICENSE)
