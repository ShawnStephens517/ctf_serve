# ctf_serve

**A one-file web server for moving files fast.** Think `python -m http.server`, but it is a single static binary, looks nice, and can lock down who sees what. Built for CTFs, labs, and pentest work.

> ⚠️ **Use only on systems you own or have written permission to test.** You are responsible for what you do with this tool. The author takes no liability for misuse.

## Quick start

```bash
# Share the current folder on port 8080
./ctf_serve

# Share a specific folder, pretend to be nginx
./ctf_serve -d /var/www -p 8000 --server-header nginx

# Pull a file from the box
curl -O http://HOST:8080/linpeas.sh
wget http://HOST:8080/linpeas.sh
iwr http://HOST:8080/nc.exe -OutFile nc.exe     # PowerShell
```

No install. No config files. The page, icons, and styles are built in. Press Ctrl+C to stop.

## Download

Grab a binary from the [Releases page](https://github.com/ShawnStephens517/ctf_serve/releases).

| OS | CPU | Normal build | Upload build |
|---|---|---|---|
| Linux | Intel/AMD | `ctf_serve_linux_amd64` | `ctf_serve_linux_amd64_loot` |
| Linux | ARM | `ctf_serve_linux_arm64` | `ctf_serve_linux_arm64_loot` |
| macOS | Intel | `ctf_serve_macos_amd64` | `ctf_serve_macos_amd64_loot` |
| macOS | Apple Silicon | `ctf_serve_macos_arm64` | `ctf_serve_macos_arm64_loot` |
| Windows | Intel/AMD | `ctf_serve_windows_amd64.exe` | `ctf_serve_windows_amd64_loot.exe` |
| Windows | ARM | `ctf_serve_windows_arm64.exe` | `ctf_serve_windows_arm64_loot.exe` |

Check your download against `SHA256SUMS` from the same release:

```bash
sha256sum -c SHA256SUMS --ignore-missing
```

That only catches a corrupt download. To prove the checksums came from this repo's release workflow (signed with Sigstore, with SLSA provenance and an SBOM), run `scripts/verify-release.sh`. See [docs/RELEASING.md](docs/RELEASING.md).

Then `chmod +x ctf_serve_*` on Linux/macOS.

**Normal vs. upload build:** the normal build can only *serve* files. It has no upload code at all, so it cannot be tricked into accepting files. The `_loot` build adds uploads, and you still have to turn them on with `--upload`.

## Flags

| Flag | Default | What it does |
|---|---|---|
| `-d, --dir` | `.` | Folder to serve |
| `-b, --bind` | `0.0.0.0` | IP address to listen on |
| `-p, --port` | `8080` | Port (no root needed) |
| `-q, --quiet` | off | No banner, no logs |
| `--no-banner` | off | Hide only the ASCII banner |
| `-I, --interactive` | off | Ask for folder, IP, and port |
| `--server-header` | none | Fake `Server:` header: `nginx`, `apache`, `traefik`, `iis`, or any text |
| `--theme` | `dark` | Page look: `dark`, `light`, `auto` (follow the OS), `nginx`, `apache` |
| `--show-hidden` | off | List and serve dotfiles (hidden by default) |
| `--no-listing` | off | Do not list folders (404). Files still work by exact path |
| `--allow GLOB` | none | Only serve files matching the glob, e.g. `--allow '*.sh'`. Repeat for more |
| `--deny GLOB` | none | Never serve matching names or paths, e.g. `--deny '*.key'`. Wins over `--allow` |
| `--hash-cache` | off | Remember file hashes in memory until the file changes |
| `--hash-max-mb` | `1024` | Biggest file the hash button will read (`0` = no limit) |
| `--zip-deflate` | off | Compress folder zips. Default is store (no compression, fastest) |
| `--zip-max-mb` | `4096` | Biggest total size of one folder zip (`0` = no limit) |
| `--zip-max-files` | `10000` | Most entries in one folder zip (`0` = no limit) |
| `--auth user:pass` | off | Require a login (HTTP Basic). Password 8+ chars |
| `--auth-token T` | off | Require this token (16+ chars) instead of, or as well as, `--auth` |
| `--auto-token` | off | Make a random token and print a ready-to-paste URL |
| `--allow-ip LIST` | any | Only accept these IPs/CIDRs, e.g. `10.0.0.0/8,192.0.2.7` |
| `--deny-ip LIST` | none | Refuse these IPs/CIDRs. Wins over `--allow-ip` |
| `--trust-proxy` | off | Take the client IP from the right-most `X-Forwarded-For` |
| `--max-conns` | `512` | Most connections at once per port (`0` = no limit) |
| `--share FILE` | none | Print a signed, expiring link for one file. Repeat for more |
| `--ttl` | `15m` | How long `--share` links last (max `168h`) |
| `--once` | off | `--share` links work for one download |
| `--max-downloads N` | `0` | `--share` links work for N downloads |
| `--link-host H[:P]` | auto | Host to put in printed links |
| `--timeout D` | off | Shut down after this long, e.g. `30m` |
| `--exit-after-once` | off | Shut down when every `--share` link is used up |
| `--tls` | off | Turn on HTTPS (post-quantum, see below) |
| `--tls-port` | `8443` | HTTPS port |
| `--tls-strict` | off | Only the strongest key exchange |
| `--no-http` | off | With `--tls`: HTTPS only |
| `--cert`, `--key` | auto | Use your own certificate |
| `--version` | | Print version |

You can also set `CTF_SERVE_DIR`, `CTF_SERVE_BIND`, and `CTF_SERVE_PORT`. Flags win. Put secrets in `CTF_SERVE_AUTH` and `CTF_SERVE_AUTH_TOKEN` so they do not show up in `ps`.

## Access control

All of this is in the normal build. Turn on `--tls` too, or logins and cookies cross the network in clear text (the server warns you).

```bash
# Login with a user and password (use the env var so ps cannot see it)
CTF_SERVE_AUTH=bob:correct-horse ./ctf_serve --tls

# Random token, prints a URL you can paste into a browser
./ctf_serve --auto-token
curl -H 'Authorization: Bearer <token>' http://host:8080/file

# Only your lab network may connect
./ctf_serve --allow-ip 10.10.0.0/16

# One file, one download, gone in 10 minutes, then the server exits
./ctf_serve --share payload.bin --ttl 10m --once --exit-after-once --timeout 1h
```

How it works:

- **Login.** Basic or Bearer. A `?token=` in the URL is swapped for a cookie and removed from the address bar on the first visit. The access log never prints `token` or `sig` values.
- **Lockout.** Wrong passwords or tokens drain a per-IP bucket (5 tries, then one more every 10 seconds). While it is empty even the right password gets `429`. IPv6 clients count per /64.
- **IP lists.** Refused clients are dropped before any data is read. `X-Forwarded-For` is ignored unless you pass `--trust-proxy`, and then only the right-most entry counts, because the left ones are written by the client.
- **Share links.** The link holds an HMAC-SHA256 signature over the exact path, the expiry and a use limit. The key is random per run and lives in memory, so links die when the server stops. A link opens that one file and nothing else, and it skips the login. The IP list and lockout still apply. Without a login the other files are open anyway, so use `--auth` or `--auto-token` with `--share`.
- **One-time links.** The first `GET` uses the link up, even if the transfer breaks, so `curl -C -` resume will not work on them. `HEAD` does not use it up.
- **Limits.** `--max-conns` caps open connections. `--timeout` stops a forgotten server.
- When logins are on, the copy-command buttons do not add credentials. Add `-u user:pass` or the header yourself.

## The web page

The default page is dark, clean, and works on a phone. It also works with JavaScript turned off (plain links). With JavaScript on you get:

- **Sort** by name, size, or date, and a **filter** box.
- **Copy** button on each file. Pick `curl`, `wget`, `PowerShell`, or `certutil` at the top and it copies a ready download command that uses the address your browser used.
- **Hash** link on each file. It shows the SHA-256 (or SHA-512, SHA-1, MD5) without downloading. Without JavaScript the link opens the same answer as plain text. Try it from a shell too: `curl 'http://HOST:8080/file.bin?hash=sha256'` prints `HASH  file.bin`, like `sha256sum`.

- **Download as .zip** link above the table. From a shell: `curl -OJ 'http://HOST:8080/some/folder/?zip'`. The zip is streamed (no temp file), hidden and denied files are left out, symlinks that leave the folder are skipped, and only regular files are included. If the folder is over `--zip-max-mb` or `--zip-max-files` the server answers `413` instead of starting. Treat any archive you receive as untrusted, as always.

`--theme nginx` and `--theme apache` copy the real autoindex pages of those servers. If you set `--server-header nginx` or `apache`, the matching page is picked for you, unless you pass `--theme`.

Interrupted downloads resume: `curl -C - -O URL` and `wget -c URL` both work (range requests, `If-Range`, `ETag`).

**Safe by default:** links that point outside the shared folder are not followed, `../` tricks are blocked, dotfiles (`.git`, `.env`, ...) are hidden, and listing pages send a strict Content-Security-Policy and other security headers. The page script is tiny TypeScript with no libraries and no inline code.

## Upload mode ("loot")

Download a `_loot` binary (or build with `-tags loot`), then add `--upload`:

```bash
./ctf_serve_linux_amd64_loot --upload
```

It prints a random token and listens on port **8445**, separate from the file server. Files land in `./loot`.

```bash
TOKEN=paste-the-token-here

# Upload with curl (PUT keeps the file name)
curl -T secrets.zip -H "Authorization: Bearer $TOKEN" http://HOST:8445/

# Upload like a web form
curl -F file=@secrets.zip "http://HOST:8445/?token=$TOKEN"

# Upload with wget
wget -qO- --method=PUT --body-file=secrets.zip --header="Authorization: Bearer $TOKEN" http://HOST:8445/secrets.zip

# Delete a file
curl -X DELETE -H "Authorization: Bearer $TOKEN" http://HOST:8445/secrets.zip

# PowerShell
Invoke-RestMethod -Method Put -InFile .\secrets.zip -Headers @{Authorization="Bearer $TOKEN"} http://HOST:8445/secrets.zip
```

Or open `http://HOST:8445/?token=TOKEN` in a browser. The upload page matches the dark theme, takes drag and drop, shows a progress bar, and lists what was received with SHA-256 hashes. It also works with JavaScript off. For scripts, `curl -H 'Accept: application/json' ...` returns `{"files":[{"name","size","sha256"}]}`, and plain `curl` prints `saved NAME (N bytes) sha256=...`.

### Drop-box links

Let someone send you a file without giving them the main token:

```bash
./ctf_serve_linux_amd64_loot --upload --drop-links 1 --drop-ttl 10m --drop-uses 1
# Drop box (valid 10m0s, 1 upload(s)):
#   http://HOST:8445/drop?sig=...
```

The link opens an upload page (or accepts `curl -F file=@x URL` / `curl -T x 'http://HOST:8445/drop/NAME?sig=...'`). It is signed with the same in-memory key as `--share` links, so it dies when the server stops, and it only allows **uploads**: no listing, no delete, no overwrite, nothing else on the server. Files are saved as `drop-<id>-NAME`. Viewing the page does not use up the link; each upload request does, even if it fails (for example too big). `--drop-uses 0` means "until it expires". Use `--link-host` if the printed host is not the one the other person can reach.

### Logging and manifest

| Flag | Default | What it does |
|---|---|---|
| `--log-file PATH` | off | JSON-lines request log for both ports, file mode `0600`. Logs time, port, client IP, method, path, status, bytes, duration and User-Agent. It never logs query strings, tokens, cookies or `Authorization`. Must be outside `--dir` and `--upload-dir` |
| `--log-max-size` | `10MB` | At this size the log moves to `PATH.1` and a new file starts |
| `--manifest PATH` | off | Append `SHA256  name` for every received file, in `sha256sum -c` format. Must be outside `--dir` and `--upload-dir` |
| `--drop-links N` | `0` | Print N signed drop-box links at start |
| `--drop-ttl` | `15m` | How long drop-box links last (max `168h`) |
| `--drop-uses` | `1` | Uploads each drop-box link allows (`0` = until expiry) |

Behind `--trust-proxy` the log still shows the connecting address, not the forwarded one.

| Flag | Default | What it does |
|---|---|---|
| `--upload` | off | Turn on the upload listener |
| `--upload-port` | `8445` | Port for uploads |
| `--upload-dir` | `./loot` | Where files are saved (must be separate from `--dir`) |
| `--max-size` | `100MB` | Biggest allowed upload |
| `--token` | random | Password. Also `CTF_SERVE_TOKEN` (hides it from `ps`) |
| `--no-auth` | off | No password (prints a warning) |
| `--overwrite` | off | Replace files. Otherwise a unique name is used |

Safety built in: file names are cleaned, files are saved with owner-only permissions, uploads stream to disk, and tokens are never logged. The upload page uses a strict Content-Security-Policy (no inline script or style).

## Post-quantum HTTPS

Add `--tls` and the server speaks TLS 1.3 with **hybrid post-quantum key exchange** (ML-KEM). That protects traffic from "record now, crack later" attacks.

```bash
./ctf_serve --tls                # HTTP on 8080 + HTTPS on 8443
./ctf_serve --tls --no-http      # HTTPS only
./ctf_serve --tls --tls-strict   # strictest mode (CNSA 2.0 style)
```

It makes a throwaway certificate in memory and prints its SHA-256 fingerprint so you can check it. In the `_loot` build, uploads use HTTPS too.

**Good to know:**
- Normal browsers work. `--tls-strict` may break them. That is on purpose.
- `curl` or OpenSSL older than **3.5** cannot connect over `--tls`, because they lack post-quantum support.
- The certificate signature is still classical (ECDSA P-384). Go does not support post-quantum certificates yet.

More detail: [docs/TLS.md](docs/TLS.md).

## Build it yourself

You need Go 1.26+ (and `make`, optionally).

```bash
make test       # vet + tests
make frontend   # rebuild the embedded CSS/JS from frontend/ (needs Node 22+)
make sizecheck  # build Linux binaries, fail over 15 MB
make fuzz       # fuzz path and range handling
make all        # every platform, normal build, into bin/
make loot       # upload build for this machine
```

By hand (static, no CGO):

```bash
CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o ctf_serve ./cmd/ctf_serve
CGO_ENABLED=0 go build -trimpath -tags loot -ldflags "-s -w" -o ctf_serve_loot ./cmd/ctf_serve
```

The compiled page assets are committed in `web/assets/`, so a plain `go build` needs no Node. Edit `frontend/src/` and run `make frontend` to change them (CI fails if they are out of date).

Every pull request runs `go vet`, tests, `staticcheck`, `gosec`, `govulncheck`, short fuzzing runs, the frontend checks (`tsc --strict`, ESLint with security rules, `npm audit`), and a **15 MB binary size limit**.

## Contributing

Bugs and ideas are welcome. Open an issue or a pull request.

## License

MIT. See [LICENSE](LICENSE).
