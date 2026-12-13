# CTF Serve

ctf_serve is a lightweight command-line tool designed for educational and Capture The Flag (CTF) purposes. It allows you to quickly serve files from a specified directory over HTTP, making it ideal for sharing files in a local network or during CTF competitions. It is a simple replacement for python's `python -m http.server"` with a bit of html/css to be easy on the eyes. The tool can be run on Linux, MacOS, and Windows platforms.

## ⚠️ Disclaimer

This tool is intended for educational and Capture The Flag (CTF) purposes only. Unauthorized use on systems without explicit permission is prohibited. By using this tool, you acknowledge that you are responsible for any actions taken using ctf_serve. The author and contributors hold no liability for any misuse or damages that may arise.

## Features

- Serve files from a specified directory over HTTP.

- Cross-platform compatibility: Linux, MacOS (Intel, ARM, Universal), and Windows.

- Simple, secure file server for CTF competitions and educational purposes.

## Downloading a Release

You can download pre-built binaries for Linux, MacOS, and Windows from the Releases page on GitHub.

### Available Binaries:

```
Linux (ctf_serve_linux_amd64)

MacOS (Intel, ARM, Universal)

ctf_serve_macos_amd64

ctf_serve_macos_arm64

ctf_serve_macos_universal

Windows 64-bit (ctf_serve_windows_amd64.exe)
```

# Building the Application

If you'd prefer to build the application yourself, you can use the provided Makefile to create binaries for your target platform.

**Prerequisites:**

- Go 1.26 or later

- make (for using the Makefile)

## Build Commands

To build the binaries, simply run the following commands based on your desired platform:

### Build all binaries

```
make all
```

### Build Linux binary

```
make linux
```

### Build macOS binaries (Intel and ARM)

```
make macos
```

### Create macOS universal binary

```
make macos_universal
```

### Build Windows binary

```
make windows
```

### Clean up built binaries

```
make clean
```

## Building Manually

If you prefer to manually build the application without using make, you can use the following commands:

### Linux (64-bit)

```
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -o bin/ctf_serve_linux_amd64 ./cmd/ctf_serve
```

### MacOS (Intel)

```
GOOS=darwin GOARCH=amd64 CGO_ENABLED=0 go build -o bin/ctf_serve_macos_amd64 ./cmd/ctf_serve
```

### MacOS (ARM)

```
GOOS=darwin GOARCH=arm64 CGO_ENABLED=0 go build -o bin/ctf_serve_macos_arm64 ./cmd/ctf_serve
```

### MacOS (Universal)

```
lipo -create -output bin/ctf_serve_macos_universal bin/ctf_serve_macos_amd64 bin/ctf_serve_macos_arm64
```

# Windows (64-bit)

```
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -o bin/ctf_serve_windows_amd64.exe ./cmd/ctf_serve
```

# Running the Application

Once you have built the application or downloaded a release, you can run it as follows:

`./ctf_serve_linux_amd64 -d /path/to/serve -p 8080`

The binary is fully self-contained (templates and icons are embedded) and
non-interactive by default. It stops cleanly on Ctrl+C or SIGTERM.

```
-d, --dir DIR           Directory to serve (default ".")
-b, --bind IP           IP address to bind to (default 0.0.0.0)
-p, --port N            Port (default 8080, no root needed)
-q, --quiet             No banner and no logging
    --no-banner         Hide the ASCII banner only
-I, --interactive       Prompt for directory, interface and port
    --server-header V   Spoof the Server header: nginx, apache, traefik, iis, or any string
    --version           Print version
```

Environment defaults: `CTF_SERVE_DIR`, `CTF_SERVE_BIND`, `CTF_SERVE_PORT` (flags win).

Symlinks that point outside the served directory are not followed.

**Example:**

```
./ctf_serve_linux_amd64 -d /var/www/html -p 8080 --server-header nginx
```

Help

You can also display a help guide with detailed information on usage and flags:

```
./ctf_serve_linux_amd64 --help
```

# Upload ("loot") mode

Uploads are **not in the normal binary**. Build with the `loot` tag (`make loot`, or
`go build -tags loot ./cmd/ctf_serve`) **and** pass `--upload` at runtime. Both are required;
the default build has no upload code and rejects `--upload` as an unknown flag.

```
ctf_serve --upload                      # listener on :8445, ./loot, random token printed
ctf_serve --upload --token S3cretTok --max-size 500MB --upload-dir /tmp/loot
```

| Flag | Default | Meaning |
|---|---|---|
| `--upload` | off | enable the upload listener |
| `--upload-port` | 8445 | separate port (non-root); must differ from `--port` |
| `--upload-dir` | `./loot` | where files land; must not be inside/contain `--dir` |
| `--max-size` | 100MB | per-request cap (413 beyond it) |
| `--token` | random | `Authorization: Bearer` or `?token=`; also `CTF_SERVE_TOKEN` (env avoids `ps` exposure) |
| `--no-auth` | off | disable auth (prints a warning) |
| `--overwrite` | off | replace existing files; otherwise a unique suffix is added |

```
curl -T file.bin -H "Authorization: Bearer $TOKEN" http://HOST:8445/       # PUT, keeps name
curl -F file=@file.bin "http://HOST:8445/?token=$TOKEN"                     # POST form
curl -X DELETE -H "Authorization: Bearer $TOKEN" http://HOST:8445/file.bin  # DELETE
```
Browsers: open `http://HOST:8445/?token=TOKEN` for an upload form.

Security notes: names are reduced to one safe path element; files are written with mode 0600 via a
rooted handle (no symlink escape); bodies stream to disk; token compare is constant time; the query
string is never logged. Plain HTTP exposes the token, so use it on trusted networks until TLS (step 3) lands.

# Contributing

Contributions are welcome! Please feel free to submit a pull request or open an issue for any bugs or features you'd like to add.

# License

This project is licensed under the MIT License. See the LICENSE file for details.

# Contact

For questions or feedback, please open an issue on GitHub or contact the repository maintainer
