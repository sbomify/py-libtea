# tea-cli Reference

Command-line client for the Transparency Exchange API (TEA).

## Synopsis

```
tea-cli [GLOBAL OPTIONS] COMMAND [COMMAND OPTIONS]
```

## Description

`tea-cli` is a command-line interface for the Transparency Exchange API (TEA) 1.0.0, with compatibility for 0.4.0 servers. It discovers, searches, and retrieves software transparency artifacts (SBOMs, VEX, build metadata) from TEA-compliant servers.

Output is rich-formatted by default (tables, panels) for interactive use. Use `--json` for machine-readable JSON output suitable for piping.

`tea-cli` is part of the [libtea](https://github.com/sbomify/py-libtea) Python library, maintained by sbomify.

## Installation

```bash
pip install libtea[cli]
```

## Global Options

| Option | Description |
|--------|-------------|
| `--json` | Output raw JSON instead of rich-formatted tables |
| `--verbose`, `-v` | Show verbose output (libtea debug logs on stderr, suppresses urllib3/requests noise) |
| `--debug`, `-d` | Show full debug output (all HTTP requests, urllib3, timing) on stderr |
| `--allow-private-ips` | Allow localhost and private/internal IPs for servers found by discovery and for artifact downloads. Scheme validation and cloud metadata endpoint blocking are always enforced. A server given by `--base-url` needs no option. |
| `--no-input` | Never prompt for input, for scripts and CI. A TEI `download` without `DEST_DIR` then saves into the current directory without asking. |
| `--no-color` | Disable colored output. The `NO_COLOR` environment variable is also respected. |
| `--output`, `-o` *FILE* | Write the formatted output to *FILE* instead of stdout. Not used by `download`, which writes to its destination. |
| `--version` | Show version and exit |
| `--help` | Show help message and exit |

`-v` and `-d` can be combined: `-v -d` is equivalent to `-d` alone (full firehose).

## Connection Options

Every command accepts the following options for server selection and authentication.

| Option | Description |
|--------|-------------|
| `--base-url` *URL* | TEA server base URL (e.g. `https://trust.sbomify.com/tea/v1.0.0`, or `https://tea.example.com/tea/v0.4.0` for a TEA 0.4.0 server). A `/v<semver>` suffix selects the spec version; without one, TEA 1.0.0 is assumed. Can also be set via the `TEA_BASE_URL` environment variable. Mutually exclusive with `--domain`. |
| `--domain` *DOMAIN* | Discover server from the domain's `.well-known/tea` endpoint. TEA 1.0.0 is preferred, falling back to 0.4.0. The domain can also be auto-extracted from a TEI argument. |
| `--token` *TOKEN* | Bearer token for authentication. Prefer the `TEA_TOKEN` environment variable to avoid exposing the token in shell history. |
| `--auth` *USER:PASSWORD* | HTTP basic authentication credentials: an API key on TEA 1.x, exchanged at `/token` (see [Authentication](#authentication)). Prefer the `TEA_AUTH` environment variable to avoid exposing credentials in shell history. Mutually exclusive with `--token`. |
| `--timeout` *SECONDS* | Request timeout in seconds (default: 30). |
| `--use-http` | Use HTTP instead of HTTPS for `.well-known/tea` discovery. Intended for local development only. |
| `--port` *PORT* | Port for well-known resolution (overrides the default for the scheme). |
| `--allow-private-ips` | Allow localhost and private/internal IPs. Needed when a server found through `--domain` or a TEI, or its artifacts, are hosted on a local network. |

## Commands

### discover

Resolve a TEI, or a PURL, to product release UUID(s). Give exactly one of `TEI` and `--purl`.

```
tea-cli discover [--quiet | -q] TEI
tea-cli discover [--quiet | -q] --purl PURL --base-url URL
```

**Arguments:**

| Argument | Description |
|----------|-------------|
| *TEI* | A TEI (e.g. `tei://example.com/uuid/d4d9f54a-abcf-11ee-ac79-1a52914d44b1`). The domain is auto-extracted for server discovery when `--base-url` and `--domain` are omitted. TEA 0.4.0 servers expect the legacy URN form, which is also accepted (see Upgrading in the README); without `--base-url`, a `tei://` TEI is sent to a 0.4.0 server in that form. |

**Options:**

| Option | Description |
|--------|-------------|
| `--purl` *PURL* | Resolve a Package URL in the inventory of the server given by `--base-url` (required), instead of a TEI. Needs a TEA 1.x server. |
| `--quiet`, `-q` | Output only UUIDs, one per line. Useful for scripting. |

---

### inspect

Full flow: TEI -> discovery -> product releases -> components -> artifacts. Resolves a TEI (`tei://` or the legacy URN form) and fetches the full object graph in one shot.

```
tea-cli inspect [--max-components N] TEI
```

**Options:**

| Option | Description |
|--------|-------------|
| `--max-components` *N* | Maximum number of components to fetch per release (default: 50). |

---

### search-products

Search for products by identifier.

```
tea-cli search-products --id-type TYPE --id-value VALUE [--page-token TOKEN] [--page-size N]
```

**Options:**

| Option | Description |
|--------|-------------|
| `--id-type` *TYPE* | Identifier type: `CPE`, `TEI`, or `PURL`. |
| `--id-value` *VALUE* | Identifier value to search for. |
| `--page-token` *TOKEN* | `nextPageToken` from the previous page; an integer offset on TEA 0.x servers (default: first page). |
| `--page-size` *N* | Page size for pagination (default: 100; max 100 on TEA 1.x). |

---

### search-releases

Search for product releases by identifier.

```
tea-cli search-releases --id-type TYPE --id-value VALUE [--page-token TOKEN] [--page-size N]
```

Options are the same as `search-products`.

---

### get-product

Get a product by UUID.

```
tea-cli get-product UUID
```

---

### get-product-releases

List releases for a product UUID.

```
tea-cli get-product-releases UUID [--page-token TOKEN] [--page-size N]
```

**Options:**

| Option | Description |
|--------|-------------|
| `--page-token` *TOKEN* | `nextPageToken` from the previous page; an integer offset on TEA 0.x servers (default: first page). |
| `--page-size` *N* | Page size for pagination (default: 100; max 100 on TEA 1.x). |

---

### get-release

Get a product or component release by UUID.

```
tea-cli get-release [--component] UUID
```

**Options:**

| Option | Description |
|--------|-------------|
| `--component` | Get a component release instead of a product release. |

With `--json`, a product release also carries `latestCollection`: its latest collection on TEA 1.x servers, `null` on 0.4.0 servers.

---

### get-component

Get a component by UUID.

```
tea-cli get-component UUID
```

---

### get-component-releases

List releases for a component UUID.

```
tea-cli get-component-releases UUID
```

---

### get-collection

Get a collection (latest or by version).

```
tea-cli get-collection [--version N] [--component] UUID
```

**Options:**

| Option | Description |
|--------|-------------|
| `--version` *N* | Collection version number. If omitted, returns the latest collection. |
| `--component` | Get from component release instead of product release. |

---

### list-collections

List all collection versions for a release UUID.

```
tea-cli list-collections [--component] UUID
```

**Options:**

| Option | Description |
|--------|-------------|
| `--component` | List collections for a component release instead of a product release. |

---

### search-components

Search for components by identifier.

```
tea-cli search-components --id-type TYPE --id-value VALUE [--page-token TOKEN] [--page-size N]
```

Options are the same as `search-products`.

---

### search-component-releases

Search for component releases by identifier.

```
tea-cli search-component-releases --id-type TYPE --id-value VALUE [--page-token TOKEN] [--page-size N]
```

Options are the same as `search-products`.

---

### get-artifact

Get the latest revision of artifact metadata by UUID.

```
tea-cli get-artifact UUID
```

---

### get-artifact-version

Get a specific version of artifact metadata by UUID. Needs a TEA 1.x server: TEA 0.4.0 has no versioned artifact endpoint.

```
tea-cli get-artifact-version UUID VERSION
```

**Arguments:**

| Argument | Description |
|----------|-------------|
| *UUID* | Artifact UUID. |
| *VERSION* | Artifact version number (starts at 1). |

---

### download

Download an artifact file with optional checksum verification, or every artifact of a TEI.

```
tea-cli download URL DEST [--checksum ALG:VALUE]... [--max-download-bytes N]
tea-cli download TEI [DEST_DIR] [--max-download-bytes N] [--force] [-y] [-n] [-q]
```

**Arguments:**

| Argument | Description |
|----------|-------------|
| *URL* | Artifact download URL (URL mode). |
| *TEI* | A TEI (`tei://` or the legacy URN form). Resolves it and downloads every artifact format of the latest collection into `DEST_DIR` (TEI mode). Checksums come from the server metadata. |
| *DEST* | Local file path to save the downloaded artifact (URL mode). |
| *DEST_DIR* | Directory for the downloaded artifacts (TEI mode). If omitted, you are asked to confirm downloading into the current directory; `-y` skips the prompt. |

On a TEA 1.x server, a format without a `url` is hosted by the server itself and is fetched through its download endpoint; the bearer token is sent only to the API server, never on a redirect.

In TEI mode the server chooses the file names. A file that already exists in `DEST_DIR` is kept and reported as skipped, and the command exits with 1; `--force` overwrites it. A name that is a symbolic link is always skipped. In URL mode you name the file, so it is overwritten. Either way the file changes only once the download is complete and its checksums match. An artifact for which the server lists no checksum is saved and reported as not verified. BLAKE3 cannot be verified: in TEI mode it is left out when the server lists another checksum too, and otherwise the download fails.

**Options:**

| Option | Description |
|--------|-------------|
| `--checksum` *ALG:VALUE* | Checksum to verify, as `ALGORITHM:HEX_VALUE` (URL mode only). Can be specified multiple times. Supported algorithms: MD5, SHA-1, SHA-256, SHA-384, SHA-512, SHA3-256, SHA3-384, SHA3-512, BLAKE2b-256, BLAKE2b-384, BLAKE2b-512. MD5 is accepted here because you supply the hash. |
| `--max-download-bytes` *N* | Maximum size of each downloaded file in bytes (default: 1073741824, which is 1 GiB). The download is aborted if the response exceeds this limit. |
| `-y`, `--yes` | TEI mode: skip the confirmation prompt for downloading into the current directory. |
| `--force` | TEI mode: overwrite existing files that have the name of an artifact. |
| `-n`, `--dry-run` | TEI mode: show what would be downloaded without downloading. |
| `-q`, `--quiet` | Suppress progress output (errors still shown). |

---

### get-cle

Get Common Lifecycle Enumeration (CLE) events for an entity.

```
tea-cli get-cle [--entity TYPE] UUID
```

**Options:**

| Option | Description |
|--------|-------------|
| `--entity` *TYPE* | Entity type: `product`, `product-release` (default), `component`, or `component-release`. |

### conformance

Run conformance checks against a TEA server. Validates that the server correctly implements the TEA specification by running 28 checks covering discovery, products, releases, components, artifacts, CLE, and cross-cutting concerns.

```
tea-cli conformance --base-url URL [OPTIONS]
```

**Options:**

| Option | Description |
|--------|-------------|
| `--base-url` *URL* | TEA server base URL (required). Can also be set via `TEA_BASE_URL`. |
| `--tei` *TEI* | TEI for discovery-driven testing. Seeds the check context with a product release UUID discovered from the TEI. |
| `--product-uuid` *UUID* | Explicit product UUID for direct testing. |
| `--release-uuid` *UUID* | Explicit product release UUID. |
| `--component-uuid` *UUID* | Explicit component UUID. |
| `--component-release-uuid` *UUID* | Explicit component release UUID. |
| `--artifact-uuid` *UUID* | Explicit artifact UUID. |
| `--token` *TOKEN* | Bearer token. Can also be set via `TEA_TOKEN`. |
| `--auth` *USER:PASSWORD* | Basic auth credentials: an API key exchanged at `/token` on TEA 1.x. Can also be set via `TEA_AUTH`. |
| `--timeout` *SECONDS* | Request timeout in seconds (default: 30). |
| `--allow-private-ips` | Allow private IPs in downloads. |
| `--json` | Output results as JSON. |
| `-v`, `--verbose` | Show failure details and increase logging verbosity. |
| `-d`, `--debug` | Show debug output. |
| `--no-color` | Disable colored output. |
| `--output`, `-o` *FILE* | Write the output to *FILE* instead of stdout. |

The spec version under test comes from `--base-url`: a `/v<semver>` suffix selects it, otherwise TEA 1.0.0 is assumed. To test a TEA 0.4.0 server, end the base URL in `/v0.4.0`.

The command exits with code 0 if all checks pass, and code 1 if any check fails.

See the [conformance docs](conformance.md) for the full check reference and pytest plugin usage.

---

## Environment Variables

| Variable | Description |
|----------|-------------|
| `TEA_BASE_URL` | TEA server base URL. Equivalent to `--base-url`. |
| `TEA_TOKEN` | Bearer token. Equivalent to `--token`. Preferred over the command-line flag to avoid exposing the token in shell history. |
| `TEA_AUTH` | Basic auth credentials as `USER:PASSWORD`: an API key on TEA 1.x. Equivalent to `--auth`. |
| `TEA_TOKEN_DOMAIN` | Comma-separated domains that `TEA_TOKEN` and `TEA_AUTH` are for, compared with the domain of the TEI, `--domain` or the host in `--base-url`. See [Authentication](#authentication). |
| `NO_COLOR` | Disable colored output. Equivalent to `--no-color`. |

## Authentication

`tea-cli` supports two authentication methods, which are mutually exclusive:

**Bearer token** (most common): Pass via `--token` or `TEA_TOKEN`. Requires HTTPS. The token is never sent to artifact download URLs (CDNs) — only to the TEA API server.

**Credentials from the environment** go only to a server that you named with `--base-url`, `TEA_BASE_URL` or `--domain`. A TEI may come from anyone, so for a server that only the TEI names, `TEA_TOKEN` and `TEA_AUTH` are left out and a warning says so. To send them there, add `--domain` with the TEI's domain, or set `TEA_TOKEN_DOMAIN` once:

```bash
export TEA_TOKEN="your-bearer-token"
export TEA_TOKEN_DOMAIN="example.com"
tea-cli inspect "tei://example.com/uuid/d4d9f54a-abcf-11ee-ac79-1a52914d44b1"  # with the token
tea-cli inspect "tei://vendor.example.net/uuid/d4d9f54a-abcf-11ee-ac79-1a52914d44b1"  # without it
```

When `TEA_TOKEN_DOMAIN` is set, it applies to `--base-url` and `--domain` too. `--token` and `--auth` on the command line are always sent.

With `--use-http`, no credentials are sent to an endpoint on another host than the domain, because the list of endpoints arrives over plaintext HTTP.

**API key / HTTP basic auth:** Pass via `--auth USER:PASSWORD` or `TEA_AUTH`. Requires HTTPS. On a TEA 1.x server the pair is an API key (`KEY-ID:SECRET`): it is sent only to `POST /token`, and the access token it yields is sent to every other endpoint. A TEA 0.4.0 server receives it as HTTP basic auth on every request.

Using credentials over plaintext HTTP raises an error. Use `--use-http` only for unauthenticated local development.

## Discovery Failover

A TEI given without `--base-url` (`discover`, `inspect`, `download`) is resolved at each `.well-known/tea` endpoint of its domain (or of `--domain`) in turn until one answers `/discovery`. TEA 1.0.0 endpoints are tried before 0.4.0 ones; a legacy URN TEI only goes to 0.4.0 endpoints. An unreachable endpoint, a 5xx, a 404 that is not a TEA error or an invalid body moves on to the next one. At most 20 are tried. A TEA error 404 (for example `OBJECT_UNKNOWN`), 401 or 403 stops there.

With `--base-url`, the TEI is sent to that server only.

## Examples

Discover sbomify product releases:

```bash
tea-cli discover "tei://example.com/uuid/d4d9f54a-abcf-11ee-ac79-1a52914d44b1"
```

Resolve a PURL on a TEA 1.x server:

```bash
tea-cli discover --purl "pkg:github/sbomify/sbomify" \
    --base-url https://tea.example.com/tea/v1.0.0
```

Full inspection with JSON output:

```bash
tea-cli --json inspect "tei://example.com/uuid/d4d9f54a-abcf-11ee-ac79-1a52914d44b1"
```

Search for a product by PURL:

```bash
tea-cli search-products \
    --id-type PURL \
    --id-value "pkg:github/sbomify/sbomify" \
    --domain trust.sbomify.com
```

Get lifecycle events for a product release:

```bash
tea-cli get-cle --entity product-release <uuid> \
    --domain trust.sbomify.com
```

Download an artifact with checksum verification:

```bash
tea-cli download "https://cdn.example.com/sbom.json" ./sbom.json \
    --checksum "SHA-256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" \
    --domain trust.sbomify.com
```

Pipe UUIDs to another tool:

```bash
tea-cli discover -q "tei://example.com/uuid/d4d9f54a-abcf-11ee-ac79-1a52914d44b1" | \
    xargs -I {} tea-cli --json get-release {} --domain example.com
```

Verbose logging to diagnose issues:

```bash
# libtea debug logs only (no urllib3 noise)
tea-cli -v discover "tei://example.com/uuid/d4d9f54a-abcf-11ee-ac79-1a52914d44b1"

# Full HTTP firehose
tea-cli -d discover "tei://example.com/uuid/d4d9f54a-abcf-11ee-ac79-1a52914d44b1"
```

Local development with private IPs:

```bash
# Discover a server on this machine
tea-cli search-products --id-type PURL --id-value "pkg:pypi/requests" \
    --domain localhost --use-http --port 8000 --allow-private-ips

# Allow downloads from a local TEA server
tea-cli download "http://192.168.1.100:8080/sbom.json" ./sbom.json \
    --allow-private-ips --base-url "http://192.168.1.100:8080/tea/v1.0.0"
```

Using environment variables to avoid repeating credentials:

```bash
export TEA_TOKEN="your-bearer-token"
export TEA_BASE_URL="https://trust.sbomify.com/tea/v1.0.0"
tea-cli search-products --id-type PURL --id-value "pkg:github/sbomify/sbomify"
tea-cli get-product <product-uuid>
```


## Exit Status

| Code | Meaning |
|------|---------|
| `0` | Success |
| `1` | Error (network failure, authentication error, not found, invalid input, etc.). The error message is printed to stderr. `conformance` also exits with 1 when any check fails. |
| `2` | Usage error (unknown option, missing argument). |

## See Also

- [Transparency Exchange API](https://transparency.exchange/)
- [py-libtea on GitHub](https://github.com/sbomify/py-libtea)
- [TEA specification](https://github.com/CycloneDX/transparency-exchange-api)
