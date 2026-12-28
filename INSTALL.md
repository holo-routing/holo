## Installation

### Build from source

1. Install the Rust toolchain

If you don't already have Rust in your system, the best way to install it is via [rustup](https://rustup.rs/).

2. Clone Holo's git repositories

```
$ git clone https://github.com/holo-routing/holo.git
$ git clone https://github.com/holo-routing/holo-cli.git
```

3. Install build dependencies:

Holo requires a few dependencies for building and embedding the libyang library.
You can install them using your system's package manager. For example, on Debian-based systems:

```
# apt-get install build-essential cmake libpcre2-dev protobuf-compiler
```

4. Build `holod` and `holo-cli`

```
$ cd holo/
$ cargo build --release
$ cd ../holo-cli/
$ cargo build --release
```

5. Add the `holo` user, plus the `holo` and `holoadm` groups:

```sh
# groupadd -r holo
# groupadd -r holoadm
# useradd --system --shell /sbin/nologin --home-dir /var/opt/holo/ -g holo holo
# mkdir /var/opt/holo /var/log/holo
# chown holo:holoadm /var/opt/holo /var/log/holo
# chmod 0750 /var/opt/holo /var/log/holo
```

`holod` runs as the `holo` user and the `holoadm` group, so the log files, the database and the gRPC local socket are all group-owned by `holoadm`.
Its members get the access `holo-cli` needs without being root, so membership amounts to full administrative access to the router.

6. Installation

Copy the `holod` and `holo-cli` binaries from the `target/release` directories to your preferred location.

Alternatively, you can use `cargo install` to install these binaries into the `$HOME/.cargo/bin` directory.

The `holod(8)` and `holod.toml(5)` man pages are in the `holo-daemon/man` directory.
To install them, run the following from the `holo` directory:

```sh
# install -D -m 0644 holo-daemon/man/holod.8 /usr/local/share/man/man8/holod.8
# install -D -m 0644 holo-daemon/man/holod.toml.5 /usr/local/share/man/man5/holod.toml.5
```

## Configuration

`holod` configuration consists of the following:
* `/etc/holod.toml`: static configuration that can't change once the daemon starts. It's meant to configure which features are enabled, northbound server parameters, among other things.
  Here's an [example](holo-daemon/holod.toml) containing the default values. If this file doesn't exist, the default values will be used.
  Every option is described in the `holod.toml(5)` man page.
* Running configuration: this is the normal YANG-modeled
configuration that can only be changed through a northbound client
(e.g. [gRPC](https://github.com/holo-routing/holo/wiki/gRPC),
[gNMI](https://github.com/holo-routing/holo/wiki/gNMI),
[CLI](https://github.com/holo-routing/holo/wiki/CLI), etc).

### Remote access (optional)

By default, the gRPC server listens on a local Unix socket and the gNMI server is disabled.
Access to the socket is granted by its file permissions, and no password is required.

When a server listens on a TCP address, clients must authenticate as a user configured under `/ietf-system:system/authentication/user`, providing its name and password with every request.
Both servers require TLS on a TCP address, since those credentials would otherwise be transmitted in clear text.
For labs and testing, a server's `insecure` option serves its TCP addresses without TLS or authentication instead, giving anyone who can reach them full administrative access (see `holod.toml(5)`).
The remainder of this section describes how to provision the required certificate and key.

Create a certificate authority for the network:
```sh
$ openssl req -x509 -newkey rsa:2048 -nodes -days 3650 -subj "/CN=example-ca" \
    -keyout ca.key -out ca.pem
```

Issue a certificate for each router.
The first command runs on the router, so that the private key never leaves the device, and the second on the system holding the CA key:
```sh
$ openssl req -newkey rsa:2048 -nodes -subj "/CN=rtr1" -keyout holo.key -out holo.csr
$ openssl x509 -req -in holo.csr -CA ca.pem -CAkey ca.key -days 825 -out holo.pem \
    -extfile <(printf "subjectAltName=DNS:rtr1.example.net,IP:198.51.100.1")
```

The `subjectAltName` must include the address or name that clients connect to, otherwise certificate validation fails.

`holod` reads the certificate and the key after dropping privileges, so both must be readable by the `holo` user:
```sh
# mkdir /etc/holo
# install -o holo -m 0400 holo.key /etc/holo/holo.key
# install -m 0444 holo.pem /etc/holo/holo.pem
```

Enable the desired server in `/etc/holod.toml`, and verify its TCP listening address and certificate paths.
Clients require `ca.pem` to validate the router certificate, along with the name and password of a configured user.

#### Validating the setup with gnmic

Retrieving state over gNMI:
```sh
$ gnmic -a 198.51.100.1:9339 -u alice -p secret --tls-ca /etc/holo/ca.pem \
    --encoding json_ietf get --path /ietf-routing:routing
```

Those settings can be kept in a `gnmic` configuration file instead:
```yaml
username: alice
password: secret
tls-ca: /etc/holo/ca.pem
encoding: json_ietf
```

`gnmic` reads `~/.gnmic.yaml` by default, reducing the command above to `gnmic -a 198.51.100.1:9339 get --path /ietf-routing:routing`.
It is also the safer option, since command-line arguments can be read by any local user, whereas the file is protected by its permissions.

### BGP route origin validation

Build holod with the BGP and policy components. Configure RTR cache endpoints
under `/ietf-routing-policy:routing-policy/holo-rpki:rpki`.
This RFC 7951 configuration fragment enables observation for IPv4 and IPv6 unicast.

```json
{
  "ietf-routing-policy:routing-policy": {
    "holo-rpki:rpki": {
      "cache": [
        { "address": "192.0.2.10", "port": 323, "preference": 10 },
        { "address": "192.0.2.11", "port": 323, "preference": 20 }
      ]
    }
  }
}
```

Without a `tls` container Holo connects using plain TCP. Use this mode on a
trusted management network. Among synchronized caches it
prefers a connected cache, then the lowest preference. Each cache supplies a
complete independent dataset. The `rpki/status` container reports availability,
the active endpoint, serial, last synchronization, expiry, and IPv4/IPv6 payload
counts. Each neighbor's pre-policy Adj-RIB-In shows `holo-bgp:origin-validation-state`
on individual paths, including paths rejected by import policy.

To enforce ROV, insert the following statement before any unconditional accept
in the desired import policy. Other announcements continue through that policy.

```json
{
  "name": "00-reject-invalid",
  "conditions": {
    "ietf-bgp-policy:bgp-conditions": {
      "holo-rpki:origin-validation-state": "invalid"
    }
  },
  "actions": { "policy-result": "reject-route" }
}
```

The same condition supports `valid` and `not-found` and can be used in
redistribution and export policies. On export, ordinary statements run first.
ROV statements then evaluate the outgoing origin after ordinary AS-path changes.
Put origin-changing actions in ordinary export statements. Holo suppresses an
announcement if a conditional rewrite changes the validation result used to
permit it. A terminal rejection prevents advertisement.

A disconnect preserves the last completed transfer until its expiry. When the
last usable dataset expires, Holo sends the `holo-rpki:cache-availability-change`
notification with `available=false`, logs a warning, and reevaluates routes.
All ROV conditions are then unmatched and ordinary policy, including its default
action, determines the result. A successful resynchronization sends
`available=true` and reapplies validation locally.

#### Mutual TLS for an RTR cache

Add a `tls` container to each cache that requires mutual TLS. The cache list
takes an explicit port. Port 324 is assigned to RTR over TLS. The following
entry dials a fixed IP and authenticates the DNS name in the cache certificate.

```json
{
  "address": "192.0.2.10",
  "port": 324,
  "preference": 10,
  "tls": {
    "server-name": "cache.example.net",
    "ca-file": "/etc/holo/rtr/cache-ca.pem",
    "certificate-file": "/etc/holo/rtr/router-chain.pem",
    "private-key-file": "/etc/holo/rtr/router.key"
  }
}
```

Holo uses TLS 1.3, verifies the cache against the supplied trust anchors, and
requires the cache to request a client certificate before sending RTR data.
Issue the cache certificate with a DNS subject alternative name matching
`server-name`. Issue the router certificate with an IP subject alternative
name matching the source IP the cache observes. Configure the cache to trust
the router's issuer and require its certificate.

Place the router certificate first in the PEM chain, followed by any
intermediates. Supply the matching unencrypted PEM key and restrict its
permissions to the account running `holod`. That account also needs read access
to both certificate files. A transport or peer identity change requires a fresh
snapshot under the new configuration. A TLS handshake failure retries TLS on
that endpoint and follows the ordinary cache failover and expiry rules.

After replacing PEM files at the configured paths, invoke the per-cache YANG RPC
through Holo's `Northbound.Execute` API with this operation as the data tree.

```json
{
  "holo-rpki:reload-rtr-tls": {
    "address": "192.0.2.10",
    "port": 324
  }
}
```

A successful reload starts a new connection to that cache. Its last authenticated
snapshot keeps its original expiry deadline while the cache resynchronizes.
An unreadable PEM file or mismatched key returns an RPC error and leaves the
current session serving with its previously loaded credentials.
