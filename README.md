# quantum_readiness_spray.py

Masscan + hand-rolled SSH/RDP/TLS probes to assess post-quantum crypto readiness across a subnet. It covers 38 ports (SSH, RDP and 36 implicit-TLS services), rates every service Ready/Capable/Planning Required/Legacy/Unknown, and writes a color-coded Excel/CSV report with per-service, per-host and per-algorithm views.

# Overview

Subnet-wide post-quantum-readiness sweep across SSH, RDP, and every common
implicit-TLS service (HTTPS and its alternate ports, LDAPS, mail, WinRM,
Docker/Kubernetes/etcd/Vault/Consul, virtualization and appliance UIs,
MQTT, and database TLS ports). It is built the same way as `ssh_vuln_scan.py` /
`sslspray.py`: masscan for fast discovery, a concurrent reverse-DNS pass, then
a worker pool for the actual assessment, with the same live progress bar /
logging conventions. Single Python file: scan, parse, CSV, and `.xlsx` are
all in it. This is the original tool in the family. The SSH and SSL/TLS
sibling scripts were both split out of the pattern it established.

## What it finds

For every service in scope, the script checks whether it shows real evidence
of post-quantum / hybrid cryptography. It compares what the server actually
offers or negotiates against **every** IANA-registered PQC identifier. A
missing identifier would be a silent false negative, so the tables are checked
against the IANA registries rather than covering only the common names:

| Family | NIST standard | Where it's detected |
|---|---|---|
| **ML-KEM** (CRYSTALS-Kyber), key exchange | FIPS 203 | TLS groups `X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`, `MLKEM1024X448`, `MLKEM512X25519`, `SecP256r1MLKEM512`, `curveSM2MLKEM768`, pure `MLKEM512/768/1024`, plus the obsolete `X25519Kyber768Draft00` / `SecP256r1Kyber768Draft00` drafts. SSH KEX `mlkem768x25519-sha256`, `mlkem768nistp256-sha256`, `mlkem1024nistp384-sha384`, pure `mlkem512-sha256` / `mlkem768-sha256` / `mlkem1024-sha384` |
| **NTRU Prime** hybrid, key exchange | not NIST (RFC 9941) | SSH KEX `sntrup761x25519-sha512`, `sntrup761x25519-sha512@openssh.com`, older `sntrup4591761x25519-sha512@tinyssh.org` |
| **ML-DSA** (CRYSTALS-Dilithium), signatures | FIPS 204 | SSH host keys `ssh-mldsa44-ed25519` (+ `@openssh.com`), `ssh-mldsa87-p384`, pure `ssh-mldsa-44/65/87`. Offered in every TLS ClientHello (`0x0904–0x0906`), but not observable in TLS (see Limitations) |
| **SLH-DSA** (SPHINCS+), signatures | FIPS 205 | Offered in every TLS ClientHello (`0x0911–0x091C`), not observable in TLS (see Limitations). No SSH codepoint registered |
| **FN-DSA** (Falcon), signatures | FIPS 206 (draft) | Not yet possible: no IANA TLS or SSH codepoint exists. Will be added once one is registered |

Every service is placed into one of five assessment buckets. These are
**our** categories for this engagement, not official NIST labels:

| Rating | Meaning |
|---|---|
| 🟢 Ready | Actual evidence of a PQC/hybrid algorithm being negotiated (or requested via TLS HelloRetryRequest) |
| 🟡 Capable | Advertises a PQC/hybrid identifier, but it isn't what a realistic current client would negotiate |
| 🟠 Planning Required | Modern classical crypto only (X25519/ECDHE/DHE, AES-GCM/ChaCha20, SHA-2, TLS 1.2/1.3). Good today, not quantum-resistant |
| 🔴 Legacy | Deprecated/weak crypto negotiated (SSH protocol 1, SHA-1 KEX, CBC/RC4/3DES/DES SSH ciphers, MD5/SHA-1 MACs, SHA-1 host keys, TLS 3DES/RC4/DES suites, SSL 3.0/TLS 1.0/1.1, RDP Standard Security). Takes priority over Planning Required |
| ⚪ Unknown | Not enough evidence. The **Scan Status** column says why (see below) |

**Unknown is always explained.** Scan Status separates the reasons:
`No Response` (timeout/refused/closed, the only outcome that gets retried),
`No TLS` (the port answered in plaintext, which is common for Redis, Cassandra,
MongoDB and bare alt-HTTP ports), `Inconclusive` (answered but couldn't be
classified, e.g. TLS alerts to both probes), and `Error`.

**Capable is expected to be reliable for SSH but rare-to-never for RDP/
TLS.** SSH's `SSH_MSG_KEXINIT` always discloses the server's full algorithm
list regardless of what gets negotiated. TLS servers only reveal what they
actually select. A "Planning Required" RDP/TLS service may still run
PQC-capable software that isn't enabled.

## Why hand-rolled probes instead of an off-the-shelf tool

**SSH** prefers `ssh-audit` (more battle-tested) if it's on PATH. If
`ssh-audit` is missing or its output can't be parsed, it falls back per host
to a hand-rolled raw-socket probe: connect, exchange identification strings,
send our own `SSH_MSG_KEXINIT`, and capture the server's. The raw probe reads
through a buffered reader, so servers like Dropbear that send their banner and
KEXINIT in one packet are handled. It also tolerates pre-banner text lines and
recognises SSHv1 (`SSH-1.x` gives Legacy; `SSH-1.99` means SSHv1 is still
enabled, which is also Legacy). Either way the connection closes right after
the algorithm exchange, well before any `SSH_MSG_USERAUTH_*` message would be
sent. The server's software banner (e.g. `OpenSSH_9.6p1`) is recorded for the
report.

**RDP** has no off-the-shelf option. It requires its own X.224 Connection
Request/Confirm negotiation on the raw TCP stream *before* the server will
speak TLS at all, and no existing TLS scanner (sslscan/sslyze/openssl
s_client/etc.) knows how to send that RDP-specific prefix. The X.224 step
and the hand-built TLS 1.3 `ClientHello` that follows it are both hand-rolled
here, on the same socket, in sequence. The negotiated RDP security protocol
(Standard RDP Security / TLS / CredSSP-NLA) is recorded too. Servers that can
only do Standard RDP Security (RC4, no TLS) are rated Legacy.

**TLS** (every other port) reuses the exact same `ClientHello`/response
parsing directly (no X.224-style prefix needed), including the already-
resolved hostname as SNI when available. The ClientHello is built to behave
like a current PQC-enabled browser. It offers every PQC group, and it sends a
real-format **X25519MLKEM768 key share** (a well-formed ML-KEM-768
encapsulation key followed by an X25519 public value) next to a plain X25519
one. That last part matters. Tested against OpenSSL 3.5 servers, a server
configured as `X25519MLKEM768:X25519` happily picks plain X25519 when the
client sends only an X25519 share. A classical-only probe would wrongly rate
that server Planning Required. No private keys are needed, and nothing is
ever decapsulated, because the probe stops at the ServerHello. That's also why
the old `cryptography` dependency is gone.

If that first (TLS 1.3/PQC) probe is refused, a second, broad TLS 1.0–1.3
probe with a wide classical cipher list rates the classical configuration.
That's how legacy TLS 1.0/1.1, 3DES/RC4, and static-RSA servers get
identified instead of landing in Unknown.

## Why two phases

The configured scope (`SUBNETS` below) includes a `/8`. Pointing per-host
probes at that much address space without narrowing it first would take
far too long. **Phase 1** uses masscan, a stateless SYN scanner, to find
which hosts across all configured subnets have any of the 38 assessed ports
open, in a fraction of the time. **Phase 2** then only touches real hosts,
one worker per host/port pair, running the protocol-appropriate probe above.

The log prints a Phase 1 estimate up front (probe count, plus the time it
should take at the chosen `--rate`). With 38 ports over a scope that size,
Phase 1 is the long pole. Plan for hours, not minutes, and raise `--rate`
only as far as the network team is comfortable with.

A third, lighter-weight phase sits between them (see below).

## Why DNS resolution gets its own phase

Reverse DNS used to happen inline, one blocking `gethostbyaddr()` call per
host, serially, before Phase 2 could start. That's fine when lookups succeed
quickly, but an unresolvable host doesn't fail fast. The OS resolver commonly
takes ~5 seconds to give up, and a few hundred of those in a row turned into
many minutes of silent dead time with no progress bar covering it.

**Phase 1.5** fixes this by resolving every *unique* IP through the same
worker pool used in Phase 2, with its own live progress line. It resolves per
IP, not per host/port pair, so a host running five services costs one lookup
instead of five. Measured locally: 24 deliberately unresolvable lookups took
4.6 seconds pooled versus roughly 110 seconds serially. `--dns-timeout` is
advisory only. `gethostbyaddr()` is a blocking OS call that ignores Python's
socket timeout, so concurrency (`--workers`), not this flag, is what actually
bounds the phase. `--skip-dns` skips it entirely when hostnames aren't needed
(TLS probes then omit SNI).

## Scope

```python
SUBNETS: List[str] = [
    "1.0.0.0/16",
    "2.0.0.0/16",
    "3.0.0.0/16",
    "4.0.0.0/16",
    "5.0.0.0/16",
    # "6.0.0.0/16",
    "7.0.0.0/16",
    "8.0.0.0/12",
    "9.0.0.0/8",
]
```

Edit this list in the script to change scope, the same convention as the
sibling scripts. A commented-out entry (like `6.0.0.0/16` above) is simply
skipped, which is handy for temporarily dropping a range from scope without
losing it.

### Ports assessed

All defined in one place, `PORT_TO_SERVICE`. That map drives the masscan port
spec, which probe runs, the Service label, and which sheet a result lands on,
so adding a port is a one-line change.

| Group | Ports (Service label) |
|---|---|
| SSH | 22 (`SSH`) |
| RDP | 3389 (`RDP`) |
| Core TLS | 443 (`HTTPS`), 5001, 6443, 7002, 7443, 8443, 9443 (`HTTPS-<port>`) |
| Directory / Windows / mail | 465 `SMTPS`, 636 `LDAPS`, 990 `FTPS-IMPLICIT`, 993 `IMAPS`, 995 `POP3S`, 5986 `WINRM-HTTPS` |
| Containers / K8s / secrets | 2376 `DOCKER-TLS`, 2379 `ETCD-CLIENT-TLS`, 2380 `ETCD-PEER-TLS`, 8200 `VAULT-HTTPS`, 8501 `CONSUL-HTTPS`, 10250 `KUBELET-HTTPS` |
| Virtualization / appliances | 8006 `PROXMOX-HTTPS`, 8834 `NESSUS-HTTPS`, 9440 `NUTANIX-HTTPS`, 10443, 12443 |
| Apps / IoT / alt TLS | 4443, 5443, 8081, 8083, 9091 (`HTTPS-<port>`), 8883 `MQTT-TLS` |
| Database TLS | 2484 `ORACLE-TCPS`, 6379 `REDIS-TLS`, 9042 `CASSANDRA-TLS`, 18091 `COUCHBASE-HTTPS`, 18092 `COUCHBASE-TLS`, 27017 `MONGODB-TLS` |

Only **implicit-TLS** ports are included, where TLS starts on connect.
STARTTLS / plaintext-first ports (SMTP 587/25, FTP 21, LDAP 389, IMAP 143,
POP3 110) are deliberately excluded, because a ClientHello sent on connect
can't assess them. Several included ports (Redis, Cassandra, MongoDB, 8081,
…) are often plaintext in practice. Those come back as Unknown /
`No TLS` with a preview of what the service actually sent, never as a wrong
rating.

## Requirements

- `masscan` on PATH (unless `--skip-masscan` with a valid `--masscan-output-file`). Needs root (or `CAP_NET_RAW`); the script warns if it isn't running as root
- `ssh-audit` on PATH: optional but recommended, used as the primary SSH algorithm-collection method. The script works fully without it (falls back to the raw-socket probe)
- `openpyxl`: only for the `.xlsx` step. If missing, the run degrades to CSV-only instead of failing.
- Python 3.8+

```bash
pip install openpyxl
```

No other third-party packages are needed. `cryptography` is no longer used.

## Usage

```bash
sudo python quantum_readiness_spray.py
```

Common options:

| Flag | Default | Purpose |
|---|---|---|
| `--workers` | `50` | Concurrency for both DNS resolution and Phase 2 probes, and the main Phase 2 speed lever. It's higher than the SSH/TLS sibling scripts' worker counts because each unit of work here is a handful of raw socket reads/writes, not a full external process. |
| `--rate` | `25000` | masscan packets/sec, the Phase 1 speed lever |
| `--timeout` | `4.0` | Per-probe socket timeout, in seconds |
| `--retries` | `1` | Extra attempts, only for services whose result was `No Response` |
| `--skip-dns` | off | Skip reverse-DNS resolution entirely. Hostnames report as `UNKNOWN` and TLS probes omit SNI |
| `--dns-timeout` | `2.0` | Advisory reverse-DNS timeout (see "Why DNS resolution gets its own phase" above) |
| `--output-dir` | script's own directory | Where the log/CSV/xlsx are written |
| `--ssh-audit-path` | `ssh-audit` | Path to the ssh-audit executable |
| `--interface` | *(none)* | Passed to masscan's `-e` |
| `--skip-masscan` + `--masscan-output-file` | — | Reuse a previous masscan run instead of re-scanning |

Resume from a previous masscan run (e.g. discovery already done, iterating on Phase 2 only):

```bash
python quantum_readiness_spray.py --skip-masscan --masscan-output-file .masscan_output_2026-09-10.txt
```

Unlike the SSH/SSL sibling scripts, this one doesn't have `--keep-temp`,
`--no-xlsx`, `--csv-out`/`--xlsx-out`, or `--from-csv`. It's the original,
simpler tool the pattern started from; nothing here reads back its own CSV.

## Output

Everything is timestamped and written to `--output-dir`:

- `quantum_readiness_spray_<date>.log`: full run log (DEBUG-level to file, INFO-level to console), ending with the same scan summary as the Overview sheet
- `quantum_readiness_spray_<date>.csv`: wide format, one row per assessed service (all protocols combined), sorted by category, port, then IP
- `quantum_readiness_spray_<date>.xlsx`: six sheets, described below
- `.masscan_output_<date>.txt`: raw masscan hit list (hidden file, kept so `--skip-masscan` can reuse it)

A fabricated example is included as `quantum_readiness_spray_SAMPLE_REPORT.xlsx` / `.csv` (RFC1918 addresses only).

### `quantum_readiness_spray_<date>.csv`

```
Timestamp,IP Address,Hostname,Subnet Range,Port,Protocol,Service,QC Rating,Evidence,Details,Algorithm,Algorithm Description,Scan Status
```

`Scan Status` is deliberately the last column, and `Algorithm`/`Algorithm
Description` are the two rightmost columns before it. That was an explicit
layout choice made early in this project. Elsewhere in the sibling scripts,
new columns were always appended at the very end, never inserted, and the
same applies here. New report content goes into new *sheets* instead.

- **Evidence**: why a service is Ready/Capable, e.g. "Server selected, in its TLS 1.3 ServerHello, PQC key exchange X25519MLKEM768."
- **Details**: everything negotiated, e.g. `TLS 1.2 | key exchange ECDHE | cipher TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384`. For SSH it also lists the software banner and any legacy algorithms the server still *offers*, even when they aren't negotiated. For Unknown it gives the specific reason.
- **Algorithm / Algorithm Description**: the PQC algorithm found and what it is (e.g. `X25519MLKEM768`: hybrid X25519 + ML-KEM-768, FIPS 203).

### `quantum_readiness_spray_<date>.xlsx`

Sheet order is fixed. New sheets are only ever appended at the end, so sheet
numbers stay stable.

1. **Overview**
   - *Scan summary*: start/finish/duration, subnets and approximate IPs in scope, ports in scope, responding hosts, services assessed (per category), counts per rating, the overall "quantum ready" percentage, and counts per non-Completed Scan Status.
   - *Scan parameters*: rate, workers, timeout, retries, DNS on/off, ssh-audit vs. raw SSH probe, interrupted yes/no.
   - *How to read this report*: legend for the five ratings and the five Scan Status values.
   - *Methodology notes*: how SSH vs. RDP/TLS ratings are derived, the PQC-signature visibility limitation, and why "Capable" means different things for each.
   - *SSH / RDP / TLS services*: per-category total (with unique-host count), a Rating/Count/% breakdown, and a one-line "X% of services found are quantum ready" callout.
   - *Findings by service*: one row per port found (Service, Port, Category, services, unique hosts, count per rating, % Ready) plus a totals row. This is the quickest way to see, for example, how LDAPS compares with HTTPS.
   - *In scope, no hosts found*: every assessed port that had zero hits, so "not found" is distinguishable from "not scanned".

   The headline ready percentage counts **Ready only**. Capable and Planning Required are broken out separately and are not included in it.
2. **SSH**, 3. **RDP**, 4. **TLS**: one sheet per probe category, same column layout as the CSV, rows grouped by service/port, QC Rating colored per rating, long text columns wrapped, header frozen and auto-filter on. The TLS sheet holds every implicit-TLS service; filter the Service column to isolate one.
5. **Hosts**: one row per IP: hostname, subnet, every service found on it (`HTTPS/443, LDAPS/636, …`), service count, the host's **worst** rating, counts per rating, and the PQC algorithms in use on it. This is the remediation view, because owners fix hosts, not ports.
6. **Inventory**: every distinct technology observed, grouped by category and attribute, with a Post-quantum / Legacy / Classical classification, how many services and unique hosts use it, and which services it was seen on:
   - SSH: Software, Protocol, Key exchange, Host key, Cipher, MAC
   - RDP: Security protocol, TLS protocol, Key exchange, Cipher suite
   - TLS: TLS protocol, Key exchange, Cipher suite

   Use this to answer "how many servers still run TLS 1.0?", "which OpenSSH versions are out there?" or "where is ML-KEM actually deployed?" without pivoting the detail sheets.

## Architecture notes

**Phase 1 (masscan)** is the original version of what `ssh_vuln_scan.py` and
`sslspray.py` later ported near-verbatim: same live progress bar, same
`-oL` list-output parsing, same dedup-by-key approach, generalized here to
the 38-port spec derived from `PORT_TO_SERVICE`. The progress line shows
hits per category (SSH / RDP / TLS). If masscan exits with an error, its last
output lines are logged instead of failing silently.

**Phase 1.5 (DNS)** resolves the set of unique IPs through the same
`ThreadPoolExecutor` pattern as Phase 2, rather than blocking serially on
`socket.gethostbyaddr()` per host/port pair. It sets Python's process-global
socket default timeout once for the whole phase rather than per lookup.
Doing it per lookup was tried first and found to race as soon as lookups run
concurrently, leaving the global timeout wrong for everything that follows.

**Phase 2** is a worker pool of raw Python socket probes (not external
processes). `probe_ssh`, `probe_rdp`, and `probe_tls` each open their own
socket directly. RDP and TLS share one assessment routine (`assess_tls`); RDP
just performs the X.224 negotiation before handing over the socket. That
keeps the two TLS-based paths from drifting apart. Each probe returns a
structured result: rating, evidence, details, algorithm, status, plus the
technology attributes that feed the Inventory sheet.

**Retry logic** matches the sibling scripts' "only retry a `No
Response`-shaped outcome" pattern; this is the tool the pattern was originally
built for. A definitive result (a real rating, `No TLS`, `Inconclusive`, or a
hard error) is never retried. Only timeouts, refused connections, and
connections closed before any data are retried, because those plausibly
reflect transient packet loss.

**Verification**: the probes were tested against real OpenSSL 3.5 servers
(default groups, ML-KEM-preferred, classical-first, P-256+ML-KEM only via
HelloRetryRequest, pure ML-KEM-1024, X25519-only, TLS 1.2 ECDHE/DHE/static
RSA, TLS 1.0/1.1, mTLS-required), plaintext services, fake SSH servers
(OpenSSH 10 PQC, Dropbear single-packet, pre-banner text, SSHv1, legacy-only,
ML-DSA host keys), and fake RDP servers (NLA, TLS-only, Standard Security,
negotiation failures). All cipher and group names were checked
programmatically against the IANA registries.

## Limitations

**SSH ratings assume a realistic modern-client preference order**, modelled on
OpenSSH 10.x. It uses RFC 4253 negotiation: the first client-preferred
algorithm present in the server's list wins. Legacy and other registered
algorithms are placed at the very bottom purely so a legacy-only server still
yields a determinate classification instead of "no data". A real hardened
client would omit them entirely and simply refuse to connect. With an AEAD
cipher (ChaCha20-Poly1305, AES-GCM), the MAC is unused, so a legacy MAC
alongside one doesn't trigger Legacy.

**RDP/TLS quantum-readiness detection is necessarily best-effort.** Unlike
SSH's KEXINIT, TLS doesn't broadcast an unused capability list, so "Capable"
can't be reliably proven for RDP/TLS the way it can for SSH. See the Overview
sheet's own methodology notes.

**PQC signatures (ML-DSA, SLH-DSA) aren't visible in TLS.** They're offered
in every ClientHello, so a server holding a PQC-only certificate won't abort
the handshake. In TLS 1.3, though, the certificate and its signature are
encrypted, and seeing them would mean completing the handshake, which this
tool never does. TLS Ready ratings are therefore about **key exchange**, which
is also the harvest-now-decrypt-later threat that matters first. SSH host-key
signatures *are* visible and rated. FN-DSA (Falcon) can't be detected
anywhere until it gets IANA codepoints.

**TLS 1.2 doesn't reveal the ECDHE curve in the ServerHello**, so TLS 1.2
key exchange is reported by family (ECDHE / DHE / RSA key transport).
TLS 1.2 can't carry ML-KEM anyway, so this doesn't affect PQC detection.

**Static-RSA and CBC TLS suites are rated Planning Required, not Legacy.**
TLS 1.0/1.1 and 3DES/RC4/DES suites are Legacy. That's stricter for SSH (CBC
gives Legacy) than for TLS, a judgment call that can be changed in
`TLS_CIPHERS`.

**No certificate validation, ever, on any protocol.** This tool stops at
the ServerHello/HelloRetryRequest/Alert (TLS-based protocols) or after
reading the server's KEXINIT (SSH), well before anything resembling a
completed, trustable connection.

**Reverse DNS depends on corporate DNS infrastructure.** Failures resolve
to `"UNKNOWN"` and do not stop the scan. `--dns-timeout` is advisory, not a
hard bound (see "Why DNS resolution gets its own phase" above).

**Implicit TLS only, on the listed ports only.** STARTTLS protocols and any
port not in `PORT_TO_SERVICE` aren't assessed. Broader SSL/TLS
protocol-version auditing (SSLv2/SSLv3/TLS1.0–1.3 support, independent of PQC
readiness) lives in the separate `sslspray.py` sibling instead of here.

**Ctrl+C behavior**: the first interrupt finishes in-flight work and writes
partial reports (marked "Interrupted: yes" in Scan parameters). A second
interrupt force-exits. This applies across all three phases.
