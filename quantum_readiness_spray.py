#!/usr/bin/env python3
# =============================================================================
# quantum_readiness_spray.py
#
# AUTHORIZED INTERNAL SECURITY ASSESSMENT TOOL
# Scope: SSH (TCP/22), RDP (TCP/3389), and a broad set of implicit-TLS
#        services (HTTPS/443 plus LDAPS, mail, container/K8s, appliance,
#        database and alt-HTTPS ports -- see PORT_TO_SERVICE): discovery and
#        post-quantum readiness assessment on internal company networks.
#
# -----------------------------------------------------------------------------
# WHAT THIS SCRIPT DOES
# -----------------------------------------------------------------------------
# Phase 1 (Discovery): masscan finds every host with an assessed port open.
# Phase 1.5 (DNS): every unique IP is reverse-resolved once, concurrently.
# Phase 2 (Assessment): one probe per host/port pair:
#   - SSH: `ssh-audit` (if on PATH) collects the server's offered algorithm
#     lists; otherwise a raw-socket probe exchanges identification strings and
#     reads the server's SSH_MSG_KEXINIT. Either way the connection closes
#     right after the algorithm exchange -- no USERAUTH is ever sent.
#   - RDP: X.224 Connection Request/Confirm negotiation, then a hand-built
#     TLS 1.3 ClientHello on the same socket. No CredSSP/NLA credential is
#     ever sent.
#   - TLS (every other port): the same hand-built ClientHello, sent
#     immediately on connect, with the resolved hostname as SNI.
#
# The ClientHello behaves like a current PQC-enabled browser: it offers every
# IANA-registered ML-KEM group and sends a real-format X25519MLKEM768 key share
# alongside an X25519 one. That matters: a server configured to *prefer*
# ML-KEM but also willing to use X25519 will pick X25519 if the client offers
# no ML-KEM key share, so a classical-only key share would under-report PQC.
# Verified against OpenSSL 3.5 servers in several group configurations.
#
# Results are rated into five assessment buckets (OUR categories for this
# engagement, not official NIST labels) -- see CATEGORY DEFINITIONS.
#
# -----------------------------------------------------------------------------
# NON-DESTRUCTIVE / SAFETY GUARANTEES
# -----------------------------------------------------------------------------
#   - SSH: stops after reading SSH_MSG_KEXINIT; no key exchange is completed
#     and no authentication is attempted.
#   - RDP / TLS: stops after the server's first TLS record (ServerHello,
#     HelloRetryRequest or Alert). No handshake is completed, no certificate
#     is validated, no application data or credential is ever sent. The key
#     shares sent are public values only; no private keys exist.
#   - No brute-forcing, no credential guessing, no data modification.
#
# THIS TOOL MUST ONLY BE RUN AGAINST NETWORKS YOU ARE EXPLICITLY AUTHORIZED
# TO ASSESS. Phase 1 is an active, high-rate SYN scan and will be visible to
# IDS/IPS and SIEM tooling.
#
# -----------------------------------------------------------------------------
# CATEGORY DEFINITIONS (assessment buckets, not official NIST terminology)
# -----------------------------------------------------------------------------
# READY             - A post-quantum or hybrid algorithm was actually
#                      negotiated (SSH: a realistic current OpenSSH client
#                      would negotiate a PQC KEX or PQC host key; RDP/TLS: the
#                      server selected -- or requested via HelloRetryRequest --
#                      a PQC key-exchange group).
# CAPABLE           - The server advertises a PQC identifier, but a realistic
#                      client would not end up using it. SSH only in practice:
#                      TLS servers never disclose unused capabilities.
# PLANNING REQUIRED - Modern classical cryptography only. Secure today, not
#                      quantum-resistant.
# LEGACY            - Deprecated/weak cryptography negotiated (SSH protocol 1,
#                      SHA-1 key exchange, CBC/RC4/3DES/DES, MD5/SHA-1 MACs,
#                      SHA-1 host keys, SSL 3.0/TLS 1.0/1.1, RDP Standard
#                      Security). Takes priority over Planning Required.
# UNKNOWN           - Insufficient evidence. The Scan Status column says why:
#                      No Response, No TLS (service answered in plaintext),
#                      Inconclusive (answered but could not be classified), or
#                      Error.
#
# -----------------------------------------------------------------------------
# LIMITATIONS AND ASSUMPTIONS
# -----------------------------------------------------------------------------
#   - SSH ratings apply RFC 4253 negotiation (first client-preferred algorithm
#     present in the server's list wins) using an OpenSSH-10.x-like
#     preference order. Legacy and other registered algorithms are appended to
#     the end purely so negotiation always resolves to something classifiable;
#     a hardened real client would omit them and fail to connect.
#   - RDP/TLS "Capable" cannot be proven: TLS reveals only what is selected.
#   - PQC *signatures* (ML-DSA, SLH-DSA) are offered in the TLS ClientHello so
#     servers with PQC-only certificates do not abort, but TLS 1.3 encrypts
#     the certificate, so the server's signature algorithm is not observed.
#     SSH host-key algorithms ARE observed (plaintext KEXINIT). FN-DSA (Falcon)
#     has no IANA-registered TLS or SSH codepoint yet, so it cannot be offered
#     or detected.
#   - Only implicit-TLS services are assessed. STARTTLS / plaintext-first
#     ports (SMTP 587, FTP 21, LDAP 389, ...) are out of scope. Assessed ports
#     that turn out to be plaintext (Redis, Cassandra, MongoDB, bare alt-HTTP
#     ports, or anything else) are reported as Unknown with Scan Status
#     "No TLS" -- never a wrong rating.
#   - Reverse DNS goes through the OS resolver; --dns-timeout is advisory
#     because gethostbyaddr() ignores Python socket timeouts.
#   - Requires `masscan` (root) for discovery and `openpyxl` for the .xlsx.
#     `ssh-audit` is optional. No other third-party packages are needed.
# =============================================================================

import argparse
import csv
import ipaddress
import json
import logging
import os
import re
import secrets
import shutil
import signal
import socket
import struct
import subprocess
import sys
import threading
import time
from collections import Counter, defaultdict, deque
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from datetime import datetime
from typing import Callable, Deque, Dict, List, Optional, Sequence, Tuple

# =============================================================================
# CONFIGURATION
# =============================================================================

SCRIPT_DIR: str = os.path.dirname(os.path.abspath(__file__))

# Same subnets in scope as snmp_tftp_audit.py. Edit this list to change scope.
SUBNETS: List[str] = [
    "156.141.0.0/16",
    "156.140.0.0/16",
    "146.208.0.0/16",
    "141.184.0.0/16",
    "141.183.0.0/16",
    # "141.121.0.0/16",
    "192.168.0.0/16",
    "172.16.0.0/12",
    "10.0.0.0/8",
]

# Each unit of Phase 2 work is a few socket reads/writes that spend almost all
# their time blocked on the network (releasing the GIL), so the pool is cheap
# to widen. 50 is a measured default, not a ceiling.
DEFAULT_WORKERS = 50
DEFAULT_DNS_TIMEOUT = 2.0
DEFAULT_RATE = 25000
DEFAULT_TIMEOUT = 4.0        # seconds, per-probe socket timeout
DEFAULT_RETRIES = 1

# Probe categories: each decides which prober runs AND which sheet a result
# lands on. TLS covers every implicit-TLS service (one prober, one sheet; the
# per-port label distinguishes them). SSH and RDP have genuinely different
# probes, so they keep their own.
CATEGORY_SSH = "SSH"
CATEGORY_RDP = "RDP"
CATEGORY_TLS = "TLS"
CATEGORY_ORDER = [CATEGORY_SSH, CATEGORY_RDP, CATEGORY_TLS]

# Single source of truth for "which ports do we assess, and how":
# port -> (Service label for the report, probe category). Drives the masscan
# port spec, hit classification, DNS selection, prober routing and sheets.
# Every TLS entry is IMPLICIT TLS; STARTTLS ports are deliberately excluded.
PORT_TO_SERVICE: Dict[int, Tuple[str, str]] = {
    # Core
    22:    ("SSH",             CATEGORY_SSH),
    3389:  ("RDP",             CATEGORY_RDP),
    443:   ("HTTPS",           CATEGORY_TLS),
    5001:  ("HTTPS-5001",      CATEGORY_TLS),
    6443:  ("HTTPS-6443",      CATEGORY_TLS),
    7002:  ("HTTPS-7002",      CATEGORY_TLS),
    7443:  ("HTTPS-7443",      CATEGORY_TLS),
    8443:  ("HTTPS-8443",      CATEGORY_TLS),
    9443:  ("HTTPS-9443",      CATEGORY_TLS),
    # Directory, Windows management, implicit TLS
    465:   ("SMTPS",           CATEGORY_TLS),
    636:   ("LDAPS",           CATEGORY_TLS),
    990:   ("FTPS-IMPLICIT",   CATEGORY_TLS),
    993:   ("IMAPS",           CATEGORY_TLS),
    995:   ("POP3S",           CATEGORY_TLS),
    5986:  ("WINRM-HTTPS",     CATEGORY_TLS),
    # Containers, Kubernetes, secrets platforms
    2376:  ("DOCKER-TLS",      CATEGORY_TLS),
    2379:  ("ETCD-CLIENT-TLS", CATEGORY_TLS),
    2380:  ("ETCD-PEER-TLS",   CATEGORY_TLS),
    8200:  ("VAULT-HTTPS",     CATEGORY_TLS),
    8501:  ("CONSUL-HTTPS",    CATEGORY_TLS),
    10250: ("KUBELET-HTTPS",   CATEGORY_TLS),
    # Virtualization, scanners, appliances
    8006:  ("PROXMOX-HTTPS",   CATEGORY_TLS),
    8834:  ("NESSUS-HTTPS",    CATEGORY_TLS),
    9440:  ("NUTANIX-HTTPS",   CATEGORY_TLS),
    10443: ("HTTPS-10443",     CATEGORY_TLS),
    12443: ("HTTPS-12443",     CATEGORY_TLS),
    # Applications, IoT, alternative TLS ports
    4443:  ("HTTPS-4443",      CATEGORY_TLS),
    5443:  ("HTTPS-5443",      CATEGORY_TLS),
    8081:  ("HTTPS-8081",      CATEGORY_TLS),
    8083:  ("HTTPS-8083",      CATEGORY_TLS),
    8883:  ("MQTT-TLS",        CATEGORY_TLS),
    9091:  ("HTTPS-9091",      CATEGORY_TLS),
    # Database and data-platform TLS
    2484:  ("ORACLE-TCPS",     CATEGORY_TLS),
    6379:  ("REDIS-TLS",       CATEGORY_TLS),
    9042:  ("CASSANDRA-TLS",   CATEGORY_TLS),
    18091: ("COUCHBASE-HTTPS", CATEGORY_TLS),
    18092: ("COUCHBASE-TLS",   CATEGORY_TLS),
    27017: ("MONGODB-TLS",     CATEGORY_TLS),
}

# Derived from the map so the two can never drift apart.
MASSCAN_PORT_SPEC = "T:" + ",".join(str(p) for p in sorted(PORT_TO_SERVICE))

# -----------------------------------------------------------------------------
# Ratings and scan statuses
# -----------------------------------------------------------------------------

RATING_READY = "Ready"
RATING_CAPABLE = "Capable"
RATING_PLANNING = "Planning Required"
RATING_LEGACY = "Legacy"
RATING_UNKNOWN = "Unknown"
RATING_ORDER = [RATING_READY, RATING_CAPABLE, RATING_PLANNING, RATING_LEGACY, RATING_UNKNOWN]
# Worst-first, used for the per-host roll-up. Unknown is only "worst" when it
# is the only thing known about a host.
RATING_SEVERITY = [RATING_LEGACY, RATING_PLANNING, RATING_CAPABLE, RATING_READY, RATING_UNKNOWN]

RATING_EMOJI = {
    RATING_READY: "\U0001F7E2",       # green circle
    RATING_CAPABLE: "\U0001F7E1",     # yellow circle
    RATING_PLANNING: "\U0001F7E0",    # orange circle
    RATING_LEGACY: "\U0001F534",      # red circle
    RATING_UNKNOWN: "\u26AA",         # white circle
}

RATING_FILL_HEX = {
    RATING_READY: "C6EFCE",
    RATING_CAPABLE: "FFEB9C",
    RATING_PLANNING: "FCE4D6",
    RATING_LEGACY: "FFC7CE",
    RATING_UNKNOWN: "E7E6E6",
}

RATING_DESCRIPTION = {
    RATING_READY: (
        "The system is actively using post-quantum or hybrid cryptography. "
        "The scan observed a PQC algorithm being negotiated (e.g. TLS 1.3 "
        "with hybrid X25519MLKEM768, SSH with an ML-KEM/NTRU-Prime hybrid key "
        "exchange, or an ML-DSA SSH host key)."
    ),
    RATING_CAPABLE: (
        "The server advertises a PQC/hybrid algorithm, but a realistic modern "
        "client would still end up on classical cryptography. Available does "
        "not equal enabled."
    ),
    RATING_PLANNING: (
        "Secure using today's cryptography (TLS 1.2/1.3, ECDHE/X25519, "
        "AES-GCM/ChaCha20, SHA-2) but not yet quantum-resistant. Expected to "
        "be the most common category in an enterprise environment today."
    ),
    RATING_LEGACY: (
        "Outdated or deprecated protocols/algorithms were negotiated (SSH "
        "protocol 1, SHA-1 key exchange, RC4, 3DES, DES, CBC-mode SSH ciphers, "
        "MD5/SHA-1 MACs, SHA-1 host keys, SSL 3.0, TLS 1.0/1.1, or RDP "
        "Standard Security). Remediate regardless of quantum posture; takes "
        "priority over a plain Planning Required rating."
    ),
    RATING_UNKNOWN: (
        "Not enough evidence for a reliable assessment. The Scan Status column "
        "gives the reason. Unknown does NOT mean quantum-safe."
    ),
}

STATUS_COMPLETED = "Completed"
STATUS_NO_RESPONSE = "No Response"      # timeout / refused / closed: retried
STATUS_NO_TLS = "No TLS"                # answered, but not with TLS (plaintext)
STATUS_INCONCLUSIVE = "Inconclusive"    # answered, but could not be classified
STATUS_ERROR = "Error"                  # unexpected failure inside the probe
STATUS_ORDER = [STATUS_COMPLETED, STATUS_NO_RESPONSE, STATUS_NO_TLS,
                STATUS_INCONCLUSIVE, STATUS_ERROR]
STATUS_DESCRIPTION = {
    STATUS_COMPLETED: "Assessment completed; the rating is based on observed negotiation.",
    STATUS_NO_RESPONSE: "Port was open during discovery but the service did not answer the "
                        "probe (timeout, refused or closed). Retried before reporting.",
    STATUS_NO_TLS: "Service answered, but not with TLS -- it is plaintext on this port.",
    STATUS_INCONCLUSIVE: "Service answered but the result could not be classified (e.g. "
                         "TLS alerts to both probes, no SSH banner, no common algorithms).",
    STATUS_ERROR: "Unexpected failure while parsing the response; see Details.",
}

# Flags attached to observed technology values (Inventory sheet / colouring).
FLAG_PQC = "pqc"
FLAG_LEGACY = "legacy"
FLAG_NONE = ""

# =============================================================================
# CRYPTOGRAPHIC IDENTIFIERS
#
# Verified against the IANA registries (TLS Supported Groups, TLS Cipher
# Suites, TLS SignatureScheme; SSH KEX, Public Key, Encryption and MAC
# names) and OpenSSH release notes. A missing PQC identifier is a SILENT false
# negative, so every registered PQC identifier is listed, not just common ones.
# =============================================================================

# -----------------------------------------------------------------------------
# SSH
# -----------------------------------------------------------------------------

KNOWN_PQC_SSH_KEX: Dict[str, str] = {
    "mlkem768x25519-sha256": "ML-KEM-768 + X25519 hybrid KEX (FIPS 203, RFC 10042; "
                             "OpenSSH default since 10.0)",
    "mlkem768nistp256-sha256": "ML-KEM-768 + NIST P-256 hybrid KEX (FIPS 203, RFC 10042)",
    "mlkem1024nistp384-sha384": "ML-KEM-1024 + NIST P-384 hybrid KEX (FIPS 203, RFC 10042)",
    "mlkem512-sha256": "Pure ML-KEM-512 KEX, no classical half (FIPS 203; draft-harrison-mlkem-ssh)",
    "mlkem768-sha256": "Pure ML-KEM-768 KEX, no classical half (FIPS 203; draft-harrison-mlkem-ssh)",
    "mlkem1024-sha384": "Pure ML-KEM-1024 KEX, no classical half (FIPS 203; draft-harrison-mlkem-ssh)",
    "sntrup761x25519-sha512": "Streamlined NTRU Prime 761 + X25519 hybrid KEX (RFC 9941; "
                              "not a NIST algorithm)",
    "sntrup761x25519-sha512@openssh.com": "Streamlined NTRU Prime 761 + X25519 hybrid KEX "
                                          "(OpenSSH vendor name, default since 9.0; not NIST)",
    "sntrup4591761x25519-sha512@tinyssh.org": "Streamlined NTRU Prime 4591^761 + X25519 hybrid KEX "
                                              "(superseded by sntrup761; upgrade recommended)",
}

# Post-quantum SIGNATURE algorithms (forgery threat, distinct from the
# harvest-now-decrypt-later threat that KEX addresses).
KNOWN_PQC_SSH_HOSTKEY: Dict[str, str] = {
    "ssh-mldsa44-ed25519": "ML-DSA-44 + Ed25519 composite host key (FIPS 204; OpenSSH 10.6+ default)",
    "ssh-mldsa44-ed25519@openssh.com": "ML-DSA-44 + Ed25519 composite host key "
                                       "(OpenSSH 10.4 experimental name)",
    "ssh-mldsa87-p384": "ML-DSA-87 + NIST P-384 composite host key (FIPS 204)",
    "ssh-mldsa-44": "Pure ML-DSA-44 host key (FIPS 204)",
    "ssh-mldsa-65": "Pure ML-DSA-65 host key (FIPS 204)",
    "ssh-mldsa-87": "Pure ML-DSA-87 host key (FIPS 204)",
}

LEGACY_SSH_KEX = {
    "diffie-hellman-group1-sha1", "diffie-hellman-group14-sha1",
    "diffie-hellman-group-exchange-sha1", "rsa1024-sha1",
}
LEGACY_SSH_HOSTKEY = {
    "ssh-rsa", "ssh-dss", "x509v3-ssh-rsa", "x509v3-ssh-dss",
    "ssh-rsa-cert-v01@openssh.com", "ssh-dss-cert-v01@openssh.com",
}
LEGACY_SSH_CIPHER = {
    "none", "des-cbc", "3des-cbc", "3des-ctr", "blowfish-cbc", "blowfish-ctr",
    "cast128-cbc", "cast128-ctr", "idea-cbc", "idea-ctr",
    "arcfour", "arcfour128", "arcfour256",
    "aes128-cbc", "aes192-cbc", "aes256-cbc", "rijndael-cbc@lysator.liu.se",
    "twofish-cbc", "twofish128-cbc", "twofish192-cbc", "twofish256-cbc",
    "serpent128-cbc", "serpent192-cbc", "serpent256-cbc",
}
LEGACY_SSH_MAC = {
    "none", "hmac-md5", "hmac-md5-96", "hmac-sha1", "hmac-sha1-96",
    "hmac-md5-etm@openssh.com", "hmac-md5-96-etm@openssh.com",
    "hmac-sha1-etm@openssh.com", "hmac-sha1-96-etm@openssh.com",
}
# With an AEAD cipher the negotiated MAC is not used at all, so a legacy MAC
# alongside one is not a real weakness.
AEAD_SSH_CIPHERS = {
    "chacha20-poly1305@openssh.com", "chacha20-poly1305",
    "aes128-gcm@openssh.com", "aes256-gcm@openssh.com",
    "AEAD_AES_128_GCM", "AEAD_AES_256_GCM",
}


def _is_legacy_ssh_kex(name: str) -> bool:
    # GSS-API key exchanges with SHA-1 carry per-mechanism suffixes.
    return name in LEGACY_SSH_KEX or (name.startswith("gss-") and "sha1" in name)


# Preference lists model a current OpenSSH (10.x) client first. Everything
# after the "--- tail ---" point is appended only so negotiation resolves to a
# classifiable algorithm for servers offering nothing a modern client would.
CLIENT_KEX_PREFERENCE = [
    "mlkem768x25519-sha256",
    "sntrup761x25519-sha512",
    "sntrup761x25519-sha512@openssh.com",
    "curve25519-sha256",
    "curve25519-sha256@libssh.org",
    "ecdh-sha2-nistp256",
    "ecdh-sha2-nistp384",
    "ecdh-sha2-nistp521",
    "diffie-hellman-group-exchange-sha256",
    "diffie-hellman-group16-sha512",
    "diffie-hellman-group18-sha512",
    "diffie-hellman-group14-sha256",
    # --- tail: registered but not offered by default ---
    "curve448-sha512",
    "diffie-hellman-group15-sha512",
    "diffie-hellman-group17-sha512",
    "rsa2048-sha256",
    # --- tail: legacy ---
    "diffie-hellman-group14-sha1",
    "diffie-hellman-group-exchange-sha1",
    "diffie-hellman-group1-sha1",
    "rsa1024-sha1",
]
CLIENT_HOSTKEY_PREFERENCE = [
    # Default-enabled in OpenSSH 10.6, so a current client really would
    # negotiate it (Ready). The other ML-DSA types are recognised but not
    # offered by OpenSSH, so they score Capable.
    "ssh-mldsa44-ed25519",
    "ssh-ed25519-cert-v01@openssh.com",
    "ecdsa-sha2-nistp256-cert-v01@openssh.com",
    "ecdsa-sha2-nistp384-cert-v01@openssh.com",
    "ecdsa-sha2-nistp521-cert-v01@openssh.com",
    "rsa-sha2-512-cert-v01@openssh.com",
    "rsa-sha2-256-cert-v01@openssh.com",
    "ssh-ed25519",
    "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384",
    "ecdsa-sha2-nistp521",
    "rsa-sha2-512",
    "rsa-sha2-256",
    # --- tail ---
    "ssh-ed448",
    "x509v3-rsa2048-sha256",
    "ssh-rsa",
    "ssh-rsa-cert-v01@openssh.com",
    "x509v3-ssh-rsa",
    "ssh-dss",
    "ssh-dss-cert-v01@openssh.com",
    "x509v3-ssh-dss",
]
CLIENT_CIPHER_PREFERENCE = [
    "chacha20-poly1305@openssh.com",
    "aes128-ctr",
    "aes192-ctr",
    "aes256-ctr",
    "aes128-gcm@openssh.com",
    "aes256-gcm@openssh.com",
    # --- tail ---
    "chacha20-poly1305",
    "AEAD_AES_256_GCM",
    "AEAD_AES_128_GCM",
    "aes256-cbc", "aes192-cbc", "aes128-cbc", "rijndael-cbc@lysator.liu.se",
    "3des-ctr", "3des-cbc", "blowfish-ctr", "blowfish-cbc", "cast128-ctr", "cast128-cbc",
    "arcfour256", "arcfour128", "arcfour", "des-cbc",
]
CLIENT_MAC_PREFERENCE = [
    "umac-64-etm@openssh.com",
    "umac-128-etm@openssh.com",
    "hmac-sha2-256-etm@openssh.com",
    "hmac-sha2-512-etm@openssh.com",
    "hmac-sha1-etm@openssh.com",
    "umac-64@openssh.com",
    "umac-128@openssh.com",
    "hmac-sha2-256",
    "hmac-sha2-512",
    "hmac-sha1",
    # --- tail ---
    "AEAD_AES_256_GCM",
    "AEAD_AES_128_GCM",
    "hmac-sha1-96",
    "hmac-md5",
    "hmac-md5-96",
    "hmac-md5-etm@openssh.com",
]

# -----------------------------------------------------------------------------
# TLS (used by both the RDP and the TLS probers)
# -----------------------------------------------------------------------------

# Supported Groups codepoints, verbatim from the IANA registry CSV.
GROUP_MLKEM512 = 0x0200              # 512
GROUP_MLKEM768 = 0x0201              # 513
GROUP_MLKEM1024 = 0x0202             # 514
GROUP_SECP256R1MLKEM512 = 0x11E9     # 4585
GROUP_MLKEM512X25519 = 0x11EA        # 4586
GROUP_SECP256R1MLKEM768 = 0x11EB     # 4587
GROUP_X25519MLKEM768 = 0x11EC        # 4588 - IANA "Recommended"
GROUP_SECP384R1MLKEM1024 = 0x11ED    # 4589
GROUP_CURVESM2MLKEM768 = 0x11EE      # 4590
GROUP_MLKEM1024X448 = 0x11EF         # 4591
GROUP_X25519KYBER768D00 = 0x6399     # 25497 - OBSOLETE pre-standard draft
GROUP_SECP256R1KYBER768D00 = 0x639A  # 25498 - OBSOLETE pre-standard draft
GROUP_SECP256R1 = 0x0017
GROUP_SECP384R1 = 0x0018
GROUP_SECP521R1 = 0x0019
GROUP_X25519 = 0x001D
GROUP_X448 = 0x001E
GROUP_FFDHE2048 = 0x0100
GROUP_FFDHE3072 = 0x0101

# (bare name, plain-English description) for every PQC group. Obsolete Kyber
# drafts still count as genuine PQC (Ready) but say "migrate".
PQC_TLS_GROUP_INFO: Dict[int, Tuple[str, str]] = {
    GROUP_X25519MLKEM768: ("X25519MLKEM768", "Hybrid PQC key exchange: X25519 + ML-KEM-768 (FIPS 203, RFC 10024)"),
    GROUP_SECP256R1MLKEM768: ("SecP256r1MLKEM768", "Hybrid PQC key exchange: NIST P-256 + ML-KEM-768 (FIPS 203, RFC 10024)"),
    GROUP_SECP384R1MLKEM1024: ("SecP384r1MLKEM1024", "Hybrid PQC key exchange: NIST P-384 + ML-KEM-1024 (FIPS 203, RFC 10024)"),
    GROUP_MLKEM1024X448: ("MLKEM1024X448", "Hybrid PQC key exchange: ML-KEM-1024 + X448 (FIPS 203; draft)"),
    GROUP_MLKEM512X25519: ("MLKEM512X25519", "Hybrid PQC key exchange: ML-KEM-512 + X25519 (FIPS 203; draft)"),
    GROUP_SECP256R1MLKEM512: ("SecP256r1MLKEM512", "Hybrid PQC key exchange: NIST P-256 + ML-KEM-512 (FIPS 203; draft)"),
    GROUP_CURVESM2MLKEM768: ("curveSM2MLKEM768", "Hybrid PQC key exchange: SM2 + ML-KEM-768 (FIPS 203; draft)"),
    GROUP_MLKEM768: ("MLKEM768", "Pure PQC key exchange: ML-KEM-768, no classical half (FIPS 203)"),
    GROUP_MLKEM1024: ("MLKEM1024", "Pure PQC key exchange: ML-KEM-1024, no classical half (FIPS 203)"),
    GROUP_MLKEM512: ("MLKEM512", "Pure PQC key exchange: ML-KEM-512, no classical half (FIPS 203)"),
    GROUP_X25519KYBER768D00: ("X25519Kyber768Draft00", "Hybrid PQC key exchange: X25519 + Kyber768 -- OBSOLETE "
                              "pre-standard draft (RFC 10024 supersedes); migrate to X25519MLKEM768"),
    GROUP_SECP256R1KYBER768D00: ("SecP256r1Kyber768Draft00", "Hybrid PQC key exchange: P-256 + Kyber768 -- OBSOLETE "
                                 "pre-standard draft (RFC 10024 supersedes); migrate to SecP256r1MLKEM768"),
}
PQC_TLS_GROUPS = set(PQC_TLS_GROUP_INFO)

CLASSICAL_TLS_GROUP_NAMES = {
    GROUP_X25519: "x25519", GROUP_SECP256R1: "secp256r1", GROUP_SECP384R1: "secp384r1",
    GROUP_SECP521R1: "secp521r1", GROUP_X448: "x448",
    GROUP_FFDHE2048: "ffdhe2048", GROUP_FFDHE3072: "ffdhe3072",
}


def tls_group_name(group: Optional[int]) -> str:
    if group is None:
        return "none"
    if group in PQC_TLS_GROUP_INFO:
        return PQC_TLS_GROUP_INFO[group][0]
    return CLASSICAL_TLS_GROUP_NAMES.get(group, f"0x{group:04X}")


_CLASSICAL_GROUPS = [GROUP_X25519, GROUP_SECP256R1, GROUP_SECP384R1, GROUP_SECP521R1,
                     GROUP_X448, GROUP_FFDHE2048, GROUP_FFDHE3072]
# Phase A: every PQC group, most-preferred first, then classical.
PHASE_A_GROUPS = [GROUP_X25519MLKEM768, GROUP_SECP256R1MLKEM768, GROUP_SECP384R1MLKEM1024,
                  GROUP_MLKEM1024X448, GROUP_MLKEM512X25519, GROUP_SECP256R1MLKEM512,
                  GROUP_CURVESM2MLKEM768, GROUP_MLKEM768, GROUP_MLKEM1024, GROUP_MLKEM512,
                  GROUP_X25519KYBER768D00, GROUP_SECP256R1KYBER768D00] + _CLASSICAL_GROUPS
PHASE_B_GROUPS = list(_CLASSICAL_GROUPS)

# Cipher suites: code -> (IANA name, key-exchange family, legacy?). Names are
# the IANA registry names (checked against the registry CSV in testing).
TLS_CIPHERS: Dict[int, Tuple[str, str, bool]] = {
    0x1301: ("TLS_AES_128_GCM_SHA256", "TLS13", False),
    0x1302: ("TLS_AES_256_GCM_SHA384", "TLS13", False),
    0x1303: ("TLS_CHACHA20_POLY1305_SHA256", "TLS13", False),
    0xC02B: ("TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", "ECDHE", False),
    0xC02C: ("TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384", "ECDHE", False),
    0xC02F: ("TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", "ECDHE", False),
    0xC030: ("TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", "ECDHE", False),
    0xCCA8: ("TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256", "ECDHE", False),
    0xCCA9: ("TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256", "ECDHE", False),
    0xC023: ("TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256", "ECDHE", False),
    0xC024: ("TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384", "ECDHE", False),
    0xC027: ("TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256", "ECDHE", False),
    0xC028: ("TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384", "ECDHE", False),
    0xC009: ("TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA", "ECDHE", False),
    0xC00A: ("TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA", "ECDHE", False),
    0xC013: ("TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA", "ECDHE", False),
    0xC014: ("TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA", "ECDHE", False),
    0x009E: ("TLS_DHE_RSA_WITH_AES_128_GCM_SHA256", "DHE", False),
    0x009F: ("TLS_DHE_RSA_WITH_AES_256_GCM_SHA384", "DHE", False),
    0xCCAA: ("TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256", "DHE", False),
    0x0067: ("TLS_DHE_RSA_WITH_AES_128_CBC_SHA256", "DHE", False),
    0x006B: ("TLS_DHE_RSA_WITH_AES_256_CBC_SHA256", "DHE", False),
    0x0033: ("TLS_DHE_RSA_WITH_AES_128_CBC_SHA", "DHE", False),
    0x0039: ("TLS_DHE_RSA_WITH_AES_256_CBC_SHA", "DHE", False),
    0x009C: ("TLS_RSA_WITH_AES_128_GCM_SHA256", "RSA", False),
    0x009D: ("TLS_RSA_WITH_AES_256_GCM_SHA384", "RSA", False),
    0x003C: ("TLS_RSA_WITH_AES_128_CBC_SHA256", "RSA", False),
    0x003D: ("TLS_RSA_WITH_AES_256_CBC_SHA256", "RSA", False),
    0x002F: ("TLS_RSA_WITH_AES_128_CBC_SHA", "RSA", False),
    0x0035: ("TLS_RSA_WITH_AES_256_CBC_SHA", "RSA", False),
    0xC012: ("TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA", "ECDHE", True),
    0x0016: ("TLS_DHE_RSA_WITH_3DES_EDE_CBC_SHA", "DHE", True),
    0x000A: ("TLS_RSA_WITH_3DES_EDE_CBC_SHA", "RSA", True),
    0xC011: ("TLS_ECDHE_RSA_WITH_RC4_128_SHA", "ECDHE", True),
    0x0005: ("TLS_RSA_WITH_RC4_128_SHA", "RSA", True),
    0x0004: ("TLS_RSA_WITH_RC4_128_MD5", "RSA", True),
    0x0009: ("TLS_RSA_WITH_DES_CBC_SHA", "RSA", True),
}
TLS_KX_DESCRIPTION = {
    "ECDHE": "ECDHE (classical; curve not visible before TLS 1.3)",
    "DHE": "Finite-field DHE (classical)",
    "RSA": "RSA key transport (classical, no forward secrecy)",
}

PHASE_A_CIPHERS = [0x1301, 0x1302, 0x1303]
PHASE_B_CIPHERS = [0x1302, 0x1301, 0x1303] + [c for c in TLS_CIPHERS if c not in (0x1301, 0x1302, 0x1303)]

TLS_VERSION_NAMES = {0x0304: "TLS 1.3", 0x0303: "TLS 1.2", 0x0302: "TLS 1.1",
                     0x0301: "TLS 1.0", 0x0300: "SSL 3.0"}
LEGACY_TLS_VERSIONS = {0x0302, 0x0301, 0x0300}

# signature_algorithms: classical, then the IANA-registered PQC schemes
# (ML-DSA 0x0904-0x0906, SLH-DSA 0x0911-0x091C) so a server holding a PQC-only
# certificate can proceed, then SHA-1 schemes for very old TLS 1.2 servers.
SIGNATURE_ALGORITHMS = ([0x0403, 0x0503, 0x0603, 0x0807, 0x0808, 0x0804, 0x0805, 0x0806,
                         0x0401, 0x0501, 0x0601]
                        + [0x0904, 0x0905, 0x0906]
                        + list(range(0x0911, 0x091D))
                        + [0x0201, 0x0203])

TLS_ALERT_NAMES = {
    0: "close_notify", 10: "unexpected_message", 20: "bad_record_mac", 40: "handshake_failure",
    42: "bad_certificate", 47: "illegal_parameter", 50: "decode_error", 51: "decrypt_error",
    70: "protocol_version", 71: "insufficient_security", 80: "internal_error",
    86: "inappropriate_fallback", 90: "user_canceled", 109: "missing_extension",
    110: "unsupported_extension", 112: "unrecognized_name", 116: "certificate_required",
    120: "no_application_protocol",
}

# RFC 8446 section 4.1.3: SHA-256("HelloRetryRequest") -- the fixed Random
# value that marks a ServerHello as a HelloRetryRequest.
HRR_RANDOM_MAGIC = bytes.fromhex(
    "CF21AD74E59A6111BE1D8C021E65B891C2A211167ABB8C5E079E09E2C8A8339C")

# -----------------------------------------------------------------------------
# RDP (MS-RDPBCGR)
# -----------------------------------------------------------------------------

RDP_PROTOCOL_SSL = 0x00000001
RDP_PROTOCOL_HYBRID = 0x00000002
RDP_PROTOCOL_RDSTLS = 0x00000004
RDP_PROTOCOL_HYBRID_EX = 0x00000008
RDP_PROTOCOL_NAMES = {
    0: "Standard RDP Security (RC4, no TLS)",
    RDP_PROTOCOL_SSL: "TLS (no NLA)",
    RDP_PROTOCOL_HYBRID: "CredSSP / NLA",
    RDP_PROTOCOL_RDSTLS: "RDSTLS",
    RDP_PROTOCOL_HYBRID_EX: "CredSSP / NLA + Early User Authorization",
}
RDP_FAILURE_NAMES = {
    1: "SSL_REQUIRED_BY_SERVER", 2: "SSL_NOT_ALLOWED_BY_SERVER", 3: "SSL_CERT_NOT_ON_SERVER",
    4: "INCONSISTENT_FLAGS", 5: "HYBRID_REQUIRED_BY_SERVER",
    6: "SSL_WITH_USER_AUTH_REQUIRED_BY_SERVER",
}
# Failure codes that mean the server can only do Standard RDP Security.
RDP_FAILURES_MEANING_NO_TLS = {2, 3}

# Technology attributes recorded per service, in report order.
TECH_ATTRIBUTES = {
    CATEGORY_SSH: ["Software", "Protocol", "Key exchange", "Host key", "Cipher", "MAC"],
    CATEGORY_RDP: ["Security protocol", "TLS protocol", "Key exchange", "Cipher suite"],
    CATEGORY_TLS: ["TLS protocol", "Key exchange", "Cipher suite"],
}

# =============================================================================
# DATA MODELS
# =============================================================================

Tech = Dict[str, Tuple[str, str]]  # attribute -> (value, flag)


@dataclass
class ProbeResult:
    rating: str
    evidence: str = ""
    details: str = ""
    algorithm: str = ""
    algorithm_description: str = ""
    status: str = STATUS_COMPLETED
    tech: Tech = field(default_factory=dict)


@dataclass
class DiscoveredService:
    ip: str
    port: int
    service: str
    category: str
    hostname: str = "UNKNOWN"
    subnet: str = "UNKNOWN"


@dataclass
class QCRecord:
    timestamp: str
    ip: str
    hostname: str
    subnet: str
    port: int
    protocol: str
    service: str
    rating: str
    evidence: str
    details: str
    algorithm: str = ""
    algorithm_description: str = ""
    scan_status: str = STATUS_COMPLETED
    category: str = CATEGORY_TLS
    tech: Tech = field(default_factory=dict)  # feeds Inventory; not a CSV column


# Column layout is fixed: Scan Status last, Algorithm/Algorithm Description
# the two columns before it.
CSV_FIELDS = ["Timestamp", "IP Address", "Hostname", "Subnet Range", "Port",
              "Protocol", "Service", "QC Rating", "Evidence", "Details",
              "Algorithm", "Algorithm Description", "Scan Status"]


def record_to_row(r: QCRecord) -> Dict[str, object]:
    return {
        "Timestamp": r.timestamp, "IP Address": r.ip, "Hostname": r.hostname,
        "Subnet Range": r.subnet, "Port": r.port, "Protocol": r.protocol,
        "Service": r.service, "QC Rating": r.rating, "Evidence": r.evidence,
        "Details": r.details, "Algorithm": r.algorithm,
        "Algorithm Description": r.algorithm_description, "Scan Status": r.scan_status,
    }


def _ip_key(ip: str) -> int:
    try:
        return int(ipaddress.ip_address(ip))
    except ValueError:
        return 0


def record_sort_key(r: QCRecord):
    return (CATEGORY_ORDER.index(r.category) if r.category in CATEGORY_ORDER else 99,
            r.port, _ip_key(r.ip))


# =============================================================================
# LOGGING / PROGRESS DISPLAY
# =============================================================================

_progress_lock = threading.Lock()
_last_progress_len = 0


class ProgressAwareHandler(logging.StreamHandler):
    def emit(self, record: logging.LogRecord) -> None:
        global _last_progress_len
        with _progress_lock:
            if _last_progress_len:
                sys.stdout.write("\r" + " " * _last_progress_len + "\r")
                sys.stdout.flush()
            super().emit(record)
            _last_progress_len = 0


def setup_logging(log_path: str) -> logging.Logger:
    logger = logging.getLogger("quantum_readiness_spray")
    logger.setLevel(logging.DEBUG)
    logger.handlers.clear()
    file_handler = logging.FileHandler(log_path, encoding="utf-8")
    file_handler.setLevel(logging.DEBUG)
    file_handler.setFormatter(logging.Formatter(
        "%(asctime)s [%(levelname)s] %(message)s", "%Y-%m-%d %H:%M:%S"))
    console_handler = ProgressAwareHandler(sys.stdout)
    console_handler.setLevel(logging.INFO)
    console_handler.setFormatter(logging.Formatter("%(message)s"))
    logger.addHandler(file_handler)
    logger.addHandler(console_handler)
    return logger


def draw_progress_line(line: str) -> None:
    global _last_progress_len
    with _progress_lock:
        pad = max(0, _last_progress_len - len(line))
        sys.stdout.write("\r" + line + (" " * pad))
        sys.stdout.flush()
        _last_progress_len = len(line)


def finish_progress_line() -> None:
    global _last_progress_len
    with _progress_lock:
        if _last_progress_len:
            sys.stdout.write("\n")
            sys.stdout.flush()
        _last_progress_len = 0


def fmt_elapsed(seconds: float) -> str:
    seconds = int(max(0, seconds))
    h, rem = divmod(seconds, 3600)
    m, s = divmod(rem, 60)
    return f"{h:02d}:{m:02d}:{s:02d}"


def render_bar(pct: Optional[float], width: int = 30) -> str:
    if pct is None:
        return "[" + "-" * width + "]  n/a"
    pct = max(0.0, min(100.0, pct))
    filled = int(width * pct / 100.0)
    return "[" + "#" * filled + "-" * (width - filled) + f"] {pct:5.1f}%"


def _eta(done: int, total: int, elapsed: float) -> str:
    if total and done >= total:
        return "00:00:00"
    if done > 0:
        return fmt_elapsed((elapsed / done) * (total - done))
    return "n/a"


# =============================================================================
# DEPENDENCY / VALIDATION HELPERS
# =============================================================================

def check_external_tool(name: str) -> Optional[str]:
    return shutil.which(name)


def validate_subnets(raw_subnets: List[str], logger: logging.Logger) -> List[ipaddress.IPv4Network]:
    networks = []
    for entry in raw_subnets:
        try:
            networks.append(ipaddress.ip_network(entry, strict=False))
        except ValueError as exc:
            logger.error(f"Skipping invalid CIDR '{entry}': {exc}")
    return networks


def subnet_for_ip(ip: str, networks: List[ipaddress.IPv4Network]) -> str:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return "UNKNOWN"
    for net in networks:
        if addr in net:
            return str(net)
    return "UNKNOWN"


# =============================================================================
# PHASE 1.5: DNS
# =============================================================================

def _lookup_ptr(ip: str) -> str:
    try:
        name, _, _ = socket.gethostbyaddr(ip)
        return name
    except (socket.herror, socket.gaierror, socket.timeout, OSError):
        return "UNKNOWN"


def run_dns_phase(ips: List[str], timeout: float, workers: int,
                  logger: logging.Logger, stop_event: threading.Event) -> Dict[str, str]:
    """Resolve every unique IP concurrently, with a live progress line.

    One lookup per unique IP (not per host/port pair). gethostbyaddr() goes
    through the OS resolver and ignores Python socket timeouts, so `timeout`
    is advisory; concurrency is what actually bounds this phase. The global
    default timeout is set once for the phase (setting it per lookup races
    between threads)."""
    results: Dict[str, str] = {}
    if not ips:
        return results

    total = len(ips)
    resolved = failed = 0
    start_time = time.time()
    logger.info(f"Phase 1.5 - DNS RESOLUTION starting ({total} unique hosts, {workers} workers)")

    old_timeout = socket.getdefaulttimeout()
    socket.setdefaulttimeout(timeout)
    try:
        with ThreadPoolExecutor(max_workers=max(1, workers)) as executor:
            futures = {executor.submit(_lookup_ptr, ip): ip for ip in ips}
            try:
                for future in as_completed(futures):
                    try:
                        name = future.result()
                    except Exception:  # noqa: BLE001 - one bad lookup must not stop the phase
                        name = "UNKNOWN"
                    results[futures[future]] = name
                    if name == "UNKNOWN":
                        failed += 1
                    else:
                        resolved += 1
                    done = resolved + failed
                    elapsed = time.time() - start_time
                    draw_progress_line(
                        f"Phase 1.5 - DNS RESOLUTION {render_bar(done / total * 100.0)} | "
                        f"Done: {done}/{total} | Resolved: {resolved} Failed: {failed} | "
                        f"Elapsed: {fmt_elapsed(elapsed)} | ETA: {_eta(done, total, elapsed)}")
                    if stop_event.is_set():
                        logger.warning("Interrupt received, cancelling remaining DNS lookups...")
                        for f in futures:
                            f.cancel()
                        break
            finally:
                finish_progress_line()
    finally:
        socket.setdefaulttimeout(old_timeout)

    for ip in ips:
        results.setdefault(ip, "UNKNOWN")
    logger.info(f"Phase 1.5 - DNS RESOLUTION complete. Resolved: {resolved}, Failed: {failed}, "
                f"elapsed: {fmt_elapsed(time.time() - start_time)}")
    return results


# =============================================================================
# PHASE 1: MASSCAN DISCOVERY
# =============================================================================

class MasscanStatus:
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.percent: Optional[float] = None
        self.eta: str = ""
        self.recent: Deque[str] = deque(maxlen=6)  # last lines, shown if masscan fails

    def update_from_line(self, line: str) -> None:
        m = re.search(r"(\d+(?:\.\d+)?)%\s+done", line)
        eta_m = re.search(r"done,\s*([\d:]+)\s*remaining", line)
        with self.lock:
            if m:
                self.percent = float(m.group(1))
            else:
                self.recent.append(line)
            if eta_m:
                self.eta = eta_m.group(1)


def _masscan_stderr_reader(proc: subprocess.Popen, status: MasscanStatus) -> None:
    buf = b""
    stream = proc.stderr
    if stream is None:
        return
    try:
        while True:
            chunk = stream.read(256)
            if not chunk:
                break
            buf += chunk
            while True:
                positions = [i for i in (buf.find(b"\r"), buf.find(b"\n")) if i != -1]
                if not positions:
                    break
                idx = min(positions)
                line = buf[:idx].decode(errors="ignore").strip()
                buf = buf[idx + 1:]
                if line:
                    status.update_from_line(line)
    except (ValueError, OSError):
        pass


def build_masscan_command(masscan_path: str, subnets: List[str], rate: int,
                          output_file: str, interface: Optional[str]) -> List[str]:
    cmd = [masscan_path, "-p", MASSCAN_PORT_SPEC, "--rate", str(rate), "-oL", output_file]
    if interface:
        cmd += ["-e", interface]
    return cmd + subnets


def parse_masscan_list_output(path: str, start_offset: int = 0) -> Tuple[List[Tuple[str, int, str]], int]:
    """Parse masscan -oL output from a byte offset; only complete lines are
    consumed so a partially-written trailing line is picked up next time."""
    records: List[Tuple[str, int, str]] = []
    if not os.path.exists(path):
        return records, start_offset
    with open(path, "rb") as f:
        f.seek(start_offset)
        chunk = f.read()
    last_newline = chunk.rfind(b"\n")
    if last_newline == -1:
        return records, start_offset
    for raw_line in chunk[:last_newline + 1].split(b"\n"):
        parts = raw_line.decode(errors="ignore").split()
        if len(parts) < 5 or parts[0] != "open":
            continue
        try:
            records.append((parts[3], int(parts[2]), parts[1]))
        except ValueError:
            continue
    return records, start_offset + last_newline + 1


def run_masscan_phase1(masscan_path: str, subnets: List[str], rate: int,
                       output_file: str, interface: Optional[str],
                       logger: logging.Logger, stop_event: threading.Event
                       ) -> List[Tuple[str, int, str]]:
    cmd = build_masscan_command(masscan_path, subnets, rate, output_file, interface)
    logger.info("Phase 1 - DISCOVERY starting")
    logger.debug(f"Masscan command: {' '.join(cmd)}")

    try:
        proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    except FileNotFoundError:
        logger.error(f"masscan executable not found at '{masscan_path}'.")
        return []
    except OSError as exc:
        logger.error(f"Failed to launch masscan: {exc}")
        return []

    status = MasscanStatus()
    threading.Thread(target=_masscan_stderr_reader, args=(proc, status), daemon=True).start()

    start_time = time.time()
    cat_count: Dict[str, int] = {c: 0 for c in CATEGORY_ORDER}
    offset = 0
    seen: set = set()

    def tally(records: List[Tuple[str, int, str]]) -> None:
        for ip, port, _proto in records:
            if (ip, port) in seen:
                continue
            seen.add((ip, port))
            entry = PORT_TO_SERVICE.get(port)
            if entry:
                cat_count[entry[1]] += 1

    try:
        while True:
            if stop_event.is_set():
                logger.warning("Interrupt received, terminating masscan...")
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                break

            retcode = proc.poll()
            new_records, offset = parse_masscan_list_output(output_file, offset)
            tally(new_records)
            with status.lock:
                pct, eta = status.percent, status.eta
            per_cat = " ".join(f"{c}: {cat_count[c]}" for c in CATEGORY_ORDER)
            draw_progress_line(
                f"Phase 1 - DISCOVERY {render_bar(pct)} | {per_cat} Total: {sum(cat_count.values())} "
                f"| Elapsed: {fmt_elapsed(time.time() - start_time)} | ETA: {eta or 'n/a'}")
            if retcode is not None:
                time.sleep(0.3)
                new_records, offset = parse_masscan_list_output(output_file, offset)
                tally(new_records)
                break
            time.sleep(0.5)
    finally:
        finish_progress_line()

    if proc.returncode not in (0, None) and not stop_event.is_set():
        with status.lock:
            tail = " | ".join(status.recent) or "(no output)"
        logger.warning(f"masscan exited with return code {proc.returncode}: {tail}. "
                       f"Results collected so far will still be used.")

    final_records, _ = parse_masscan_list_output(output_file, 0)
    hits = ", ".join(f"{c} hits: {cat_count[c]}" for c in CATEGORY_ORDER)
    logger.info(f"Phase 1 - DISCOVERY complete. {hits}, "
                f"elapsed: {fmt_elapsed(time.time() - start_time)}")
    return final_records


# =============================================================================
# SOCKET HELPER
# =============================================================================

class SockReader:
    """Buffered reader over a socket. Bytes that arrive together with a line
    or record are kept for the next read instead of being discarded (e.g.
    Dropbear sends its SSH banner and KEXINIT in one segment)."""

    def __init__(self, sock: socket.socket) -> None:
        self.sock = sock
        self.buf = bytearray()
        self.received_any = False

    def _fill(self) -> None:
        chunk = self.sock.recv(4096)
        if not chunk:
            raise ConnectionError("connection closed by peer")
        self.received_any = True
        self.buf += chunk

    def read_exact(self, n: int) -> bytes:
        while len(self.buf) < n:
            self._fill()
        out = bytes(self.buf[:n])
        del self.buf[:n]
        return out

    def read_line(self, limit: int) -> bytes:
        while True:
            idx = self.buf.find(b"\n")
            if idx != -1:
                line = bytes(self.buf[:idx + 1])
                del self.buf[:idx + 1]
                return line
            if len(self.buf) > limit:
                raise ValueError(f"line longer than {limit} bytes")
            self._fill()

    def send(self, data: bytes) -> None:
        self.sock.sendall(data)

    def close(self) -> None:
        try:
            self.sock.close()
        except OSError:
            pass


def _connect(ip: str, port: int, timeout: float) -> SockReader:
    sock = socket.create_connection((ip, port), timeout=timeout)
    sock.settimeout(timeout)
    return SockReader(sock)


def _preview(data: bytes) -> str:
    text = "".join(chr(b) if 32 <= b < 127 else "." for b in data[:16])
    return f"'{text}' (hex {data[:16].hex()})"


# =============================================================================
# PHASE 2: SSH PROBE
# =============================================================================

def _read_name_list(buf: bytes, offset: int) -> Tuple[List[str], int]:
    length = struct.unpack("!I", buf[offset:offset + 4])[0]
    offset += 4
    raw = buf[offset:offset + length].decode("ascii", errors="ignore")
    if len(raw) != length:
        raise ValueError("truncated SSH name-list")
    return [s for s in raw.split(",") if s], offset + length


def _build_ssh_kexinit_packet() -> bytes:
    def name_list(items: Sequence[str]) -> bytes:
        joined = ",".join(items).encode("ascii")
        return struct.pack("!I", len(joined)) + joined

    payload = bytes([20]) + os.urandom(16)
    for lst in (CLIENT_KEX_PREFERENCE, CLIENT_HOSTKEY_PREFERENCE,
                CLIENT_CIPHER_PREFERENCE, CLIENT_CIPHER_PREFERENCE,
                CLIENT_MAC_PREFERENCE, CLIENT_MAC_PREFERENCE,
                ["none"], ["none"], [], []):
        payload += name_list(lst)
    payload += b"\x00" + struct.pack("!I", 0)  # first_kex_packet_follows, reserved

    base = 1 + len(payload)                    # padding_length byte + payload
    pad_len = 8 - ((4 + base) % 8)
    if pad_len < 4:
        pad_len += 8
    return struct.pack("!IB", base + pad_len, pad_len) + payload + os.urandom(pad_len)


def _read_ssh_binary_packet(reader: SockReader) -> bytes:
    length = struct.unpack("!I", reader.read_exact(4))[0]
    if not 5 <= length <= 262144:
        raise ValueError(f"implausible SSH packet length {length}")
    rest = reader.read_exact(length)
    pad_len = rest[0]
    if pad_len >= length:
        raise ValueError("invalid SSH padding length")
    return rest[1:length - pad_len]


def _negotiate(client_pref: Sequence[str], server_list: Sequence[str]) -> Optional[str]:
    server_set = set(server_list)
    return next((algo for algo in client_pref if algo in server_set), None)


def _parse_ssh_banner(banner: str) -> Tuple[str, str]:
    """'SSH-2.0-OpenSSH_9.6p1 Ubuntu-3' -> ('2.0', 'OpenSSH_9.6p1 Ubuntu-3')."""
    rest = banner[4:] if banner.startswith("SSH-") else banner
    proto, _, software = rest.partition("-")
    return proto, software.strip()


def _ssh_unknown(details: str, status: str) -> ProbeResult:
    return ProbeResult(RATING_UNKNOWN, details=details, status=status)


def _classify_ssh(kex: List[str], hostkey: List[str], cipher: List[str], mac: List[str],
                  proto: str, software: str, source_tag: str) -> ProbeResult:
    """Apply RFC 4253 negotiation with CLIENT_*_PREFERENCE to the server's
    offered lists and rate the result."""
    neg_kex = _negotiate(CLIENT_KEX_PREFERENCE, kex)
    neg_hk = _negotiate(CLIENT_HOSTKEY_PREFERENCE, hostkey)
    neg_cipher = _negotiate(CLIENT_CIPHER_PREFERENCE, cipher)
    neg_mac = _negotiate(CLIENT_MAC_PREFERENCE, mac)
    aead = neg_cipher in AEAD_SSH_CIPHERS
    ssh1_enabled = proto == "1.99"

    def flag_kex(name: Optional[str]) -> str:
        if name in KNOWN_PQC_SSH_KEX:
            return FLAG_PQC
        return FLAG_LEGACY if name and _is_legacy_ssh_kex(name) else FLAG_NONE

    def flag_hk(name: Optional[str]) -> str:
        if name in KNOWN_PQC_SSH_HOSTKEY:
            return FLAG_PQC
        return FLAG_LEGACY if name in LEGACY_SSH_HOSTKEY else FLAG_NONE

    mac_text = "implicit (AEAD cipher)" if aead else (neg_mac or "none negotiated")
    tech: Tech = {
        "Software": (software or "unknown", FLAG_NONE),
        "Protocol": (f"SSH-{proto}" if proto else "unknown", FLAG_LEGACY if ssh1_enabled else FLAG_NONE),
        "Key exchange": (neg_kex or "none negotiated", flag_kex(neg_kex)),
        "Host key": (neg_hk or "none negotiated", flag_hk(neg_hk)),
        "Cipher": (neg_cipher or "none negotiated", FLAG_LEGACY if neg_cipher in LEGACY_SSH_CIPHER else FLAG_NONE),
        "MAC": (mac_text, FLAG_LEGACY if (not aead and neg_mac in LEGACY_SSH_MAC) else FLAG_NONE),
    }

    details = (f"[{source_tag}] {software or 'unknown software'} | Negotiated KEX={neg_kex or 'none'}, "
               f"HostKey={neg_hk or 'none'}, Cipher={neg_cipher or 'none'}, MAC={mac_text}.")
    offered_legacy = sorted({n for n in kex if _is_legacy_ssh_kex(n)}
                            | {n for n in hostkey if n in LEGACY_SSH_HOSTKEY}
                            | {n for n in cipher if n in LEGACY_SSH_CIPHER}
                            | {n for n in mac if n in LEGACY_SSH_MAC})
    if offered_legacy:
        details += f" Legacy algorithms still offered: {', '.join(offered_legacy)}."

    # Ready: a realistic client would negotiate PQC.
    ready = []
    algo = desc = ""
    if neg_kex in KNOWN_PQC_SSH_KEX:
        ready.append(f"Negotiated KEX: {neg_kex} ({KNOWN_PQC_SSH_KEX[neg_kex]})")
        algo, desc = neg_kex, KNOWN_PQC_SSH_KEX[neg_kex]
    if neg_hk in KNOWN_PQC_SSH_HOSTKEY:
        ready.append(f"Negotiated host key: {neg_hk} ({KNOWN_PQC_SSH_HOSTKEY[neg_hk]})")
        if not algo:
            algo, desc = neg_hk, KNOWN_PQC_SSH_HOSTKEY[neg_hk]
    if ready:
        return ProbeResult(RATING_READY, "; ".join(ready), details, algo, desc, tech=tech)

    # Capable: PQC offered but not what a realistic client negotiates.
    capable = [f"Offered KEX: {n} ({KNOWN_PQC_SSH_KEX[n]})" for n in kex if n in KNOWN_PQC_SSH_KEX]
    capable += [f"Offered host key: {n} ({KNOWN_PQC_SSH_HOSTKEY[n]})" for n in hostkey if n in KNOWN_PQC_SSH_HOSTKEY]
    if capable:
        first = next(n for n in kex + hostkey if n in KNOWN_PQC_SSH_KEX or n in KNOWN_PQC_SSH_HOSTKEY)
        first_desc = KNOWN_PQC_SSH_KEX.get(first) or KNOWN_PQC_SSH_HOSTKEY[first]
        return ProbeResult(RATING_CAPABLE, "; ".join(capable), details, first, first_desc, tech=tech)

    legacy = [f"{attr} {value}" for attr, (value, flag) in tech.items() if flag == FLAG_LEGACY]
    if legacy:
        return ProbeResult(RATING_LEGACY, details="Legacy negotiated: " + ", ".join(legacy) + ". " + details,
                           tech=tech)

    if neg_kex is None:
        return ProbeResult(RATING_UNKNOWN, details="No mutually supported key exchange. " + details,
                           status=STATUS_INCONCLUSIVE, tech=tech)
    return ProbeResult(RATING_PLANNING, details=details, tech=tech)


def _ssh1_only_result(proto: str, software: str, source_tag: str) -> ProbeResult:
    return ProbeResult(
        RATING_LEGACY,
        details=f"[{source_tag}] {software or 'unknown software'} | Server speaks SSH protocol "
                f"{proto} only (SSHv1) -- cryptographically broken, no SSHv2 available.",
        tech={"Software": (software or "unknown", FLAG_NONE),
              "Protocol": (f"SSH-{proto}", FLAG_LEGACY)})


def _run_ssh_audit_json(ssh_audit_path: str, ip: str, port: int, timeout: float) -> Optional[dict]:
    try:
        result = subprocess.run(
            [ssh_audit_path, "-j", "-t", str(max(1, int(round(timeout)))), "-p", str(port), ip],
            capture_output=True, text=True, timeout=timeout + 30)
    except (subprocess.TimeoutExpired, OSError):
        return None
    if not result.stdout.strip():
        return None
    try:
        data = json.loads(result.stdout)
    except json.JSONDecodeError:
        return None
    return data if isinstance(data, dict) else None


def probe_ssh_via_ssh_audit(ip: str, port: int, timeout: float, ssh_audit_path: str) -> Optional[ProbeResult]:
    """Collect the server's offered lists with ssh-audit (JSON keys kex/key/
    enc/mac, each a list of {"algorithm": ...}; banner {raw, software,
    protocol}). Returns None if ssh-audit fails or the output does not match
    that schema, so the caller falls back to the raw probe."""
    data = _run_ssh_audit_json(ssh_audit_path, ip, port, timeout)
    if not data:
        return None
    try:
        lists = {k: [e["algorithm"] for e in data.get(k, []) if isinstance(e, dict) and e.get("algorithm")]
                 for k in ("kex", "key", "enc", "mac")}
        banner = data.get("banner") or {}
        software = str(banner.get("software") or "") if isinstance(banner, dict) else ""
        raw = str(banner.get("raw") or "") if isinstance(banner, dict) else ""
        proto_val = banner.get("protocol") if isinstance(banner, dict) else None
    except (AttributeError, TypeError, KeyError):
        return None
    if isinstance(proto_val, (list, tuple)) and len(proto_val) == 2:
        proto = f"{proto_val[0]}.{proto_val[1]}"
    elif proto_val:
        proto = str(proto_val)
    else:
        proto = _parse_ssh_banner(raw)[0] if raw else "2.0"
    if raw:
        software = _parse_ssh_banner(raw)[1] or software
    if not lists["kex"] or not lists["key"]:
        return None
    return _classify_ssh(lists["kex"], lists["key"], lists["enc"], lists["mac"], proto, software, "ssh-audit")


def probe_ssh_raw(ip: str, port: int, timeout: float) -> ProbeResult:
    """Raw-socket fallback: read the identification string, send ours and a
    KEXINIT, read the server's KEXINIT, then close."""
    reader = None
    first_line = ""
    try:
        reader = _connect(ip, port, timeout)
        banner = None
        for _ in range(20):  # RFC 4253 allows other lines before the banner
            line = reader.read_line(limit=8192).rstrip(b"\r\n").decode(errors="ignore")
            first_line = first_line or line[:60]
            if line.startswith("SSH-"):
                banner = line
                break
        if banner is None:
            return _ssh_unknown(f"Port answered but sent no SSH identification string "
                                f"(first line: '{first_line}').", STATUS_INCONCLUSIVE)

        proto, software = _parse_ssh_banner(banner)
        if proto.startswith("1.") and proto != "1.99":
            return _ssh1_only_result(proto, software, "raw-probe")

        reader.send(b"SSH-2.0-QuantumReadinessAudit_1.0\r\n" + _build_ssh_kexinit_packet())
        kexinit = None
        for _ in range(5):  # tolerate IGNORE/DEBUG/EXT_INFO before KEXINIT
            payload = _read_ssh_binary_packet(reader)
            if payload and payload[0] == 20:
                kexinit = payload
                break
        if kexinit is None:
            return _ssh_unknown(f"[raw-probe] {software} | Server did not send SSH_MSG_KEXINIT.",
                                STATUS_INCONCLUSIVE)

        off = 17  # message type + 16-byte cookie
        kex, off = _read_name_list(kexinit, off)
        hostkey, off = _read_name_list(kexinit, off)
        enc_c2s, off = _read_name_list(kexinit, off)
        _enc_s2c, off = _read_name_list(kexinit, off)
        mac_c2s, off = _read_name_list(kexinit, off)
        return _classify_ssh(kex, hostkey, enc_c2s, mac_c2s, proto, software, "raw-probe")

    except socket.timeout:
        return _ssh_unknown("Connection/read timed out.", STATUS_NO_RESPONSE)
    except ConnectionRefusedError:
        return _ssh_unknown("Connection refused.", STATUS_NO_RESPONSE)
    except ConnectionError as exc:
        if reader is not None and reader.received_any:
            seen = f" before an SSH banner (first line: '{first_line}')" if first_line and not \
                first_line.startswith("SSH-") else " mid-exchange"
            return _ssh_unknown(f"Connection closed{seen} ({exc}).", STATUS_INCONCLUSIVE)
        return _ssh_unknown(f"Connection closed before any data ({exc}).", STATUS_NO_RESPONSE)
    except (OSError, struct.error, ValueError, IndexError) as exc:
        return _ssh_unknown(f"Error during SSH probe: {exc}", STATUS_ERROR)
    finally:
        if reader is not None:
            reader.close()


def probe_ssh(ip: str, port: int, timeout: float, ssh_audit_path: str) -> ProbeResult:
    if ssh_audit_path:
        result = probe_ssh_via_ssh_audit(ip, port, timeout, ssh_audit_path)
        if result is not None:
            return result
    return probe_ssh_raw(ip, port, timeout)


# =============================================================================
# PHASE 2: TLS PROBE (shared by RDP and every implicit-TLS port)
# =============================================================================

def _mlkem768_encaps_key() -> bytes:
    """A well-formed ML-KEM-768 encapsulation key (FIPS 203): 768 coefficients
    below q=3329, ByteEncode_12-packed, followed by a 32-byte seed. It passes
    the server's Encaps input checks; nothing is ever decapsulated, because
    the probe stops at the ServerHello."""
    out = bytearray()
    for _ in range(384):
        a, b = secrets.randbelow(3329), secrets.randbelow(3329)
        out += bytes((a & 0xFF, (a >> 8) | ((b & 0x0F) << 4), b >> 4))
    return bytes(out) + os.urandom(32)


def _x25519_public() -> bytes:
    # Any 32 bytes are a valid X25519 public value (RFC 7748). No private key
    # is needed because the handshake is never completed.
    return os.urandom(32)


def _phase_a_key_shares() -> List[Tuple[int, bytes]]:
    x = _x25519_public()
    # X25519MLKEM768 share = ML-KEM-768 encapsulation key || X25519 public
    # (ML-KEM first for this group, per RFC 10024).
    return [(GROUP_X25519MLKEM768, _mlkem768_encaps_key() + x), (GROUP_X25519, x)]


def _phase_b_key_shares() -> List[Tuple[int, bytes]]:
    return [(GROUP_X25519, _x25519_public())]


def _tls_ext(ext_type: int, body: bytes) -> bytes:
    return struct.pack("!HH", ext_type, len(body)) + body


def _u16_list(values: Sequence[int]) -> bytes:
    inner = b"".join(struct.pack("!H", v) for v in values)
    return struct.pack("!H", len(inner)) + inner


def build_client_hello(versions: Sequence[int], groups: Sequence[int], ciphers: Sequence[int],
                       key_shares: Sequence[Tuple[int, bytes]], server_name: Optional[str] = None) -> bytes:
    body = b"\x03\x03" + os.urandom(32) + b"\x20" + os.urandom(32)  # version, random, session id
    body += _u16_list(ciphers) + b"\x01\x00"                          # cipher suites, null compression

    exts = b""
    if server_name:
        name = server_name.encode("ascii", errors="ignore")
        entry = b"\x00" + struct.pack("!H", len(name)) + name
        exts += _tls_ext(0x0000, struct.pack("!H", len(entry)) + entry)        # server_name
    exts += _tls_ext(0x000B, b"\x01\x00")                                      # ec_point_formats
    exts += _tls_ext(0x000A, _u16_list(groups))                                # supported_groups
    exts += _tls_ext(0x000D, _u16_list(SIGNATURE_ALGORITHMS))                  # signature_algorithms
    exts += _tls_ext(0x0017, b"")                                              # extended_master_secret
    exts += _tls_ext(0x002B, bytes([2 * len(versions)])
                     + b"".join(struct.pack("!H", v) for v in versions))        # supported_versions
    shares = b"".join(struct.pack("!HH", g, len(k)) + k for g, k in key_shares)
    exts += _tls_ext(0x0033, struct.pack("!H", len(shares)) + shares)          # key_share
    exts += _tls_ext(0xFF01, b"\x00")                                          # renegotiation_info
    body += struct.pack("!H", len(exts)) + exts

    handshake = b"\x01" + struct.pack("!I", len(body))[1:] + body
    return b"\x16\x03\x01" + struct.pack("!H", len(handshake)) + handshake


def parse_server_hello(hbody: bytes) -> Dict:
    """Extract negotiated version, cipher and key-exchange group from a
    ServerHello or HelloRetryRequest body."""
    info: Dict = {"is_hrr": hbody[2:34] == HRR_RANDOM_MAGIC, "group": None,
                  "version": struct.unpack("!H", hbody[0:2])[0]}
    idx = 35 + hbody[34]                      # skip legacy_session_id
    info["cipher"] = struct.unpack("!H", hbody[idx:idx + 2])[0]
    idx += 3                                  # cipher suite + compression method
    if idx + 2 > len(hbody):
        return info                           # TLS <= 1.2 without extensions
    ext_end = idx + 2 + struct.unpack("!H", hbody[idx:idx + 2])[0]
    pos = idx + 2
    while pos + 4 <= min(ext_end, len(hbody)):
        etype, elen = struct.unpack("!HH", hbody[pos:pos + 4])
        ebody = hbody[pos + 4:pos + 4 + elen]
        pos += 4 + elen
        if etype == 0x002B and len(ebody) >= 2:
            info["version"] = struct.unpack("!H", ebody[0:2])[0]
        elif etype == 0x0033 and len(ebody) >= 2:
            # HRR: just the requested group; ServerHello: group + key share.
            info["group"] = struct.unpack("!H", ebody[0:2])[0]
    return info


def _tls_result_from_hello(info: Dict) -> ProbeResult:
    version = info["version"]
    version_name = TLS_VERSION_NAMES.get(version, f"0x{version:04X}")
    cipher_name, kx_family, cipher_legacy = TLS_CIPHERS.get(
        info["cipher"], (f"0x{info['cipher']:04X}", "", False))
    group = info["group"]

    if group is not None:
        kx_text = tls_group_name(group)
        kx_flag = FLAG_PQC if group in PQC_TLS_GROUPS else FLAG_NONE
    else:
        kx_text = TLS_KX_DESCRIPTION.get(kx_family, "unknown")
        kx_flag = FLAG_NONE
    tech: Tech = {
        "TLS protocol": (version_name, FLAG_LEGACY if version in LEGACY_TLS_VERSIONS else FLAG_NONE),
        "Key exchange": (kx_text, kx_flag),
        "Cipher suite": (cipher_name, FLAG_LEGACY if cipher_legacy else FLAG_NONE),
    }
    details = f"{version_name} | key exchange {kx_text} | cipher {cipher_name}."

    if group in PQC_TLS_GROUPS:
        algo, desc = PQC_TLS_GROUP_INFO[group]
        how = ("answered with a TLS 1.3 HelloRetryRequest requesting" if info["is_hrr"]
               else f"selected, in its {version_name} ServerHello,")
        return ProbeResult(RATING_READY, f"Server {how} PQC key exchange {algo}.",
                           details, algo, desc, tech=tech)
    if info["is_hrr"]:
        return ProbeResult(RATING_PLANNING, details=f"TLS 1.3 HelloRetryRequest requested classical "
                                                    f"group {kx_text}. " + details, tech=tech)
    legacy = [value for value, flag in tech.values() if flag == FLAG_LEGACY]
    if legacy:
        return ProbeResult(RATING_LEGACY, details="Legacy negotiated: " + ", ".join(legacy) + ". " + details,
                           tech=tech)
    return ProbeResult(RATING_PLANNING, details=details, tech=tech)


def tls_probe(reader: SockReader, versions: Sequence[int], groups: Sequence[int],
              ciphers: Sequence[int], key_shares: Sequence[Tuple[int, bytes]],
              server_name: Optional[str] = None) -> Tuple[Optional[ProbeResult], str, bool]:
    """Send one ClientHello and classify the first record back.
    Returns (result, failure_detail, not_tls). result is None on failure."""
    reader.send(build_client_hello(versions, groups, ciphers, key_shares, server_name))
    header = reader.read_exact(5)
    rtype, major = header[0], header[1]
    if rtype not in (0x14, 0x15, 0x16, 0x17) or major != 0x03:
        return None, f"service answered without TLS; response began {_preview(header)}", True
    payload = reader.read_exact(struct.unpack("!H", header[3:5])[0])

    if rtype == 0x15:
        desc = payload[1] if len(payload) > 1 else -1
        return None, f"TLS alert {TLS_ALERT_NAMES.get(desc, 'unknown')} ({desc})", False
    if rtype != 0x16 or not payload or payload[0] != 0x02:
        return None, f"unexpected TLS record (type 0x{rtype:02X})", False
    hlen = int.from_bytes(payload[1:4], "big")
    return _tls_result_from_hello(parse_server_hello(payload[4:4 + hlen])), "", False


OpenConn = Callable[[], Tuple[Optional[SockReader], Optional[ProbeResult]]]


def assess_tls(open_conn: OpenConn, server_name: Optional[str], label: str) -> ProbeResult:
    """Two-phase TLS assessment shared by RDP and TLS ports.

    Phase A: TLS 1.3 only, every PQC group offered, X25519MLKEM768 + X25519
    key shares (what a PQC-enabled browser sends). Phase B (only if Phase A
    was refused): TLS 1.0-1.3, broad classical cipher list, to rate legacy
    servers. open_conn() returns (reader, None) ready for a ClientHello, or
    (None, result) to end early (e.g. RDP Standard Security)."""
    reader: Optional[SockReader] = None
    try:
        reader, early = open_conn()
        if early is not None:
            return early
        res, fail_a, not_tls = tls_probe(reader, [0x0304], PHASE_A_GROUPS, PHASE_A_CIPHERS,
                                         _phase_a_key_shares(), server_name)
        if res is not None:
            return res
        if not_tls:
            return ProbeResult(RATING_UNKNOWN, details=f"No TLS: {fail_a}. The service appears to be "
                                                       f"plaintext on this port.", status=STATUS_NO_TLS)
        reader.close()
        reader, early = open_conn()
        if early is not None:
            return early
        res, fail_b, not_tls = tls_probe(reader, [0x0304, 0x0303, 0x0302, 0x0301], PHASE_B_GROUPS,
                                         PHASE_B_CIPHERS, _phase_b_key_shares(), server_name)
        if res is not None:
            return res
        return ProbeResult(RATING_UNKNOWN, details=f"TLS negotiation inconclusive. Phase A (TLS 1.3/PQC): "
                                                   f"{fail_a}. Phase B (TLS 1.0-1.3 classical): {fail_b}.",
                           status=STATUS_NO_TLS if not_tls else STATUS_INCONCLUSIVE)
    except socket.timeout:
        return ProbeResult(RATING_UNKNOWN, details="Connection/read timed out.", status=STATUS_NO_RESPONSE)
    except ConnectionRefusedError:
        return ProbeResult(RATING_UNKNOWN, details="Connection refused.", status=STATUS_NO_RESPONSE)
    except ConnectionError as exc:
        return ProbeResult(RATING_UNKNOWN, details=f"Connection closed before a TLS response ({exc}).",
                           status=STATUS_NO_RESPONSE)
    except (OSError, struct.error, ValueError, IndexError) as exc:
        return ProbeResult(RATING_UNKNOWN, details=f"Error during {label} probe: {exc}", status=STATUS_ERROR)
    finally:
        if reader is not None:
            reader.close()


def probe_tls(ip: str, port: int, timeout: float, hostname: str) -> ProbeResult:
    sni = hostname if hostname and hostname != "UNKNOWN" else None
    return assess_tls(lambda: (_connect(ip, port, timeout), None), sni, "TLS")


# =============================================================================
# PHASE 2: RDP PROBE
# =============================================================================

def _x224_connection_request() -> bytes:
    neg_req = struct.pack("<BBHI", 0x01, 0x00, 0x08,
                          RDP_PROTOCOL_SSL | RDP_PROTOCOL_HYBRID | RDP_PROTOCOL_HYBRID_EX)
    x224 = b"\xE0" + b"\x00\x00" + b"\x00\x00" + b"\x00" + neg_req
    tpdu = bytes([len(x224)]) + x224
    return struct.pack("!BBH", 0x03, 0x00, 4 + len(tpdu)) + tpdu


def x224_negotiate(reader: SockReader) -> Tuple[Optional[int], Optional[int]]:
    """Returns (selected_protocol, failure_code); (None, None) means a bare
    Connection Confirm with no negotiation data (pre-negotiation server)."""
    reader.send(_x224_connection_request())
    header = reader.read_exact(4)
    if header[0] != 0x03:
        raise ValueError(f"not an RDP/TPKT response; began {_preview(header)}")
    total_len = struct.unpack("!H", header[2:4])[0]
    if total_len < 11:
        raise ValueError(f"implausible TPKT length {total_len}")
    tpdu = reader.read_exact(total_len - 4)
    # X.224 CC: li, CC code (0xD in the high nibble), dst-ref(2), src-ref(2), class.
    if (tpdu[1] & 0xF0) != 0xD0:
        raise ValueError("did not receive an X.224 Connection Confirm")
    neg = tpdu[7:]
    if len(neg) < 8:
        return None, None
    value = struct.unpack("<I", neg[4:8])[0]
    if neg[0] == 0x02:
        return value, None
    if neg[0] == 0x03:
        return None, value
    return None, None


def probe_rdp(ip: str, port: int, timeout: float) -> ProbeResult:
    observed: Dict[str, object] = {}

    def legacy_std_security(reason: str) -> ProbeResult:
        return ProbeResult(RATING_LEGACY, details=reason,
                           tech={"Security protocol": (RDP_PROTOCOL_NAMES[0], FLAG_LEGACY)})

    def open_conn() -> Tuple[Optional[SockReader], Optional[ProbeResult]]:
        reader = _connect(ip, port, timeout)
        try:
            selected, failure = x224_negotiate(reader)
        except Exception:
            reader.close()
            raise
        observed["selected"] = selected
        if selected is None and failure is not None:
            reader.close()
            name = RDP_FAILURE_NAMES.get(failure, "unknown")
            if failure in RDP_FAILURES_MEANING_NO_TLS:
                return None, legacy_std_security(
                    f"RDP negotiation failure {name} ({failure}): server allows only Standard RDP "
                    f"Security (RC4, no TLS).")
            return None, ProbeResult(RATING_UNKNOWN, details=f"RDP negotiation failure {name} ({failure}).",
                                     status=STATUS_INCONCLUSIVE)
        if not selected:
            reader.close()
            return None, legacy_std_security(
                "Server negotiated Standard RDP Security (RC4, no TLS)." if selected == 0 else
                "Server returned no RDP negotiation data (pre-RDP 5.2 behaviour): Standard RDP "
                "Security only.")
        return reader, None

    result = assess_tls(open_conn, None, "RDP")
    selected = observed.get("selected")
    if isinstance(selected, int) and selected:
        result.tech = {"Security protocol": (RDP_PROTOCOL_NAMES.get(selected, f"0x{selected:X}"), FLAG_NONE),
                       **result.tech}
        result.details = f"RDP security: {RDP_PROTOCOL_NAMES.get(selected, hex(selected))}. {result.details}"
    return result


# =============================================================================
# PHASE 2 ORCHESTRATION
# =============================================================================

@dataclass
class Phase2Stats:
    lock: threading.Lock = field(default_factory=threading.Lock)
    total: int = 0
    completed: int = 0
    cat_total: Dict[str, int] = field(default_factory=lambda: {c: 0 for c in CATEGORY_ORDER})
    cat_completed: Dict[str, int] = field(default_factory=lambda: {c: 0 for c in CATEGORY_ORDER})
    active_workers: int = 0
    rating_counts: Dict[str, int] = field(default_factory=lambda: {r: 0 for r in RATING_ORDER})
    # Completion timestamps for a rolling-rate ETA (current pace, not the
    # overall average dragged down by a slow start).
    recent_completions: Deque[float] = field(default_factory=lambda: deque(maxlen=64))


def run_probe(svc: DiscoveredService, args: argparse.Namespace) -> ProbeResult:
    if svc.category == CATEGORY_SSH:
        return probe_ssh(svc.ip, svc.port, args.timeout, args.ssh_audit_path)
    if svc.category == CATEGORY_RDP:
        return probe_rdp(svc.ip, svc.port, args.timeout)
    return probe_tls(svc.ip, svc.port, args.timeout, svc.hostname)


def audit_one_service(svc: DiscoveredService, args: argparse.Namespace) -> QCRecord:
    ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    result = ProbeResult(RATING_UNKNOWN, details="Not probed.", status=STATUS_NO_RESPONSE)
    # Only No Response is retried: it is the one outcome that plausibly
    # reflects transient loss during a large sweep. Everything else is a
    # deterministic property of the service.
    for _attempt in range(max(1, args.retries + 1)):
        try:
            result = run_probe(svc, args)
        except Exception as exc:  # noqa: BLE001 - one bad host must not kill the scan
            result = ProbeResult(RATING_UNKNOWN, details=f"Unhandled error: {exc}", status=STATUS_ERROR)
        if result.status != STATUS_NO_RESPONSE:
            break
    return QCRecord(timestamp=ts, ip=svc.ip, hostname=svc.hostname, subnet=svc.subnet,
                    port=svc.port, protocol="TCP", service=svc.service, rating=result.rating,
                    evidence=result.evidence, details=result.details, algorithm=result.algorithm,
                    algorithm_description=result.algorithm_description, scan_status=result.status,
                    category=svc.category, tech=result.tech)


def render_phase2_line(stats: Phase2Stats, start_time: float) -> str:
    with stats.lock:
        completed, total = stats.completed, stats.total
        rc = dict(stats.rating_counts)
        active = stats.active_workers
        cat_done, cat_tot = dict(stats.cat_completed), dict(stats.cat_total)
        window = list(stats.recent_completions)

    elapsed = time.time() - start_time
    if 0 < completed < total and len(window) >= 2 and window[-1] > window[0]:
        eta = fmt_elapsed((total - completed) / ((len(window) - 1) / (window[-1] - window[0])))
    else:
        eta = _eta(completed, total, elapsed)
    per_cat = " ".join(f"{c}: {cat_done[c]}/{cat_tot[c]}" for c in CATEGORY_ORDER)
    pct = (completed / total * 100.0) if total else 0.0
    return (f"Phase 2 - QUANTUM AUDIT {render_bar(pct)} | Completed: {completed}/{total} | "
            f"Workers: {active} | {per_cat} | "
            f"Ready:{rc[RATING_READY]} Capable:{rc[RATING_CAPABLE]} "
            f"Planning:{rc[RATING_PLANNING]} Legacy:{rc[RATING_LEGACY]} "
            f"Unknown:{rc[RATING_UNKNOWN]} | Elapsed: {fmt_elapsed(elapsed)} | ETA: {eta}")


def run_phase2(services: List[DiscoveredService], args: argparse.Namespace,
               logger: logging.Logger, stop_event: threading.Event) -> List[QCRecord]:
    stats = Phase2Stats()
    stats.total = len(services)
    for s in services:
        stats.cat_total[s.category] += 1

    records: List[QCRecord] = []
    start_time = time.time()
    logger.info(f"Phase 2 - QUANTUM AUDIT starting ({stats.total} services, {args.workers} workers)")

    def wrapped(svc: DiscoveredService) -> QCRecord:
        with stats.lock:
            stats.active_workers += 1
        try:
            return audit_one_service(svc, args)
        finally:
            with stats.lock:
                stats.active_workers -= 1

    with ThreadPoolExecutor(max_workers=max(1, args.workers)) as executor:
        futures = [executor.submit(wrapped, svc) for svc in services]
        try:
            for future in as_completed(futures):
                record = future.result()
                records.append(record)
                with stats.lock:
                    stats.completed += 1
                    stats.cat_completed[record.category] += 1
                    stats.rating_counts[record.rating] += 1
                    stats.recent_completions.append(time.time())
                draw_progress_line(render_phase2_line(stats, start_time))
                if stop_event.is_set():
                    logger.warning("Interrupt received, cancelling remaining audits...")
                    for f in futures:
                        f.cancel()
                    break
        finally:
            finish_progress_line()

    logger.info(f"Phase 2 - QUANTUM AUDIT complete. {stats.completed}/{stats.total} "
                f"audits finished in {fmt_elapsed(time.time() - start_time)}.")
    return records


# =============================================================================
# REPORT DATA
# =============================================================================

def compute_rating_stats(records: List[QCRecord]) -> Dict[str, int]:
    counts = {r: 0 for r in RATING_ORDER}
    for rec in records:
        counts[rec.rating] += 1
    return counts


def pct(part: int, whole: int) -> float:
    return round(part / whole * 100.0, 1) if whole else 0.0


def compute_summary(networks: List[ipaddress.IPv4Network], services: List[DiscoveredService],
                    records: List[QCRecord], run_info: Dict[str, object]) -> List[Tuple[str, object]]:
    counts = compute_rating_stats(records)
    status_counts = Counter(r.scan_status for r in records)
    metrics: List[Tuple[str, object]] = [
        ("Scan started", run_info.get("started", "")),
        ("Scan finished", run_info.get("finished", "")),
        ("Duration", run_info.get("duration", "")),
        ("Configured subnets", len(networks)),
        ("Approx. target IPs in scope", sum(n.num_addresses for n in networks)),
        ("Ports/services in scope", len(PORT_TO_SERVICE)),
        ("Responding hosts (unique IPs)", len({s.ip for s in services})),
        ("Services assessed (host:port)", len(records)),
    ]
    for cat in CATEGORY_ORDER:
        metrics.append((f"  {cat} services", sum(1 for r in records if r.category == cat)))
    for rating in RATING_ORDER:
        metrics.append((f"{RATING_EMOJI[rating]} {rating}", counts[rating]))
    metrics.append(("Overall quantum ready (Ready only)", f"{pct(counts[RATING_READY], len(records)):.1f}%"))
    for status in STATUS_ORDER:
        if status != STATUS_COMPLETED:
            metrics.append((f"Scan status: {status}", status_counts.get(status, 0)))
    return metrics


def build_service_rows(records: List[QCRecord]) -> List[Dict[str, object]]:
    by_port: Dict[int, List[QCRecord]] = defaultdict(list)
    for r in records:
        by_port[r.port].append(r)
    rows = []
    for port in sorted(by_port, key=lambda p: (CATEGORY_ORDER.index(PORT_TO_SERVICE.get(p, ("", CATEGORY_TLS))[1]), p)):
        recs = by_port[port]
        label, cat = PORT_TO_SERVICE.get(port, (recs[0].service, recs[0].category))
        counts = compute_rating_stats(recs)
        rows.append({"service": label, "port": port, "category": cat, "total": len(recs),
                     "hosts": len({r.ip for r in recs}), "counts": counts,
                     "ready_pct": pct(counts[RATING_READY], len(recs))})
    return rows


def worst_rating(ratings: List[str]) -> str:
    present = set(ratings)
    return next(r for r in RATING_SEVERITY if r in present or r == RATING_UNKNOWN)


def build_host_rows(records: List[QCRecord]) -> List[Dict[str, object]]:
    by_ip: Dict[str, List[QCRecord]] = defaultdict(list)
    for r in records:
        by_ip[r.ip].append(r)
    rows = []
    for ip in sorted(by_ip, key=_ip_key):
        recs = sorted(by_ip[ip], key=record_sort_key)
        rows.append({
            "ip": ip, "hostname": recs[0].hostname, "subnet": recs[0].subnet,
            "services": ", ".join(f"{r.service}/{r.port}" for r in recs),
            "count": len(recs), "worst": worst_rating([r.rating for r in recs]),
            "counts": compute_rating_stats(recs),
            "pqc": ", ".join(sorted({r.algorithm for r in recs if r.rating == RATING_READY and r.algorithm})),
        })
    return rows


def build_inventory_rows(records: List[QCRecord]) -> List[Dict[str, object]]:
    """Every distinct technology value observed, per category and attribute."""
    groups: Dict[Tuple[str, str, str], Dict[str, object]] = {}
    for r in records:
        for attr, (value, flag) in r.tech.items():
            key = (r.category, attr, value)
            entry = groups.setdefault(key, {"flag": flag, "services": Counter(), "ips": set()})
            entry["services"][r.service] += 1
            entry["ips"].add(r.ip)
    rows = []
    for (cat, attr, value), entry in groups.items():
        attrs = TECH_ATTRIBUTES.get(cat, [])
        rows.append({
            "category": cat, "attribute": attr, "value": value, "flag": entry["flag"],
            "count": sum(entry["services"].values()), "hosts": len(entry["ips"]),
            "breakdown": ", ".join(f"{s} x{n}" for s, n in entry["services"].most_common()),
            "_sort": (CATEGORY_ORDER.index(cat), attrs.index(attr) if attr in attrs else 99),
        })
    rows.sort(key=lambda x: (x["_sort"], -x["count"], x["value"]))
    return rows


# =============================================================================
# REPORT WRITERS
# =============================================================================

def write_csv_report(records: List[QCRecord], path: str, logger: logging.Logger) -> None:
    try:
        with open(path, "w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=CSV_FIELDS)
            writer.writeheader()
            for record in sorted(records, key=record_sort_key):
                writer.writerow(record_to_row(record))
        logger.info(f"CSV report written to {path}")
    except OSError as exc:
        logger.error(f"Failed to write CSV report to {path}: {exc}")


METHODOLOGY_NOTES = [
    "SSH: rating applies real SSH negotiation rules (RFC 4253) using an OpenSSH-10.x-like client "
    "preference order against the algorithms the server offered in its SSH_MSG_KEXINIT. PQC is "
    "detected in key exchange (ML-KEM, NTRU Prime hybrids) and host keys (ML-DSA). No authentication "
    "is attempted.",
    "RDP/TLS: rating is based on the server's first response to a hand-built TLS 1.3 ClientHello that "
    "behaves like a current PQC-enabled browser -- every IANA-registered ML-KEM group offered, with "
    "X25519MLKEM768 and X25519 key shares. 'Ready' means the ServerHello selected a PQC group, or a "
    "HelloRetryRequest asked for one. The handshake is never completed and nothing else is sent. If "
    "that probe is refused, a second, broad TLS 1.0-1.3 probe rates the classical configuration.",
    "PQC signatures: ML-DSA and SLH-DSA are offered in every ClientHello, but TLS 1.3 encrypts the "
    "server certificate, so a server's TLS signature algorithm is not observed. SSH host keys are "
    "observed. FN-DSA (Falcon) has no registered TLS or SSH identifier yet.",
    "The TLS sheet covers every implicit-TLS service on one tab; filter the Service column, or use "
    "'Findings by service' below. Ports that answered in plaintext show Scan Status 'No TLS'.",
    "'Capable' is reliable for SSH only: SSH's KEXINIT discloses the full algorithm list, while TLS "
    "servers reveal only what they select. A 'Planning Required' RDP/TLS service may still run "
    "PQC-capable software that is not enabled.",
    "Counts are per service (host:port). One host can run several services, so unique-host counts are "
    "shown alongside. The headline 'quantum ready' percentage counts Ready only.",
]


def write_xlsx_report(records: List[QCRecord], services: List[DiscoveredService],
                      networks: List[ipaddress.IPv4Network], run_info: Dict[str, object],
                      path: str, logger: logging.Logger) -> None:
    try:
        from openpyxl import Workbook
        from openpyxl.styles import Alignment, Font, PatternFill
        from openpyxl.utils import get_column_letter
    except ImportError:
        logger.error("openpyxl is not installed; skipping XLSX report. "
                     "Install with: python3 -m pip install openpyxl")
        return

    bold = Font(bold=True)
    wrap = Alignment(wrap_text=True, vertical="top")

    def fill(hex_color: str) -> PatternFill:
        return PatternFill("solid", fgColor=hex_color)

    def rating_cell(cell, rating: str) -> None:
        cell.value = f"{RATING_EMOJI[rating]} {rating}"
        cell.fill = fill(RATING_FILL_HEX[rating])

    def set_widths(ws, widths: List[int]) -> None:
        for i, w in enumerate(widths, start=1):
            ws.column_dimensions[get_column_letter(i)].width = w

    def header_row(ws, values: List[str]) -> None:
        ws.append(values)
        for cell in ws[ws.max_row]:
            cell.font = bold

    def table_sheet(ws, headers: List[str], n_rows: int) -> None:
        ws.freeze_panes = "A2"
        if n_rows:
            ws.auto_filter.ref = f"A1:{get_column_letter(len(headers))}{n_rows + 1}"

    by_cat: Dict[str, List[QCRecord]] = {c: [] for c in CATEGORY_ORDER}
    for r in sorted(records, key=record_sort_key):
        by_cat.setdefault(r.category, []).append(r)

    try:
        wb = Workbook()

        # ---------------------------------------------------------- Overview
        ov = wb.active
        ov.title = "Overview"
        set_widths(ov, [34, 16, 12, 12, 12, 12, 12, 12, 12, 12, 12])

        def section(title: str) -> None:
            ov.append([])
            ov.append([title])
            ov.cell(row=ov.max_row, column=1).font = Font(bold=True, size=12)

        def note(text: str, height: int = 45) -> None:
            ov.append([text])
            ov.cell(row=ov.max_row, column=1).alignment = wrap
            ov.merge_cells(start_row=ov.max_row, start_column=1, end_row=ov.max_row, end_column=8)
            ov.row_dimensions[ov.max_row].height = height

        ov.append(["Quantum Readiness Assessment -- SSH, RDP & TLS"])
        ov["A1"].font = Font(bold=True, size=14)

        section("Scan summary")
        for key, value in compute_summary(networks, services, records, run_info):
            ov.append([key, value])

        section("Scan parameters")
        for key, value in run_info.get("parameters", []):
            ov.append([key, value])

        section("How to read this report")
        note("These are our assessment categories for this engagement, not official NIST labels. They "
             "describe how prepared a system is for cryptographically relevant quantum computers.", 30)
        header_row(ov, ["Rating", "What it means"])
        for rating in RATING_ORDER:
            ov.append([None, RATING_DESCRIPTION[rating]])
            rating_cell(ov.cell(row=ov.max_row, column=1), rating)
            ov.cell(row=ov.max_row, column=2).alignment = wrap
            ov.merge_cells(start_row=ov.max_row, start_column=2, end_row=ov.max_row, end_column=8)
            ov.row_dimensions[ov.max_row].height = 45
        header_row(ov, ["Scan Status", "What it means"])
        for status in STATUS_ORDER:
            ov.append([status, STATUS_DESCRIPTION[status]])
            ov.cell(row=ov.max_row, column=2).alignment = wrap
            ov.merge_cells(start_row=ov.max_row, start_column=2, end_row=ov.max_row, end_column=8)
            ov.row_dimensions[ov.max_row].height = 30

        section("Methodology notes")
        for text in METHODOLOGY_NOTES:
            note(text, 60)

        for cat in CATEGORY_ORDER:
            recs = by_cat.get(cat, [])
            counts = compute_rating_stats(recs)
            total = len(recs)
            section(f"{cat} services")
            ov.append([f"Total {cat} services found:", total,
                       f"on {len({r.ip for r in recs})} unique host(s)"])
            header_row(ov, ["Rating", "Count", "% of Total"])
            for rating in RATING_ORDER:
                ov.append([None, counts[rating], pct(counts[rating], total)])
                rating_cell(ov.cell(row=ov.max_row, column=1), rating)
                ov.cell(row=ov.max_row, column=3).number_format = "0.0"
            ov.append([f"That means: {pct(counts[RATING_READY], total):.1f}% of {cat} services found are "
                       f"quantum ready (proven PQC/hybrid negotiated)."])
            ov.cell(row=ov.max_row, column=1).font = Font(bold=True, italic=True)
            ov.merge_cells(start_row=ov.max_row, start_column=1, end_row=ov.max_row, end_column=8)

        section("Findings by service")
        header_row(ov, ["Service", "Port", "Category", "Services", "Unique hosts"]
                   + [f"{RATING_EMOJI[r]} {r}" for r in RATING_ORDER] + ["% Ready"])
        for col, rating in enumerate(RATING_ORDER, start=6):
            ov.cell(row=ov.max_row, column=col).fill = fill(RATING_FILL_HEX[rating])
        service_rows = build_service_rows(records)
        for row in service_rows:
            ov.append([row["service"], row["port"], row["category"], row["total"], row["hosts"]]
                      + [row["counts"][r] for r in RATING_ORDER] + [row["ready_pct"]])
            ov.cell(row=ov.max_row, column=11).number_format = "0.0"
        totals = compute_rating_stats(records)
        ov.append(["All services", None, None, len(records), len({r.ip for r in records})]
                  + [totals[r] for r in RATING_ORDER] + [pct(totals[RATING_READY], len(records))])
        for cell in ov[ov.max_row]:
            cell.font = bold
        ov.cell(row=ov.max_row, column=11).number_format = "0.0"
        found_ports = {row["port"] for row in service_rows}
        missing = [f"{label}/{port}" for port, (label, _c) in sorted(PORT_TO_SERVICE.items())
                   if port not in found_ports]
        if missing:
            ov.append([])
            note("In scope, no hosts found: " + ", ".join(missing), 45)

        # ------------------------------------------- SSH / RDP / TLS detail
        widths = {"Timestamp": 20, "IP Address": 16, "Hostname": 30, "Subnet Range": 18,
                  "Port": 8, "Protocol": 10, "Service": 18, "QC Rating": 20,
                  "Evidence": 60, "Details": 70, "Algorithm": 28,
                  "Algorithm Description": 50, "Scan Status": 14}
        rating_col = CSV_FIELDS.index("QC Rating") + 1
        wrap_cols = [CSV_FIELDS.index(c) + 1 for c in ("Evidence", "Details", "Algorithm Description")]
        for cat in CATEGORY_ORDER:
            ws = wb.create_sheet(cat)
            recs = by_cat.get(cat, [])
            header_row(ws, CSV_FIELDS)
            for record in recs:
                row = record_to_row(record)
                ws.append([row[c] for c in CSV_FIELDS])
                rating_cell(ws.cell(row=ws.max_row, column=rating_col), record.rating)
                for col in wrap_cols:
                    ws.cell(row=ws.max_row, column=col).alignment = wrap
                ws.row_dimensions[ws.max_row].height = 45
            table_sheet(ws, CSV_FIELDS, len(recs))
            set_widths(ws, [widths[c] for c in CSV_FIELDS])

        # ------------------------------------------------------------- Hosts
        hs = wb.create_sheet("Hosts")
        host_headers = (["IP Address", "Hostname", "Subnet Range", "Services found", "Service count",
                         "Worst rating"] + RATING_ORDER + ["PQC algorithms in use"])
        header_row(hs, host_headers)
        host_rows = build_host_rows(records)
        for row in host_rows:
            hs.append([row["ip"], row["hostname"], row["subnet"], row["services"], row["count"], None]
                      + [row["counts"][r] for r in RATING_ORDER] + [row["pqc"]])
            rating_cell(hs.cell(row=hs.max_row, column=6), row["worst"])
            hs.cell(row=hs.max_row, column=4).alignment = wrap
        table_sheet(hs, host_headers, len(host_rows))
        set_widths(hs, [16, 30, 18, 50, 14, 22, 10, 10, 18, 10, 10, 30])

        # --------------------------------------------------------- Inventory
        inv = wb.create_sheet("Inventory")
        inv_headers = ["Category", "Attribute", "Value", "Classification", "Services", "Unique hosts",
                       "Seen on (service x count)"]
        header_row(inv, inv_headers)
        inv_rows = build_inventory_rows(records)
        flag_label = {FLAG_PQC: "Post-quantum", FLAG_LEGACY: "Legacy", FLAG_NONE: "Classical"}
        flag_fill = {FLAG_PQC: RATING_FILL_HEX[RATING_READY], FLAG_LEGACY: RATING_FILL_HEX[RATING_LEGACY]}
        for row in inv_rows:
            inv.append([row["category"], row["attribute"], row["value"],
                        flag_label.get(row["flag"], "Classical"), row["count"], row["hosts"],
                        row["breakdown"]])
            if row["flag"] in flag_fill:
                for col in (3, 4):
                    inv.cell(row=inv.max_row, column=col).fill = fill(flag_fill[row["flag"]])
            inv.cell(row=inv.max_row, column=7).alignment = wrap
        table_sheet(inv, inv_headers, len(inv_rows))
        set_widths(inv, [10, 18, 48, 16, 10, 12, 60])

        wb.save(path)
        logger.info(f"XLSX report written to {path}")
    except Exception as exc:  # noqa: BLE001
        logger.error(f"Failed to write XLSX report to {path}: {exc}")


# =============================================================================
# MAIN
# =============================================================================

def parse_args(argv: List[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Authorized internal SSH/RDP/TLS post-quantum readiness assessment.",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter)
    parser.add_argument("--workers", type=int, default=DEFAULT_WORKERS,
                        help="Concurrency for DNS resolution and Phase 2 probes.")
    parser.add_argument("--rate", type=int, default=DEFAULT_RATE, help="masscan packets/sec.")
    parser.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT, help="Per-probe socket timeout (s).")
    parser.add_argument("--retries", type=int, default=DEFAULT_RETRIES,
                        help="Extra attempts for services that did not respond.")
    parser.add_argument("--output-dir", type=str, default=SCRIPT_DIR)
    parser.add_argument("--masscan-path", type=str, default="masscan")
    parser.add_argument("--ssh-audit-path", type=str, default="ssh-audit",
                        help="ssh-audit executable (primary SSH collector; raw probe used if missing).")
    parser.add_argument("--dns-timeout", type=float, default=DEFAULT_DNS_TIMEOUT,
                        help="Advisory reverse-DNS timeout; gethostbyaddr() ignores Python timeouts, so "
                             "--workers and --skip-dns are the real levers.")
    parser.add_argument("--skip-dns", action="store_true",
                        help="Skip reverse DNS; hostnames become UNKNOWN and TLS probes omit SNI.")
    parser.add_argument("--interface", type=str, default=None, help="Passed to masscan -e.")
    parser.add_argument("--skip-masscan", action="store_true",
                        help="Reuse an existing masscan -oL file (see --masscan-output-file).")
    parser.add_argument("--masscan-output-file", type=str, default=None)
    args = parser.parse_args(argv)
    if args.workers < 1 or args.timeout <= 0 or args.retries < 0 or args.rate < 1:
        parser.error("--workers/--rate must be >= 1, --timeout > 0, --retries >= 0")
    return args


def main(argv: Optional[List[str]] = None) -> int:
    args = parse_args(argv if argv is not None else sys.argv[1:])
    started = datetime.now()
    scan_date = started.strftime("%Y-%m-%d")
    try:
        os.makedirs(args.output_dir, exist_ok=True)
    except OSError as exc:
        print(f"ERROR: Could not create output directory '{args.output_dir}': {exc}", file=sys.stderr)
        return 1

    base = os.path.join(args.output_dir, f"quantum_readiness_spray_{scan_date}")
    log_path, csv_path, xlsx_path = base + ".log", base + ".csv", base + ".xlsx"
    try:
        logger = setup_logging(log_path)
    except OSError as exc:
        print(f"ERROR: Could not open log file '{log_path}': {exc}", file=sys.stderr)
        return 1

    stop_event = threading.Event()

    def handle_sigint(signum, frame):  # noqa: ANN001
        if stop_event.is_set():
            logger.warning("Second interrupt received, forcing exit.")
            sys.exit(130)
        logger.warning("Ctrl+C received - finishing current work and writing partial reports. "
                       "Press Ctrl+C again to force exit.")
        stop_event.set()

    signal.signal(signal.SIGINT, handle_sigint)

    logger.info("=" * 70)
    logger.info("AUTHORIZED SSH/RDP/TLS QUANTUM-READINESS ASSESSMENT")
    logger.info("=" * 70)
    logger.info("Configured subnets in scope:")
    for s in SUBNETS:
        logger.info(f"  - {s}")
    logger.info(f"Ports in scope ({len(PORT_TO_SERVICE)}): {MASSCAN_PORT_SPEC[2:]}")
    logger.info(f"Workers: {args.workers} | Masscan rate: {args.rate} | Timeout: {args.timeout}s | "
                f"Retries: {args.retries}")

    networks = validate_subnets(SUBNETS, logger)
    if not networks:
        logger.error("No valid subnets configured. Exiting.")
        return 1

    masscan_path = check_external_tool(args.masscan_path)
    if not args.skip_masscan:
        if masscan_path is None:
            logger.error(f"Required tool '{args.masscan_path}' was not found on PATH.")
            return 1
        if hasattr(os, "geteuid") and os.geteuid() != 0:
            logger.warning("Not running as root: masscan normally needs root (or CAP_NET_RAW).")
        probes = sum(n.num_addresses for n in networks) * len(PORT_TO_SERVICE)
        logger.info(f"Phase 1 will send ~{probes:,} SYN probes; at {args.rate} pps that is roughly "
                    f"{fmt_elapsed(probes / args.rate)}.")

    resolved_ssh_audit = check_external_tool(args.ssh_audit_path)
    if resolved_ssh_audit is None:
        logger.warning(f"'{args.ssh_audit_path}' not found on PATH; using the raw-socket SSH probe "
                       f"for all SSH hosts.")
        args.ssh_audit_path = ""
    else:
        logger.info(f"Using ssh-audit at '{resolved_ssh_audit}' as the primary SSH collector.")
        args.ssh_audit_path = resolved_ssh_audit

    raw_records: List[Tuple[str, int, str]] = []
    if args.skip_masscan:
        if not args.masscan_output_file or not os.path.exists(args.masscan_output_file):
            logger.error("--skip-masscan requires a valid --masscan-output-file.")
            return 1
        raw_records, _ = parse_masscan_list_output(args.masscan_output_file, 0)
    else:
        masscan_out = args.masscan_output_file or os.path.join(args.output_dir,
                                                               f".masscan_output_{scan_date}.txt")
        try:
            raw_records = run_masscan_phase1(masscan_path or args.masscan_path, SUBNETS, args.rate,
                                             masscan_out, args.interface, logger, stop_event)
        except Exception as exc:  # noqa: BLE001
            logger.error(f"Phase 1 discovery failed unexpectedly: {exc}")

    hits: Dict[Tuple[str, int], None] = {}
    for ip, port, _proto in raw_records:
        try:
            ipaddress.ip_address(ip)
        except ValueError:
            logger.warning(f"Skipping malformed IP address from scan output: {ip}")
            continue
        if port in PORT_TO_SERVICE:
            hits[(ip, port)] = None
    logger.info(f"Discovered {len(hits)} unique assessable host/port combinations.")

    unique_ips = sorted({ip for ip, _ in hits}, key=_ip_key)
    if args.skip_dns:
        logger.info(f"DNS resolution skipped (--skip-dns); {len(unique_ips)} hosts get hostname UNKNOWN "
                    f"and TLS probes omit SNI.")
        hostnames: Dict[str, str] = {}
    elif stop_event.is_set():
        hostnames = {}
    else:
        hostnames = run_dns_phase(unique_ips, args.dns_timeout, args.workers, logger, stop_event)

    services: List[DiscoveredService] = []
    for ip, port in hits:
        label, category = PORT_TO_SERVICE[port]
        services.append(DiscoveredService(ip=ip, port=port, service=label, category=category,
                                          hostname=hostnames.get(ip, "UNKNOWN"),
                                          subnet=subnet_for_ip(ip, networks)))

    records: List[QCRecord] = []
    if services and not stop_event.is_set():
        records = run_phase2(services, args, logger, stop_event)
    elif not services:
        logger.info("No assessable services discovered; skipping Phase 2.")

    finished = datetime.now()
    run_info: Dict[str, object] = {
        "started": started.strftime("%Y-%m-%d %H:%M:%S"),
        "finished": finished.strftime("%Y-%m-%d %H:%M:%S"),
        "duration": fmt_elapsed((finished - started).total_seconds()),
        "parameters": [
            ("Discovery", "skipped (reused masscan output)" if args.skip_masscan
             else f"masscan, {args.rate} pps"),
            ("Phase 2 workers", args.workers),
            ("Probe timeout (s)", args.timeout),
            ("Retries (No Response only)", args.retries),
            ("Reverse DNS", "skipped" if args.skip_dns else "enabled"),
            ("SSH collection", f"ssh-audit ({args.ssh_audit_path})" if args.ssh_audit_path
             else "raw-socket probe (ssh-audit not found)"),
            ("Interrupted", "yes - partial results" if stop_event.is_set() else "no"),
        ],
    }

    write_csv_report(records, csv_path, logger)
    write_xlsx_report(records, services, networks, run_info, xlsx_path, logger)

    logger.info("=" * 70)
    logger.info("SCAN SUMMARY")
    for key, value in compute_summary(networks, services, records, run_info):
        logger.info(f"  {key}: {value}")
    logger.info("=" * 70)
    logger.info(f"Reports written to: {os.path.abspath(args.output_dir)}")

    if stop_event.is_set():
        logger.warning("Scan was interrupted by user; reports reflect partial results.")
        return 130
    return 0


if __name__ == "__main__":
    sys.exit(main())
