# dqvn -- Distributed QSO Validation Network

A distributed replacement for ARRL's LoTW.

See [proposal.md](proposal.md) for a detailed writeup of motivation and
design.  A summary follows.

## Basic requirements:

In a nutshell:

1. A distributed system with no single point of failure
2. The network must be discoverable without central direction.
3. Anyone can join and contribute to the distributed validation node network.
4. Maintain the blind matching of LoTW, ensured by cryptographic hashes
5. Hashing difficulty will ratchet upwards as CPUs and GPUs become faster.
6. A scalable design, deliberately crafted to allow sharding and scale to
   hundreds of millions of QSOs
7. Extensible to all kinds of award systems (WAS, WAZ, VUCC, POTA, etc.)
8. No blockchain, crypto tokens or pecuniary interest

See more detail in [proposal.md](proposal.md).

## Design

The short version:

1. Secrecy of the QSO details must be maintained before matching.  After
   matching, QSL records will become public.
2. Both sides of a QSO must be able to generate the same hashes, and then a
   hash match indicates that both sides of the QSO used the same matching
   criteria, so the QSO can then be validated as a QSL.
3. QSO matching criteria will be normalized so that both sides produce the
   same record.  (e.g.: callsign ordering, LSB -> SSB, etc.)
4. Timestamps will be quantized to allow for clock skew between the two ends
   of the QSO.  Several versions of the QSO will be hashed with the different
   timestamps to account for boundary conditions.
5. When a hash collision is encountered, a key can be recovered from the QSO
   record.  The key can then be used to decrypt a payload that indicates the
   QSO details and the awards criteria that the QSO represents from each side.
   (e.g. DXCC, State, County, Grid, etc.)
6. The node validation network will perform this decryption and validation,
   then publish the results to the network.

See more detail in [proposal.md](proposal.md).

## Components

1. `libdqvn` -- a library with the core functionality of the system
2. `dqvn-node` -- a daemon that joins the node network, becomes discoverable,
   stores QSO submissions, synchronizes them with peer nodes, and validates
   QSOs.
3. `dqvn-node-remote` -- an operator tool that sends online commands (`info`,
   `verify`, `export`) to a running node over its local control channel.
4. `dqvn-node-store` -- a standalone operator tool for offline and stopped
   stores (`import`, `restore`).
5. `dqvn-client` -- a command line tool to send QSOs into the network, and
   receive QSL records from the network after a match occurs.  Its commands
   are listed by `dqvn-client --help`.

## Building

**Prerequisites:**

On Debian stable (trixie):

```
$ apt-get install --no-install-recommends libc6-dev gcc g++ make \
    python3 perl libssl-dev nlohmann-json3-dev libargon2-dev pkgconf \
    libexpat1-dev zlib1g-dev libcppunit-dev libboost-program-options-dev \
    libboost-log-dev libboost-thread-dev libboost-filesystem-dev
```

Note for other platforms: Requires boost version of 1.83 or newer.

**Building:**

```
$ make -j16
```

**Execute tests:**

After building:

```
$ make test
```

**Run the dqvn node:**

```
$ make run-node
```

## Configuration, logs and state

The dqvn config directory varies by platform, but can be overridden by the `DQVN_CONFIG_HOME`
environment variable, which names the config directory itself:

 - Linux: `$HOME/.config/dqvn/` or `$XDG_CONFIG_HOME/dqvn/`
 - MacOS: `$HOME/Library/Application Support/dqvn/`
 - Windows: `%LOCALAPPDATA%\dqvn\`

Under this directory, see the `logs/` subdirectory.

The configuration file is `config.jsonc` in the config directory.

The commented defaults for every key are in [lib/src/config/config-default.jsonc](config-default.jsonc).

The submission store defaults to `submissions/` under that directory; the node's QSL records and local
verification ledger default to `qsls/` and `qsl-state/` there, and a client's records default to `client/`.

## License

See [LICENSE.md](LICENSE.md).

Summary: GPLv3 when distributed as a package.  There are different licenses for
sub-components.
