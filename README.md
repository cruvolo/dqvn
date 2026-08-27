# dqvn -- distributed QSO validation network

A distributed replacement for LoTW.

## Prerequisites

On debian stable:

```
$ apt-get install --no-install-recommends libc6-dev gcc g++ make \
    libboost-all-dev libssl-dev nlohmann-json3-dev libargon2-dev pkgconf \
    libcppunit-dev
```

## Building

```
$ make -j8
```

## Execute tests

```
$ make test
```

## Run the dqvn node

```
$ make run-node
```


