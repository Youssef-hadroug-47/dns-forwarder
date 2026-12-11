# dns-server

A small DNS server written in C++20 for the [CodeCrafters "Build Your Own DNS Server"](https://codecrafters.io/challenges/dns-server) challenge. It listens for UDP DNS queries on `127.0.0.1:53`, parses the request (including compressed domain names), and either answers locally or forwards the query to Cloudflare's `1.1.1.1` resolver.

## Features

- UDP DNS server bound to `127.0.0.1:53` (with `SO_REUSEPORT`)
- Full DNS header parsing/building (ID, flags, counts)
- Question section parsing, including label compression pointers (`0xC0`)
- Local mode: answers `A` queries with a fixed IP (`8.8.8.8`) and a TTL of 102
- Forwarder mode (`--forwarder`): proxies raw queries to `1.1.1.1:53`
- Hex dump logging of packets for debugging

## Build

Requires a C++20 compiler (the repo is developed with `g++` on Linux).

```bash
make compile          # produces bin/dns-server
# or directly:
g++ -std=c++20 -o bin/dns-server src/main.cpp
```

## Usage

Binding to port 53 is privileged on most systems, so run with `sudo` or grant the binary the capability once:

```bash
sudo setcap cap_net_bind_service=+ep bin/dns-server
```

Start the server in local mode:

```bash
sudo ./bin/dns-server
```

Query it with `dig` (in another terminal):

```bash
dig @127.0.0.1 example.com A
```

You should get an answer record pointing to `8.8.8.8`.

Forwarder mode relays queries to Cloudflare instead of answering locally:

```bash
sudo ./bin/dns-server --forwarder
```

Test with a raw packet (useful without `dig`):

```bash
printf '123401000001000000000000076578616d706c6503636f6d0000010001' \
  | xxd -r -p | nc -u -w 1 127.0.0.1 53 | hexdump -C
```

> Note: `test/testWithPointer.sh` sends a handcrafted query with a compression pointer, but targets port `2053`. Change the port to `53` (or update the server) before using it.

## Project layout

```
src/main.cpp        server implementation (DNS header/question/record classes)
makefile            build and run helpers
test/               manual/raw-packet test scripts
discover/           scratch experiments
bin/                compiled binary
```

## Limitations / ideas for improvement

- **Real resolution**: answers are hardcoded (`8.8.8.8`) instead of resolving real records. Add a zone/record store or an upstream resolver with caching.
- **More record types**: support `AAAA`, `CNAME`, `MX`, `TXT`, `NS`, `SOA`, etc., and answer with name compression.
- **Proper error responses**: return `NXDOMAIN`, `SERVFAIL`, `FORMERR`, `NOTIMP`, and honor the query's `RD`/`OPCODE` instead of always forcing flags.
- **EDNS(0) and larger packets**: current buffer is 512 bytes; support EDNS0, UDP payload sizes, and TC/truncation handling.
- **TCP support**: DNS over TCP (and maybe DoH/DoT) for large responses.
- **Configuration**: CLI/env config for bind address, port, upstream resolver, TTL, and zone file instead of hardcoded values.
- **Correctness/safety**: replace raw `new`/`delete` with RAII (`std::vector`, smart pointers); the current code leaks parsed objects and has no bounds checks for malformed packets.
- **Concurrency**: handle requests asynchronously/with a thread pool and add a bounded query cache.
- **Robustness**: timeouts/retries on the forwarder socket, graceful shutdown, structured logging, and unit tests for the parser (fuzzing malformed packets would help).
- **Security**: rate limiting, query-size limits, and protections against amplification/poisoning.
- **IPv6**: listen on `::1` and support `AAAA` over IPv6 transport.
