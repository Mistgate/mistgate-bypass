# mistgate-bypass

Connection strategies that let a client reach a service whose first packet a middlebox on the path filters, without
a remote server, and a probe that measures which of them work on a given network.

- `dpi/` — the library: parsing of a TLS ClientHello, the ladder of strategies that cut and order its first bytes on
  an ordinary socket, the wrapper that applies one to a connection, decoy datagrams before the first UDP packet, and,
  on Windows, a decoy ClientHello sent ahead of the real one in the same TCP stream (`fake:`; no strategy of the
  embedded set uses it yet). Standard library and `golang.org/x/sys` only.
- `cmd/fakelab/` — the stand for that decoy, against a far side in WSL2 that loses it: `stand.ps1`, before a release.
- `dpitest/` — a stand-in for the filter of a network, for tests: a TCP proxy on loopback that drops a connection when its
  first flight matches a predicate (the name whole in one segment, or in one TLS record, or in the first two segments,
  a block on the address), so that a test can ask which strategies get through. Standard library only.
- `sets/` — the set of strategies as a signed file: which strategies to try for which service in which country, the
  catalogue of services, the match of a host name to a service, and the set built into the library.
- `flow/` — the ladder a new TLS connection climbs: the ordinary connection first, then, if the server stays silent, the
  strategies one after the other beside it, the first connection that is answered kept; single-flight per name, the
  memory of what each network has taught (in RAM, and on disk without the names of other people's sites), and the
  events that tell a window what opened by what. `Flows.Check` is the quick check made on request: for a list of
  service parts and own sites it loads the page with a browser-like (uTLS) hello, at most four connections at a time,
  and says for each whether it opens as it is, opens with a strategy of the set, has a closed address, is closed
  with only a country's own sites allowed, or has nothing that helps; what it finds is kept in the memory as the
  ladder's first guess. Tested against `dpitest`.
- `cmd/mgprobe/` — the probe: one program for Windows, macOS and Linux, no installation and no administrator rights.
  It makes outgoing connections only, changes no setting of the machine and writes `Отчёт проверки сети.txt` beside
  itself (on macOS in the home folder; in the temporary folder when that place is read-only). The report carries no computer or user name, no local or public
  address of the user, no adapter or Wi-Fi names. Started with a double click it serves one page on 127.0.0.1 (a random
  port, a token in the address, nothing fetched from outside) and opens the browser on it: three questions, one
  button, the progress, the report to save. `-console` asks and prints in the terminal instead, which is also what
  happens when the page cannot be served; `-browser=false` serves the page and only prints its address. `web/` is the page,
  `kit/` what the archives for people are made of: the instruction (`Инструкция.html` in an archive), the macOS
  bundle's `Info.plist` and `pack.py`, which builds one archive per system and `SHA256SUMS`.

## Build and test

```
go vet ./...
go test ./...
CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" ./cmd/mgprobe   # GOOS=windows, darwin or linux
```

## Credits

The decoy QUIC Initial in `cmd/mgprobe/fake/` and the ideas behind several strategies come from zapret2 by bol-van
(MIT License, see `cmd/mgprobe/fake/LICENSE.zapret2.txt`).
The decoy `quic_initial_steamcommunity_com.bin` comes from zapret-discord-youtube by Flowseal (MIT License, see
`cmd/mgprobe/fake/LICENSE.flowseal.txt`).

## License

GNU Affero General Public License v3.0, the same as the Mistgate panel and client: see `LICENSE`. Third-party
material is listed in `NOTICE`.
