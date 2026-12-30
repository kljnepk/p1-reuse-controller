# Release history

## 0.2.0 · Full R016 research implementation

[v0.2.0](https://github.com/kljnepk/p1-reuse-controller/releases/tag/v0.2.0) includes the full R016 C81 research implementation alongside the compact demonstrator introduced in v0.1.0.

Adds the hash-preserving R016 C81 implementation, the three local services, the R016 migration and recovery trials, six R017 measurement phases and the R018 parser and SQLite measurements. Includes an offline transit-data benchmark, a separately identified public Git fixture, a source ledger, scientific regression tests and independent validation instructions. The [v0.2.0 license](https://github.com/kljnepk/p1-reuse-controller/blob/v0.2.0/LICENSE) is part of the archived release.

The compact demonstrator now keeps one local HTTP connection open per stage and client. Each call still sends a separate POST and reads its response. A lost response propagates to the caller. The transport closes the affected connection and leaves the decision to resubmit with the caller. The original demonstration programs, algorithms and expected JSON reports retain their previous behavior.

Changing an existing `Workflow.ports` entry takes effect on the next call to that stage. The client closes its old connection before sending to the new port. Stage callbacks run serially and may run on different server threads for different connections.

## 0.1.0 · Demonstrator

The original public Python package, three example reports and their test suite are available from the historical tag. [Release v0.1.0](https://github.com/kljnepk/p1-reuse-controller/releases/tag/v0.1.0)
