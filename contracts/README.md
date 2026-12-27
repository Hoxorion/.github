# Shared contracts

The files the registry writes, as samples every program that writes or reads them is tested
against, so none of them drifts from the others:

| folder | written by | checked by |
|---|---|---|
| `index/valid/` | the site (`Registry::entryText`), byte for byte | `hxn` reads every sample |
| `advisory/valid/` | the site (`Advisories::fileText`), byte for byte; `3/n/new.toml` by hand, as a pull request adds advisories (id `HXN-0000-0000`) | `hxn` reads every sample; `advisory-check` passes every one |
| `advisory/invalid/<case>/` | by hand, one change from a valid sample | `advisory-check` must fail with the error named on the first line (`# expect: …`) |

Samples sit at the path the file has in its repository (`st/re/streamer.toml`), since the path
is part of the format.

The tests find this folder at `HXN_CONTRACTS`, or at `../.github/contracts` beside their own
repository, the layout CI checks out too. A missing folder fails the tests rather than
skipping them.

## Changing the format

1. Change the site, then write the samples from it: `HXN_CONTRACTS_WRITE=1` with the site's
   tests (ContractsTest).
2. Change `hxn` and `advisory-check` until their tests pass against the new samples.
3. Add an invalid case for every new rule.

A change that only one side makes fails the others' tests until they follow.
