# Origin of `vendor/ipir-sp/`

Five crates of `https://github.com/valargroup/ipir-sp` at `791b5287a26e4fe021f6f1a8fe70b7ab23849787`, unchanged:

    git -C <clone> archive 791b528 inspiring reinspiring ipir-native-client ipir-sp simplepir-kernel | tar -x -C vendor/ipir-sp

Every tracked file of those folders is kept (unlike the proof of concept, which left out the fuzz workspaces and
benchmark reports). Each crate declares `MIT OR Apache-2.0`; `LICENSE-MIT` and `LICENSE-APACHE` here are the texts
`inspiring` ships. `core/` and `wasm/` are the proof of concept's `pss-ipir-core` and `pss-ipir-wasm`
(`poc-dust-sync/examples/private-shielded-sync/ipir/`), unchanged; `Cargo.lock` started as its lock file.
