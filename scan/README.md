# The scan

A wallet finds its shielded coins by testing every entry of the public commitments file against its own encryption
secret key. This folder holds that test twice: on the CPU, as the ledger's own Rust built to WebAssembly, and on the
GPU through WebGPU. Both take the same input and give the same matches.

| Folder | What | Built to |
|---|---|---|
| `kernel/` | `pss-kernel`: the test of an entry, the six pads of a ciphertext's point, Poseidon of two elements, a coin's commitment and the encryption public key, on the Midnight ledger's published crates | `kernel/pss-kernel.wasm`, committed with its SHA-256; `kernel/build.sh --check` rebuilds it in Docker and compares. Natively, into the iOS library ([`../mobile/`](../mobile/)), where its exports keep local names |
| `web/` | `kernel.ts`: loads the kernel after checking its digest, and wraps its exports (Web APIs only: a page, a Web Worker, Node). `secret-key.ts`: the scalar the scan takes, read from the ledger package's serialization of the encryption secret key | TypeScript, used as source |
| `webgpu/` | The scan on a GPU: the WGSL kernel (`scan-wgsl.ts`, `field.ts`: 255-bit field arithmetic in 13-bit limbs, since WGSL has no 64-bit integers) and its driver (`scan.ts`, `device.ts`). `poseidon-constants.json` are Poseidon's constants. `self-test.ts` is a known scan | TypeScript, used as source |

- **An entry** is 36 bytes: the compressed point of the output's ciphertext (32) and the first 4 bytes of its first
  element. `GpuScanner.scan(entries, secret)` and the kernel's `scan` give the positions of the entries that are the
  wallet's.
- **Before a GPU is used**, run the known scan of `webgpu/self-test.ts` on it and compare the matches; a wallet should
  also confirm each GPU match with the CPU kernel, which costs one test a match.
- **Where WebGPU exists**: browsers and Deno, not Node. Without it a wallet scans with the kernel on its CPU threads.
- **Measured** in `umbra-web-client` (Apple M4 Max, Chrome): 1.84 µs an entry on WebGPU at 1,000,000 entries. A
  wallet's first sync over 75,000 entries took 2.45 s with the scan on WebGPU and 9.40 s with it on 8 CPU threads.
- **Not here**: the same scan in Metal for iOS, which is in
  [`ios-shielded-umbra-sync`](https://github.com/midnight-experiments/ios-shielded-umbra-sync).

`scripts/build-web.sh` copies the committed kernel and both TypeScript folders into `dist/web/`, where
`umbra-web-client` takes them. `ORIGIN.md` at the root says where each file comes from.
