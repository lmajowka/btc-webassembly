# BWA – Bitcoin WebAssembly Address Search

A browser-based Bitcoin private key → address brute-force searcher built with Rust and WebAssembly.

Given a starting private key and a target legacy (compressed, P2PKH) Bitcoin address, the tool iterates through consecutive keys and checks if any of them produce the target address.

## Prerequisites

- [Rust](https://rustup.rs/) toolchain
- [`wasm-pack`](https://rustwasm.github.io/wasm-pack/installer/)

```sh
cargo install wasm-pack
```

## Build

Compile the Rust library to WebAssembly:

```sh
wasm-pack build --target web --out-dir pkg
```

This generates the `pkg/` directory containing `bwa.js` and `bwa_bg.wasm`.

## Run

Serve the project root with any static HTTP server. For example:

```sh
python3 -m http.server 8000
```

Then open <http://localhost:8000> in your browser.

## Usage

1. Enter a **starting private key** as 64 hex characters (e.g. `0000000000000000000000000000000000000000000000000000000000000001`).
2. Enter the **target address** — a legacy compressed address starting with `1` (e.g. `1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH`).
3. Click **Start Search**. The status area shows live speed and progress.
4. Click **Stop** at any time to halt the search.

If a match is found, the corresponding private key is displayed.

## Tests

```sh
cargo test
```

## Project Structure

- `src/lib.rs` — Rust library exposing two WASM functions:
  - `private_key_to_address` — converts a hex private key to a legacy Bitcoin address
  - `search_batch` — scans a batch of consecutive keys against a target address
- `index.html` — minimal browser UI that loads the WASM module and drives the search
- `Cargo.toml` — Rust dependencies (`k256`, `sha2`, `ripemd`, `bs58`, `hex`, `wasm-bindgen`)
