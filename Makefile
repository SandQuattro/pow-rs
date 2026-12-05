.PHONY: test wasm server bench bench-vs-go clippy

test:
	cargo test --workspace

wasm:
	RUSTFLAGS="-C panic=abort -C strip=symbols" cargo build -p pow-wasm --target wasm32-unknown-unknown --release
	cp target/wasm32-unknown-unknown/release/pow_wasm.wasm crates/pow-server/static/pow_wasm.wasm
	ls -lh crates/pow-server/static/pow_wasm.wasm

server: wasm
	cargo run --release -p pow-server

bench:
	cargo bench -p pow-rs

bench-vs-go:
	./bench-vs-go/run_comparison.sh

clippy:
	cargo clippy --workspace --all-targets -- -D warnings
