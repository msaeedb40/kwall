.PHONY: fmt fmt-check clippy test check

fmt:
	cargo fmt --all

fmt-check:
	cargo fmt --all -- --check

clippy:
	cargo clippy --workspace --all-targets --offline -- -D warnings

test:
	cargo test --workspace --offline

check: fmt-check clippy test
