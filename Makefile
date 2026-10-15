# The relay guest builds as its own cargo project outside the workspace; the
# committed bytes are the anti-tamper contract and `make check` proves they
# still rebuild byte-for-byte. The guest build runs --locked so its
# dependency resolution comes from the tracked lockfile, not live registry
# resolution.
GUEST_DIR := components/all-your-base
# cargo names the cdylib artifact with underscores from the crate name
GUEST_WASM := $(GUEST_DIR)/target/wasm32-wasip2/release/all_your_base.wasm
COMPONENTS_DIR := target/components

guests:
	cargo build --locked --target wasm32-wasip2 --release --manifest-path $(GUEST_DIR)/Cargo.toml
	@mkdir -p $(COMPONENTS_DIR)
	cp $(GUEST_WASM) $(COMPONENTS_DIR)/all-your-base.wasm

check: guests
	cmp $(COMPONENTS_DIR)/all-your-base.wasm components/all-your-base.wasm

clean:
	rm -rf $(COMPONENTS_DIR) $(GUEST_DIR)/target

.PHONY: guests check clean