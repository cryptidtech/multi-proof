# The script guests build as their own cargo projects outside the
# workspace; the committed bytes are the anti-tamper contract and `make
# check` proves they still rebuild byte-for-byte. Every guest build runs
# --locked so its dependency resolution comes from the tracked lockfile,
# not live registry resolution.
# cargo names each cdylib artifact with underscores from the crate name
COMPONENTS_DIR := target/components

guests:
	cargo build --locked --target wasm32-wasip2 --release --manifest-path components/all-your-base/Cargo.toml
	cargo build --locked --target wasm32-wasip2 --release --manifest-path components/for-great-justice/Cargo.toml
	cargo build --locked --target wasm32-wasip2 --release --manifest-path components/move-every-zig/Cargo.toml
	cargo build --locked --target wasm32-wasip2 --release --manifest-path components/are-belong-to-us/Cargo.toml
	@mkdir -p $(COMPONENTS_DIR)
	cp components/all-your-base/target/wasm32-wasip2/release/all_your_base.wasm $(COMPONENTS_DIR)/all-your-base.wasm
	cp components/for-great-justice/target/wasm32-wasip2/release/for_great_justice.wasm $(COMPONENTS_DIR)/for-great-justice.wasm
	cp components/move-every-zig/target/wasm32-wasip2/release/move_every_zig.wasm $(COMPONENTS_DIR)/move-every-zig.wasm
	cp components/are-belong-to-us/target/wasm32-wasip2/release/are_belong_to_us.wasm $(COMPONENTS_DIR)/are-belong-to-us.wasm

check: guests
	cmp $(COMPONENTS_DIR)/all-your-base.wasm components/all-your-base.wasm
	cmp $(COMPONENTS_DIR)/for-great-justice.wasm components/for-great-justice.wasm
	cmp $(COMPONENTS_DIR)/move-every-zig.wasm components/move-every-zig.wasm
	cmp $(COMPONENTS_DIR)/are-belong-to-us.wasm components/are-belong-to-us.wasm

clean:
	rm -rf $(COMPONENTS_DIR) components/all-your-base/target components/for-great-justice/target components/move-every-zig/target components/are-belong-to-us/target

.PHONY: guests check clean