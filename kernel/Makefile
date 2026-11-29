KERNEL_ELF := target/aarch64-unknown-none/release/jojo-kernel
QEMU       ?= qemu-system-aarch64

.PHONY: build run size clean

build:
	cargo build --release

run: build
	$(QEMU) -M virt -cpu cortex-a72 -m 128M -nographic -kernel $(KERNEL_ELF)

size: build
	ls -lh $(KERNEL_ELF)

clean:
	cargo clean
