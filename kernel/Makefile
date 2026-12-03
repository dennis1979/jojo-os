KERNEL_ELF := target/aarch64-unknown-none/release/jojo-kernel
VAULT_IMG  := vault.img
QEMU       ?= qemu-system-aarch64

.PHONY: build run run-gui size clean

build:
	cargo build --release

$(VAULT_IMG):
	dd if=/dev/zero of=$(VAULT_IMG) bs=1024 count=1024 status=none

run: build $(VAULT_IMG)
	$(QEMU) -M virt -cpu cortex-a72 -m 128M -nographic \
		-global virtio-mmio.force-legacy=false \
		-drive file=$(VAULT_IMG),if=none,format=raw,id=vault0 \
		-device virtio-blk-device,drive=vault0 \
		-netdev user,id=net0 \
		-device virtio-net-device,netdev=net0 \
		-kernel $(KERNEL_ELF)

run-gui: build $(VAULT_IMG)
	$(QEMU) -M virt -cpu cortex-a72 -m 128M -serial stdio \
		-display cocoa,zoom-to-fit=on \
		-device ramfb \
		-device virtio-keyboard-device \
		-global virtio-mmio.force-legacy=false \
		-drive file=$(VAULT_IMG),if=none,format=raw,id=vault0 \
		-device virtio-blk-device,drive=vault0 \
		-netdev user,id=net0 \
		-device virtio-net-device,netdev=net0 \
		-kernel $(KERNEL_ELF)

size: build
	ls -lh $(KERNEL_ELF)

clean:
	cargo clean
	rm -f $(VAULT_IMG)
