ENTRY(_start)

SECTIONS
{
    /* Standard QEMU aarch64 virt kernel load address (leaves DTB space at 0x40000000) */
    . = 0x40080000;

    . = ALIGN(4096);
    __text_start = .;
    .text : {
        KEEP(*(.text.boot))
        KEEP(*(.text.vectors))
        *(.text .text.*)
    }
    . = ALIGN(4096);
    __text_end = .;

    /* Dedicated EL0 executable code pages (RO + UXN=0 + PXN=1) */
    . = ALIGN(4096);
    __user_text_start = .;
    .user_text : {
        KEEP(*(.user_text .user_text.*))
    }
    . = ALIGN(4096);
    __user_text_end = .;

    . = ALIGN(4096);
    __rodata_start = .;
    .rodata : {
        *(.rodata .rodata.*)
    }
    . = ALIGN(4096);
    __rodata_end = .;

    . = ALIGN(4096);
    __data_start = .;
    .data : {
        *(.data .data.*)
    }
    . = ALIGN(4096);
    __data_end = .;

    . = ALIGN(4096);
    __bss_start = .;
    .bss (NOLOAD) : {
        *(.bss .bss.*)
        *(COMMON)
    }
    . = ALIGN(4096);
    __bss_end = .;

    /* Dedicated EL0 user stack pages (EL0 RW + NX) */
    . = ALIGN(4096);
    __user_stack_start = .;
    .user_stack (NOLOAD) : {
        KEEP(*(.user_stack .user_stack.*))
    }
    . = ALIGN(4096);
    __user_stack_end = .;

    /* Dedicated per-slice isolated data pages (each 4 KiB aligned for separate TTBR0_EL1) */
    . = ALIGN(4096);
    __slice_a_start = .;
    .slice_a_data : {
        KEEP(*(.slice_a_data .slice_a_data.*))
    }
    . = ALIGN(4096);
    __slice_a_end = .;

    . = ALIGN(4096);
    __slice_b_start = .;
    .slice_b_data : {
        KEEP(*(.slice_b_data .slice_b_data.*))
    }
    . = ALIGN(4096);
    __slice_b_end = .;

    /* Dedicated EL1 kernel stack (EL1 RW only + NX) */
    . = ALIGN(4096);
    __stack_bottom = .;
    . += 65536; /* 64 KiB kernel stack */
    . = ALIGN(4096);
    __stack_top = .;

    /DISCARD/ : {
        *(.comment)
        *(.note*)
        *(.eh_frame*)
    }
}
