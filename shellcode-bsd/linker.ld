/* Linker script for FreeBSD x64 shellcode.
 * Places .text.entry first so shellcode_entry is at offset 0. */

ENTRY(shellcode_entry)

SECTIONS {
    . = 0x401000;
    .text : {
        *(.text.entry)
        *(.text .text.*)
    }
    .rodata : { *(.rodata .rodata.*) }
    .data   : { *(.data .data.*) }
    .bss    : { *(.bss .bss.*) }
    /DISCARD/ : {
        *(.comment) *(.note*) *(.eh_frame*) *(.gnu.hash) *(.dynsym) *(.dynstr)
    }
}
