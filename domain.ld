ENTRY(domain_entry)

SECTIONS
{
    /* 通信ページと確保・移転用の固定領域をカーネルのロード範囲から除外する。 */
    . = DEFINED(__system_window) ? 0x35000 :
        DEFINED(__system_query) ? 0x31000 : 0x10000;
    __kernel_start = .;

    .text : ALIGN(4096)
    {
        __text_start = .;
        KEEP(*(.text.domain_entry))
        *(.text .text.*)
        __text_end = .;
    }

    .rodata : ALIGN(4096)
    {
        *(.rodata .rodata.*)
    }

    .data : ALIGN(4096)
    {
        *(.data .data.*)
    }

    .bss : ALIGN(4096)
    {
        *(.bss .bss.*)
        *(COMMON)
    }

    __kernel_end = ALIGN(4096);

    /DISCARD/ :
    {
        *(.eh_frame .eh_frame_hdr)
        *(.comment)
    }
}
