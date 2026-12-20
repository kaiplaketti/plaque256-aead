ENTRY(plaque256_seal)
SECTIONS {
  . = 0x10000000;
  .image : ALIGN(16) {
    *(.text*) *(.rodata*) *(.data.rel.ro*)
    . = ALIGN(4);
  }
  .mutable : { *(.data*) *(.bss*) *(COMMON) }
  ASSERT(SIZEOF(.mutable) == 0, "Core uses unexpected writable globals")
  /DISCARD/ : { *(.ARM.exidx*) *(.ARM.extab*) *(.comment*) *(.eh_frame*) }
}
