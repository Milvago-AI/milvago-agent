# Safari executable entry inspection

This source profile is a prerequisite for manufacturing the Safari appex. It
inspects unsigned Mach-O structure; it does not qualify Safari loading, validate
a signature or derive Agent pins. No installer or working appex factory is
provided by this inspection module alone.

The dedicated Safari profile accepts only a thin MH_EXECUTE with deployment target 15.0, produced
with the fixed SDK 26.5 recipe: `-application_extension -fixup_chains`, entry
`_NSExtensionMain`, and the known frameworks. Other executable roles retain
their existing requirement that LC_MAIN point into `__TEXT,__text`.

For Safari, LC_MAIN must start exactly at a stub in `__TEXT,__stubs`. The ARM64
ADRP/LDR/BR or x86-64 indirect jump is decoded to an aligned, complete `__got`
slot. Indirect symbol and nlist tables must identify the same undefined external
`_NSExtensionMain` from the strong, exact Foundation framework import.

All dyld chained-write locations are traversed with node, page and byte bounds.
Only DYLD_CHAINED_PTR_64 (2), native page sizes, non-compressed symbol tables and
closed segment mappings are accepted. There is no multi-start or lazy-binding
fallback. The selected GOT slot must occur exactly once in these chains and
contain a bind with zero inline/import addends, no weak flag and the same
positive Foundation ordinal. Imports may use formats 1, 2 or 3. Ordinals above
0xF0 are refused by this profile; formats 1/2 can interpret them as special
negative values. Legacy dyld bind/rebase tables and dynamic relocations are
refused so they cannot rewrite the checked entry or slot.

LLD sets MH_APP_EXTENSION_SAFE only on a dylib. Its absence from this MH_EXECUTE
is expected; the verifier does not manufacture that bit. Extension-safe API
compilation and the `-application_extension` recipe need separate build evidence.
The entry is passed to the linker directly: no undocumented C declaration or
wrapper for NSExtensionMain is invented.

Source references: [LLD stub emission](https://github.com/llvm/llvm-project/blob/llvmorg-19.1.7/lld/MachO/SyntheticSections.cpp),
[ARM64 stub instructions](https://github.com/llvm/llvm-project/blob/llvmorg-19.1.7/lld/MachO/Arch/ARM64.cpp),
[x86-64 stub instructions](https://github.com/llvm/llvm-project/blob/llvmorg-19.1.7/lld/MachO/Arch/X86_64.cpp),
[Apple ordinal decoding](https://github.com/apple-oss-distributions/dyld/blob/main/mach_o/ChainedFixups.cpp),
and [Apple chained fixup structures](https://github.com/apple-oss-distributions/dyld/blob/main/include/mach-o/fixup-chains.h).

Production manufacture still needs pins derived from the genuine signed Agent,
byte-identical embedded/external extension Info, complete resource assembly,
independent signed-role and outer-bundle inspection, and native OS qualification.
