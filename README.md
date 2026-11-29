# blake3-api-triage

C CLI for matching 32-bit keyed BLAKE3 constants in disassembly.

```sh
make
./blake3-triage examples/demo.txt
./blake3-triage --json - < examples/demo.txt
./blake3-triage --list
```

Matches show the line, byte column, and candidate name. Supports `0x`, `h`, and ARM64 `#0x` literals. The dictionary uses the sample's key and case-sensitive names.

Add names from an export list (one case-sensitive ASCII name per line), or calculate a hash directly.

```sh
./blake3-triage --dict exports.txt listing.txt
./blake3-triage --hash NtAllocateVirtualMemory
```

The custom dictionary extends the built-in list. If several names share a hash, each is reported.

Use x86 mode to scan immediate operands in Intel or AT&T text listings.

```sh
./blake3-triage --x86 examples/x86.txt
```

This mode reports the mnemonic and accepts plain instructions or address-prefixed objdump lines. It covers common move, compare, test, stack and arithmetic instructions, with hex or 32-bit decimal immediates. Memory operands and comments are skipped.
