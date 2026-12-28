<div align="center">

# V E N O M

**Masked intelligence operative**

Systems, security and reverse engineering

`Assembly` &nbsp;·&nbsp; `C` &nbsp;·&nbsp; `C++` &nbsp;·&nbsp; `Rust` &nbsp;·&nbsp; `Go` &nbsp;·&nbsp; `C#` &nbsp;·&nbsp; `TypeScript` &nbsp;·&nbsp; `Python`

</div>

```rust
const VENOM: Operative = Operative {
    callsign: "V",
    identity: None,
    field: Field::Intelligence,
    years: 10,
    dark: 2020..=2023,
    status: Status::Returned(2024),
};
```

## Expertise

| Field | What I build | Written in |
| :--- | :--- | :--- |
| **Systems** | Drivers, services, memory and process tooling | C, C++, Rust |
| **Reverse engineering** | Static and dynamic analysis, binary formats, patch diffing | Assembly, C |
| **Security** | Detection engines, sandboxing, hardening | Rust, C++, C# |
| **Networks** | Protocols, traffic analysis, high-volume collectors | Go, Rust |
| **Intelligence** | Open-source collection, entity linking, automated reporting | Python, TypeScript |
| **Backend** | APIs, automation, data stores | TypeScript, Go, SQL |

## Signature

One function, written six times, from bare registers to Python. Every version turns `VENOM` into the same 64-bit signature:

```text
0xabdec7cdab2204ca
```

### Assembly

```asm
mark:
    movabs  rax, 0xcbf29ce484222325
    movabs  r8, 0x100000001b3
next:
    movzx   edx, byte ptr [rcx]
    test    edx, edx
    jz      done
    xor     rax, rdx
    imul    rax, r8
    inc     rcx
    jmp     next
done:
    ret
```

### C

```c
uint64_t mark(const char *name) {
    uint64_t h = 0xcbf29ce484222325;
    while (*name)
        h = (h ^ (uint8_t)*name++) * 0x100000001b3;
    return h;
}
```

### C++

```cpp
consteval std::uint64_t mark(std::string_view name) {
    std::uint64_t h = 0xcbf29ce484222325;
    for (unsigned char c : name)
        h = (h ^ c) * 0x100000001b3;
    return h;
}

static_assert(mark("VENOM") == 0xabdec7cdab2204ca);
```

### Rust

```rust
fn mark(name: &str) -> u64 {
    name.bytes().fold(0xcbf29ce484222325, |h, b| {
        (h ^ u64::from(b)).wrapping_mul(0x100000001b3)
    })
}
```

### Go

```go
func mark(name string) uint64 {
	h := uint64(0xcbf29ce484222325)
	for _, b := range []byte(name) {
		h = (h ^ uint64(b)) * 0x100000001b3
	}
	return h
}
```

### Python

```python
def mark(name: str) -> int:
    h = 0xcbf29ce484222325
    for b in name.encode():
        h = (h ^ b) * 0x100000001b3 % 2**64
    return h
```
