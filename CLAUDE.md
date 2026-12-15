# rust-irrd

## Build it ourselves

Implement functionality natively in this codebase rather than depending on an external program or service
at runtime. Examples: RTR serving is built in rather than running StayRTR; prefix lists are generated
natively rather than shelling out to bgpq4.

- Port from the reference implementation's source and specification. Never invent protocol or output
  behaviour: where the original's behaviour is the contract (wire formats, router config output), match
  it exactly.
- Keep the original tool only as a test oracle: tests compare our output with it, byte for byte, on real
  data.
- An external dependency at runtime needs a stated reason (for example: a library for cryptography or
  storage), not convenience.

## Other rules

- PostgreSQL must not be a dependency.
- Safe Rust by default; any `unsafe` is isolated, justified and tested.
- Do not silently discard malformed or unsupported data.
- No placeholder functions; don't claim a feature without tests.
