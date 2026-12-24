# Software vTPM 2.0 runtime (user-space, vendored for T3)

This directory vendors only the user-space binaries/libraries needed by `src/t3_deploy.py` to run a
TPM 2.0 command channel without root or `/dev/tpm`:

- `bin/swtpm` 0.6.3 (TPM emulator; Ubuntu `swtpm_0.6.3-0ubuntu3.3_amd64.deb`)
- `bin/tpm2` + `tpm2_nv{define,undefine,write,read}` / `tpm2_getcap` symlinks, tpm2-tools 5.2
  (Ubuntu `tpm2-tools_5.2-1build1_amd64.deb`)
- `lib/libtpms.so.0`, `lib/swtpm/libswtpm_libtpms.so.0` (libtpms 0.9.3)
- `lib/libtss2-*.so.0` (tss2-tcti-swtpm, tctildr, rc)

Extracted on the experiment host from Ubuntu 22.04 packages. `src/t3_deploy.py` starts `swtpm` on
ephemeral `127.0.0.1` ports with `--tpm2 --tpmstate ...` and talks TPM2 through
`tpm2_nvdefine/nvwrite/nvread`; the NV index `0x1500016` holds a 32-byte SHA-256 root digest.

**Honesty boundary:** this is a *software* vTPM 2.0 prototype, not a hardware TPM or Intel TDX
measured root. `/dev/tpm0` and `/dev/tdx_guest` were absent on the host; only the software emulator
path is exercised. The TPM command port is unreachable inside the `bwrap` network namespace
(`ECONNREFUSED`), and an out-of-band root tamper is rejected by the vTPM digest negative control.
