use std::fs;
use std::path::Path;

/// Files that affect the elevated `OpenSpaceFixVlan` Windows Service / IPC daemon.
/// Changes to `osf-gui`, `osf-core`, `transfer.rs`, `cdc.rs`, or `userspace_net.rs`
/// do NOT change this fingerprint, preventing false-positive "outdated service"
/// UAC prompts on unrelated releases.
const SERVICE_FILES: &[&str] = &[
    "src/service.rs",
    "src/ipc.rs",
    "src/device.rs",
    "src/engine.rs",
    "src/crypto.rs",
    "src/approval.rs",
    "src/packet.rs",
    "src/presets.rs",
    "src/bridge.rs",
    "src/bridge_proxy.rs",
    "src/daemon.rs",
    "src/transport.rs",
    "src/main.rs",
];

/// Deterministic FNV-1a 64-bit hash (zero extra build dependencies).
fn fnv1a_update(mut hash: u64, bytes: &[u8]) -> u64 {
    for &b in bytes {
        hash ^= b as u64;
        hash = hash.wrapping_mul(0x0000_0100_0000_01B3);
    }
    hash
}

fn main() {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for rel in SERVICE_FILES {
        println!("cargo:rerun-if-changed={rel}");
        let path = Path::new(rel);
        hash = fnv1a_update(hash, rel.as_bytes());
        hash = fnv1a_update(hash, &[0]);
        if let Ok(raw) = fs::read(path) {
            // Normalize CRLF -> LF so Windows and Linux compute identical fingerprints.
            let mut prev_cr = false;
            let mut buf = Vec::with_capacity(raw.len());
            for b in raw {
                if b == b'\r' {
                    prev_cr = true;
                    continue;
                }
                if prev_cr && b != b'\n' {
                    buf.push(b'\r');
                }
                prev_cr = false;
                buf.push(b);
            }
            if prev_cr {
                buf.push(b'\r');
            }
            hash = fnv1a_update(hash, &buf);
        }
        hash = fnv1a_update(hash, &[0xff]);
    }
    println!("cargo:rustc-env=OSF_VLAN_SERVICE_FINGERPRINT={hash:016x}");
}
