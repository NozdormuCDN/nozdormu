#![allow(clippy::unwrap_used, clippy::expect_used)]
//! Gate 2 Challenger empirical probes for `nozdormu-edge-cache`:
//! - L2 `NVMe` Region rollover across multiple regions + eviction of oldest region
//! - Corrupt region CRC32 block header detection without panic
//! - Corrupt single-shard checkpoint isolation preserving healthy shards

use std::fs::{self, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};

use bytes::Bytes;
use nozdormu_edge_cache::{
    CacheKey, ChunkKey, NvmeConfig, NvmeRegionStore, PrimaryKey, VarianceKey,
};
use tempfile::TempDir;

fn key_for_shard(target_shard: usize, shards: usize, seed_start: u64) -> ChunkKey {
    for i in seed_start..seed_start + 10_000 {
        let pk = PrimaryKey::compute("site", "GET", "https", "example.com", &format!("/k/{i}"));
        let ck = ChunkKey::new(CacheKey::new(pk, VarianceKey::NONE), 0);
        if usize::try_from(ck.shard_hash() % u64::try_from(shards).unwrap()).unwrap()
            == target_shard
        {
            return ck;
        }
    }
    panic!("failed to find key for shard {target_shard}");
}

#[test]
fn l2_nvme_region_rollover_corrupt_crc_block_and_single_shard_checkpoint_isolation() {
    let dir = TempDir::new().unwrap();
    let cfg = NvmeConfig {
        dir: dir.path().to_path_buf(),
        shards: 4,
        region_size_bytes: 8192,
        max_total_bytes: 4 * 2 * 8192, // 2 regions max per shard -> forces rollover eviction
        write_buffer_bytes: 4096,
    };

    let mut shard0_keys = Vec::new();
    let mut other_shard_keys = Vec::new();
    {
        let store = NvmeRegionStore::open(cfg.clone()).unwrap();
        // Write 8 records of ~3 KiB each into shard 0 (24 KiB > 2 * 8 KiB -> rotates 3+ regions!)
        let mut seed = 0u64;
        for idx in 0..8usize {
            let k = key_for_shard(0, 4, seed);
            seed += 100;
            let payload = Bytes::from(vec![u8::try_from(idx + 1).unwrap(); 3072]);
            store.put_chunk(k, &payload).unwrap();
            shard0_keys.push((k, payload));
        }
        // Write 1 record into each of shards 1, 2, 3
        for s in 1..4usize {
            let k = key_for_shard(s, 4, 50_000 + s as u64 * 100);
            let payload = Bytes::from(vec![0x5Au8; 1024]);
            store.put_chunk(k, &payload).unwrap();
            other_shard_keys.push((s, k, payload));
        }
        store.flush_and_checkpoint().unwrap();
    }

    // Verify region rollover evicted earliest shard-0 keys while newest remain readable
    {
        let reopened = NvmeRegionStore::open(cfg.clone()).unwrap();
        let report = reopened.recovery_report();
        assert_eq!(report.healthy_shards, 4);
        assert_eq!(report.degraded_shards, 0);

        // Oldest key in shard 0 must have been evicted by region rotation
        assert!(reopened.get_chunk(&shard0_keys[0].0).is_none());
        // Newest key in shard 0 must survive
        let last = shard0_keys.last().unwrap();
        assert_eq!(reopened.get_chunk(&last.0).as_ref(), Some(&last.1));

        // Corrupt the CRC32 block header (byte 0..28) in the newest shard-0 region file
        let regions_dir = dir.path().join("regions");
        let mut shard0_files: Vec<_> = fs::read_dir(&regions_dir)
            .unwrap()
            .filter_map(|e| e.ok().map(|x| x.path()))
            .filter(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with("shard_0000_reg_"))
            })
            .collect();
        shard0_files.sort();
        let newest_reg = shard0_files.last().unwrap();
        {
            let mut f = OpenOptions::new()
                .read(true)
                .write(true)
                .open(newest_reg)
                .unwrap();
            let mut hdr = [0u8; 28];
            f.read_exact(&mut hdr).unwrap();
            // Flip bit inside header CRC / magic-adjacent field at offset 25
            hdr[25] ^= 0xFF;
            f.seek(SeekFrom::Start(0)).unwrap();
            f.write_all(&hdr).unwrap();
            f.sync_all().unwrap();
        }

        // Reading a chunk whose header CRC32 is corrupt must return None without panic
        let mut saw_none = false;
        for (k, _) in shard0_keys.iter().rev() {
            if reopened.get_chunk(k).is_none() {
                saw_none = true;
                break;
            }
        }
        assert!(
            saw_none,
            "corrupt block header CRC32 must fail verification"
        );
    }

    // Corrupt shard 1's checkpoint file -> ONLY shard 1 is degraded; shards 0, 2, 3 remain healthy!
    let ckpt1 = dir.path().join("checkpoints").join("shard_0001.ckpt");
    fs::write(&ckpt1, b"NZCK\x01\x00\x00\x00corrupt-payload").unwrap();

    let after_ckpt_corrupt = NvmeRegionStore::open(cfg).unwrap();
    let rep = after_ckpt_corrupt.recovery_report();
    assert_eq!(rep.degraded_shards, 1);
    assert_eq!(rep.healthy_shards, 3);
    assert!(
        after_ckpt_corrupt
            .get_chunk(&other_shard_keys[0].1)
            .is_none()
    );
    assert_eq!(
        after_ckpt_corrupt
            .get_chunk(&other_shard_keys[1].1)
            .as_ref(),
        Some(&other_shard_keys[1].2)
    );
    assert_eq!(
        after_ckpt_corrupt
            .get_chunk(&other_shard_keys[2].1)
            .as_ref(),
        Some(&other_shard_keys[2].2)
    );
}
