#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Some((&first, rest)) = data.split_first() else {
        nozdormu_edge_upstream::fuzz_direct_h1_response_and_chunks(&[], 1);
        return;
    };
    let split_step = usize::from(first % 32) + 1;
    nozdormu_edge_upstream::fuzz_direct_h1_response_and_chunks(rest, split_step);
});
