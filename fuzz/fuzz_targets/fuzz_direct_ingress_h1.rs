#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let split = if data.is_empty() {
        0
    } else {
        usize::from(data[0]) % data.len()
    };
    let payload = if data.is_empty() { data } else { &data[1..] };
    let (req_bytes, resp_bytes) = if split <= payload.len() {
        payload.split_at(split)
    } else {
        (payload, &[][..])
    };

    // Exercise both halves and full raw input as request/response.
    nozdormu_edge_proxy::fuzz_direct_ingress_h1_parsers(req_bytes, resp_bytes);
    nozdormu_edge_proxy::fuzz_direct_ingress_h1_parsers(data, data);
});
