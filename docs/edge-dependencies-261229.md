# Edge dependencies

The [workspace manifest](../Cargo.toml) selects sources and features. The [edge workspace](../Cargo.lock) and [fuzz targets](../fuzz/Cargo.lock) resolve independently.

- [Gateway routing](../crates/nozdormu-edge-proxy/src/gateway_router.rs) and [rewrite captures](../crates/nozdormu-edge-rules/src/rules.rs) resolve a single `dredge-ng` package per build from crates.io. Proprietary WAF integration (e.g. `zephrys`) lives out-of-tree in downstream `nozdormu-pro` via the `WafEngine` SPI in `nozdormu-edge-proxy::waf`.
- [HTTP/3 ingress](../crates/nozdormu-edge-h3/src/congestion.rs) and [origin connections](../crates/nozdormu-edge-upstream/src/h3_pool.rs) use Windlord’s Quinn adapter. See the [QUIC simulation](../crates/nozdormu-edge-h3/tests/wan_congestion_sim.rs) and [edge loopback test](../crates/nozdormu-edge/tests/stage6_h3_e2e.rs).

- [Automatic HTTPS](automatic-https-261229.md) uses the crates.io [Zilliax dependency](../Cargo.toml). The [source rules](../deny.toml) and [package checks](../crates/xtask/src/policy.rs) apply to both dependency graphs.

```sh
cargo tree --locked --workspace -e features -i dredge-ng -i windlord -i zilliax
cargo tree --locked --manifest-path fuzz/Cargo.toml -e features -i dredge-ng -i windlord -i zilliax
```
