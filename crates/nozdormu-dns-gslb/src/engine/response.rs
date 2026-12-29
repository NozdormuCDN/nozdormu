use super::{AnswerItem, AuthoritativeEngine, SERVER_EDNS_UDP_SIZE};
use crate::scheduler::compute_ecs_scope_prefix_len;
use crate::snapshot::{ZoneEntry, ZoneSnapshot};
use nozdormu_dns_dnssec::{build_nodata_nsec, build_nxdomain_nsec};
use nozdormu_dns_wire::{
    ClientSubnet, DnsCookie, DnsMessage, DnsName, DnsRecord, Edns0Opt, EdnsOption, RCode, RData,
    RecordType,
};
use nozdormu_proto::DnsZoneId;

#[derive(Debug, Clone)]
struct AnswerGroup {
    owner: DnsName,
    rtype: RecordType,
    signing_zone_id: Option<DnsZoneId>,
    signed_owner: DnsName,
    already_signed: bool,
    records: Vec<DnsRecord>,
}

impl AuthoritativeEngine {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn build_positive_response(
        &self,
        query: &DnsMessage,
        snapshot: &ZoneSnapshot,
        items: Vec<AnswerItem>,
        do_bit: bool,
        now_unix: u32,
        ecs_opt: Option<ClientSubnet>,
        reply_cookie: Option<DnsCookie>,
        geo_decision_used: bool,
    ) -> DnsMessage {
        let mut resp = DnsMessage::new_response(query, RCode::NoError);
        resp.header.aa = true;

        let mut groups: Vec<AnswerGroup> = Vec::new();
        for item in items {
            let owner = if item.record.name.is_canonical() {
                item.record.name.clone()
            } else {
                item.record.name.to_canonical()
            };
            let rtype = item.record.rtype;
            if let Some(group) = groups
                .iter_mut()
                .find(|g| g.owner == owner && g.rtype == rtype)
            {
                group.records.push(item.record);
            } else {
                groups.push(AnswerGroup {
                    owner,
                    rtype,
                    signing_zone_id: item.signing_zone_id,
                    signed_owner: item.signed_owner,
                    already_signed: item.already_signed,
                    records: vec![item.record],
                });
            }
        }

        let mut touched_rrsig_cache = false;
        for mut group in groups {
            let min_ttl = group.records.iter().map(|r| r.ttl).min().unwrap_or(0);
            for rr in &mut group.records {
                rr.ttl = min_ttl;
            }
            resp.answers.extend(group.records.iter().cloned());

            if do_bit
                && !group.already_signed
                && let Some(zid) = &group.signing_zone_id
                && let Some(zone) = snapshot.zones.get(zid)
                && zone.config.dnssec_enabled
                && let Some(signing) = &zone.signing_state
            {
                touched_rrsig_cache = true;
                let sig_result = if group.rtype == RecordType::DNSKEY && group.owner == zone.origin
                {
                    signing
                        .dnskey_rrsig(now_unix, Some(&self.rrsig_cache))
                        .map(|rrsig| {
                            DnsRecord::new(
                                zone.origin.clone(),
                                signing.dnskey_ttl(),
                                RData::RRSIG(rrsig),
                            )
                        })
                } else {
                    signing.sign_rrset_record(
                        &group.owner,
                        &group.signed_owner,
                        &group.records,
                        min_ttl,
                        now_unix,
                        Some(&self.rrsig_cache),
                    )
                };
                match sig_result {
                    Ok(sig_rec) => resp.answers.push(sig_rec),
                    Err(err) => {
                        tracing::warn!(error = %err, owner = %group.owner, "DNSSEC RRset signing failed");
                    }
                }
            }
        }

        if touched_rrsig_cache {
            self.sync_cache_metrics();
        }
        attach_edns(&mut resp, query, ecs_opt, reply_cookie, geo_decision_used);
        resp
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn build_nodata_response(
        &self,
        query: &DnsMessage,
        zone: Option<&ZoneEntry>,
        qname: &DnsName,
        existing_types: &[RecordType],
        do_bit: bool,
        now_unix: u32,
        ecs_opt: Option<ClientSubnet>,
        reply_cookie: Option<DnsCookie>,
        geo_decision_used: bool,
    ) -> DnsMessage {
        let mut resp = DnsMessage::new_response(query, RCode::NoError);
        resp.header.aa = zone.is_some();

        if let Some(z) = zone {
            let soa_ttl = z.soa_ttl();
            let soa_rec = DnsRecord::new(z.origin.clone(), soa_ttl, z.soa_rdata());
            resp.authorities.push(soa_rec.clone());

            if do_bit
                && z.config.dnssec_enabled
                && let Some(signing) = &z.signing_state
            {
                match signing.sign_rrset_record(
                    &z.origin,
                    &z.origin,
                    std::slice::from_ref(&soa_rec),
                    soa_ttl,
                    now_unix,
                    Some(&self.rrsig_cache),
                ) {
                    Ok(sig) => resp.authorities.push(sig),
                    Err(err) => {
                        tracing::warn!(error = %err, zone = %z.origin, "failed to sign NODATA SOA");
                    }
                }

                match build_nodata_nsec(
                    signing,
                    qname,
                    existing_types,
                    soa_ttl,
                    now_unix,
                    Some(&self.rrsig_cache),
                ) {
                    Ok(proof) => resp.authorities.extend(proof.records),
                    Err(err) => {
                        tracing::warn!(error = %err, qname = %qname, "failed to build NODATA NSEC");
                    }
                }
                self.sync_cache_metrics();
            }
        }

        attach_edns(&mut resp, query, ecs_opt, reply_cookie, geo_decision_used);
        resp
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn build_nxdomain_response(
        &self,
        query: &DnsMessage,
        zone: &ZoneEntry,
        qname: &DnsName,
        closest_encloser: &DnsName,
        has_wildcard: bool,
        do_bit: bool,
        now_unix: u32,
        ecs_opt: Option<ClientSubnet>,
        reply_cookie: Option<DnsCookie>,
    ) -> DnsMessage {
        let mut resp = DnsMessage::new_response(query, RCode::NxDomain);
        resp.header.aa = true;

        let soa_ttl = zone.soa_ttl();
        let soa_rec = DnsRecord::new(zone.origin.clone(), soa_ttl, zone.soa_rdata());
        resp.authorities.push(soa_rec.clone());

        if do_bit
            && zone.config.dnssec_enabled
            && let Some(signing) = &zone.signing_state
        {
            match signing.sign_rrset_record(
                &zone.origin,
                &zone.origin,
                std::slice::from_ref(&soa_rec),
                soa_ttl,
                now_unix,
                Some(&self.rrsig_cache),
            ) {
                Ok(sig) => resp.authorities.push(sig),
                Err(err) => {
                    tracing::warn!(error = %err, zone = %zone.origin, "failed to sign NXDOMAIN SOA");
                }
            }

            match build_nxdomain_nsec(
                signing,
                qname,
                closest_encloser,
                has_wildcard,
                soa_ttl,
                now_unix,
                Some(&self.rrsig_cache),
            ) {
                Ok(proof) => resp.authorities.extend(proof.records),
                Err(err) => {
                    tracing::warn!(error = %err, qname = %qname, "failed to build NXDOMAIN NSEC");
                }
            }
            self.sync_cache_metrics();
        }

        attach_edns(&mut resp, query, ecs_opt, reply_cookie, false);
        resp
    }

    pub(super) fn finalize_simple(
        &self,
        query: &DnsMessage,
        rcode: RCode,
        aa: bool,
        ecs_opt: Option<ClientSubnet>,
        reply_cookie: Option<DnsCookie>,
        geo_decision_used: bool,
    ) -> DnsMessage {
        let _ = self;
        let mut resp = DnsMessage::new_response(query, rcode);
        resp.header.aa = aa;
        attach_edns(&mut resp, query, ecs_opt, reply_cookie, geo_decision_used);
        resp
    }

    fn sync_cache_metrics(&self) {
        let stats = self.rrsig_cache.stats();
        self.metrics.sync_rrsig_cache(stats.hits, stats.misses);
    }
}

fn attach_edns(
    resp: &mut DnsMessage,
    query: &DnsMessage,
    ecs_opt: Option<ClientSubnet>,
    reply_cookie: Option<DnsCookie>,
    geo_decision_used: bool,
) {
    let Some(req_edns) = &query.edns else {
        return;
    };
    let mut options = Vec::new();
    if let Some(ecs) = ecs_opt {
        let scope =
            compute_ecs_scope_prefix_len(ecs.address, ecs.source_prefix_len, geo_decision_used);
        if let Ok(reply_ecs) = ClientSubnet::new(ecs.address, ecs.source_prefix_len, scope) {
            options.push(EdnsOption::ClientSubnet(reply_ecs));
        }
    }
    if let Some(cookie) = reply_cookie {
        options.push(EdnsOption::Cookie(cookie));
    }
    resp.edns = Some(Edns0Opt {
        udp_payload_size: SERVER_EDNS_UDP_SIZE,
        extended_rcode: 0,
        version: 0,
        do_bit: req_edns.do_bit,
        options,
    });
}
