//! Core Kubernetes API metadata, list/watch envelopes, `Condition`, and `Lease` models.

use std::collections::BTreeMap;

use serde::de::DeserializeOwned;
use serde::{Deserialize, Deserializer, Serialize};

fn null_as_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: Default + Deserialize<'de>,
{
    Ok(Option::<T>::deserialize(deserializer)?.unwrap_or_default())
}

/// Shared contract implemented by Kubernetes resource types stored in [`Reflector`](crate::Reflector).
pub trait KubeResource: DeserializeOwned + Clone + Send + Sync + 'static {
    /// Borrows the resource's Kubernetes `metadata`.
    fn meta(&self) -> &ObjectMeta;
}

#[doc = "A Kubernetes owner reference, scoped to the lifetime of its UID."]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OwnerReference {
    #[doc = "Owner API group and version."]
    pub api_version: String,
    #[doc = "Owner resource kind."]
    pub kind: String,
    #[doc = "Owner name in the dependent resource's namespace."]
    pub name: String,
    #[doc = "Immutable owner UID."]
    pub uid: String,
    #[doc = "Whether this owner manages the dependent's lifecycle."]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub controller: Option<bool>,
    #[doc = "Whether garbage collection waits for the dependent."]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub block_owner_deletion: Option<bool>,
}

/// Standard Kubernetes `ObjectMeta`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ObjectMeta {
    /// Resource name.
    #[serde(default)]
    pub name: String,
    /// Resource namespace (`None` for cluster-scoped objects).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub namespace: Option<String>,
    /// Server-assigned unique identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uid: Option<String>,
    /// Opaque server concurrency/watch token.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource_version: Option<String>,
    /// Spec mutation counter.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub generation: Option<i64>,
    /// RFC 3339 creation timestamp.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub creation_timestamp: Option<String>,
    #[doc = "API deletion request time, including resources still draining or finalizing."]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deletion_timestamp: Option<String>,
    /// Resource labels.
    #[serde(
        default,
        skip_serializing_if = "BTreeMap::is_empty",
        deserialize_with = "null_as_default"
    )]
    pub labels: BTreeMap<String, String>,
    /// Resource annotations.
    #[serde(
        default,
        skip_serializing_if = "BTreeMap::is_empty",
        deserialize_with = "null_as_default"
    )]
    pub annotations: BTreeMap<String, String>,
    #[doc = "Garbage collection and controller ownership."]
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "null_as_default"
    )]
    pub owner_references: Vec<OwnerReference>,
}

impl ObjectMeta {
    /// Parses `creation_timestamp` into Unix seconds (`0` if absent or malformed).
    #[must_use]
    pub fn creation_timestamp_unix(&self) -> i64 {
        let Some(raw) = self.creation_timestamp.as_deref() else {
            return 0;
        };
        time::OffsetDateTime::parse(raw, &time::format_description::well_known::Rfc3339)
            .map_or(0, time::OffsetDateTime::unix_timestamp)
    }
}

/// Standard Kubernetes `ListMeta`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ListMeta {
    /// List `resourceVersion` passed to the subsequent Watch stream.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource_version: Option<String>,
}

/// Generic Kubernetes collection response envelope.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct KubeList<T> {
    /// List metadata carrying `resourceVersion`.
    #[serde(default)]
    pub metadata: ListMeta,
    /// Returned resource items.
    #[serde(
        default = "Vec::new",
        deserialize_with = "null_as_default",
        bound(deserialize = "T: Deserialize<'de>")
    )]
    pub items: Vec<T>,
}

/// NDJSON watch stream event frame.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WatchEvent<T> {
    /// Event kind: `"ADDED"`, `"MODIFIED"`, `"DELETED"`, `"BOOKMARK"`, or `"ERROR"`.
    #[serde(rename = "type")]
    pub kind: String,
    /// Event payload object.
    pub object: T,
}

/// Kubernetes `meta/v1` `Status` object returned in HTTP errors and `ERROR` watch events.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct KubeStatusObject {
    /// Numeric HTTP-like status code (e.g. `410`, `404`, `409`).
    #[serde(default)]
    pub code: u16,
    /// Machine-readable reason (e.g. `"Expired"`, `"NotFound"`).
    #[serde(default)]
    pub reason: String,
    /// Human-readable message.
    #[serde(default)]
    pub message: String,
}

/// Standard Kubernetes `meta/v1` `Condition` used by Gateway API statuses.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Condition {
    /// Condition type (e.g. `"Accepted"`, `"ResolvedRefs"`, `"Programmed"`).
    #[serde(rename = "type")]
    pub condition_type: String,
    /// `"True"`, `"False"`, or `"Unknown"`.
    pub status: String,
    /// Resource generation this condition reflects.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed_generation: Option<i64>,
    /// RFC 3339 transition timestamp.
    pub last_transition_time: String,
    /// CamelCase machine reason.
    pub reason: String,
    /// Human-readable explanation.
    pub message: String,
}

/// `coordination.k8s.io/v1` `Lease` object for leader election.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Lease {
    /// API version (`"coordination.k8s.io/v1"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_version: Option<String>,
    /// Kind (`"Lease"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    /// Standard metadata.
    #[serde(default)]
    pub metadata: ObjectMeta,
    /// Lease specification.
    #[serde(default)]
    pub spec: LeaseSpec,
}

/// `LeaseSpec` fields for optimistic-concurrency leader election.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LeaseSpec {
    /// Current leader identity.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub holder_identity: Option<String>,
    /// Lease TTL in seconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lease_duration_seconds: Option<i32>,
    /// RFC 3339 micro-time when leadership was acquired.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acquire_time: Option<String>,
    /// RFC 3339 micro-time of the latest renewal.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub renew_time: Option<String>,
    /// Number of leadership transitions.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lease_transitions: Option<i32>,
}

impl KubeResource for Lease {
    fn meta(&self) -> &ObjectMeta {
        &self.metadata
    }
}
