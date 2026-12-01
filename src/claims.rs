use serde_json::{Map, Value};

use crate::wire;

/// The verified caller behind a request: the customer organization and
/// exactly one subject.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Principal {
    /// The customer organization's stable id. It is the same for all of that
    /// customer's traffic and differs between customers, so it is safe to key
    /// shared data on.
    pub org_id: String,
    /// The member or service account that made the request.
    pub subject: Subject,
}

/// The member or service account that made a request.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Subject {
    /// A person in the customer's organization.
    Member {
        /// The member's stable id.
        member_id: String,
        /// How the member authenticated.
        via: MemberVia,
        /// The API key used, when the request was made with one.
        key_id: Option<String>,
    },
    /// An organization-owned service account.
    Service {
        /// The service account's stable id.
        service_account_id: String,
        /// The API key used.
        key_id: String,
    },
}

/// How a member authenticated.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum MemberVia {
    /// Signed in to the portal.
    Session,
    /// A personal API key.
    ApiKey,
}

/// How a caller authenticated, as returned by
/// [`Context::credential_kind`](crate::Context::credential_kind).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum CredentialKind {
    /// A member signed in to the portal.
    PortalSession,
    /// A personal key or any service account key.
    ApiKey,
}

/// The caller context the gateway attached to a request. It is authentic
/// because its hash is part of the request signature.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct SignedContext {
    /// The subject id: a member id or a service account id.
    pub sub: String,
    /// The credential's id, when the gateway named one.
    pub client_id: Option<String>,
    /// The acting credential, when the gateway named one.
    pub actor_sub: Option<String>,
    /// The customer organization id.
    pub org: String,
    /// The business the context was issued for.
    pub business_id: String,
    /// The plan the caller is on.
    pub compiled_plan_id: Option<String>,
    /// The caller's subscription.
    pub subscription_id: Option<String>,
    /// The customer's id.
    pub subscriber_id: Option<String>,
    /// The environment id; `None` for production.
    pub environment_id: Option<String>,
    /// The caller's role keys, when the claim was present.
    pub roles: Option<Vec<String>>,
    /// The caller's permissions, when the claim was present.
    pub permissions: Option<Vec<String>>,
    /// The permissions the business allows by default, when present.
    pub unassigned_product_permissions: Option<Vec<String>>,

    // A missing environment claim matches no environment, not production.
    has_environment_id: bool,
    raw: Map<String, Value>,
}

impl SignedContext {
    /// Decodes the caller claims carried by an `x-fs-context` header value.
    ///
    /// The header is base64url JSON, not a signed token: only trust the
    /// result for a request that passed verification, which is how
    /// [`Context::principal`](crate::Context::principal) is produced. Returns
    /// `None` when the value is malformed or is not claim format version 2.
    pub fn decode(header: &str) -> Option<Self> {
        let raw = wire::decode_context(header)?;
        if raw.get("cv").and_then(Value::as_f64) != Some(2.0) {
            return None;
        }
        Some(Self::from_claims(raw))
    }

    fn from_claims(raw: Map<String, Value>) -> Self {
        let text = |key: &str| raw.get(key).and_then(Value::as_str).map(str::to_owned);
        let (has_environment_id, environment_id) = match raw.get("environmentId") {
            Some(Value::Null) => (true, None),
            Some(Value::String(id)) => (true, Some(id.clone())),
            _ => (false, None),
        };
        Self {
            sub: text("sub").unwrap_or_default(),
            client_id: text("client_id"),
            actor_sub: raw
                .get("act")
                .and_then(|act| act.get("sub"))
                .and_then(Value::as_str)
                .map(str::to_owned),
            org: text("org").unwrap_or_default(),
            business_id: text("businessId").unwrap_or_default(),
            compiled_plan_id: text("compiledPlanId"),
            subscription_id: text("subscriptionId"),
            subscriber_id: text("subscriberId"),
            environment_id,
            roles: string_array(&raw, "roles").unwrap_or(None),
            permissions: string_array(&raw, "permissions").unwrap_or(None),
            unassigned_product_permissions: string_array(&raw, "unassignedProductPermissions")
                .unwrap_or(None),
            has_environment_id,
            raw,
        }
    }

    /// Any claim by name, for claims this SDK has no field for.
    pub fn claim(&self, name: &str) -> Option<&Value> {
        self.raw.get(name)
    }

    pub(crate) fn environment_matches(&self, environment_id: Option<&str>) -> bool {
        self.has_environment_id && self.environment_id.as_deref() == environment_id
    }

    /// Builds the caller identity from the claims. Returns `None`, never a
    /// partial identity, when any identity field is missing, malformed or
    /// contradictory; verification treats that as tampering.
    pub(crate) fn principal(&self) -> Option<Principal> {
        let raw = &self.raw;
        let sub = non_empty(raw.get("sub"))?;
        let org = non_empty(raw.get("org"))?;
        non_empty(raw.get("businessId"))?;
        let kind = raw.get("subjectKind").and_then(Value::as_str)?;
        if kind != "member" && kind != "service" {
            return None;
        }
        for key in [
            "permissions",
            "roles",
            "deniedPermissions",
            "unassignedProductPermissions",
        ] {
            string_array(raw, key).ok()?;
        }
        if let Some(decision) = raw.get("unassignedPermissionDecision") {
            if decision != "allow" && decision != "deny" {
                return None;
            }
        }

        let present = |value: Option<&Value>| value.filter(|v| !v.is_null()).cloned();
        let client_id = present(raw.get("client_id"));
        let act = present(raw.get("act"));
        let act_sub = act
            .as_ref()
            .and_then(Value::as_object)
            .and_then(|object| present(object.get("sub")));
        // client_id and act.sub both name the credential: they must agree.
        if let (Some(a), Some(b)) = (non_empty(client_id.as_ref()), non_empty(act_sub.as_ref())) {
            if a != b {
                return None;
            }
        }

        if kind == "service" {
            if let Some(explicit) = present(raw.get("serviceAccountId")) {
                if non_empty(Some(&explicit))? != sub {
                    return None;
                }
            }
            let key_source = client_id.as_ref().or(act_sub.as_ref()).or(raw.get("sub"));
            return Some(Principal {
                org_id: org,
                subject: Subject::Service {
                    service_account_id: sub,
                    key_id: non_empty(key_source)?,
                },
            });
        }

        let subject = if act.is_some() {
            // An array is an object without a "sub", so it is refused like one.
            Subject::Member {
                member_id: sub,
                via: MemberVia::ApiKey,
                key_id: Some(non_empty(act_sub.as_ref())?),
            }
        } else {
            Subject::Member {
                member_id: sub,
                via: MemberVia::Session,
                key_id: None,
            }
        };
        Some(Principal {
            org_id: org,
            subject,
        })
    }
}

fn non_empty(value: Option<&Value>) -> Option<String> {
    let text = value?.as_str()?.trim();
    (!text.is_empty()).then(|| text.to_owned())
}

/// Reads an optional claim that must be an array of non-empty strings.
/// `Err` means the claim is present but malformed.
fn string_array(raw: &Map<String, Value>, key: &str) -> Result<Option<Vec<String>>, ()> {
    let Some(value) = raw.get(key) else {
        return Ok(None);
    };
    let items = value.as_array().ok_or(())?;
    items
        .iter()
        .map(|item| match item.as_str() {
            Some(text) if !text.trim().is_empty() => Ok(text.to_owned()),
            _ => Err(()),
        })
        .collect::<Result<Vec<_>, _>>()
        .map(Some)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn principal_of(claims: Value) -> Option<Principal> {
        SignedContext::decode(&wire::encode_context(&claims))?.principal()
    }

    fn base() -> Value {
        json!({"cv": 2, "sub": "mem_1", "org": "org_1", "businessId": "biz", "subjectKind": "member", "environmentId": null})
    }

    fn with(extra: Value) -> Value {
        let mut claims = base();
        for (key, value) in extra.as_object().unwrap() {
            claims[key] = value.clone();
        }
        claims
    }

    #[test]
    fn derives_each_subject_shape() {
        assert_eq!(
            principal_of(base()).unwrap().subject,
            Subject::Member {
                member_id: "mem_1".into(),
                via: MemberVia::Session,
                key_id: None
            }
        );
        assert_eq!(
            principal_of(with(json!({"act": {"sub": "key_1"}})))
                .unwrap()
                .subject,
            Subject::Member {
                member_id: "mem_1".into(),
                via: MemberVia::ApiKey,
                key_id: Some("key_1".into())
            }
        );
        assert_eq!(
            principal_of(with(
                json!({"subjectKind": "service", "sub": "sa_1", "client_id": "key_9"})
            ))
            .unwrap()
            .subject,
            Subject::Service {
                service_account_id: "sa_1".into(),
                key_id: "key_9".into()
            }
        );
        assert_eq!(
            principal_of(with(json!({"subjectKind": "service", "sub": "sa_1"})))
                .unwrap()
                .subject,
            Subject::Service {
                service_account_id: "sa_1".into(),
                key_id: "sa_1".into()
            }
        );
    }

    #[test]
    fn refuses_partial_or_contradictory_identities() {
        let refused = [
            with(json!({"sub": " "})),
            with(json!({"org": ""})),
            with(json!({"businessId": 7})),
            with(json!({"subjectKind": "robot"})),
            with(json!({"permissions": "all"})),
            with(json!({"permissions": ["ok", ""]})),
            with(json!({"roles": [1]})),
            with(json!({"deniedPermissions": {}})),
            with(json!({"unassignedPermissionDecision": "maybe"})),
            with(json!({"client_id": "a", "act": {"sub": "b"}})),
            with(json!({"act": {}})),
            with(json!({"act": []})),
            with(json!({"act": {"sub": " "}})),
            with(json!({"subjectKind": "service", "serviceAccountId": "other"})),
            with(json!({"subjectKind": "service", "client_id": 5})),
        ];
        for claims in refused {
            assert!(principal_of(claims.clone()).is_none(), "accepted {claims}");
        }
    }

    #[test]
    fn decode_requires_claim_version_two() {
        assert!(
            SignedContext::decode(&wire::encode_context(&json!({"cv": 1, "sub": "x"}))).is_none()
        );
        assert!(SignedContext::decode(&wire::encode_context(&json!({"sub": "x"}))).is_none());
        assert!(SignedContext::decode("fsctx.W10.v1").is_none());
        assert!(SignedContext::decode("").is_none());
    }

    #[test]
    fn a_missing_environment_claim_matches_nothing() {
        let absent = SignedContext::decode(&wire::encode_context(&json!({"cv": 2}))).unwrap();
        assert!(!absent.environment_matches(None));
        assert!(!absent.environment_matches(Some("env_1")));
        let production = SignedContext::decode(&wire::encode_context(&base())).unwrap();
        assert!(production.environment_matches(None));
        assert!(!production.environment_matches(Some("env_1")));
        let preview = SignedContext::decode(&wire::encode_context(&with(
            json!({"environmentId": "env_1"}),
        )))
        .unwrap();
        assert!(preview.environment_matches(Some("env_1")));
        assert!(!preview.environment_matches(None));
    }
}
