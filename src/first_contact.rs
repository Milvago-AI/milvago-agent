//! Public provisioning for builds which must use hybrid TLS from the first request.
//! No endpoints or roots are discovered from the network or writable agent state.
use super::{Profile, verified_profile};
use crate::{Envelope, Result, State, agent_channel::AgentClient};
use base64::{Engine, engine::general_purpose::STANDARD};
use reqwest::{Method, Url, blocking::RequestBuilder};
use serde::Deserialize;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FirstContact {
    origin: String,
    enrollment: String,
    operational: String,
    anchor: String,
}

pub(crate) const PIN: Option<&str> = option_env!("MILVAGO_HYBRID_BOOTSTRAP");

impl FirstContact {
    pub fn parse(raw: &str) -> Result<Self> {
        if raw.len() > 32768 {
            return Err("oversized bootstrap profile".into());
        }
        let pins: Self = serde_json::from_str(raw)?;
        let origins = [&pins.origin, &pins.enrollment, &pins.operational]
            .map(|s| crate::trusted_url(s).map(|u| u.origin()));
        let [a, b, c] = origins;
        let (a, b, c) = (a?, b?, c?);
        if a == b
            || a == c
            || b == c
            || [&pins.origin, &pins.enrollment, &pins.operational]
                .iter()
                .any(|s| !s.starts_with("https://"))
        {
            return Err("invalid bootstrap origins".into());
        }
        let der = STANDARD.decode(&pins.anchor)?;
        crate::agent_channel::validate_authority(&der)?;
        Ok(pins)
    }
    fn origin(&self, server: &Url) -> Result<()> {
        if *server != crate::trusted_url(&self.origin)? {
            return Err("bootstrap origin mismatch".into());
        }
        Ok(())
    }
    pub(super) fn check(&self, state: &State, profile: &Profile) -> Result<()> {
        self.origin(&crate::trusted_url(&state.server_url)?)?;
        if self.enrollment != profile.enrollment
            || self.operational != profile.operational
            || self.anchor != profile.anchor
        {
            return Err("signed profile conflicts with bootstrap anchors".into());
        }
        Ok(())
    }
    pub fn request(&self, server: &Url, path: &str, proxy: Option<Url>) -> Result<RequestBuilder> {
        self.origin(server)?;
        let method = match path {
            "/v1/enroll" | "/v2/enroll" | "/v2/install" | "/v2/install/reinstallation" => {
                Method::POST
            }
            "/v5/profile" => Method::GET,
            _ => return Err("not an enrollment route".into()),
        };
        AgentClient::bootstrap(
            &self.enrollment,
            STANDARD.decode(&self.anchor)?.into(),
            proxy,
        )?
        .request(method, path)
    }
    pub fn fetch(&self, state: &State, proxy: Option<Url>) -> Result<Envelope> {
        self.fetch_bounded(state, proxy, &|| Ok(std::time::Duration::from_secs(8)))
    }
    pub(super) fn fetch_bounded(
        &self,
        state: &State,
        proxy: Option<Url>,
        remaining: &impl Fn() -> Result<std::time::Duration>,
    ) -> Result<Envelope> {
        if state.hybrid.is_some()
            || state.credential.len() != 43
            || state.credential.starts_with("mtls-v1:")
        {
            return Err("initial device credential required".into());
        }
        let response = self
            .request(
                &crate::trusted_url(&state.server_url)?,
                "/v5/profile",
                proxy,
            )?
            .bearer_auth(&state.credential)
            .timeout(remaining()?.min(std::time::Duration::from_secs(8)))
            .send()?
            .error_for_status()?;
        if response.status() != reqwest::StatusCode::OK {
            return Err("unexpected migration response".into());
        }
        let signed: Envelope = crate::bounded_json(response, 65536)?;
        self.check(state, &verified_profile(state, &signed, true)?)?;
        Ok(signed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn invalid_public_provisioning_never_creates_a_client() {
        for s in [
            "",
            "null",
            "{}",
            &" ".repeat(32769),
            r#"{"origin":"https://legacy.test","enrollment":"https://a.test","operational":"https://a.test:443","anchor":"AQ=="}"#,
            r#"{"origin":"https://legacy.test","enrollment":"https://a.test","operational":"https://b.test","anchor":"AQ=="}"#,
        ] {
            assert!(FirstContact::parse(s).is_err());
        }
    }
}
