use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use ureq::Agent;

use crate::state::{CloudflareConfig, Server, SubscriptionConfig};

const CF_API_BASE: &str = "https://api.cloudflare.com/client/v4";

fn cf_agent(https_only: bool) -> Agent {
    Agent::config_builder()
        .https_only(https_only)
        .timeout_global(Some(Duration::from_secs(30)))
        .build()
        .into()
}

#[derive(Debug, Deserialize)]
struct CfEnvelope<T> {
    success: bool,
    #[serde(default)]
    errors: Vec<CfError>,
    result: Option<T>,
}

#[derive(Debug, Deserialize)]
struct CfError {
    code: u64,
    message: String,
}

#[derive(Debug, Deserialize)]
struct CfDnsRecord {
    id: String,
    #[serde(rename = "type")]
    record_type: String,
    content: String,
    proxied: bool,
    ttl: u32,
}

#[derive(Serialize)]
struct UpsertRecord<'a> {
    #[serde(rename = "type")]
    record_type: &'a str,
    name: &'a str,
    content: &'a str,
    ttl: u32,
    proxied: bool,
}

fn format_cf_errors(errors: &[CfError]) -> String {
    if errors.is_empty() {
        "unknown Cloudflare API error".to_owned()
    } else {
        errors
            .iter()
            .map(|e| format!("{}: {}", e.code, e.message))
            .collect::<Vec<_>>()
            .join("; ")
    }
}

fn parse_cf_response<T: DeserializeOwned>(
    mut resp: ureq::http::Response<ureq::Body>,
    op: &str,
) -> Result<Option<T>> {
    let raw = resp
        .body_mut()
        .read_to_string()
        .with_context(|| format!("failed reading Cloudflare {op} response"))?;
    let body: CfEnvelope<T> = serde_json::from_str(&raw)
        .with_context(|| format!("failed parsing Cloudflare {op} response JSON"))?;
    if !body.success {
        bail!(
            "Cloudflare DNS {op} failed: {}",
            format_cf_errors(&body.errors)
        );
    }
    Ok(body.result)
}

struct CfClient<'a> {
    agent: Agent,
    api_base: &'a str,
    cf: &'a CloudflareConfig,
}

impl<'a> CfClient<'a> {
    fn auth_header(&self) -> String {
        format!("Bearer {}", self.cf.api_token.as_str())
    }

    fn records_url(&self) -> String {
        format!("{}/zones/{}/dns_records", self.api_base, self.cf.zone_id)
    }

    fn record_url(&self, record_id: &str) -> String {
        format!(
            "{}/zones/{}/dns_records/{record_id}",
            self.api_base, self.cf.zone_id
        )
    }

    fn get_records(&self, domain: &str) -> Result<Vec<CfDnsRecord>> {
        let resp = self
            .agent
            .get(&self.records_url())
            .header("Authorization", &self.auth_header())
            .query("name", domain)
            .query("per_page", "100")
            .call()
            .context("Cloudflare DNS list request failed")?;
        Ok(parse_cf_response::<Vec<CfDnsRecord>>(resp, "list")?.unwrap_or_default())
    }

    fn create_record(&self, record_type: &str, domain: &str, content: &str) -> Result<()> {
        let payload = UpsertRecord {
            record_type,
            name: domain,
            content,
            ttl: self.cf.ttl,
            proxied: false,
        };
        let json_bytes = serde_json::to_vec(&payload)?;
        let resp = self
            .agent
            .post(&self.records_url())
            .header("Authorization", &self.auth_header())
            .header("Content-Type", "application/json")
            .send(&json_bytes)
            .with_context(|| format!("Cloudflare DNS create {record_type} request failed"))?;
        let _ = parse_cf_response::<serde_json::Value>(resp, &format!("create {record_type}"))?;
        Ok(())
    }

    fn patch_record(
        &self,
        record_id: &str,
        record_type: &str,
        domain: &str,
        content: &str,
    ) -> Result<()> {
        let payload = UpsertRecord {
            record_type,
            name: domain,
            content,
            ttl: self.cf.ttl,
            proxied: false,
        };
        let json_bytes = serde_json::to_vec(&payload)?;
        let resp = self
            .agent
            .patch(&self.record_url(record_id))
            .header("Authorization", &self.auth_header())
            .header("Content-Type", "application/json")
            .send(&json_bytes)
            .with_context(|| format!("Cloudflare DNS patch {record_type} request failed"))?;
        let _ = parse_cf_response::<serde_json::Value>(resp, &format!("patch {record_type}"))?;
        Ok(())
    }

    fn delete_record(&self, record_id: &str, record_type: &str) -> Result<()> {
        let resp = self
            .agent
            .delete(&self.record_url(record_id))
            .header("Authorization", &self.auth_header())
            .call()
            .with_context(|| format!("Cloudflare DNS delete {record_type} request failed"))?;
        let _ = parse_cf_response::<serde_json::Value>(resp, &format!("delete {record_type}"))?;
        Ok(())
    }
}

fn sync_single_rr(
    client: &CfClient<'_>,
    domain: &str,
    record_type: &str,
    desired_content: Option<&str>,
    existing: &[&CfDnsRecord],
) -> Result<(String, bool)> {
    match desired_content {
        None => {
            if existing.is_empty() {
                return Ok((format!("{record_type}: absent (ok)"), false));
            }
            for rec in existing {
                client.delete_record(&rec.id, record_type)?;
            }
            Ok((
                format!("{record_type}: deleted {} stale record(s)", existing.len()),
                true,
            ))
        }
        Some(target) => {
            if existing.is_empty() {
                client.create_record(record_type, domain, target)?;
                return Ok((format!("{record_type}: created -> {target}"), true));
            }
            let first = existing[0];
            let mut changed = false;
            let mut summary =
                if first.content == target && !first.proxied && first.ttl == client.cf.ttl {
                    format!("{record_type}: unchanged ({target})")
                } else {
                    client.patch_record(&first.id, record_type, domain, target)?;
                    changed = true;
                    format!("{record_type}: updated -> {target}")
                };
            if existing.len() > 1 {
                for extra in &existing[1..] {
                    client.delete_record(&extra.id, record_type)?;
                }
                changed = true;
                summary.push_str(&format!(" (removed {} duplicate(s))", existing.len() - 1));
            }
            Ok((summary, changed))
        }
    }
}

pub fn sync_subscription_dns_with_base(
    sub: &SubscriptionConfig,
    sub_server: &Server,
    api_base: &str,
    https_only: bool,
) -> Result<(String, bool)> {
    let cf = sub
        .cloudflare
        .as_ref()
        .ok_or_else(|| anyhow!("Cloudflare configuration missing"))?;
    let client = CfClient {
        agent: cf_agent(https_only),
        api_base,
        cf,
    };
    let records = client.get_records(&sub.domain)?;
    let a_records: Vec<&CfDnsRecord> = records.iter().filter(|r| r.record_type == "A").collect();
    let aaaa_records: Vec<&CfDnsRecord> =
        records.iter().filter(|r| r.record_type == "AAAA").collect();

    let v4 = sub_server.public_ipv4.to_string();
    let v6 = sub_server.public_ipv6.map(|ip| ip.to_string());
    let (a_status, a_changed) =
        sync_single_rr(&client, &sub.domain, "A", Some(v4.as_str()), &a_records)?;
    let (aaaa_status, aaaa_changed) =
        sync_single_rr(&client, &sub.domain, "AAAA", v6.as_deref(), &aaaa_records)?;
    Ok((
        format!("{a_status}, {aaaa_status}"),
        a_changed || aaaa_changed,
    ))
}

pub fn sync_subscription_dns(
    sub: &SubscriptionConfig,
    sub_server: &Server,
) -> Result<(String, bool)> {
    sync_subscription_dns_with_base(sub, sub_server, CF_API_BASE, true)
}
