//! Deterministic cloud metadata and misconfiguration probe.
//!
//! Tests IMDS reachability, S3/Azure/GCP bucket ACLs, cloud metadata
//! endpoints, and common cloud misconfigurations. Read-only, non-destructive.

use crate::drop_log::{DropLog, DropReason};
use crate::host_url_value_policy::{reject, safe_host_name, safe_url};
use regex::Regex;
use std::future::Future;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CloudProvider {
    Aws,
    Azure,
    Gcp,
}

#[derive(Debug, Clone)]
pub struct CloudTarget {
    pub provider: CloudProvider,
    pub resource_type: String,
    pub name: String,
    pub url: String,
}

#[derive(Debug, Clone, Default)]
pub struct CloudFacts {
    pub provider: Option<CloudProvider>,
    pub imds_accessible: bool,
    pub targets: Vec<CloudTarget>,
    pub loot: Vec<String>,
    pub evidence: String,
}

fn argv(parts: &[&str]) -> Vec<String> {
    parts.iter().map(|s| s.to_string()).collect()
}

pub fn imds_v1_command(timeout: u64) -> (&'static str, Vec<String>) {
    let t = timeout.to_string();
    (
        "curl",
        argv(&["-s", "-m", &t, "http://169.254.169.254/latest/meta-data/"]),
    )
}

pub fn imds_v2_token_command(timeout: u64) -> (&'static str, Vec<String>) {
    let t = timeout.to_string();
    (
        "curl",
        argv(&[
            "-s",
            "-m",
            &t,
            "-X",
            "PUT",
            "-H",
            "X-aws-ec2-metadata-token-ttl-seconds: 21600",
            "http://169.254.169.254/latest/api/token",
        ]),
    )
}

pub fn azure_imds_command(timeout: u64) -> (&'static str, Vec<String>) {
    let t = timeout.to_string();
    (
        "curl",
        argv(&[
            "-s",
            "-m",
            &t,
            "-H",
            "Metadata:true",
            "http://169.254.169.254/metadata/instance?api-version=2021-02-01",
        ]),
    )
}

pub fn gcp_metadata_command(timeout: u64) -> (&'static str, Vec<String>) {
    let t = timeout.to_string();
    (
        "curl",
        argv(&[
            "-s",
            "-m",
            &t,
            "-H",
            "Metadata-Flavor: Google",
            "http://metadata.google.internal/computeMetadata/v1/",
        ]),
    )
}

pub fn s3_bucket_acl_command(
    bucket: &str,
    drops: &DropLog,
) -> Option<(&'static str, Vec<String>)> {
    if !safe_host_name(bucket) {
        reject(drops, DropReason::UnsafeHost);
        return None;
    }
    let url = format!("https://{bucket}.s3.amazonaws.com/");
    if !safe_url(&url) {
        reject(drops, DropReason::UnsafeUrl);
        return None;
    }
    Some(("curl", argv(&["-sI", &url])))
}

pub fn azure_blob_anon_command(
    account: &str,
    container: &str,
    drops: &DropLog,
) -> Option<(&'static str, Vec<String>)> {
    if !safe_host_name(account) || !safe_host_name(container) {
        reject(drops, DropReason::UnsafeHost);
        return None;
    }
    let url = format!(
        "https://{account}.blob.core.windows.net/{container}?restype=container&comp=list"
    );
    if !safe_url(&url) {
        reject(drops, DropReason::UnsafeUrl);
        return None;
    }
    Some(("curl", argv(&["-sI", &url])))
}

pub fn gcs_bucket_command(
    bucket: &str,
    drops: &DropLog,
) -> Option<(&'static str, Vec<String>)> {
    if !safe_host_name(bucket) {
        reject(drops, DropReason::UnsafeHost);
        return None;
    }
    let url = format!("https://storage.googleapis.com/{bucket}/");
    if !safe_url(&url) {
        reject(drops, DropReason::UnsafeUrl);
        return None;
    }
    Some(("curl", argv(&["-sI", &url])))
}

pub fn parse_imds_response(output: &str) -> Option<CloudProvider> {
    if output.is_empty() {
        return None;
    }
    if output.contains("ami-id") || output.contains("instance-id") || output.contains("meta-data") {
        return Some(CloudProvider::Aws);
    }
    if output.contains("\"compute\"") && output.contains("\"azEnvironment\"") {
        return Some(CloudProvider::Azure);
    }
    if output.contains("computeMetadata") || output.contains("instance/") {
        return Some(CloudProvider::Gcp);
    }
    None
}

pub fn parse_http_status(headers: &str) -> Option<u16> {
    for line in headers.lines() {
        let t = line.trim();
        if t.starts_with("HTTP/") {
            let parts: Vec<&str> = t.split_whitespace().collect();
            if parts.len() >= 2 {
                if let Ok(code) = parts[1].parse::<u16>() {
                    return Some(code);
                }
            }
        }
    }
    None
}

pub fn extract_cloud_targets(recon: &str) -> Vec<CloudTarget> {
    let mut targets = Vec::new();
    let mut seen = std::collections::HashSet::new();

    let s3_subdomain = Regex::new(r"([a-zA-Z0-9][a-zA-Z0-9._-]*)\.s3\.amazonaws\.com").unwrap();
    let s3_uri = Regex::new(r"s3://([a-zA-Z0-9._-]+)").unwrap();
    let s3_path = Regex::new(r"://s3\.amazonaws\.com/([a-zA-Z0-9._-]+)").unwrap();

    for cap in s3_subdomain.captures_iter(recon) {
        let name = cap[1].to_string();
        seen.insert(format!("s3:{}", name));
        targets.push(CloudTarget {
            provider: CloudProvider::Aws,
            resource_type: "s3-bucket".into(),
            name: name.clone(),
            url: format!("https://{}.s3.amazonaws.com/", name),
        });
    }
    for pat in &[&s3_uri, &s3_path] {
        for cap in pat.captures_iter(recon) {
            let name = cap[1].to_string();
            if seen.insert(format!("s3:{}", name)) {
                targets.push(CloudTarget {
                    provider: CloudProvider::Aws,
                    resource_type: "s3-bucket".into(),
                    name: name.clone(),
                    url: format!("https://{}.s3.amazonaws.com/", name),
                });
            }
        }
    }

    let azure_re = Regex::new(r"([a-zA-Z0-9]+)\.blob\.core\.windows\.net/([a-zA-Z0-9_-]+)").unwrap();
    for cap in azure_re.captures_iter(recon) {
        let account = cap[1].to_string();
        let container = cap[2].to_string();
        let key = format!("azure:{}:{}", account, container);
        if seen.insert(key) {
            targets.push(CloudTarget {
                provider: CloudProvider::Azure,
                resource_type: "blob-container".into(),
                name: format!("{}/{}", account, container),
                url: format!("https://{}.blob.core.windows.net/{}", account, container),
            });
        }
    }

    let gcs_patterns = [
        Regex::new(r"storage\.googleapis\.com/([a-zA-Z0-9._-]+)").unwrap(),
        Regex::new(r"gs://([a-zA-Z0-9._-]+)").unwrap(),
        Regex::new(r"([a-zA-Z0-9._-]+)\.storage\.googleapis\.com").unwrap(),
    ];
    for pat in &gcs_patterns {
        for cap in pat.captures_iter(recon) {
            let name = cap[1].to_string();
            if seen.insert(format!("gcs:{}", name)) {
                targets.push(CloudTarget {
                    provider: CloudProvider::Gcp,
                    resource_type: "gcs-bucket".into(),
                    name: name.clone(),
                    url: format!("https://storage.googleapis.com/{}/", name),
                });
            }
        }
    }

    targets
}

pub async fn probe_cloud<F, Fut>(
    host: &str,
    recon: &str,
    timeout_secs: u64,
    drops: &DropLog,
    runner: F,
) -> CloudFacts
where
    F: Fn((String, Vec<String>)) -> Fut,
    Fut: Future<Output = Option<String>>,
{
    let mut facts = CloudFacts::default();
    let mut evidence_lines: Vec<String> = Vec::new();

    let (p, a) = imds_v1_command(timeout_secs);
    let imds_v1_out = runner((p.to_string(), a)).await;
    if let Some(ref out) = imds_v1_out {
        if let Some(provider) = parse_imds_response(out) {
            facts.imds_accessible = true;
            facts.provider = Some(provider.clone());
            match provider {
                CloudProvider::Aws => {
                    facts.loot.push(format!(
                        "cloud:imds-v1:{} \u{2014} IMDSv1 accessible (credential theft risk)", host
                    ));
                    evidence_lines.push(format!("[IMDS-v1] AWS metadata accessible on {}", host));
                }
                _ => {
                    facts.loot.push(format!(
                        "cloud:imds-accessible:{} \u{2014} cloud metadata endpoint reachable", host
                    ));
                    evidence_lines.push(format!("[IMDS] metadata accessible on {}", host));
                }
            }
        }
    }

    if facts.provider.is_none() {
        let (p, a) = azure_imds_command(timeout_secs);
        let azure_out = runner((p.to_string(), a)).await;
        if let Some(ref out) = azure_out {
            if parse_imds_response(out) == Some(CloudProvider::Azure) {
                facts.imds_accessible = true;
                facts.provider = Some(CloudProvider::Azure);
                facts.loot.push(format!(
                    "cloud:imds-accessible:{} \u{2014} Azure IMDS reachable", host
                ));
                evidence_lines.push(format!("[IMDS] Azure metadata accessible on {}", host));
            }
        }
    }

    if facts.provider.is_none() {
        let (p, a) = gcp_metadata_command(timeout_secs);
        let gcp_out = runner((p.to_string(), a)).await;
        if let Some(ref out) = gcp_out {
            if parse_imds_response(out) == Some(CloudProvider::Gcp) {
                facts.imds_accessible = true;
                facts.provider = Some(CloudProvider::Gcp);
                facts.loot.push(format!(
                    "cloud:imds-accessible:{} \u{2014} GCP metadata endpoint reachable", host
                ));
                evidence_lines.push(format!("[IMDS] GCP metadata accessible on {}", host));
            }
        }
    }

    let targets = extract_cloud_targets(recon);
    for target in &targets {
        match target.provider {
            CloudProvider::Aws => {
                let Some((p, a)) = s3_bucket_acl_command(&target.name, drops) else { continue };
                if let Some(ref headers) = runner((p.to_string(), a)).await {
                    if let Some(status) = parse_http_status(headers) {
                        if status == 200 {
                            facts.loot.push(format!(
                                "cloud:s3-public:{} \u{2014} S3 bucket allows anonymous listing",
                                target.name
                            ));
                            evidence_lines.push(format!(
                                "[S3] bucket {} returned HTTP 200 (anonymous access)", target.name
                            ));
                        } else {
                            evidence_lines.push(format!(
                                "[S3] bucket {} returned HTTP {}", target.name, status
                            ));
                        }
                    }
                }
            }
            CloudProvider::Azure => {
                let parts: Vec<&str> = target.name.splitn(2, '/').collect();
                if parts.len() == 2 {
                    let Some((p, a)) = azure_blob_anon_command(parts[0], parts[1], drops) else { continue };
                    if let Some(ref headers) = runner((p.to_string(), a)).await {
                        if let Some(status) = parse_http_status(headers) {
                            if status == 200 {
                                facts.loot.push(format!(
                                    "cloud:azure-blob-public:{} \u{2014} anonymous access",
                                    target.name
                                ));
                                evidence_lines.push(format!(
                                    "[Azure] blob {}/{} returned HTTP 200", parts[0], parts[1]
                                ));
                            }
                        }
                    }
                }
            }
            CloudProvider::Gcp => {
                let Some((p, a)) = gcs_bucket_command(&target.name, drops) else { continue };
                if let Some(ref headers) = runner((p.to_string(), a)).await {
                    if let Some(status) = parse_http_status(headers) {
                        if status == 200 {
                            facts.loot.push(format!(
                                "cloud:gcs-public:{} \u{2014} GCS bucket allows anonymous listing",
                                target.name
                            ));
                            evidence_lines.push(format!(
                                "[GCS] bucket {} returned HTTP 200 (anonymous access)", target.name
                            ));
                        }
                    }
                }
            }
        }
    }
    facts.targets = targets;

    facts.evidence = evidence_lines.join("\n");
    facts
}

#[cfg(test)]
mod tests {
    use super::*;

    fn drops() -> DropLog {
        let (tx, _rx) = tokio::sync::mpsc::channel(8);
        DropLog::new(tx)
    }

    fn flat((p, a): (&str, Vec<String>)) -> String {
        format!("{p} {}", a.join(" "))
    }

    #[test]
    fn test_imds_v1_command() {
        let (p, a) = imds_v1_command(5);
        assert_eq!(p, "curl");
        assert_eq!(&a[..3], &["-s", "-m", "5"]);
        assert_eq!(a[3], "http://169.254.169.254/latest/meta-data/");
    }

    #[test]
    fn test_imds_v2_token_command() {
        let (p, a) = imds_v2_token_command(3);
        assert_eq!(p, "curl");
        assert!(a.windows(2).any(|w| w == ["-X", "PUT"]));
        assert!(a.contains(&"X-aws-ec2-metadata-token-ttl-seconds: 21600".to_string()));
    }

    #[test]
    fn test_azure_imds_command() {
        let (p, a) = azure_imds_command(5);
        assert_eq!(p, "curl");
        assert!(a.contains(&"Metadata:true".to_string()));
        assert!(a.contains(&"http://169.254.169.254/metadata/instance?api-version=2021-02-01".to_string()));
    }

    #[test]
    fn test_gcp_metadata_command() {
        let (p, a) = gcp_metadata_command(5);
        assert_eq!(p, "curl");
        assert!(a.contains(&"Metadata-Flavor: Google".to_string()));
        assert!(a.contains(&"http://metadata.google.internal/computeMetadata/v1/".to_string()));
    }

    #[test]
    fn test_s3_bucket_acl_command() {
        let d = drops();
        let (p, a) = s3_bucket_acl_command("my-bucket", &d).unwrap();
        assert_eq!(p, "curl");
        assert_eq!(a, vec!["-sI", "https://my-bucket.s3.amazonaws.com/"]);
    }

    #[test]
    fn test_azure_blob_anon_command() {
        let d = drops();
        let (p, a) = azure_blob_anon_command("myaccount", "mycontainer", &d).unwrap();
        assert_eq!(p, "curl");
        assert_eq!(a, vec!["-sI", "https://myaccount.blob.core.windows.net/mycontainer?restype=container&comp=list"]);
    }

    #[test]
    fn test_gcs_bucket_command() {
        let d = drops();
        let (p, a) = gcs_bucket_command("my-gcs-bucket", &d).unwrap();
        assert_eq!(p, "curl");
        assert_eq!(a, vec!["-sI", "https://storage.googleapis.com/my-gcs-bucket/"]);
    }

    #[test]
    fn test_parse_imds_aws() {
        let out = "ami-id\ninstance-id\nhostname\nlocal-ipv4";
        assert_eq!(parse_imds_response(out), Some(CloudProvider::Aws));
    }

    #[test]
    fn test_parse_imds_azure() {
        let out = r#"{"compute":{"azEnvironment":"AzurePublicCloud"}}"#;
        assert_eq!(parse_imds_response(out), Some(CloudProvider::Azure));
    }

    #[test]
    fn test_parse_imds_gcp() {
        let out = "computeMetadata/v1/\ninstance/\nproject/";
        assert_eq!(parse_imds_response(out), Some(CloudProvider::Gcp));
    }

    #[test]
    fn test_parse_imds_empty() {
        assert_eq!(parse_imds_response(""), None);
    }

    #[test]
    fn test_parse_imds_unknown() {
        assert_eq!(parse_imds_response("some random text"), None);
    }

    #[test]
    fn test_parse_http_status_200() {
        let headers = "HTTP/1.1 200 OK\r\nContent-Type: text/xml\r\n";
        assert_eq!(parse_http_status(headers), Some(200));
    }

    #[test]
    fn test_parse_http_status_403() {
        let headers = "HTTP/2 403 Forbidden\r\n";
        assert_eq!(parse_http_status(headers), Some(403));
    }

    #[test]
    fn test_parse_http_status_missing() {
        assert_eq!(parse_http_status("no status here"), None);
    }

    #[test]
    fn test_extract_s3_subdomain() {
        let recon = "found https://my-bucket.s3.amazonaws.com/file.txt";
        let targets = extract_cloud_targets(recon);
        assert_eq!(targets.len(), 1);
        assert_eq!(targets[0].provider, CloudProvider::Aws);
        assert_eq!(targets[0].name, "my-bucket");
    }

    #[test]
    fn test_extract_s3_uri() {
        let recon = "s3://data-lake/path/to/file";
        let targets = extract_cloud_targets(recon);
        assert_eq!(targets.len(), 1);
        assert_eq!(targets[0].name, "data-lake");
    }

    #[test]
    fn test_extract_s3_path_style() {
        let recon = "https://s3.amazonaws.com/company-assets/logo.png";
        let targets = extract_cloud_targets(recon);
        assert_eq!(targets.len(), 1);
        assert_eq!(targets[0].name, "company-assets");
    }

    #[test]
    fn test_extract_azure_blob() {
        let recon = "https://myaccount.blob.core.windows.net/images/photo.jpg";
        let targets = extract_cloud_targets(recon);
        assert_eq!(targets.len(), 1);
        assert_eq!(targets[0].provider, CloudProvider::Azure);
        assert_eq!(targets[0].name, "myaccount/images");
    }

    #[test]
    fn test_extract_gcs_url() {
        let recon = "https://storage.googleapis.com/pub-data/file.csv";
        let targets = extract_cloud_targets(recon);
        assert_eq!(targets.len(), 1);
        assert_eq!(targets[0].provider, CloudProvider::Gcp);
        assert_eq!(targets[0].name, "pub-data");
    }

    #[test]
    fn test_extract_gcs_uri() {
        let recon = "gs://ml-models/v2/weights.bin";
        let targets = extract_cloud_targets(recon);
        assert_eq!(targets.len(), 1);
        assert_eq!(targets[0].name, "ml-models");
    }

    #[test]
    fn test_extract_mixed() {
        let recon = "s3://bucket-a/file and https://store1.blob.core.windows.net/cont1/x gs://gcs-b/y";
        let targets = extract_cloud_targets(recon);
        assert_eq!(targets.len(), 3);
    }

    #[test]
    fn test_extract_dedup() {
        let recon = "s3://my-bucket/a s3://my-bucket/b https://my-bucket.s3.amazonaws.com/c";
        let targets = extract_cloud_targets(recon);
        assert_eq!(targets.len(), 1);
    }

    #[test]
    fn test_extract_empty() {
        assert!(extract_cloud_targets("nothing here").is_empty());
    }

    #[test]
    fn bucket_and_account_names_are_validated_not_rewritten() {
        let d = drops();
        assert_eq!(
            flat(s3_bucket_acl_command("my-bucket", &d).unwrap()),
            "curl -sI https://my-bucket.s3.amazonaws.com/"
        );
        assert!(s3_bucket_acl_command("bad;name", &d).is_none());
        assert!(s3_bucket_acl_command("bad\"name", &d).is_none());
        assert_eq!(
            flat(azure_blob_anon_command("myaccount", "mycontainer", &d).unwrap()),
            "curl -sI https://myaccount.blob.core.windows.net/mycontainer?restype=container&comp=list"
        );
        assert!(azure_blob_anon_command("myaccount", "bad;container", &d).is_none());
        assert_eq!(
            flat(gcs_bucket_command("my-gcs-bucket", &d).unwrap()),
            "curl -sI https://storage.googleapis.com/my-gcs-bucket/"
        );
        assert!(gcs_bucket_command("bad name", &d).is_none());
        assert_eq!(d.count(), 4);
    }

    #[tokio::test]
    async fn test_probe_cloud_imds_aws() {
        let d = drops();
        let facts = probe_cloud("10.0.0.1", "", 3, &d, |(p, a): (String, Vec<String>)| async move {
            let cmd = format!("{p} {}", a.join(" "));
            if cmd.contains("169.254.169.254/latest/meta-data") && !cmd.contains("PUT") {
                Some("ami-id\ninstance-id\nhostname".into())
            } else {
                None
            }
        }).await;
        assert!(facts.imds_accessible);
        assert_eq!(facts.provider, Some(CloudProvider::Aws));
        assert!(facts.loot.iter().any(|l| l.contains("imds-v1")));
    }

    #[tokio::test]
    async fn test_probe_cloud_azure_fallback() {
        let d = drops();
        let facts = probe_cloud("10.0.0.1", "", 3, &d, |(p, a): (String, Vec<String>)| async move {
            let cmd = format!("{p} {}", a.join(" "));
            if cmd.contains("Metadata:true") {
                Some(r#"{"compute":{"azEnvironment":"AzurePublicCloud"}}"#.into())
            } else {
                None
            }
        }).await;
        assert!(facts.imds_accessible);
        assert_eq!(facts.provider, Some(CloudProvider::Azure));
    }

    #[tokio::test]
    async fn test_probe_cloud_s3_public() {
        let d = drops();
        let recon = "found https://leaky-bucket.s3.amazonaws.com/data.csv";
        let facts = probe_cloud("10.0.0.1", recon, 3, &d, |(p, a): (String, Vec<String>)| async move {
            let cmd = format!("{p} {}", a.join(" "));
            if cmd.contains("leaky-bucket.s3.amazonaws.com") {
                Some("HTTP/1.1 200 OK\r\nContent-Type: text/xml\r\n".into())
            } else {
                None
            }
        }).await;
        assert_eq!(facts.targets.len(), 1);
        assert!(facts.loot.iter().any(|l| l.contains("s3-public:leaky-bucket")));
    }

    #[tokio::test]
    async fn test_probe_cloud_no_imds() {
        let d = drops();
        let facts = probe_cloud("10.0.0.1", "", 3, &d, |_| async { None }).await;
        assert!(!facts.imds_accessible);
        assert!(facts.provider.is_none());
        assert!(facts.loot.is_empty());
    }
}
