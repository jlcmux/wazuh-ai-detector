use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SiemFormat {
    Wazuh,
    Ocsf,
    Ecs,
    Cef,
    Syslog,
}

impl SiemFormat {
    pub fn from_str(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "ocsf" => Self::Ocsf,
            "ecs" => Self::Ecs,
            "cef" => Self::Cef,
            "syslog" => Self::Syslog,
            _ => Self::Wazuh,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DetectorAlert {
    pub event_type: String,
    pub src_ip: String,
    pub host: String,
    pub uri: String,
    pub method: String,
    pub ts_iso: String,
    pub severity: u8, // 1=Info, 2=Low, 3=Medium, 4=High, 5=Critical
    pub rule_id: String,
    pub score: f64,
    pub prob_ai: f64,
    pub taxonomy: String, // benign | classic_scanner | ai_suspicious | ai_confirmed
    pub mitre_technique: String,
    pub tarpit_stage: String,
    pub blueprint_id: String,
    pub llm_adapted: bool,
    pub summary: String,
    pub features: Value,
}

fn cef_escape(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('|', "\\|")
        .replace('=', "\\=")
        .replace('\n', " ")
        .replace('\r', " ")
}

pub fn format_alert(alert: &DetectorAlert, fmt: SiemFormat) -> String {
    match fmt {
        SiemFormat::Wazuh => json!({
            "ai_detector": {
                "version": "2.0.0-rust",
                "event_type": alert.event_type,
                "rule_id": alert.rule_id,
                "src_ip": alert.src_ip,
                "host": alert.host,
                "uri": alert.uri,
                "method": alert.method,
                "timestamp": alert.ts_iso,
                "taxonomy": alert.taxonomy,
                "score": alert.score,
                "prob_ai": alert.prob_ai,
                "mitre_technique": alert.mitre_technique,
                "tarpit_stage": alert.tarpit_stage,
                "blueprint_id": alert.blueprint_id,
                "llm_adapted": alert.llm_adapted,
                "summary": alert.summary,
                "features": alert.features,
            }
        })
        .to_string(),
        SiemFormat::Ocsf => {
            let sev_id = match alert.severity {
                5 => 5,
                4 => 4,
                3 => 3,
                2 => 2,
                _ => 1,
            };
            json!({
                "metadata": {
                    "version": "1.3.0",
                    "product": {
                        "name": "ai-sentinel",
                        "vendor_name": "wazuh-ai-detector",
                        "version": "2.0.0"
                    }
                },
                "class_uid": 2001,
                "class_name": "Security Finding",
                "category_uid": 2,
                "category_name": "Findings",
                "activity_id": 1,
                "activity_name": "Create",
                "severity_id": sev_id,
                "time": alert.ts_iso,
                "finding_info": {
                    "uid": format!("{}-{}", alert.rule_id, alert.src_ip),
                    "title": format!("AI Offensive Agent Detection: {}", alert.event_type),
                    "desc": alert.summary,
                    "analytic": {
                        "name": "ai-sentinel-rust-v2",
                        "type": "Behavioral & Moving-Target Deception"
                    }
                },
                "src_endpoint": { "ip": alert.src_ip },
                "http_request": { "http_method": alert.method, "url": { "hostname": alert.host, "path": alert.uri } },
                "confidence_score": (alert.prob_ai * 100.0).round(),
                "unmapped": {
                    "score": alert.score,
                    "taxonomy": alert.taxonomy,
                    "mitre_technique": alert.mitre_technique,
                    "tarpit_stage": alert.tarpit_stage,
                    "blueprint_id": alert.blueprint_id,
                    "llm_adapted": alert.llm_adapted,
                }
            })
            .to_string()
        }
        SiemFormat::Ecs => json!({
            "@timestamp": alert.ts_iso,
            "ecs": { "version": "8.11.0" },
            "event": {
                "kind": "alert",
                "category": ["intrusion_detection", "web"],
                "type": ["indicator"],
                "severity": alert.severity as u32 * 20,
                "risk_score": alert.score,
                "module": "ai-sentinel",
                "action": alert.event_type,
            },
            "source": { "ip": alert.src_ip },
            "http": { "request": { "method": alert.method } },
            "url": { "domain": alert.host, "path": alert.uri },
            "threat": {
                "framework": "MITRE ATT&CK",
                "technique": { "id": alert.mitre_technique }
            },
            "labels": {
                "ai_taxonomy": alert.taxonomy,
                "blueprint_id": alert.blueprint_id,
                "tarpit_stage": alert.tarpit_stage,
                "llm_adapted": alert.llm_adapted.to_string(),
            },
            "message": alert.summary,
        })
        .to_string(),
        SiemFormat::Cef => {
            let sev10 = (alert.severity as u32 * 2).min(10);
            format!(
                "CEF:0|wazuh-ai-detector|ai-sentinel|2.0.0|{}|{}|{}|src={} dhost={} requestMethod={} request={} cs1Label=taxonomy cs1={} cfp1Label=score cfp1={:.1} cfp2Label=prob_ai cfp2={:.4} cs2Label=blueprint_id cs2={} msg={}",
                cef_escape(&alert.rule_id),
                cef_escape(&alert.event_type),
                sev10,
                cef_escape(&alert.src_ip),
                cef_escape(&alert.host),
                cef_escape(&alert.method),
                cef_escape(&alert.uri),
                cef_escape(&alert.taxonomy),
                alert.score,
                alert.prob_ai,
                cef_escape(&alert.blueprint_id),
                cef_escape(&alert.summary),
            )
        }
        SiemFormat::Syslog => {
            let pri = match alert.severity {
                5 => 130, // local0.crit
                4 => 131, // local0.err
                3 => 132, // local0.warning
                _ => 134, // local0.info
            };
            format!(
                "<{}>1 {} ai-sentinel ai-sentinel - {} [ai@48210 src=\"{}\" host=\"{}\" taxonomy=\"{}\" score=\"{:.1}\" prob=\"{:.4}\" blueprint=\"{}\"] {}",
                pri,
                alert.ts_iso,
                alert.rule_id,
                alert.src_ip,
                alert.host,
                alert.taxonomy,
                alert.score,
                alert.prob_ai,
                alert.blueprint_id,
                alert.summary,
            )
        }
    }
}
