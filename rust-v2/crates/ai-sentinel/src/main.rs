#![recursion_limit = "256"]

mod llm;
mod pcap_tap;
mod proxy;

use ai_sentinel_core::detector::AiOffensiveDetector;
use ai_sentinel_core::parsers::parse_log_line;
use ai_sentinel_core::siem::{format_alert, SiemFormat};
use clap::{Parser, Subcommand};
use ipnet::IpNet;
use std::collections::HashSet;
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Seek, Write};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[derive(Parser)]
#[command(
    name = "ai-sentinel",
    version = "2.0.0",
    about = "Zero-Touch Out-of-Band & Moving-Target AI Offensive Defense Engine (Rust)"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Run high-performance async reverse proxy / Tarpit-as-a-Service + Control-Plane API
    Proxy {
        #[arg(long, default_value = "0.0.0.0:8088")]
        listen: SocketAddr,
        #[arg(long, default_value = "127.0.0.1")]
        upstream_host: String,
        #[arg(long, default_value_t = 8000)]
        upstream_port: u16,
        #[arg(long, default_value = "generic")]
        app_profile: String,
        #[arg(long, default_value = "")]
        trusted_proxies: String,
        #[arg(long, default_value = "/var/log/cognitive/telemetry.jsonl")]
        telemetry_log: PathBuf,
        #[arg(long, default_value = "/var/log/cognitive/access.log")]
        combined_log: PathBuf,
        #[arg(long)]
        alerts_log: Option<PathBuf>,
        #[arg(long)]
        blueprint_file: Option<PathBuf>,
        #[arg(long)]
        containment_file: Option<PathBuf>,
        #[arg(long, default_value = "wazuh")]
        siem_format: String,
        #[arg(long)]
        syslog_addr: Option<String>,
        #[arg(long)]
        webhook_url: Option<String>,
        #[arg(long, default_value_t = true)]
        cognitive_tarpit: bool,
        #[arg(long, default_value_t = true)]
        modern_decoys: bool,
        #[arg(long, default_value_t = 25)]
        log_max_mb: u64,
        #[arg(long, default_value_t = 12)]
        log_backups: usize,
        #[arg(long, default_value_t = 262144)]
        max_body_bytes: usize,
        #[arg(long, default_value_t = 800)]
        tarpit_delay_min_ms: u64,
        #[arg(long, default_value_t = 2000)]
        tarpit_delay_max_ms: u64,
        #[arg(long)]
        control_api_token: Option<String>,
        /// Enable Speed-2 Budgeted Adaptive LLM Dungeon Master inside Tarpit Stage 2+
        #[arg(long)]
        enable_llm_tarpit: bool,
        #[arg(long, default_value = "auto")]
        llm_provider: String,
        #[arg(long, default_value = "")]
        llm_model: String,
        #[arg(long)]
        env_file: Option<PathBuf>,
        #[arg(long, default_value_t = 4)]
        llm_max_calls_session: u32,
        #[arg(long, default_value_t = 30)]
        llm_max_calls_hour: usize,
    },
    /// Level 1 Zero-Touch Passive Log Sensor (NGINX, Apache, Caddy, Envoy, ALB, Cloudflare -> SIEM)
    Ingest {
        #[arg(long)]
        input: PathBuf,
        #[arg(long)]
        output: Option<PathBuf>,
        #[arg(long, default_value = "wazuh")]
        output_format: String,
        #[arg(long)]
        follow: bool,
        #[arg(long)]
        no_deception: bool,
        #[arg(long)]
        syslog_addr: Option<String>,
        #[arg(long)]
        webhook_url: Option<String>,
    },
    /// Level 2 Zero-Touch Passive PCAP / Traffic Mirror TAP (JA4 TLS + wire-order JA4H + CRIFT -> SIEM)
    Tap {
        #[arg(long)]
        pcap: PathBuf,
        #[arg(long)]
        output: Option<PathBuf>,
        #[arg(long, default_value = "ocsf")]
        output_format: String,
    },
    /// Speed 1 Control-Plane Moving-Target AI Blueprint Mutator (Zero API keys on edge!)
    Mutate {
        #[arg(long)]
        output: PathBuf,
        #[arg(long)]
        telemetry_log: Option<PathBuf>,
        #[arg(long, default_value = "finzip.io,api.finzip.io,admin.finzip.io,dashboard.finzip.io,staging.finzip.io,vpn.finzip.io,nas.finzip.io")]
        hosts: String,
        #[arg(long, default_value = "Enterprise Fintech & SaaS Platform")]
        domain_hint: String,
        #[arg(long, default_value = "auto")]
        provider: String,
        #[arg(long, default_value = "")]
        model: String,
        #[arg(long)]
        env_file: Option<PathBuf>,
    },
}

fn now_epoch() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

async fn emit_alert_line(
    line: &str,
    out_file: &Option<PathBuf>,
    syslog_addr: &Option<String>,
    webhook_url: &Option<String>,
    client: &reqwest::Client,
) {
    if let Some(ref p) = out_file {
        if let Some(par) = p.parent() {
            let _ = fs::create_dir_all(par);
        }
        if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(p) {
            let _ = writeln!(f, "{}", line);
        }
    } else {
        println!("{}", line);
    }
    if let Some(ref addr) = syslog_addr {
        if let Ok(sock) = tokio::net::UdpSocket::bind("0.0.0.0:0").await {
            let _ = sock.send_to(line.as_bytes(), addr).await;
        }
    }
    if let Some(ref url) = webhook_url {
        let _ = client
            .post(url)
            .timeout(Duration::from_secs(3))
            .header("Content-Type", "application/json")
            .body(line.to_string())
            .send()
            .await;
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();
    match cli.command {
        Commands::Proxy {
            listen,
            upstream_host,
            upstream_port,
            app_profile,
            trusted_proxies,
            telemetry_log,
            combined_log,
            alerts_log,
            blueprint_file,
            containment_file,
            siem_format,
            syslog_addr,
            webhook_url,
            cognitive_tarpit,
            modern_decoys,
            log_max_mb,
            log_backups,
            max_body_bytes,
            tarpit_delay_min_ms,
            tarpit_delay_max_ms,
            control_api_token,
            enable_llm_tarpit,
            llm_provider,
            llm_model,
            env_file,
            llm_max_calls_session,
            llm_max_calls_hour,
        } => {
            let mut nets = Vec::new();
            for cidr in trusted_proxies.split(',') {
                let c = cidr.trim();
                if !c.is_empty() {
                    if let Ok(n) = c.parse::<IpNet>() {
                        nets.push(n);
                    }
                }
            }
            let secret = std::env::var("AI_GATEWAY_SECRET")
                .unwrap_or_else(|_| format!("ai-sentinel-secret-{:.0}", now_epoch()))
                .into_bytes();

            let dm = if enable_llm_tarpit {
                let lcfg = llm::resolve_llm_config(&llm_provider, &llm_model, env_file.as_deref());
                Some(llm::RustDungeonMaster::new(
                    lcfg,
                    llm_max_calls_session,
                    llm_max_calls_hour,
                    1800,
                ))
            } else {
                None
            };

            let cfg = proxy::ProxyConfig {
                listen_addr: listen,
                upstream_host,
                upstream_port,
                app_profile,
                secret,
                enable_deception: true,
                cognitive_tarpit,
                enable_modern_decoys: modern_decoys,
                trusted_proxies: nets,
                telemetry_log,
                combined_log,
                alerts_log,
                blueprint_file,
                containment_file,
                siem_format: SiemFormat::from_str(&siem_format),
                syslog_addr,
                webhook_url,
                log_max_bytes: log_max_mb * 1024 * 1024,
                log_backups,
                max_body_bytes,
                tarpit_delay_min_ms,
                tarpit_delay_max_ms,
                control_api_token,
            };
            proxy::run_proxy(cfg, dm).await?;
        }
        Commands::Ingest {
            input,
            output,
            output_format,
            follow,
            no_deception,
            syslog_addr,
            webhook_url,
        } => {
            let fmt = SiemFormat::from_str(&output_format);
            let mut det = AiOffensiveDetector::new(!no_deception);
            let client = reqwest::Client::new();
            let mut rdr = BufReader::new(File::open(&input)?);
            let mut line = String::new();
            let mut parsed_count = 0u64;
            let mut alert_count = 0u64;

            loop {
                line.clear();
                let n = rdr.read_line(&mut line)?;
                if n == 0 {
                    if !follow {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(250)).await;
                    if let Ok(meta) = fs::metadata(&input) {
                        if meta.len() < rdr.stream_position().unwrap_or(0) {
                            rdr = BufReader::new(File::open(&input)?);
                        }
                    }
                    continue;
                }
                if let Some(ev) = parse_log_line(&line, now_epoch()) {
                    parsed_count += 1;
                    for al in det.process_event(ev) {
                        alert_count += 1;
                        let formatted = format_alert(&al, fmt);
                        emit_alert_line(&formatted, &output, &syslog_addr, &webhook_url, &client).await;
                    }
                }
            }
            eprintln!(
                "[ai-sentinel ingest] events={} tracked_ips={} alerts={}",
                parsed_count,
                det.tracked_ips(),
                alert_count
            );
        }
        Commands::Tap {
            pcap,
            output,
            output_format,
        } => {
            let fmt = SiemFormat::from_str(&output_format);
            let mut det = AiOffensiveDetector::new(false);
            let mut alert_count = 0u64;
            let client = reqwest::Client::new();
            let mut pending = Vec::new();
            let stats = pcap_tap::process_pcap_file(&pcap, |ev| {
                for al in det.process_event(ev) {
                    alert_count += 1;
                    pending.push(format_alert(&al, fmt));
                }
            })?;
            for line in pending {
                emit_alert_line(&line, &output, &None, &None, &client).await;
            }
            eprintln!(
                "[ai-sentinel tap] packets={} tls_ja4={} http_reqs={} http_resps={} tracked_ips={} alerts={}",
                stats.packets_read,
                stats.tls_client_hellos,
                stats.http_requests,
                stats.http_responses,
                det.tracked_ips(),
                alert_count
            );
        }
        Commands::Mutate {
            output,
            telemetry_log,
            hosts,
            domain_hint,
            provider,
            model,
            env_file,
        } => {
            let host_list: Vec<String> = hosts
                .split(',')
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty())
                .collect();
            let mut routes: HashSet<String> = HashSet::new();
            if let Some(ref tlog) = telemetry_log {
                if let Ok(f) = File::open(tlog) {
                    for line in BufReader::new(f).lines().take(5000).flatten() {
                        if let Some(ev) = parse_log_line(&line, 0.0) {
                            if (ev.status == 200 || ev.status == 401) && ev.uri.starts_with('/') && ev.uri.len() <= 48 {
                                routes.insert(ev.uri);
                            }
                        }
                    }
                }
            }
            let route_list: Vec<String> = if routes.is_empty() {
                vec!["/api/v1/status".into(), "/api/v1/config".into(), "/openapi.json".into()]
            } else {
                routes.into_iter().take(15).collect()
            };
            let prev_id = fs::read_to_string(&output)
                .ok()
                .and_then(|s| serde_json::from_str::<serde_json::Value>(&s).ok())
                .and_then(|v| v["blueprint_id"].as_str().map(String::from))
                .unwrap_or_default();

            let cfg = llm::resolve_llm_config(&provider, &model, env_file.as_deref());
            let bp = llm::mutate_blueprint_via_llm(&cfg, &host_list, &route_list, &domain_hint, &prev_id).await;
            if let Some(par) = output.parent() {
                fs::create_dir_all(par)?;
            }
            let tmp = output.with_extension("json.tmp");
            fs::write(&tmp, serde_json::to_string_pretty(&bp)? + "\n")?;
            fs::rename(&tmp, &output)?;
            println!(
                "[ai-sentinel mutate] Wrote {} (model={}) -> {}",
                bp.blueprint_id,
                bp.model,
                output.display()
            );
        }
    }
    Ok(())
}
