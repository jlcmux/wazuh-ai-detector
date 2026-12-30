//! `ai-sentinel-core` — Pure-Rust Core Engine (Native + Proxy-Wasm compatible)
//!
//! Implements:
//! - FoxIO JA4H wire-order HTTP fingerprinting & TLS ClientHello JA4 parsing
//! - Scale-invariant log-space bimodality (Otsu + Ashman's D + sawtooth cycles)
//! - Stateful Behavioral + CRIFT + Deception + Bayesian LLR detector with anti-FP guards
//! - Moving-Target Polymorphic Deception (AI Blueprints, historical slug retention,
//!   per-session HMAC `/.env` credentials, 2026 decoys, 5-stage Cognitive API Tarpit)
//! - Universal multi-proxy log parsers (NGINX, Envoy, Caddy, Traefik, HAProxy, Apache, ALB, CF)
//! - Universal SIEM exporters (Wazuh JSON, OCSF v1.3.0, ECS v8.11, CEF:0, Syslog RFC 5424)

pub mod bimodality;
pub mod deception;
pub mod detector;
pub mod ja4h;
pub mod parsers;
pub mod siem;
