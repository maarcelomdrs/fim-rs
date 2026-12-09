//! Alertas: console + log em JSON Lines (um JSON por linha) + notificação do Windows.
//!
//! JSON Lines é o formato que SIEMs (Wazuh, Splunk, ELK) ingerem direto.

use serde_json::json;
use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::path::Path;

#[derive(Clone, Copy, Debug)]
pub enum Kind {
    Modified,
    New,
    Removed,
    /// Já estava diferente da baseline quando o watch começou.
    Pending,
}

impl Kind {
    fn label(self) -> &'static str {
        match self {
            Kind::Modified => "[MODIFICADO]",
            Kind::New => "[NOVO]      ",
            Kind::Removed => "[REMOVIDO]  ",
            Kind::Pending => "[PENDENTE]  ",
        }
    }
    fn event(self) -> &'static str {
        match self {
            Kind::Modified => "modified",
            Kind::New => "new",
            Kind::Removed => "removed",
            Kind::Pending => "pending",
        }
    }
}

pub struct Alerter {
    log: Option<File>,
    toast: bool,
}

impl Alerter {
    /// O log é aberto em modo append: nunca apaga histórico.
    pub fn new(log: Option<&Path>, toast: bool) -> io::Result<Self> {
        let log = log.map(|p| OpenOptions::new().create(true).append(true).open(p)).transpose()?;
        Ok(Self { log, toast })
    }

    pub fn emit(&mut self, kind: Kind, path: &str) {
        println!("{} {path}", kind.label());
        if let Some(f) = &mut self.log {
            let line = json!({
                "ts": chrono::Local::now().to_rfc3339(),
                "event": kind.event(),
                "path": path,
            });
            if let Err(e) = writeln!(f, "{line}") {
                eprintln!("erro ao gravar log: {e}");
            }
        }
        if self.toast {
            // Falha de notificação não pode derrubar o monitor: ignora o erro.
            let _ = notify_rust::Notification::new()
                .summary("fim: alteração detectada")
                .body(&format!("{} {path}", kind.event()))
                .show();
        }
    }
}
