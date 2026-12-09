//! fim: monitor de integridade de arquivos (File Integrity Monitor).
//!
//! Conceito: guardar o hash SHA-256 de cada arquivo (baseline) e, depois,
//! recalcular e comparar. Hash diferente = arquivo foi alterado.

use clap::{Parser, Subcommand};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::mpsc;
use notify::{RecursiveMode, Watcher};
use walkdir::WalkDir;

#[derive(Parser)]
#[command(name = "fim", about = "Monitor de integridade de arquivos (SHA-256)")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Cria a baseline (estado "bom") de uma pasta
    Init {
        dir: PathBuf,
        /// Arquivo onde salvar a baseline
        #[arg(short, long, default_value = "baseline.json")]
        baseline: PathBuf,
    },
    /// Monitora a pasta em tempo real e alerta a cada mudança
    Watch {
        dir: PathBuf,
        #[arg(short, long, default_value = "baseline.json")]
        baseline: PathBuf,
    },
    /// Compara a pasta com a baseline e reporta mudanças
    Check {
        dir: PathBuf,
        #[arg(short, long, default_value = "baseline.json")]
        baseline: PathBuf,
    },
}

/// BTreeMap mantém as chaves ordenadas: saída e JSON ficam determinísticos.
type Snapshot = BTreeMap<String, String>; // caminho relativo -> hash hex

#[derive(Serialize, Deserialize)]
struct Baseline {
    files: Snapshot,
}

/// Lê o arquivo em blocos e devolve o SHA-256 em hexadecimal.
/// Em blocos para não carregar arquivos grandes inteiros na memória.
fn hash_file(path: &Path) -> io::Result<String> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

/// Caminho relativo à pasta monitorada, sempre com "/" (igual no Windows e Linux).
fn rel_path(dir: &Path, path: &Path) -> String {
    path.strip_prefix(dir)
        .unwrap_or(path)
        .to_string_lossy()
        .replace('\\', "/")
}

/// Percorre a pasta e gera o snapshot atual. Arquivos ilegíveis viram aviso, não crash.
fn scan(dir: &Path) -> Snapshot {
    let mut snap = Snapshot::new();
    for entry in WalkDir::new(dir).into_iter().filter_map(|e| e.ok()) {
        if !entry.file_type().is_file() {
            continue;
        }
        let rel = rel_path(dir, entry.path());
        match hash_file(entry.path()) {
            Ok(h) => {
                snap.insert(rel, h);
            }
            Err(e) => eprintln!("aviso: não consegui ler {rel}: {e}"),
        }
    }
    snap
}

/// Resultado da comparação baseline x estado atual.
#[derive(Default, Debug, PartialEq)]
struct Diff {
    added: Vec<String>,
    removed: Vec<String>,
    modified: Vec<String>,
}

impl Diff {
    fn is_clean(&self) -> bool {
        self.added.is_empty() && self.removed.is_empty() && self.modified.is_empty()
    }
}

fn compare(old: &Snapshot, new: &Snapshot) -> Diff {
    let mut d = Diff::default();
    for (path, hash) in new {
        match old.get(path) {
            None => d.added.push(path.clone()),
            Some(h) if h != hash => d.modified.push(path.clone()),
            _ => {}
        }
    }
    for path in old.keys() {
        if !new.contains_key(path) {
            d.removed.push(path.clone());
        }
    }
    d
}

/// Reage a UM caminho que o sistema disse ter mudado. Compara com o estado
/// em memória e atualiza esse estado, então eventos repetidos (editores
/// costumam disparar vários por save) não geram alerta duplicado.
fn handle_path(dir: &Path, path: &Path, state: &mut Snapshot) -> Option<String> {
    let rel = rel_path(dir, path);
    if path.is_dir() {
        return None;
    }
    if !path.exists() {
        return state.remove(&rel).map(|_| format!("[REMOVIDO]   {rel}"));
    }
    let hash = hash_file(path).ok()?; // arquivo ainda sendo escrito/travado: ignora, vem outro evento
    match state.insert(rel.clone(), hash.clone()) {
        None => Some(format!("[NOVO]       {rel}")),
        Some(old) if old != hash => Some(format!("[MODIFICADO] {rel}")),
        _ => None,
    }
}

/// Fica escutando a pasta e imprime alertas na hora. Ctrl+C para sair.
fn watch(dir: &Path, baseline: &Path) -> Result<(), Box<dyn std::error::Error>> {
    let mut state = serde_json::from_str::<Baseline>(&fs::read_to_string(baseline)?)?.files;
    let dir = dir.canonicalize()?; // caminho absoluto, igual ao que o sistema reporta

    // Estado inicial: mostra o que já mudou desde a baseline antes de escutar.
    let diff = compare(&state, &scan(&dir));
    for p in diff.modified.iter().chain(&diff.added).chain(&diff.removed) {
        println!("[JÁ ALTERADO] {p}");
    }
    state = scan(&dir);

    let (tx, rx) = mpsc::channel();
    let mut watcher = notify::recommended_watcher(tx)?;
    watcher.watch(&dir, RecursiveMode::Recursive)?;
    let shown = dir.display().to_string();
    println!(
        "Monitorando {} ({} arquivos). Ctrl+C para sair.",
        shown.trim_start_matches(r"\\?\"), // prefixo interno do Windows, só estética
        state.len()
    );

    for res in rx {
        match res {
            Ok(event) => {
                for path in &event.paths {
                    if let Some(msg) = handle_path(&dir, path, &mut state) {
                        println!("{msg}");
                    }
                }
            }
            Err(e) => eprintln!("erro do watcher: {e}"),
        }
    }
    Ok(())
}

fn run(cli: Cli) -> Result<bool, Box<dyn std::error::Error>> {
    match cli.cmd {
        Cmd::Init { dir, baseline } => {
            let files = scan(&dir);
            fs::write(&baseline, serde_json::to_string_pretty(&Baseline { files: files.clone() })?)?;
            println!("Baseline criada: {} arquivos -> {}", files.len(), baseline.display());
            Ok(true)
        }
        Cmd::Check { dir, baseline } => {
            let old: Baseline = serde_json::from_str(&fs::read_to_string(&baseline)?)?;
            let diff = compare(&old.files, &scan(&dir));
            for p in &diff.modified {
                println!("[MODIFICADO] {p}");
            }
            for p in &diff.added {
                println!("[NOVO]       {p}");
            }
            for p in &diff.removed {
                println!("[REMOVIDO]   {p}");
            }
            if diff.is_clean() {
                println!("OK: nenhuma alteração.");
            }
            Ok(diff.is_clean())
        }
        Cmd::Watch { dir, baseline } => watch(&dir, &baseline).map(|_| true),
    }
}

fn main() -> ExitCode {
    // Código de saída: 0 = íntegro, 1 = mudanças detectadas, 2 = erro.
    // Isso permite usar em scripts/agendador de tarefas.
    match run(Cli::parse()) {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::from(1),
        Err(e) => {
            eprintln!("erro: {e}");
            ExitCode::from(2)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn snap(items: &[(&str, &str)]) -> Snapshot {
        items.iter().map(|(a, b)| (a.to_string(), b.to_string())).collect()
    }

    #[test]
    fn detecta_modificado_novo_e_removido() {
        let old = snap(&[("a", "1"), ("b", "2"), ("c", "3")]);
        let new = snap(&[("a", "1"), ("b", "X"), ("d", "4")]);
        let d = compare(&old, &new);
        assert_eq!(d.modified, vec!["b"]);
        assert_eq!(d.added, vec!["d"]);
        assert_eq!(d.removed, vec!["c"]);
    }

    #[test]
    fn iguais_nao_geram_diferenca() {
        let s = snap(&[("a", "1")]);
        assert!(compare(&s, &s).is_clean());
    }

    #[test]
    fn hash_conhecido_de_abc() {
        let p = std::env::temp_dir().join("fim_teste_abc.txt");
        fs::write(&p, "abc").unwrap();
        assert_eq!(
            hash_file(&p).unwrap(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        fs::remove_file(p).ok();
    }
}
