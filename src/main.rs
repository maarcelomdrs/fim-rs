//! fim: monitor de integridade de arquivos (File Integrity Monitor).
//!
//! Conceito: guardar o hash SHA-256 de cada arquivo (baseline) e, depois,
//! recalcular e comparar. Hash diferente = arquivo foi alterado.

mod alert;
mod baseline;
mod scan;

use alert::{Alerter, Kind};
use baseline::{key_from_env, Baseline, Snapshot};
use clap::{Parser, Subcommand};
use notify::{RecursiveMode, Watcher};
use scan::{compare, hash_file, rel_path, scan, Diff, Ignore, Skip};
use std::error::Error;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::mpsc;

type Res<T> = Result<T, Box<dyn Error>>;

#[derive(Parser)]
#[command(
    name = "fim",
    about = "Monitor de integridade de arquivos (SHA-256). Defina FIM_KEY para assinar a baseline (HMAC)."
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Cria a baseline (estado "bom") de uma pasta
    Init {
        dir: PathBuf,
        #[arg(short, long, default_value = "baseline.json")]
        baseline: PathBuf,
        /// Padrão glob a ignorar (repetível): -i "*.log" -i "target/**"
        #[arg(short, long)]
        ignore: Vec<String>,
        /// Sobrescreve uma baseline existente
        #[arg(long)]
        force: bool,
    },
    /// Compara a pasta com a baseline e reporta mudanças (uma vez)
    Check {
        dir: PathBuf,
        #[arg(short, long, default_value = "baseline.json")]
        baseline: PathBuf,
        /// Grava alertas em JSON Lines neste arquivo
        #[arg(short, long)]
        log: Option<PathBuf>,
    },
    /// Monitora a pasta em tempo real e alerta a cada mudança
    Watch {
        dir: PathBuf,
        #[arg(short, long, default_value = "baseline.json")]
        baseline: PathBuf,
        #[arg(short, long)]
        log: Option<PathBuf>,
        /// Notificação do Windows a cada alerta
        #[arg(long)]
        toast: bool,
    },
    /// Aceita as mudanças atuais como legítimas (atualiza e reassina a baseline)
    Accept {
        dir: PathBuf,
        #[arg(short, long, default_value = "baseline.json")]
        baseline: PathBuf,
        /// Não pergunta confirmação
        #[arg(short, long)]
        yes: bool,
    },
}

/// Caminho absoluto e estável, igual ao que o sistema reporta nos eventos.
fn canon(p: &Path) -> Res<PathBuf> {
    Ok(p.canonicalize()?)
}

/// Canonicaliza um arquivo que pode ainda não existir (baseline nova, log novo).
fn canon_future(p: &Path) -> PathBuf {
    if let Ok(c) = p.canonicalize() {
        return c;
    }
    let parent = p.parent().filter(|x| !x.as_os_str().is_empty()).unwrap_or(Path::new("."));
    match (parent.canonicalize(), p.file_name()) {
        (Ok(d), Some(n)) => d.join(n),
        _ => p.to_path_buf(),
    }
}

fn print_diff(diff: &Diff, alerter: &mut Alerter) {
    for p in &diff.modified {
        alerter.emit(Kind::Modified, p);
    }
    for p in &diff.added {
        alerter.emit(Kind::New, p);
    }
    for p in &diff.removed {
        alerter.emit(Kind::Removed, p);
    }
}

/// Reage a UM caminho que o sistema disse ter mudado. Compara com o estado
/// em memória e atualiza esse estado, então eventos repetidos (editores
/// costumam disparar vários por save) não geram alerta duplicado.
fn handle_path(dir: &Path, path: &Path, state: &mut Snapshot, ignore: &Ignore, skip: &Skip) -> Option<(Kind, String)> {
    if skip.contains(path) || path.is_dir() {
        return None;
    }
    let rel = rel_path(dir, path);
    if ignore.matches(&rel) {
        return None;
    }
    if !path.exists() {
        return state.remove(&rel).map(|_| (Kind::Removed, rel));
    }
    let hash = hash_file(path).ok()?; // arquivo ainda sendo escrito/travado: vem outro evento
    match state.insert(rel.clone(), hash.clone()) {
        None => Some((Kind::New, rel)),
        Some(old) if old != hash => Some((Kind::Modified, rel)),
        _ => None,
    }
}

fn watch(dir: &Path, baseline_path: &Path, log: Option<&Path>, toast: bool) -> Res<()> {
    let key = key_from_env();
    let b = Baseline::load(baseline_path, key.as_deref())?;
    let ignore = Ignore::new(&b.ignore)?;
    let dir = canon(dir)?;
    let mut alerter = Alerter::new(log, toast)?;
    let skip = Skip::new(&[canon_future(baseline_path), log.map(canon_future).unwrap_or_default()]);

    // Estado inicial: mostra o que já mudou desde a baseline antes de escutar.
    let mut state = scan(&dir, &ignore, &skip);
    let pending = compare(&b.files, &state);
    for p in pending.modified.iter().chain(&pending.added).chain(&pending.removed) {
        alerter.emit(Kind::Pending, p);
    }

    let (tx, rx) = mpsc::channel();
    let mut watcher = notify::recommended_watcher(tx)?;
    watcher.watch(&dir, RecursiveMode::Recursive)?;
    let shown = dir.display().to_string();
    println!(
        "Monitorando {} ({} arquivos, baseline {}). Ctrl+C para sair.",
        shown.trim_start_matches(r"\\?\"), // prefixo interno do Windows, só estética
        state.len(),
        if b.hmac.is_some() { "assinada" } else { "SEM assinatura" }
    );

    for res in rx {
        match res {
            Ok(event) => {
                for path in &event.paths {
                    if let Some((kind, rel)) = handle_path(&dir, path, &mut state, &ignore, &skip) {
                        alerter.emit(kind, &rel);
                    }
                }
            }
            Err(e) => eprintln!("erro do watcher: {e}"),
        }
    }
    Ok(())
}

/// Retorna Ok(true) se tudo íntegro, Ok(false) se houve mudança.
fn run(cli: Cli) -> Res<bool> {
    let key = key_from_env();
    match cli.cmd {
        Cmd::Init { dir, baseline, ignore, force } => {
            if baseline.exists() && !force {
                return Err(format!("{} já existe; use --force para sobrescrever", baseline.display()).into());
            }
            let dir = canon(&dir)?;
            let skip = Skip::new(&[canon_future(&baseline)]);
            let files = scan(&dir, &Ignore::new(&ignore)?, &skip);
            let n = files.len();
            let b = Baseline::new(files, ignore, key.as_deref())?;
            b.save(&baseline)?;
            println!(
                "Baseline criada: {n} arquivos -> {} ({})",
                baseline.display(),
                if b.hmac.is_some() { "assinada com HMAC" } else { "SEM assinatura: defina FIM_KEY" }
            );
            Ok(true)
        }
        Cmd::Check { dir, baseline, log } => {
            let b = Baseline::load(&baseline, key.as_deref())?;
            let dir = canon(&dir)?;
            let mut alerter = Alerter::new(log.as_deref(), false)?;
            let skip = Skip::new(&[canon_future(&baseline), log.as_deref().map(canon_future).unwrap_or_default()]);
            let diff = compare(&b.files, &scan(&dir, &Ignore::new(&b.ignore)?, &skip));
            print_diff(&diff, &mut alerter);
            if diff.is_clean() {
                println!("OK: nenhuma alteração.");
            }
            Ok(diff.is_clean())
        }
        Cmd::Watch { dir, baseline, log, toast } => watch(&dir, &baseline, log.as_deref(), toast).map(|_| true),
        Cmd::Accept { dir, baseline, yes } => {
            let b = Baseline::load(&baseline, key.as_deref())?; // só aceita sobre baseline íntegra
            let dir = canon(&dir)?;
            let skip = Skip::new(&[canon_future(&baseline)]);
            let atual = scan(&dir, &Ignore::new(&b.ignore)?, &skip);
            let diff = compare(&b.files, &atual);
            if diff.is_clean() {
                println!("Nada a aceitar: baseline já está igual ao estado atual.");
                return Ok(true);
            }
            print_diff(&diff, &mut Alerter::new(None, false)?);
            if !yes {
                print!("Aceitar essas mudanças como legítimas? [s/N] ");
                io::stdout().flush()?;
                let mut resp = String::new();
                io::stdin().read_line(&mut resp)?;
                if !resp.trim().eq_ignore_ascii_case("s") {
                    println!("Cancelado. Baseline intacta.");
                    return Ok(false);
                }
            }
            Baseline::new(atual, b.ignore, key.as_deref())?.save(&baseline)?;
            println!("Baseline atualizada.");
            Ok(true)
        }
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
