//! Varredura de pasta, hash de arquivos, filtro de ignorados e comparação.

use crate::baseline::Snapshot;
use globset::{Glob, GlobSet, GlobSetBuilder};
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use walkdir::WalkDir;

/// Lê o arquivo em blocos e devolve o SHA-256 em hexadecimal.
/// Em blocos para não carregar arquivos grandes inteiros na memória.
pub fn hash_file(path: &Path) -> io::Result<String> {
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
pub fn rel_path(dir: &Path, path: &Path) -> String {
    path.strip_prefix(dir).unwrap_or(path).to_string_lossy().replace('\\', "/")
}

/// Padrões tipo glob ("*.log", "target/**") aplicados ao caminho relativo.
pub struct Ignore(GlobSet);

impl Ignore {
    pub fn new(patterns: &[String]) -> Result<Self, globset::Error> {
        let mut b = GlobSetBuilder::new();
        for p in patterns {
            b.add(Glob::new(p)?);
        }
        Ok(Self(b.build()?))
    }

    pub fn matches(&self, rel: &str) -> bool {
        self.0.is_match(rel)
    }
}

/// Arquivos do próprio programa (baseline, log) que nunca devem ser monitorados:
/// senão o log dispararia alerta, que escreveria no log, num ciclo infinito.
/// Os caminhos devem estar canonicalizados.
#[derive(Default)]
pub struct Skip(Vec<String>);

impl Skip {
    pub fn new(paths: &[PathBuf]) -> Self {
        Self(paths.iter().map(|p| norm(p)).collect())
    }
    pub fn contains(&self, path: &Path) -> bool {
        self.0.contains(&norm(path))
    }
}

/// Minúsculas: o Windows não diferencia maiúscula de minúscula em caminhos.
fn norm(p: &Path) -> String {
    p.to_string_lossy().to_lowercase()
}

/// Percorre a pasta e gera o snapshot. Arquivo ilegível vira aviso, não crash.
pub fn scan(dir: &Path, ignore: &Ignore, skip: &Skip) -> Snapshot {
    let mut snap = Snapshot::new();
    for entry in WalkDir::new(dir).into_iter().filter_map(|e| e.ok()) {
        if !entry.file_type().is_file() || skip.contains(entry.path()) {
            continue;
        }
        let rel = rel_path(dir, entry.path());
        if ignore.matches(&rel) {
            continue;
        }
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
pub struct Diff {
    pub added: Vec<String>,
    pub removed: Vec<String>,
    pub modified: Vec<String>,
}

impl Diff {
    pub fn is_clean(&self) -> bool {
        self.added.is_empty() && self.removed.is_empty() && self.modified.is_empty()
    }
}

pub fn compare(old: &Snapshot, new: &Snapshot) -> Diff {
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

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

    #[test]
    fn ignore_casa_com_glob_em_qualquer_nivel() {
        let ig = Ignore::new(&["*.log".into(), "target/**".into()]).unwrap();
        assert!(ig.matches("app.log"));
        assert!(ig.matches("sub/dir/app.log"));
        assert!(ig.matches("target/debug/x"));
        assert!(!ig.matches("src/main.rs"));
    }

    #[test]
    fn scan_respeita_ignore_e_skip() {
        let dir = std::env::temp_dir().join("fim_scan_test");
        fs::remove_dir_all(&dir).ok();
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("a.txt"), "x").unwrap();
        fs::write(dir.join("b.log"), "x").unwrap();
        fs::write(dir.join("fim.log"), "x").unwrap();
        let dir = dir.canonicalize().unwrap();
        let s = scan(&dir, &Ignore::new(&["b.log".into()]).unwrap(), &Skip::new(&[dir.join("fim.log")]));
        assert_eq!(s.keys().collect::<Vec<_>>(), vec!["a.txt"]);
    }
}
