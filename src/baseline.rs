//! Baseline: o estado "bom" guardado em JSON, opcionalmente assinado com HMAC.
//!
//! HMAC = hash com chave secreta. Sem a chave, ninguém consegue gerar uma
//! assinatura válida; então se alguém editar a baseline, a assinatura não bate.
//! A chave vem da variável de ambiente FIM_KEY e NUNCA é gravada no arquivo.

use hmac::{Hmac, KeyInit, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::collections::BTreeMap;
use std::error::Error;
use std::fs;
use std::path::Path;

/// BTreeMap mantém as chaves ordenadas: JSON e assinatura ficam determinísticos.
pub type Snapshot = BTreeMap<String, String>; // caminho relativo -> hash hex

type HmacSha256 = Hmac<Sha256>;

#[derive(Serialize, Deserialize, Debug)]
pub struct Baseline {
    pub files: Snapshot,
    /// Padrões ignorados. Ficam DENTRO da parte assinada: não dá pra
    /// "esconder" um arquivo editando a lista de ignorados.
    #[serde(default)]
    pub ignore: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hmac: Option<String>,
}

/// Lê a chave de FIM_KEY. Vazia conta como ausente.
pub fn key_from_env() -> Option<Vec<u8>> {
    std::env::var("FIM_KEY").ok().filter(|k| !k.is_empty()).map(String::into_bytes)
}

/// Assina (arquivos + ignorados) com a chave. Retorna hex.
fn sign(files: &Snapshot, ignore: &[String], key: &[u8]) -> Result<String, Box<dyn Error>> {
    let mut mac = HmacSha256::new_from_slice(key).map_err(|e| e.to_string())?;
    mac.update(&serde_json::to_vec(&(files, ignore))?);
    Ok(hex::encode(mac.finalize().into_bytes()))
}

impl Baseline {
    /// Cria uma baseline; se houver chave, já assina.
    pub fn new(files: Snapshot, ignore: Vec<String>, key: Option<&[u8]>) -> Result<Self, Box<dyn Error>> {
        let hmac = key.map(|k| sign(&files, &ignore, k)).transpose()?;
        Ok(Self { files, ignore, hmac })
    }

    /// Lê e VERIFICA. Recusa baseline adulterada em vez de seguir adiante.
    pub fn load(path: &Path, key: Option<&[u8]>) -> Result<Self, Box<dyn Error>> {
        let b: Baseline = serde_json::from_str(&fs::read_to_string(path)?)?;
        match (&b.hmac, key) {
            (Some(tag), Some(k)) => {
                let mut mac = HmacSha256::new_from_slice(k).map_err(|e| e.to_string())?;
                mac.update(&serde_json::to_vec(&(&b.files, &b.ignore))?);
                let tag = hex::decode(tag).map_err(|_| "assinatura ilegível na baseline")?;
                // verify_slice compara em tempo constante (evita ataque por timing)
                mac.verify_slice(&tag)
                    .map_err(|_| "ASSINATURA INVÁLIDA: baseline adulterada ou FIM_KEY errada")?;
            }
            (Some(_), None) => return Err("baseline assinada: defina FIM_KEY para verificar".into()),
            (None, Some(_)) => {
                // Com chave definida, baseline sem assinatura pode ser uma assinatura removida de propósito.
                return Err("baseline SEM assinatura, mas FIM_KEY está definida (assinatura removida?)".into());
            }
            (None, None) => eprintln!("aviso: baseline sem assinatura (defina FIM_KEY para proteger)"),
        }
        Ok(b)
    }

    pub fn save(&self, path: &Path) -> Result<(), Box<dyn Error>> {
        fs::write(path, serde_json::to_string_pretty(self)?)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn amostra() -> Snapshot {
        [("a.txt".to_string(), "aa".to_string())].into_iter().collect()
    }

    fn tmp(nome: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!("fim_test_{nome}.json"))
    }

    #[test]
    fn assinada_e_verificada_com_a_chave_certa() {
        let p = tmp("ok");
        Baseline::new(amostra(), vec![], Some(b"segredo")).unwrap().save(&p).unwrap();
        assert!(Baseline::load(&p, Some(b"segredo")).is_ok());
    }

    #[test]
    fn chave_errada_e_rejeitada() {
        let p = tmp("chave");
        Baseline::new(amostra(), vec![], Some(b"segredo")).unwrap().save(&p).unwrap();
        assert!(Baseline::load(&p, Some(b"outra")).is_err());
    }

    #[test]
    fn edicao_manual_da_baseline_e_detectada() {
        let p = tmp("edit");
        Baseline::new(amostra(), vec![], Some(b"segredo")).unwrap().save(&p).unwrap();
        let adulterada = fs::read_to_string(&p).unwrap().replace("aa", "bb");
        fs::write(&p, adulterada).unwrap();
        assert!(Baseline::load(&p, Some(b"segredo")).is_err());
    }

    #[test]
    fn esconder_arquivo_via_lista_de_ignorados_e_detectado() {
        let p = tmp("ign");
        Baseline::new(amostra(), vec![], Some(b"segredo")).unwrap().save(&p).unwrap();
        let adulterada = fs::read_to_string(&p).unwrap().replace("\"ignore\": []", "\"ignore\": [\"*.php\"]");
        fs::write(&p, adulterada).unwrap();
        assert!(Baseline::load(&p, Some(b"segredo")).is_err());
    }

    #[test]
    fn assinatura_removida_e_rejeitada_quando_ha_chave() {
        let p = tmp("strip");
        Baseline::new(amostra(), vec![], None).unwrap().save(&p).unwrap();
        assert!(Baseline::load(&p, Some(b"segredo")).is_err());
    }
}
