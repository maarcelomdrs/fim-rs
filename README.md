# fim: File Integrity Monitor em Rust

Monitor de integridade de arquivos: guarda o hash SHA-256 de cada arquivo de uma pasta (baseline) e detecta o que foi **modificado**, **criado** ou **removido**, uma vez (`check`) ou em tempo real (`watch`). Mesmo conceito de Tripwire/AIDE/Wazuh FIM.

A baseline pode ser **assinada com HMAC**: se alguém editar a baseline para esconder uma mudança, a ferramenta recusa e avisa.

## Uso

```powershell
$env:FIM_KEY = "uma-chave-longa-e-secreta"        # opcional, mas recomendado

fim init   C:\site -i "*.log" -i "cache/**"       # cria baseline.json (assinada)
fim check  C:\site -l alertas.jsonl               # compara uma vez
fim watch  C:\site -l alertas.jsonl --toast       # tempo real (Ctrl+C sai)
fim accept C:\site                                # aceita mudanças legítimas
```

| Comando | O que faz |
|---|---|
| `init` | Cria a baseline. Recusa sobrescrever sem `--force`. `-i` ignora padrões glob. |
| `check` | Compara com a baseline. Exit code `0` íntegro, `1` mudanças, `2` erro. |
| `watch` | Escuta a pasta e alerta na hora. Mostra `[PENDENTE]` o que já mudou antes de iniciar. |
| `accept` | Mostra as mudanças, pergunta `[s/N]` e reassina a baseline. `-y` pula a pergunta. |

Saída de exemplo:

```
[MODIFICADO] a.txt
[NOVO]       c.txt
[REMOVIDO]   b.txt
```

## Log em JSON Lines

Com `--log`, cada alerta vira uma linha JSON (formato que Wazuh/Splunk/ELK ingerem), sempre em modo append:

```json
{"event":"modified","path":"a.txt","ts":"2026-12-08T23:35:57-03:00"}
```

## Segurança da baseline

- A assinatura (HMAC-SHA256) cobre os hashes **e** a lista de ignorados: não dá pra esconder um arquivo adicionando `*.php` à lista.
- A chave vem de `FIM_KEY` e nunca é gravada em disco pela ferramenta.
- Com `FIM_KEY` definida, baseline sem assinatura é rejeitada (assinatura removida).
- A baseline e o arquivo de log são excluídos do monitoramento automaticamente.
- `accept` só funciona sobre baseline com assinatura válida.

## Como funciona

1. `init` percorre a pasta (`walkdir`), calcula SHA-256 em blocos de 64 KiB e salva `caminho -> hash`.
2. `check` recalcula e compara os dois mapas.
3. `watch` usa a crate `notify` (eventos do sistema). A cada evento recalcula só aquele arquivo e atualiza o estado em memória, então eventos repetidos não geram alertas duplicados.

Código: `src/baseline.rs` (baseline + HMAC), `src/scan.rs` (hash, varredura, ignore, diff), `src/alert.rs` (console, log, toast), `src/main.rs` (CLI e comandos).

## Limitações

- Se a chave (`FIM_KEY`) for roubada, a assinatura deixa de proteger. Guarde-a fora da máquina monitorada.
- Se o arquivo já estava adulterado no `init`, ele entra na baseline como "normal". Rode o `init` numa pasta que você sabe estar limpa.
- Mudança revertida antes da verificação (alterar e restaurar) não aparece.
- O `watch` pode perder eventos se o buffer do sistema encher; rode `check` de vez em quando.
- Só conteúdo é verificado, não permissões, dono nem datas.
- Notificação (`--toast`) só foi implementada para Windows via `notify-rust` e não tem teste automatizado.

## Roadmap

- [x] Tempo real (`notify`)
- [x] Ignorar padrões
- [x] Baseline assinada (HMAC)
- [x] Log JSON e notificação
- [x] Comando `accept`
- [ ] Permissões e metadados
- [ ] Detecção de ransomware (muitas mudanças em poucos segundos / entropia alta)
- [ ] Hash em paralelo (`rayon`)

## Testes

```powershell
cargo test
```
