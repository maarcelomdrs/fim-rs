# fim: File Integrity Monitor em Rust

Monitor de integridade de arquivos: guarda o hash SHA-256 de cada arquivo de uma pasta (baseline) e depois detecta o que foi **modificado**, **criado** ou **removido**. Mesmo conceito de Tripwire/AIDE/Wazuh FIM.

## Uso

```powershell
cargo run -- init  C:\pasta\critica            # cria baseline.json
cargo run -- check C:\pasta\critica            # compara com a baseline
```

Saída de exemplo:

```
[MODIFICADO] a.txt
[NOVO]       c.txt
[REMOVIDO]   b.txt
```

Código de saída: `0` íntegro · `1` mudanças detectadas · `2` erro (dá pra usar em scripts e no Agendador de Tarefas).

## Como funciona

1. `init` percorre a pasta (`walkdir`), calcula SHA-256 em blocos de 64 KiB e salva `caminho -> hash` em JSON.
2. `check` recalcula e compara os dois mapas.

## Limitações (de propósito, v0.1)

- A baseline fica em arquivo comum: quem altera a pasta também pode alterar a baseline. Guarde-a fora da pasta monitorada ou em mídia somente leitura.
- Não monitora em tempo real (só quando você roda `check`).
- Não registra permissões/dono, só conteúdo.

## Roadmap

- [ ] Monitoramento em tempo real (`notify`)
- [ ] Ignorar padrões (`.gitignore`-style)
- [ ] Assinar a baseline (HMAC) contra adulteração
- [ ] Alertas (log em arquivo / e-mail)

## Testes

```powershell
cargo test
```
