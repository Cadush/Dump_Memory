# memacq — cheatsheet

Referência rápida de campo. Tudo aqui foi verificado em execução real.

---

## Build

```bash
go build -o memacq .                                  # normal
CGO_ENABLED=0 go build -ldflags="-s -w" -o memacq .   # estático, para o kit de IR
```

Sem dependências externas. O binário roda em qualquer Linux x86-64.

---

## Qual método usar

| Situação | Comando |
|---|---|
| Memória física, imagem completa | `--lime-module ./lime.ko` |
| Física, sem módulo de kernel | `--avml /caminho/avml` |
| Física, só com o que tem na máquina | `--physical-method kcore` |
| Um processo suspeito | `--pid <PID>` |

**Ordem de qualidade: LiME > AVML > kcore > /dev/mem.**
`--physical-method auto` (padrão) tenta nessa ordem.

`/dev/mem` falha em kernel de distro padrão (`CONFIG_STRICT_DEVMEM`) — só lê o
primeiro MiB. A ferramenta detecta e retorna erro em vez de entregar imagem vazia.

---

## Comandos

```bash
# aquisição física completa (o caso normal)
sudo ./memacq --lime-module ./lime.ko \
  --case-id INC-2026-014 --operator "Carlos Eduardo" --out-dir /mnt/evidencia

# processo, com verificação de integridade pós-escrita
sudo ./memacq --pid 4242 --case-id INC-2026-014 --verify

# teste rápido do caminho físico, 1 GiB
sudo ./memacq --physical-method kcore --max-bytes 1073741824

# com envio (URL pré-assinada S3/GCS/Azure funciona direto)
sudo ./memacq --pid 4242 --upload-url "https://bucket.s3.amazonaws.com/ev.gz?X-Amz-..."

# saída para pipeline/SIEM
sudo ./memacq --pid 4242 --json | jq .artifact.sha256_raw
```

---

## Flags

**Aquisição**

| Flag | Padrão | Nota |
|---|---|---|
| `--mode` | `auto` | `physical` \| `process`; `auto` = process se houver `--pid` |
| `--pid N` | — | implica `--mode process` |
| `--physical-method` | `auto` | `lime` \| `avml` \| `kcore` \| `devmem` |
| `--lime-module` | — | caminho do `lime.ko` |
| `--avml` | busca no `$PATH` | caminho do binário AVML |
| `--max-bytes N` | `0` (sem limite) | **só para teste** — produz imagem parcial |
| `--freeze` / `--no-freeze` | ligado | `SIGSTOP` no alvo durante o dump |
| `--include-file-backed` | ligado | inclui mapeamentos de arquivo somente-leitura |
| `--pad` / `--no-pad` | ligado | preenche buracos MMIO (offset == endereço físico) |
| `--gcore` | ligado | fallback via gdb se `/proc/pid/mem` falhar |

**Saída**

| Flag | Padrão | Nota |
|---|---|---|
| `--out-dir` | `./evidence` | criado com modo `0700` |
| `--prefix` | auto | `<host>-pid<N>-<UTC>` ou `<host>-physmem-<UTC>` |
| `--compress` / `--no-compress` | ligado | gzip durante a aquisição |
| `--gzip-level` | `6` | 1 rápido .. 9 pequeno |
| `--gzip-workers` | nº de CPUs | compressores paralelos; `1` = melhor tamanho |
| `--verify` | desligado | relê o arquivo e confere o digest (dobra o I/O) |
| `--json` | desligado | relatório JSON no stdout |

**Caso e upload**

`--case-id` · `--operator` · `--notes`
`--upload-url` · `--upload-method PUT|POST` · `--upload-header "K: V"` (repetível) · `--upload-timeout 3600`
`--upload-retries 4` · `--upload-backoff 5` (dobra a cada tentativa) · `--upload-resume`

---

## Arquivos gerados

```
<prefixo>.raw.gz              a imagem
<prefixo>.raw.gz.sha256       digest, formato sha256sum -c
<prefixo>.segments.json       endereço → offset no dump
<prefixo>.metadata.json       host, kernel, RAM, uptime, boot time
<prefixo>.report.json/.txt    laudo de custódia
<prefixo>.log                 log da aquisição
```

Conferir: `sha256sum -c evidence/*.sha256`

**Dois hashes:** `sha256_raw` = a imagem de memória (custódia, não muda com
compressão). `sha256_stored` = o arquivo em disco (é o que o `sha256sum -c` valida).

---

## Lendo o relatório

```
Raw size      : 1.00 GiB
Stored size   : 34.31 MiB (29.85x)     <- ALERTA: >10x = quase tudo padrão
Zero bytes    : 13.4%                  <- >90% = não capturou nada útil
Fill pattern  : 0xaf in 75.3%          <- páginas livres envenenadas
```

| Sinal | Significado |
|---|---|
| Compressão 2–4× | normal, memória viva |
| Compressão >10× | maior parte é padrão repetido, não conteúdo |
| `Zero bytes` >90% | memória não alocada ou leitura bloqueada |
| `Fill pattern` alto | RAM livre com poison (`CONFIG_PAGE_POISONING`) — não é falha |

**Códigos de saída:** `0` sucesso · `1` falha de aquisição · `2` erro de uso.

---

## Triagem da imagem

```bash
D=dump.raw; gunzip -c dump.raw.gz > $D

# fração de zeros
python3 -c "
import sys;f=open('$D','rb');z=t=0
while (b:=f.read(1<<20)): z+=b.count(0); t+=len(b)
print(f'{100*z/t:.1f}% zeros de {t:,} bytes')"

# byte dominante (identifica padrão de poison)
python3 -c "
import collections;f=open('$D','rb');h=collections.Counter();t=0
while (b:=f.read(1<<20)): h.update(b); t+=len(b)
[print(f'0x{v:02x} {100*c/t:5.1f}%') for v,c in h.most_common(5)]"

# conteúdo real presente?
strings -n 12 $D | wc -l          # milhares = memória viva capturada

shred -u $D                        # apague a cópia descomprimida
```

---

## Problemas

| Erro | Causa e correção |
|---|---|
| `physical acquisition requires root` | falta `sudo` |
| `pid N belongs to uid 0` | alvo de outro usuário — use `sudo` |
| `only X of Y RAM readable through /dev/mem` | `CONFIG_STRICT_DEVMEM` — use LiME ou AVML |
| `no readable PT_LOAD segments` | `CONFIG_PROC_KCORE` desabilitado |
| `insmod` falha | `lime.ko` compilado para outra versão de kernel |
| `gcore not available` | `apt install gdb` |
| processo parou e não voltou | `kill -CONT <PID>` (o `SIGCONT` roda em `defer`, inclusive no Ctrl-C) |
| aviso `ptrace_scope` | `sysctl -w kernel.yama.ptrace_scope=0` — **altera o alvo, registre no laudo** |

---

## Testes

```bash
go test ./...              # suíte completa
go test -race ./...        # obrigatório: o compressor é concorrente
go test -short ./...       # pula o teste que dumpa um processo real
```

## Regras de campo

1. **Ordem de volatilidade:** memória antes de disco. Cada comando que você
   roda no alvo altera a memória que está tentando preservar.
2. **Nunca grave no volume do alvo.** `--out-dir /mnt/externo`.
3. **`--max-bytes` só para teste.** Em caso real, imagem parcial.
4. **Sempre `--case-id` e `--operator`.** Vão para o laudo e o cabeçalho do upload.
5. **Confira o digest no destino**, não só na origem.
6. **`--no-freeze` só se congelar for inaceitável** — sem isso a imagem mistura
   instantes diferentes. O laudo registra o aviso.
7. **O dump contém credenciais, chaves e sessões.** Trate como o dado mais
   sensível do incidente; `shred` nas cópias de trabalho.
8. **Autorização por escrito antes de adquirir** máquina que não é sua.
