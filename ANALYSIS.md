# Analisando a imagem

Documento de apoio. O memacq termina quando entrega uma imagem validada com
cadeia de custódia; daqui em diante é interpretação, e as ferramentas são de
terceiros. O que está aqui existe para que a imagem capturada seja de fato
utilizável — não para substituir perícia.

---

## Onde a captura termina

Antes de qualquer análise, o relatório precisa liberar a imagem:

```bash
sha256sum -c /mnt/evidencia/*.sha256
grep -E "Status|Zero bytes|Fill pattern|Stored size" *.report.txt
```

| Sinal | Ação |
|---|---|
| `Status: FAILED` | Pare. Não há o que analisar. |
| `Zero bytes > 90%` | Imagem vazia. Refaça. |
| `Fill pattern` > 90% | Só página livre envenenada. Refaça sem `--max-bytes`. |
| Compressão > 10× | Pouca coisa viva capturada. Suspeite. |
| Compressão 2–4×, zeros 10–40% | Boa. Prossiga. |

---

## Qual caminho seguir

```
Você já sabe qual processo é suspeito?
├── SIM  → Caminho A: dump por PID. Não precisa de símbolo de kernel.
└── NÃO  → Caminho B: imagem física + Volatility. Precisa de perfil ISF.

Suspeita de ocultação (rootkit, processo escondido, módulo oculto)?
└── SIM  → Caminho B, obrigatoriamente. Nenhum outro método detecta isso.
```

O Caminho A resolve a maioria dos casos: cryptominer, webshell, ladrão de
credencial, ransomware, backdoor rodando à vista. O Caminho B é para triagem
quando você não sabe onde olhar, e para provar ocultação.

---

## Preparação prévia

**Faça isto agora, não durante o incidente.** Ambos os itens são triviais com
tempo e internet, e são bloqueios intransponíveis sem.

### 1. Módulo LiME para os kernels da frota

O `kcore` produz endereços virtuais embaralhados por KASLR — o Volatility não
consome. Só LiME e AVML dão imagem consumível.

```bash
git clone https://github.com/504ensicsLabs/LiME && cd LiME/src && make
# gera lime-<versão>.ko — compile para CADA versão de kernel do parque
```

### 2. Perfil ISF para os mesmos kernels

O Volatility 3 precisa de um mapa de símbolos do kernel **exato** do alvo.
São poucas versões numa frota padronizada; gere todas de uma vez e guarde no
kit junto com o binário.

```bash
# Volatility 3 — o /bin/vol do Parrot é um stub quebrado (1.0.1 sem o pacote);
# instale isolado para não conflitar
python3 -m venv ~/vol3 && source ~/vol3/bin/activate && pip install volatility3

# dwarf2json
go install github.com/volatilityfoundation/dwarf2json@latest
export PATH=$PATH:$(go env GOPATH)/bin

# símbolos de debug do kernel (repositório -debug do Debian/Parrot)
echo "deb http://deb.debian.org/debian-debug/ $(lsb_release -cs)-debug main" \
  | sudo tee /etc/apt/sources.list.d/debug.list
sudo apt update && sudo apt install linux-image-$(uname -r)-dbg

# gera e instala o perfil
dwarf2json linux --elf /usr/lib/debug/boot/vmlinux-$(uname -r) > $(uname -r).json
xz $(uname -r).json
cp $(uname -r).json.xz ~/vol3/lib/python3*/site-packages/volatility3/symbols/linux/
```

Para identificar de qual kernel uma imagem veio: `vol -f imagem.raw banners.Banners`.

Guarde o pacote de símbolos junto com a imagem no conjunto de evidências.

---

## Caminho A — processo conhecido

Nenhuma etapa aqui precisa de símbolo de kernel.

### 1. Capturar

```bash
sudo ./memacq --pid 4242 --case-id INC-2026-014 --operator SEU-NOME \
  --out-dir /mnt/evidencia --verify
```

Em suspeita de ransomware **em andamento**, faça isto antes de desligar: a
chave de criptografia está em claro na RAM enquanto o processo vive.

### 2. Triar o conteúdo

```bash
gunzip -c dump.raw.gz > /mnt/analise/p.raw

strings -t x -n 8 /mnt/analise/p.raw | grep -aE '^/(tmp|dev/shm|var/tmp)/'
strings -t x -n 8 /mnt/analise/p.raw | grep -a '(deleted)'
strings -t x -n 8 /mnt/analise/p.raw | grep -aE 'LD_PRELOAD|crontab|nc -e|/bin/sh -i'
strings -t x -n 8 /mnt/analise/p.raw | grep -aoE '([0-9]{1,3}\.){3}[0-9]{1,3}:[0-9]+' | sort -u
```

O `-t x` dá o offset em hex. Sem ele você acha a evidência e não sabe voltar nela.

### 3. Localizar o ELF

O `.segments.json` do memacq diz onde cada região caiu no arquivo. As regiões
executáveis (`r-xp`) com caminho de arquivo são o binário carregado.

```bash
python3 -c "
import json,glob
d=json.load(open(glob.glob('/mnt/evidencia/*.segments.json')[0]))
for s in d['segments']:
    if 'x' in s.get('perms','') and not s.get('skipped'):
        print(f\"vaddr=0x{s['start']:x} offset={s['dump_offset']} size={s['dump_size']} {s.get('path','anônimo')}\")
"
```

Região **executável e anônima** (sem caminho) é o sinal forte: código executando
sem arquivo por trás.

```bash
dd if=/mnt/analise/p.raw of=amostra.bin bs=1 skip=<dump_offset> count=<dump_size>
```

---

## Caminho B — triagem ampla

### 1. Capturar com LiME

```bash
sudo ./memacq --lime-module ./lime-$(uname -r).ko \
  --case-id INC-2026-014 --operator SEU-NOME --out-dir /mnt/evidencia
```

### 2. Rodar os plugins

```bash
IMG=/mnt/analise/imagem.raw
vol -f $IMG linux.pslist.PsList                 > 01-pslist.txt
vol -f $IMG linux.psscan.PsScan                 > 02-psscan.txt
vol -f $IMG linux.pstree.PsTree                 > 03-pstree.txt
vol -f $IMG linux.malfind.Malfind               > 04-malfind.txt
vol -f $IMG linux.sockstat.Sockstat             > 05-sockstat.txt
vol -f $IMG linux.bash.Bash                     > 06-bash.txt
vol -f $IMG linux.lsmod.Lsmod                   > 07-lsmod.txt
vol -f $IMG linux.check_syscall.Check_syscall   > 08-syscall.txt
vol -f $IMG linux.hidden_modules.Hidden_modules > 09-hidden.txt
vol -f $IMG linux.envars.Envars                 > 10-envars.txt
```

| Plugin | O que denuncia |
|---|---|
| `pslist` × `psscan` | processo no scan e ausente no pslist = **ocultado** |
| `pstree` | pai implausível: shell nascendo de `sshd` ou de daemon web |
| `malfind` | região anônima RWX com código |
| `sockstat` | conexão de saída e o processo dono dela |
| `bash` | histórico, inclusive comandos apagados |
| `check_syscall` | entrada da tabela fora do texto do kernel = **hook** |
| `hidden_modules` | módulo em memória e fora do `lsmod` = **rootkit** |
| `envars` | `LD_PRELOAD` injetado |

**A comparação que mais vale:**

```bash
diff <(awk '{print $2,$3}' 01-pslist.txt | sort) \
     <(awk '{print $2,$3}' 02-psscan.txt | sort)
```

### 3. Extrair o alvo

```bash
vol -f $IMG linux.pslist.PsList --pid 4242 --dump    # o ELF do processo
vol -f $IMG linux.proc.Maps --pid 4242 --dump        # todas as VMAs
sha256sum *.dmp > extraidos.sha256                   # custódia dos derivados
```

---

## Quando é malware de fato

Cada achado isolado tem causa legítima comum:

| Achado | Falso positivo frequente |
|---|---|
| RWX no `malfind` | JIT — JVM, V8, .NET |
| Binário `(deleted)` | processo rodando durante `apt upgrade` |
| Executável em `/tmp` | instalador, script de build |
| Conexão desconhecida | CDN, telemetria |
| Módulo fora do `lsmod` | driver proprietário mal comportado |

**Regra: corrobore em três eixos independentes.**

1. **Presença** — o artefato existe em memória
2. **Execução** — algo o executou (pai plausível? histórico? horário bate?)
3. **Intenção** — persistência, C2, ocultação ou coleta

Um `malfind` num processo Java é ruído. Binário em `/dev/shm`, apagado do disco,
pai `sshd`, conexão de saída ativa e módulo oculto — quatro eixos convergindo.

O achado mais forte é **divergência entre visões**: processo que aparece no
`psscan` e não no `pslist`. Ocultação é comportamento, não coincidência.

---

## YARA — no lugar certo

YARA varre bytes, não a saída do `strings`. Onde você aponta muda o resultado:

| Alvo | Confiabilidade |
|---|---|
| Imagem física crua | **falha** — um buffer virtual contíguo está espalhado em páginas físicas não adjacentes; a assinatura é cortada na borda de 4 KiB |
| Dump de processo | **boa** — no espaço virtual os bytes são contíguos |
| `linux.vmayarascan` | **melhor** — o Volatility varre cada VMA já remontada |

```bash
vol -f $IMG linux.vmayarascan.VmaYaraScan --yara-file regras.yar
yara -s regras.yar p.raw
```

**Regras de disco não funcionam em memória.** Descarte condições de `filesize` e
âncoras em cabeçalho de arquivo — nunca casam numa imagem de 12 GB.

```yara
rule exemplo_memoria {
    strings:
        $a = "string_do_c2" ascii wide
        $b = { 48 8B ?? ?? 48 89 ?? ?? E8 }
    condition:
        any of them        // sem filesize, sem uint16(0) == 0x457f
}
```

A vantagem decisiva: malware empacotado ou criptografado em disco está
**descompactado na memória**. Regra que falha no arquivo casa na RAM.

---

## Ghidra

Ghidra desmonta programas, não imagens de memória. Abra o **ELF extraído**.

1. `File → Import File` → formato **Raw Binary** (se o ELF não carregar limpo)
2. Language: `x86:LE:64:default`
3. **Image base = o endereço virtual onde ele vivia** — está no
   `.segments.json` do memacq e na saída do `linux.proc.Maps`

Sem a base correta, todo ponteiro absoluto aponta para lixo e a decompilação não
faz sentido. É o erro número um ao abrir código extraído de memória.

---

## Ransomware — caçar a chave

```bash
strings -t x -n 20 p.raw | grep -aE 'BEGIN (RSA|EC|OPENSSH) PRIVATE KEY'
aeskeyfind p.raw                    # escalonamentos de chave AES
bulk_extractor -o saida/ p.raw      # chaves, URLs, e-mails, PII
```

Chave achada não garante recuperação — depende do esquema e de a chave ainda
estar na memória. Mas é a única chance, e ela morre no desligamento.

---

## Custódia

- Hash de **todo** artefato derivado, não só da imagem original
- O `.metadata.json` já registra a invocação completa e o hash do próprio binário
- Guarde o pacote de símbolos do kernel junto com a imagem
- `shred -u` nas cópias descomprimidas de trabalho
- Nunca analise no host comprometido: altera a memória, consome recursos e, se
  houver rootkit, entrega ao atacante o que você procura
- A imagem contém credenciais, chaves e sessões de **todos** os usuários da
  máquina
- Autorização por escrito antes de adquirir máquina que não é sua
