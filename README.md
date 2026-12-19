# ciby

Ferramenta simples de pentest em Python, feita para aprender e para fazer reconhecimento básico de segurança. Usa só a biblioteca padrão do Python, sem nada para instalar.

> ⚠️ **Use apenas em sistemas que são seus ou que você tem autorização por escrito para testar.** Testar sistemas de terceiros sem permissão é crime (no Brasil, Lei 12.737/2012).

## O que ela testa

| Módulo | O que faz |
|---|---|
| `portas` | Escaneia portas TCP, captura banners e alerta sobre serviços perigosos expostos (Redis, MongoDB, Docker API, RDP, SMB, bancos de dados...) |
| `cabecalhos` | Verifica cabeçalhos de segurança HTTP (HSTS, CSP, X-Frame-Options...), vazamento de versão, CORS inseguro, flags de cookies e redirecionamento HTTP → HTTPS |
| `tls` | Verifica validade e expiração do certificado e se o servidor aceita TLS 1.0/1.1 |
| `diretorios` | Procura arquivos sensíveis expostos (`.git`, `.env`, backups, phpinfo, actuator...) com proteção contra falsos positivos |
| `completo` | Roda todos os módulos acima |

## Como usar

Precisa de Python 3.10 ou mais novo.

```bash
git clone https://github.com/backend-vieira/ciby.git
cd ciby

# Rodar direto
python3 -m ciby completo https://seusite.com.br

# Ou instalar o comando "ciby"
pip install .
ciby completo https://seusite.com.br
```

### Exemplos

```bash
# Portas mais comuns
ciby portas 192.168.0.10

# Portas específicas ou intervalos
ciby portas seusite.com.br -p 22,80,443,8000-8100

# Cabeçalhos de segurança
ciby cabecalhos https://seusite.com.br

# Certificado TLS
ciby tls seusite.com.br

# Arquivos expostos, com uma lista própria e pausa entre requisições
ciby diretorios https://seusite.com.br -w minha_lista.txt --atraso 0.2

# Tudo, salvando um relatório em Markdown (ou .json)
ciby completo https://seusite.com.br -o relatorio.md
```

Opções úteis em todos os comandos: `--json`, `-o arquivo.html|.md|.json`, `--timeout 5`, `--sem-cor`.

O comando termina com código `1` se encontrar algo de severidade **alta** ou **crítica**, então dá para usar em pipelines de CI.

### Exemplo de saída

```
[CRITICA] diretorios Encontrado: /.git/HEAD (200)
                    Repositório Git exposto: o código-fonte pode ser baixado.
[ MEDIA ] cabecalhos Cabeçalho ausente: Content-Security-Policy
                    Sem CSP, ataques de XSS têm mais impacto.
[ BAIXA ] cabecalhos Cookie 'sessao' sem HttpOnly, SameSite
                    Cookies de sessão devem ter Secure, HttpOnly e SameSite.
[ INFO  ] portas     Porta 443 (https) aberta

Total: 4 achado(s) (1 critica, 1 media, 1 baixa, 1 info)
```

## Painel

Salve com `-o` e a extensão `.html` para gerar um painel interativo:

```bash
ciby completo https://seusite.com.br -o painel.html
```

Abra o arquivo no navegador. Ele mostra uma nota de risco de 0 a 100, a contagem por gravidade, um gráfico por módulo, busca, filtros e um botão para imprimir ou salvar em PDF. É um único arquivo, funciona sem internet e tem tema claro e escuro. Veja um exemplo em [`exemplos/painel-exemplo.html`](exemplos/painel-exemplo.html), gerado contra o site vulnerável do laboratório.

## Laboratório

A pasta [`laboratorio/`](laboratorio/) tem um laboratório pronto com Docker (Juice Shop, DVWA, um site mal configurado e um Redis sem senha), um roteiro de exercícios e uma lista de vídeos.

```bash
cd laboratorio && docker compose up -d && cd ..
python3 -m ciby completo http://localhost:8080
```

## Onde praticar de forma legal

- [PortSwigger Web Security Academy](https://portswigger.net/web-security)
- [OWASP Juice Shop](https://github.com/juice-shop/juice-shop): rode `docker run -p 3000:3000 bkimminich/juice-shop` e teste com `ciby completo http://localhost:3000`
- [DVWA](https://github.com/digininja/DVWA)
- [TryHackMe](https://tryhackme.com) e [Hack The Box](https://www.hackthebox.com)

## Testes

```bash
python3 -m unittest -v
```

Os testes sobem um servidor local, de propósito inseguro, e conferem se cada módulo encontra os problemas certos.
