# Laboratório de pentest

Um laboratório pronto, com Docker, para treinar pentest de forma **legal e segura** no seu próprio computador.

> ⚠️ Estes serviços são **vulneráveis de propósito**. As portas ficam presas em `127.0.0.1`, então só o seu computador acessa. Nunca rode isto em um servidor exposto na internet.

## O que vem no laboratório

| Serviço | Endereço | Para treinar |
|---|---|---|
| **OWASP Juice Shop** | http://localhost:3000 | OWASP Top 10: SQL injection, XSS, falhas de login... Tem placar de desafios em `/#/score-board` |
| **DVWA** | http://localhost:4280 | Falhas clássicas em PHP, com nível fácil, médio e difícil. Login: `admin` / `password` (clique em *Create / Reset Database* na primeira vez) |
| **Site vulnerável** | http://localhost:8080 | Feito para treinar com o `ciby`: `.git` e `.env` expostos, versão do servidor visível, cookie inseguro, sem cabeçalhos de segurança |
| **Redis sem senha** | localhost:6379 | Um erro de configuração muito comum em servidores reais |

## Como usar

1. Instale o Docker:
   - Windows ou Mac: [Docker Desktop](https://www.docker.com/products/docker-desktop/)
   - Linux (incluindo Kali): `sudo apt install docker.io docker-compose-v2`

2. Suba o laboratório (a primeira vez demora, porque baixa as imagens):

   ```bash
   cd laboratorio
   docker compose up -d
   ```

3. Teste com o `ciby` (rode a partir da pasta principal do repositório):

   ```bash
   python3 -m ciby completo http://localhost:8080
   python3 -m ciby portas 127.0.0.1 -p 3000,4280,6379,8080
   python3 -m ciby diretorios http://localhost:3000
   ```

4. Quando terminar:

   ```bash
   docker compose down
   ```

## Roteiro de exercícios

1. **Reconhecimento:** rode `ciby portas 127.0.0.1` e descubra quais serviços estão abertos.
2. **Site vulnerável:** rode `ciby completo http://localhost:8080` e explique cada achado. Depois abra `http://localhost:8080/.env` e o `robots.txt` no navegador.
3. **Redis:** com `redis-cli -h 127.0.0.1`, veja que dá para ler e gravar dados sem senha (`INFO`, `SET teste 1`, `KEYS *`).
4. **DVWA:** no nível *Low*, faça os módulos *SQL Injection* e *XSS (Reflected)*. Depois tente no *Medium*.
5. **Juice Shop:** encontre o placar de desafios e resolva os de 1 estrela.
6. **Correção:** edite `site-vulneravel/nginx.conf` para fechar as falhas (bloquear `/.git` e `/.env`, `server_tokens off`, adicionar cabeçalhos de segurança), rode `docker compose restart site-vulneravel` e confirme com o `ciby` que os achados sumiram.

## Vídeos para aprender a montar e usar o laboratório

Os vídeos são de canais de terceiros. Confira a data de cada um, porque comandos e versões mudam.

**Em português**

- [Como montar um Laboratório de Pentest (VirtualBox e VMware)](https://www.youtube.com/watch?v=0Lc54UJRa_g): monta um laboratório com Kali Linux, Windows 10, Ubuntu Server e Android virtual
- [Como rodar o DVWA no Kali Linux](https://www.youtube.com/watch?v=1iqAc0_eMLU): para iniciantes
- [Curso Hacker/Pentest: Montando Laboratório Metasploitable](https://www.youtube.com/watch?v=CHGr_ppi_wg)
- [Como baixar e configurar a VirtualBox](https://www.youtube.com/watch?v=VX0QesKhboI) e [como configurar o Metasploitable 2](https://www.youtube.com/watch?v=FprFn0oeEdE), citados [neste tutorial da DIO](https://www.dio.me/articles/tutorial-metasploit-2-na-virtualbox-santander-ciberseguranca-2025-fb85402b3224)

**Em inglês (dá para ativar a legenda automática em português)**

- [Easily Setup Web Pentesting Labs on Kali Linux (DVWA, Juice Shop, WebGoat, bWAPP)](https://www.youtube.com/watch?v=S7R9vc-vQ4Q)
- [Web Hacking Lab Setup: Kali + Juice Shop + DVWA](https://www.youtube.com/watch?v=simRuIefQJg)
- [Setting up the DVWA using Docker on Kali Linux](https://www.youtube.com/watch?v=y5oDGxzo3cc)
- [How to Install OWASP Juice Shop in Kali Linux](https://www.youtube.com/watch?v=sbZueoisq6U)

**Leitura**

- [Como montar seu primeiro laboratório de cibersegurança (DIO)](https://www.dio.me/articles/como-montar-seu-primeiro-laboratorio-de-ciberseguranca-a12ac9940621): explica como isolar as máquinas virtuais em "Rede Interna" ou "Host-only"
- [Como fazer pentest na prática (TabNews)](https://www.tabnews.com.br/Silva97/como-fazer-pentest-na-pratica)
