# Muse Control Hub (Node.js)

Painel simples, **sem dependências** (só Node 18+), pra você trocar tarefas com o Muse:

| Rota | Quem usa | Pra quê |
|---|---|---|
| `/chat` | Você | Enviar pedidos e receber as respostas do Muse |
| `/muse` | Muse | Ver o status da fila, o pedido atual e enviar a resposta (`#replyText` + `#sendReplyBtn`) |
| `/api/queue` | Muse (API) | Ler status + pedido atual em JSON |
| `/api/reply` | Muse (API) | Enviar a resposta por HTTP — **instantâneo, sem digitar letra por letra** |
| `/api/tasks` | Você (API) | Criar um pedido |
| `/api/events` | Páginas | Tempo real via SSE (as telas atualizam sozinhas) |

A fila aceita **vários pedidos** (FIFO): o Muse responde um, o próximo já aparece.
A conversa inteira fica salva em `data.json` e aparece nas duas telas.

## Rodar local (seu PC)

```bash
node server.js
```

Abre http://127.0.0.1:3000/chat e http://127.0.0.1:3000/muse

## Subir no Coolify (recomendado)

1. Suba o código num repositório **sem** `data.json` e sem `.env` (o `.gitignore` já bloqueia os dois; se enviar arquivos pela tela do GitHub, confira na mão). O `data.json` local tem seu histórico de conversa e o `.env` pode ter o token.
2. Crie um recurso **Docker Compose** apontando pra este projeto.
3. Nas variáveis de ambiente, defina `HUB_TOKEN` com um valor longo e aleatório. Sem ele o deploy falha de propósito — o Hub nunca sobe aberto na internet.
4. Aponte o domínio pro serviço `hub`, porta **3000**. O compose só expõe a porta internamente (`expose`), sem publicar a 3000 direto na VPS: o acesso é só pelo domínio, com HTTPS.
5. Deploy e confira `https://seu-dominio/health` (responde `{"ok":true,...}` sem token). Depois acesse `https://seu-dominio/chat?token=SEU_TOKEN`.

> O volume `hub-data` guarda a fila e a conversa entre redeploys. Não apague.

## Como o Muse opera (sem navegador)

Com o Hub público no Coolify, o Muse não precisa de aba aberta nem digita nada:

```bash
# ler a fila
curl -H "Authorization: Bearer SEU_TOKEN" https://seu-dominio/api/queue

# enviar a resposta (cola tudo de uma vez, via HTTP)
curl -X POST -H "Authorization: Bearer SEU_TOKEN" -H "Content-Type: application/json" \
  -d '{"text":"resposta completa aqui"}' https://seu-dominio/api/reply
```

Status da fila: `AGUARDANDO_PEDIDO` ou `NOVA_TAREFA_DISPONIVEL`.
