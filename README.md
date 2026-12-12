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

1. Crie um recurso **Docker Compose** apontando pra este projeto.
2. Nas variáveis de ambiente, defina `HUB_TOKEN` com um valor longo e aleatório.
3. Aponte o domínio pro serviço `hub`, porta **3000**.
4. Deploy. Acesse `https://seu-dominio/chat?token=SEU_TOKEN` e `https://seu-dominio/muse?token=SEU_TOKEN`.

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
