# Verificador da identidade RustDesk

Serviço de uso interno pelo BackEnd Academic. Em `POST /verificar` recebe JSON
estrito com `id`, `desafio`, `assinatura`, `instalacao_id` e `credencial_hash`.
Exige `Authorization: Bearer <segredo>` e retorna 204 somente quando a
assinatura Ed25519 corresponde à chave pública única daquele ID no banco HBBS.
Credencial incorreta retorna 401; prova inválida retorna 403; banco indisponível
retorna 503. Não retorna chaves, IDs ou dados do banco.

Requer Python 3.10+ e pacote `cryptography` com suporte a Ed25519. Configure
`SUPORTE_HBBS_DB` como caminho absoluto do SQLite original e
`SUPORTE_IDENTIDADE_SEGREDO` como segredo ASCII aleatório de pelo menos 32
caracteres, idêntico ao configurado na API. `SUPORTE_VERIFICADOR_PORTA` é
opcional e padrão 48292. O processo escuta apenas 127.0.0.1 e deve ficar atrás
de proxy HTTPS que preserve Authorization e limite tamanho e tempo do pedido.

Execute com usuário dedicado sem acesso à chave privada do HBBS e acesso mínimo
de leitura ao banco e seus arquivos `-wal`/`-shm`, incluindo após rotação desses
arquivos e reinício do HBBS. O diretório do HBBS contém a chave privada: só
use montagem de diretório em leitura se as permissões do host impedirem que o
UID do contêiner leia todos os arquivos privados. Verifique isso antes de cada
implantação e após mudanças no HBBS. SQLite é aberto em `mode=ro`,
sem `immutable`, para enxergar registros ainda no WAL. Se as permissões
necessárias não puderem ser asseguradas, não implante até preparar uma fonte
segura para as chaves públicas que mantenha a leitura atualizada.

Testes: `python -m unittest -v` neste diretório. A suíte usa SQLite temporário
em WAL e chaves descartáveis, sem acesso à VPS. Antes da publicação, validar o
proxy HTTPS, restrições de acesso, atualização de identidade com HBBS ativo e
funcionamento do processo Windows como SYSTEM em estação autorizada.
