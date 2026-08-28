# isolated-replay

防御目的の隔離Labです。失効前に取得した架空ContextをインメモリEngineへ再投入し、`stale_subject_context`で拒否されることを確認します。外部通信、探索、実Credentialは使用しません。

```bash
go run ./cmd/ztlab run isolated-replay
```
