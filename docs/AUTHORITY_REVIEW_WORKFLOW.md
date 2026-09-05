# Authority raw anchor review workflow

`authority/review-queue.snapshot.json`は、Lock済み一次資料から抽出したraw anchorを人が確認するための作業Queueです。Queue、priority、candidate cluster、batchはいずれもControlまたはBehavior Surfaceの分類結果ではありません。

## Queueの境界

- `baseline/authority-body-inventory-v1.json`で固定した全stable anchor IDをQueueへ対応付けます。
- itemには文書URL、Source Lock digest、body inventory tool digest、review queue tool digest、locator、offset範囲、context digestを保存します。第三者本文は保存しません。
- priorityはレビュー順の提案です。document rootをP0、heading/definitionをP1、構造anchorをP2とします。
- candidate clusterは`semantic kind × locator digest`が一致する候補の機械的なまとまりです。同一の意味、merge可能性、採否を意味しません。
- batchは`priority × semantic kind × anchor ID hash bucket`による決定論的な分割です。batchの所属はSemantic decisionに影響しません。
- stale documentはQueue itemへ入れず`stale_holds`へ隔離します。Sourceを再取得してLock digestを更新し、body inventoryを再固定するまでreviewまたは昇格できません。
- Queue件数、priority、cluster、batch件数の`depth_achievement_contribution`は常に0です。

## 人手review decision

ReviewerはQueue itemの`document_url`と`locator`を使い、一次資料を直接確認します。判断は`authority/reviews/decisions.json`へ記録します。自動処理、Agent、Bot、機械clusterをreviewerとして記録できません。

各decisionには以下が必要です。

- 一意な`decision_id`、`include` / `exclude` / `merge` / `split`のaction、対象`anchor_ids`
- Queue itemと一致するdocument ID/URL、Source Lock digest、inventory/queue tool digest、locator/locator digest、context offset/digest
- 40文字以上の具体的な`reason`
- 人の`reviewer`、RFC 3339の`reviewed_at`、`review_method: manual-primary-source`
- 全旧anchorを覆う旧ID→新IDの`mapping`
- mapping先と一致する`result_items`と、`surface`または`atomic-behavior`の種別

同じanchorへの複数decision、Queue外anchor、digestやlocatorが一致しないbinding、mappingとresultの不一致は検証で拒否されます。include/merge/splitによる昇格はbody inventoryのdecision参照と昇格先IDが一致する場合だけ有効です。

## 実行

```sh
go run ./cmd/authorityqueue --write
go run ./cmd/authorityqueue
make authority-extraction
```

未処理anchorまたはstale holdがある間、`status: incomplete-human-review-required`と`authority_semantics_exhaustive: false`を維持します。
