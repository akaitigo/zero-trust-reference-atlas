# Architecture

## Control chain

```text
Identity + Device + Resource + Action
                |
                v
        Policy Decision
                |
                v
       Policy Enforcement
                |
                v
            Resource
                |
                v
           Telemetry
```

ネットワーク位置や所有形態だけで権限は増加しません。ローカルReference Engineは各入力を一つのDecisionへ束縛し、Enforcement結果と理由をTelemetryへ残します。

## Decision result

この実装は`permit`と`deny`を最終結果とし、障害、失効、不適合、古いContext、未知ResourceをReason Codeで区別します。中央判断機能が利用不能な場合、`restricted` Resourceは必ず拒否します。

## Evidence chain

```text
Authority Lock Digest
  + Harness Digest
  + Environment Manifest Digest
  + Scenario Artifact Digest
  -> Evidence Record
```

全値はSHA-256で固定されます。Digestが一つでも変われば`make check`が既存Evidenceを失効させます。

## Boundary

このField Atlasは原理と制御連鎖の実証を所有します。Keycloak、OPA、Envoy、SPIRE等の製品固有完全性は将来のProduct Atlas、複数製品の相互運用は`atlas-interoperability-lab`の責任です。
