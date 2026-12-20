---
title: "【AirBite】AirbyteのRCE"
emoji: "🐙"
type: "tech" # tech: 技術記事 / idea: アイデア
topics: [security, airbyte, 脆弱性, RCE]
published: true
---

# はじめに
:::message
これは[RWPL Advent Calendar 2026](https://qiita.com/advent-calendar/2026/rwpl)の20日目の記事です
:::

AirbyteのRCEが可能な脆弱性（GHSA-g35w-6r6v-h4r7）についての話をしていきます。

公式のアドバイザリは以下です。

https://github.com/airbytehq/airbyte/security/advisories/GHSA-g35w-6r6v-h4r7

このRCEの脆弱性は今年の７月頃に発見し、すぐにAirbyte公式に報告しました。
8月10日にこの脆弱性の修正版であるv2.2.0がリリースされ、GHSA公開が10月17日となります。
また、[JVN#12040144](https://jvn.jp/jp/JVN12040144/index.html)も11月4日に登録され、注意喚起が行われています。

CVEはAirbyte側から発行される手筈ですが、現時点ではまだ採番はされていないようです。

また、[Airbyte Vulnerability Disclosure Policy](https://airbyte.com/security/vdp)により、修正版の公開から45日経過は既に超過している（132日経過）、JVNも一般公開済みの状況であり、技術記事の公開時期としては問題ないと判断しました。

## Airbyteって何？
そもそもAirbyteってなに？っていう方には以下簡単に説明します（ChatGPTが）。

>Airbyteは、さまざまなシステムからデータを収集し、データウェアハウスやデータレイクなどに転送・同期するためのデータ統合プラットフォーム（Data Integration Platform）です。

https://airbyte.com/

## Airbyte v1とv2の構成差分
簡単にv1.7とv2.1系のPod構成の比較をAIに作ってもらいました。

![1](/images/2026-airbite/1.png)

意識するのは`connector-builder-server`の役割が`manifest-server`に置き換わった点です。また、WebUIの機能が`airbyte-server`に統合されました。大まかにここだけ認識しておけばいいかと。後はこのPodの機能はデータ流入口の設定を行うところくらいザックリ理解しておけば十分です。

# 脆弱性の概要
AirbyteのConnector Builderもとい、Manifest ServerはManifest内のカスタムコンポーネントとして参照されるPythonクラスを制限していませんでした。Python Classであることも、期待されるComponentインターフェースを実装していることも検証せずにimportしてました。また、[`AIRBYTE_ENABLE_UNSAFE_CODE`](https://docs.airbyte.com/platform/connector-development/connector-builder-ui/custom-components)が有効な設定をされていない場合でも発生します。これにより、任意のPythonクラスを呼び出すことが可能となり、任意のコード実行が可能となりました。

>In Airbyte versions before 2.2.0, the Connector Builder and Manifest Server did not restrict which Python classes a declarative manifest could reference as a custom component. A user able to submit a manifest for a Connector Builder test read could cause the service to load and invoke unintended Python objects already installed in the container, resulting in arbitrary command execution inside the Connector Builder or Manifest Server container. This was possible even when AIRBYTE_ENABLE_UNSAFE_CODE was not enabled.

Airbyte 2.2.0より前のv2系では、Manifest Serverへデフォルトで認証が設定されているので、認証後のRCEとなる。v１系ではこの認証設定がConnector Builderにまで伝播していなかったため、認証なしでのRCEが可能でした。

折角発見したRCEの脆弱性なので「AirBite」と勝手に命名します。

## GHSA-g35w-6r6v-h4r7
- Package: airbyte
- Affected version: < 2.2.0
- Severity: Critical (CVSS 3.1 base score 9.9)
- Patched version: 2.2.0

# コード上での確認
このConnector Builderもとい、Manifest Serverの脆弱なコード自体は[airbyte-python-cdk](https://github.com/airbytehq/airbyte-python-cdk)のv7.23.6までに存在したものでした。このCDKを詳しく見ていきます。

## custom_component_class
Manifest内で`Custom*`などのカスタムコンポーネントを指定した際の動作を確認する。
この指定がされた時は`ModelToComponentFactory.create_custom_component`が呼び出され、以下のコード部分の様に`_get_class_from_fully_qualified_class_name`が実行されることになる。

![2](/images/2026-airbite/2.png)

その後、受け取った`kwargs`と共に`_get_class_from_fully_qualified_class_name`で解決したPythonオブジェクトにその引数を渡すような設計となっていた。

![3](/images/2026-airbite/3.png)

この`_get_class_from_fully_qualified_class_name`を深ぼると、特段の制約なく`importlib.import_module`を用いてモジュールをインポートしていることがわかります。

![4](/images/2026-airbite/4.png)

これはAirbyte v1, v2系においてpython-cdkに由来する共通の挙動でした。


## Helmチャートの違い
認証の伝播についてここでは見ていきます。基本的なHelmチャートは[airbyte-platform](https://github.com/airbytehq/airbyte-platform/tree/main/charts)のリポジトリに存在します。

認証を各Podに伝播させるための設定はAirbyte上では以下の設定で管理されています。
- global.auth.enabled
- API_AUTHORIZATION_ENABLED
- AB_JWT_SIGNATURE_SECRET

v1系の[Airbyte ServerのHelm](https://github.com/airbytehq/airbyte-platform/blob/v1.8.0/charts/airbyte-server/templates/deployment.yaml#L67-L76)を確認すると以下のような設定をみることが出来ます。

![5](/images/2026-airbite/5.png)

v1系の[airbyte-connector-builder-serverのhelmチャート](https://github.com/airbytehq/airbyte-platform/blob/v1.8.0/charts/airbyte-connector-builder-server/templates/deployment.yaml#L57-L147)を確認すると、上記の様な設定はなく認証が伝播していないことがわかります。要するに、誰でもこのConnector Builderにアクセスが可能ということです。

v2になると、Helmチャートがv2として大幅にアップデートされています。デフォルトでの[認証機能のON](https://github.com/airbytehq/airbyte-platform/blob/v2.0.0/charts/v2/airbyte/values.yaml#L45-L48)の設定とその[伝播](https://github.com/airbytehq/airbyte-platform/blob/v2.0.0/charts/v2/airbyte/templates/config/_common.tpl#L148-L150)が行われています。v2では認証を突破しないとConnector Builderにアクセスできない設計となっています。

# 動的検証
AirBiteのPOCコードは作成していますが、詳しい内容は非公開とします。`AIRBYTE_ENABLE_UNSAFE_CODE`を無効にして、基本的に危険なコードは実行されない設定で検証を行っています。

:::message
すべて筆者が構築したローカル環境で検証しており、実際の本番環境ではありません。
:::

## v1.7.0
v1.7.0の環境で検証を行いました。

Airbyteのセルフホスト環境は簡単に建てることができます。k8s環境の事前準備は必要ですが、以下の`abctl`コマンドを用いることでセットアップが可能です。
```bash
abctl local install --chart-version 1.7.0 --insecure-cookies
```
![01](/images/2026-airbite/01.png)

その後に以下のOrgの初期設定画面が出てきます。まだアカウントすら出来てない状態です。

![02](/images/2026-airbite/02.png)

`/api/v1/connector_builder/stream/read`に認証なしで特定のリクエストを送るだけで`id`コマンドが刺せてます。

![03](/images/2026-airbite/03.png)

`ls -lta`コマンドも打つことが可能です。何でもコマンド実行可能です。

![04](/images/2026-airbite/04.png)

これが実際のコマンドを打ててるのかをPod内で確認します。

![05](/images/2026-airbite/05.png)

AirBite成功してそうですね。

### Impactの確認
アドバイザリの以下の項目がどうやって再現されるのか確認します。ここからはペンテストの領域となります。
>Successful exploitation may expose data, credentials and secrets available to the affected container, and may allow access to internal services reachable from it.

一般的にk8s環境で侵入を行う場合はk8sのサービスアカウント（KSA）の権限を奪取することを意識します。このサービスアカウントを利用して、Podの権限でk8sのリソースにk8s APIを通してアクセスすることが可能となります。

このKSAの認証情報はPodの`/var/run/secrets/kubernetes.io/serviceaccount/token`に格納されています。Airbyteもk8s上で動作をしているため例外ではありません。

このKSAの認証情報を確認するコマンドも打てます。

![06](/images/2026-airbite/06.png)

このKSAがk8s上でどういった権限を持っているのかはAPIへリクエストを送ることで確認できます。k8sペンテストで欲しい権限と言えばシークレットの読み取り権限とPod実行による横展開芸ですね。あるか確認してみます。

![07](/images/2026-airbite/07.png)

![08](/images/2026-airbite/08.png)

どちらもありそうですね。デフォルトの設定で建てるとKSAが強権限を持つため、アドバイザリの項目と合致していそうです。

## v2.1.0
v1.7.0と同じ要領で建てた後は初期のアカウント設定を行います。

![09](/images/2026-airbite/09.png)
![10](/images/2026-airbite/10.png)

その後に以下のコマンドでPasswordがローカル環境で確認できます。

```bash
abctl local credentials
```

![11](/images/2026-airbite/11.png)

このPasswordを用いて認証後のAirBiteを試してみます。

POST先のエンドポイントはv1とはまた異なるものとなっています。また、ワークスペースでProjectを作成する権限が必要となります。

![12](/images/2026-airbite/12.png)

`touch`刺せてますね。

# 修正PR
以下で修正されています。`Custom*`などのカスタムコンポーネントを呼び出すときに`AIRBYTE_ENABLE_UNSAFE_CODE`の確認を通すようになっています。基本的にこの設定は無効なので、デフォルト設定ではRCEは刺さらなくなりました。

https://github.com/airbytehq/airbyte-python-cdk/pull/1076

# 対策
Airbyte 2.2.0（airbyte-cdk 7.23.7）以降へのアップデートです。
直ぐにアップデートを行うことが出来ない場合は、Connector Builderへのアクセス制御やワークスペースのProjectを作成できる権限の制限を行うことが推奨されます。

# 最後に
公表まで尽力いただいた皆様。ありがとうございました。
この場をお借りして、関係者の皆様に感謝申し上げます。

# 参考
- https://github.com/airbytehq/airbyte/security/advisories/GHSA-g35w-6r6v-h4r7
- https://jvn.jp/jp/JVN12040144/index.html