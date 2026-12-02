---
title: "【Google Cloud Pentest】Re:ゼロから始める攻撃生活"
emoji: "🌥️"
type: "tech" # tech: 技術記事 / idea: アイデア
topics: [googlecloud, Security, cloud, Pentest]
published: true
---

# はじめに
:::message
これは[RWPL Advent Calendar 2026](https://qiita.com/advent-calendar/2026/rwpl)の2日目の記事です
:::

実は...
RWPLの9/17のLTで話そうかと思ってた内容だったのですが、ちょうどこの日に外せない仕事が入ってしまったので、別の機会のLT「[OffSecLab Meetup in 渋谷](https://off-sec-lab.connpass.com/event/400683/)」で話した内容について、一部を記事にすることにしました。罪滅ぼしです。

:::message alert
この記事は、Google Cloudにおけるペネトレーションテストの一部のお話です。悪用することは止めてください。
:::

# 内容
## 当日スライド
諸々パロってる関係上、紹介できない内容もあります。

### タイトル

![1](/images/202612-googlecloud-pentest/1.png)

まぁわかる人には伝わる内容ですね。丸っきりパロディです。

### あらすじ

![2](/images/202612-googlecloud-pentest/2.png)

> コンビニからの帰り道、突如としてGoogle Cloudへと召喚されてしまった少年、ナツキ・スバル。
目の前に広がるファンタジーなGoogle Cloudに目を輝かせるスバルだったが、どうやら召喚されてから今までの記憶を失ってしまったらしい。
ペンテストの『試験』に挑戦中だと教えてくれたが、Google Cloudに招かれた人間が超常の力を発揮するといったお約束の展開もなく、「とにかく、やれ」を言い渡されるスバル。そんなスバルがGoogle Cloudを散策していると……。

可哀想なスバルくん...はたしてどうなってしまうのか…

## Google Cloudの前提知識

### Google Service Account
Google Cloudのペンテストでは必ずと言っていいほど意識する概念です。これ無しでは語れない。まぁスライドを引用します。

![3](/images/202612-googlecloud-pentest/3.png)

### サービスアカウントの漏洩パターン2選
大きく以下の２パターンかなと思います。

1. RCEやSSRFの脆弱性経由で、Google Cloudのメタデータエンドポイントから奪取されるパターン
2. コードやローカル環境に置かれていてたJSONキーが漏洩するパターン

![4](/images/202612-googlecloud-pentest/4.png)

この話では1のパターンについて掘り進めました。

## Google Cloud ペンテスト

### メタデータエンドポイントからのサービスアカウント奪取

Google Cloudのメタデータエンドポイントへのアクセスは基本的に以下のヘッダを付与すればアクセス可能です。
```
Metadata-Flavor: Google
```
SSRFでもヘッダへの干渉が可能であれば悪用が容易となるわけです。

今回はCompute Engine上でのRCEが成功した前提のお話となります。

![5](/images/202612-googlecloud-pentest/5.png)

:::message
「ya29…」から始まるアクセストークンは条件反射でGoogleのアクセストークン判断をしましょう。
:::

このTokenの有効性確認は以下のコマンドで行えます。
```
export CLOUDSDK_AUTH_ACCESS_TOKEN="ya29..."

gcloud projects list
```
Projectでcloudresourcemanagerのエンドポイントが有効なら`gcloud projects list`コマンドは大体見えます。

### 権限設定がガバガバな場合
例えばプロジェクトの権限設定がガバガバだった場合は`get-iam-policy`でプロジェクト全体に直接バインドされている IAM 許可ポリシーをどっぷり取得できます。

![6](/images/202612-googlecloud-pentest/6.png)

まぁそんな権限はCompute Engineには普通付与されていません。

### 普通はどうなるの？
こうなりますわな。

![7](/images/202612-googlecloud-pentest/7.png)

# 第74話: ――オマエハ、ダレダ
> Compute EngineからSAのアクセストークンを取得したナツキ・スバル。
だが、このSAは権限列挙のポリシーが割り当たっていないSAであった。
だとしたら、見通しを失い、自分の在り方を損なったSAは、いったい、どこの誰で、何者になるというのか。

> ――オマエハ、ダレダ。by ナツキ・スバル

# ここからの侵入

以降は非公開とさせていただきます。
もし続きが知りたければRWPLで直截聞いて下さい～

![8](/images/202612-googlecloud-pentest/8.png)