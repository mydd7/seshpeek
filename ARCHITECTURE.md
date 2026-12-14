# Architecture

## 責務は三つ

```text
入力・取得                    判定                         表示・出力
CLI options / profiles  ->   scope / session rules   ->   CLI / TUI / JSON
Firefox / Chrome / live      typed session model          serializer
```

1. **取得 adapter** は browser / disk / protocol の都合を処理します。判明していない値を補完しません。
2. **domain logic** は取得方法や terminal に依存せず、候補・scope・警告を決めます。
3. **境界 adapter** は入力検証・JSON 変換・表示を担います。判定中に wire format のキーを探す責務を持たせません。

## 型を使う理由

JSON object の文字列キーだけでは、role のタイプミスや値の寿命を C compiler が検査できません。
session domain では role / evidence などを enum、複数要素を長さ付き配列、所有される結果を専用の構造体と cleanup API で表します。
任意の文字列を role に代入できず、破棄の起点も一つになります。

nullable な値は「不明」と「既知の false / 空文字」を区別します。
chunk の番号と base、Cookie の scope、group への所属も、判定状態として扱います。
JSON の decode / encode に失敗した場合は error を返し、不完全な成功結果を返しません。

## 維持する不変条件

- 同名 Cookie でも scope が異なれば別 record として保持する。
- framework / generic name の一致は候補の根拠であり、server 認証の検証ではない。
- chunk に欠番や base との衝突があれば警告し、勝手に連結しない。
- wire schema・CLI の exit categories・redaction の意味を内部 refactor の都合で変更しない。
- borrowed input の寿命と owned result の破棄責務を API に記す。
- source / test の変更を許すローカル開発結果を、immutable release の検証証跡と混同しない。

## 移行境界 — 全体を型付けしたとは主張しない

今回の対象は Cookie selection、session classification / grouping、tab binding / ref validation です。
取得 adapter、CLI orchestration、TUI records、既存 renderer には `json_t *` が残ります。
`bs_session_bundles()` は既存 caller の出力互換性を守るための境界です。
これらを全て一度に変更せず、JSON 契約を tests で固定した上で domain 単位に移します。

## Cookie selection の境界

Cookie の name / domain / path / context、host-only / secure / session-only の既知・不明、
optional な numeric expiry は共通の borrowed metadata へ decode します。
session 判定も同じ metadata を使い、独立した二つの Cookie 解釈を持ちません。
query は URL / requested context / exact name に限定し、巨大な CLI options 全体を core に渡しません。
現在時刻は引数なので、期限の境界を固定時刻で test できます。

view は JSON record 内の文字列を借りるだけで、破棄処理を持ちません。
record の削除・交換後に view を再利用しないことが寿命の条件です。
session grouping の scope IDs は decoded batch 内だけで有効で、context の文字列や永続 ID ではありません。

Cookie value、SameSite、http-only、未知の protocol fields、構造化された partition まで
「完全な Cookie struct」へ詰め替えません。選択に不要な情報は元 record に保持し、既存 serializer へ渡します。
これにより typed selection が追加フィールドを落とす reserializer になることを防ぎます。

移行は policy の書き換えではありません。browser ごとの正規化、unknown / null、
domain / path の既存規則、取得時と最終出力前の期限確認を維持します。
特に Chrome の URL scope 判定は ciphertext / key access より前、exact name / candidate 判定は取得後です。
name に合わないから鍵のエラーを隠す、といった処理順の変更は行いません。

期限確認の最終選択だけは配列全体に同じ時刻 snapshot を使います（0.5.2 から）。
旧実装の各 record ごとの時計読み取りとは、選択中に期限を迎える境界で結果が異なり得ます。
取得側の各 record の確認と最終 pass は別々で、操作全体を一つの時刻に固定するわけではありません。

## Tab binding と query は別の意味

tab metadata は id / URL / context / generation / ref / title の borrowed view です。
batch が所有するのは view 配列だけで、文字列や元 record は所有しません。
元 record を交換・破棄・redact する前に view を使い終えます。

**query** の NULL は「その条件を指定しない」。**binding** の NULL context は「不明という状態」です。
選んだ tab の binding を再検証するとき、query の省略条件を代用してはいけません。
取得前の未知 context が既知の空文字へ変わるケースも、同一 binding とは扱いません。

CLI の正式 ID 選択は、まず ID の一意性を確認し、その後 URL / context を照合します。
live では取得前の一致と、取得後の ID / URL / context / generation 再検証を両方行います。
URL は query / fragment を含む完全一致、context も完全一致で、Cookie 選択の numeric alias 判定とは別です。
live の generation は instance identity であり、navigation counter ではありません。

offline の短 ref は generation と canonical profile identity、requested context、
ordered な ref 一覧全体に結び付け、300秒以内だけ許可します。正式 ID の有効期間を300秒にする機能ではありません。
cache は ref / id / context / generation の四つだけを保存し、URL・title・raw profile path・値は保存しません。
ファイル所有権・symlink・private directory の検査は既存 I/O 境界に残します。

TUI は既知の選択 context を子 process の引数 snapshot にだけ渡します。
browser / profile を変えた後の options に持ち越しません。
不明な context はこの exec 境界をまたいで固定せず、子 CLI の初回取得が binding の起点になります。
従って TUI 表示から取得完了までの完全な snapshot 保証は主張しません。
明示 URL の表示用 record は実 tab binding ではなく、generation や context の証拠を捏造しません。
profile 探索・元の表示用 JSON は、この段階では移行対象外です。

## TUI backend job の所有境界

`src/tui_job.c` / `include/bsess_tui_job.h` は JSON 非依存の具体的な子 CLI capture です。
`init/start/tick/cancel/reset` だけを持ち、request kind・navigation・metadata 検証・argv の
組立と context binding は `src/tui.c` に残します。terminal signal notification pipe も UI の責務です。

job は自分が fork した未回収の direct child と二つの pipe、長さ付き capture を所有します。
初期化済み storage を copy せず、他の caller が子を wait/reap しないことが前提です。
未 reset の job への start は既存 child / capture を変更せず拒否し、start の途中失敗は fd を閉じます。
DONE は exit status を回収し両 pipe が EOF になったことだけを表します。
exit code の成功、JSON / metadata の妥当性、server 認証成立とは区別します。

stdout は4 MiBを超えると失敗、stderr は16 KiBまで保存して残りも drain します。
一回の tick は各 pipe を最大64 KiB読み、CLI timeout に1秒を加えた期限を維持します。
cancel / reset は未回収の所有子だけへ TERM、最大200ms後に KILL / reap を行い、
capture を `strlen` でなく記録した byte 長で消去します。回収済み PID や process group は signal しません。
TERM前とKILL直前に `waitpid(WNOHANG)` で未回収状態を確認し、回収済み・ECHILD・確認不能ならsignalしません。
この確認は他thread/handlerとの同時reapを安全にするものではなく、jobの単独所有が前提です。
成功 capture は UI が検証・表示用 copy を作るまで保持し、その後 reset します。

共通の application source list は root `CMakeLists.txt` に `src/tui_job.c` を追加します。
外部検証の直接 C harness は `tests/test_tui_job.c` と source の `src/tui_job.c`、
source の `include/`、platform feature define、OpenSSL を必要とします。
macOS の通常 build は同じ application list、offline 専用 manual driver は TUI を link しません。

## Darwin Chrome offline candidate

DarwinのChrome discoveryは `~/Library/Application Support/Google/` 配下の各公式channelを対象にします。
CLIの明示root overrideは維持し、LinuxのXDG/Flatpak探索はDarwinへ持ち込みません。
Cookie DBのprivate snapshot・URL/context scope・schema/host digest検査は共通処理です。
OSごとのcipher/tag/derivationだけをchrome_offline.cの一箇所で選び、Linux v11の挙動を維持します。

key_store_darwin.cはSecurity.frameworkの既存generic-password readのみを使用します。
doctorはattributesだけ、抽出は必要なscoped encrypted rowがある場合だけdataを要求します。
UIは要求せず、正常なOS認可で既にread可能なitemだけが対象です。作成・unlock・ACL変更・fallbackはしません。
Keychain同期呼出はworkerへ隔離し、callerはmonotonic deadline内で待ちます。
timeout後のin-flight呼出は強制cancelせず、workerがlate resultとowned bufferを清掃します。
アプリ所有bufferは消去しますが、Apple framework内部のコピー消去やOS呼出の即時cancelは保証しません。
errSecInteractionNotAllowedだけからlockedとACL要求を断定せず、interaction-requiredとして報告します。

managed liveは引き続きunavailableです。Linuxのpidfdと同等の所有・停止保証を弱めません。
この節は実装candidateの説明であり、native SDK buildや実Chrome検証成功の記録ではありません。

## 開発と配布を分ける

Firefoxのprofile解決では、`offline.c` 内のprivate scanで条件に一致するdistinct pathを数えます。
明示ID/name/pathの一致とdefault-marked候補だけのscanで、同じpath判定を共有します。
先行する不一致aliasは後続の一致aliasを抑制しません。結果recordは既存配列からのborrowです。
registry取得・filesystem確認・owned path・error文言は既存wrapperの責務のままです。
明示directoryの優先、用途別default選択とlegacyの一意性要求、default wrapperの再探索を維持します。
Chrome・managed instanceの選択方針やcompletionには、このFirefox-local helperを適用しません。

portableのheader依存記録は、Ninjaのobjectごとの依存先と件数を保持し、object名順に正規化します。
build時刻由来の `deps mtime` と並列compile完了順は配布証跡へ持ち込みません。
依存先の順序・重複・pathは保持し、件数不一致・重複object・stale/不正recordは失敗にします。
0.5.4ではこのmtime/record順序だけでNixのwhole-output比較が失敗し、raw binaryは一致しました。
raw binary一致とpackage全体の再現性は別gateとして検証します。

**普段:** `./dev test` → 必要な検証 tools を取得 → CMake → CTest。
未commit の source / tests を試せます。test registry は CMake の一つだけです。
Python は検証環境の依存で、通常 build / runtime の依存ではありません。

**CI / release:** source SHA と tools SHA を固定 → clean な二つの入力を確認 → 同じ CMake / CTest を実行。
static 配布では実際に使用した source / objects / library sources / relink tools を収録します。
この厳密な経路は maintainer の配布責務であり、最初の test 実行に SHA 管理を要求しません。

新しい build system を作るのではなく、ローカルでは既存 build の起動を短くし、配布時だけ入力を厳密に扱います。

## English summary

Acquisition adapters read browser-specific data; domain logic classifies it; presentation adapters serialize or render it.
Cookie selection, session classification, and tab binding validation use explicit typed state rather than JSON key lookups as their domain model.
Candidate identification never implies successful server authentication, and unknown metadata must remain unknown.

Views must not outlive their backing records or survive record replacement. Time is an explicit input to selection. Unused fields stay in the original record, preserving arbitrary protocol metadata and output order.
Tab queries have optional constraints; bindings preserve nullable identity, including unknown versus known-empty context. IDs and complete URLs remain opaque exact strings. Offline short references validate the entire ordered snapshot and a 300-second cache window; live acquisition validates before and after reading cookies.
This is an incremental migration, not a claim that the whole application is JSON-free. Existing acquisition payloads, output envelopes, profiles/tabs and TUI contracts remain JSON-based at explicit compatibility boundaries.
Local development allows edited working trees through `./dev test`; immutable source/tool pairing is reserved for CI and distribution. Both paths delegate to CMake and CTest.
