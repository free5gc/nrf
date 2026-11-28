# NRF DB 操作抽象化：每次改動遵守

## 依據與範圍

- 先讀 `../AGENTS.md`、`../free5GC DB 操作抽象化計劃書.md` 及 `../documents/NRF-DB-工作計畫.md`。若原文無法取得，先告知使用者，不憑摘要重建設計。
- 只處理 NRF，不改其他 NF、webconsole、util 或外部 repo。
- 使用者已排除 §0 效能前測；§7 的工程驗證仍保留。
- 現階段實作第一階段 M3；第二階段有外部依賴，不自行提前做。
- 文件矛盾、interface 補充、行為差異或其他不確定事項須先討論並記錄決議，不能把待確認提案當成授權。

## 架構（計畫書 §3、§4.1、§4.4、§5）

- 嚴格使用 `internal/db`（package db 的 interface／資料型別）、`internal/db/mongodb`（Mongo 實作）、`internal/db/dbfactory`（依 config 選實作）三層。
- 依 §3.1 設置 `db.go`、`operation.go`、`dbfactory/factory.go`、`mongodb/client.go`、`mongodb/collections.go`、`mongodb/nrf.go`、`dbtest/suite.go`、`mocks/mock_db.go`，以及 §4.4 的 `mongodb/nrf_discovery.go`。
- 一個 `NrfDbOperation` interface；method 用業務語意命名。所有 method 第一個參數是 `ctx context.Context`，並提供 `Close(ctx) error`。
- 使用者已確認 D2：`PutNfProfile(ctx, nfInstanceId, profile)` 回傳 `(existed bool, err error)`，保留註冊新增／更新的 HTTP 201／200、通知及計數判斷。
- 使用者已確認 D3：補上 `ListUriLists(ctx, nfType) ([]Document, error)`，nfType 空字串代表列全部；保留 `GetUriList` 的單筆用途。
- 使用者已確認 D11：補上 `GetNfProfileByType(ctx, nfType) (Document, error)`；producer 查詢沿用 nfType equality、取第一筆、不加排序；查無 ErrNotFound，由 processor 維持 invalid_client。
- 使用者已確認 D6：`DeleteNfProfile(ctx, nfInstanceId) ([]Document, error)`；Mongo 實作保留 GetMany → 等 500ms → DeleteMany，processor 用原整組資料解碼／通知，查無回原本 404。
- 使用者已確認 D7／Patch：兩個 Patch method 改收 `json.RawMessage`，不經 models.PatchItem 重編碼；新增不含 DB 型別的 `PatchError`，保持 NF profile patch 失敗 400、讀回失敗 500，subscription 失敗 204。
- interface 不含 BSON／Mongo driver 型別、collection 參數、mongoapi 常數或 `ProblemDetails`。不得以裝入原始 Mongo filter 的 map 規避規則。
- 保留共同定義：`Document = map[string]interface{}`、`ErrNotFound`、`ErrAlreadyExists`、`DbType`／`DbTypeMongoDB`。沿用 map 的地方在 PR 列出。
- 錯誤使用 `error` 與 `errors.Is`；HTTP／ProblemDetails 轉換留在 processor，原本只 log 的路徑維持原行為。
- 使用者已確認 D5 的錯誤分類：以不含 DB 型別的 `InvalidQueryError` 包住原 filter 錯誤並保持文字；processor 用 `errors.As` 回原本 400，DB 錯誤維持 500。不新增驗證或修改原本容錯。
- 業務程式只依賴 interface／factory；只有 `internal/db/mongodb/` 可 import mongoapi 或 Mongo driver。既有轉換工具及相關測試須配合搬遷。
- 使用者已確認 D4：由 `NrfApp` 持有 factory 建立的 DB interface 實例，Processor 使用同一個實例；Context 的 DB 函式／helper 透過參數接收 ctx 與該 interface。保留現有 Context singleton，不新增 package 全域 DB 變數，也不在 singleton 內新增 DB 欄位。

## 第一階段行為限制（§1、§5.3、§6）

- collection 保持 `NfProfile`、`Subscriptions`、`urilist`；document schema、API 回傳／狀態碼／通知、URI list 去重與順序均保留。
- `buildFilter`、`complexQueryFilter` 及其 BSON helper 搬入 Mongo 實作，透過 `NfDiscoveryQuery`／`SubscriptionMatch` 傳業務條件。
- D12：daceecf 的四個既有 index 全部搬到 `mongodb.NewNrf`，保留個別錯誤後繼續建立的行為；不額外新增其他 index。
- config 改為 `configuration.db.type`／`db.mongodb.{name,url}`，由 `dbfactory.NewNrfDb` 建立。使用者已確認 D9：舊 `MongoDBName`／`MongoDBUrl` 保留一個 release；新 `db` 區塊存在時優先使用並完整驗證，新格式有錯直接回報、不 fallback。只有未設 `db` 才從舊欄位建立設定並 log deprecated warning。
- DB 須在使用它的 Context／Processor 前建立；D12 的正常關機保留 registry，不呼叫 DeleteAllNfProfiles，等服務／sweep goroutines 結束後 Close。DeleteAllNfProfiles 只保留為明確操作。
- 使用者已確認 D1：依 §6.3 的階段性例外，第一階段在 Mongo 實作內封裝舊 `mongoapi.SetMongoDB` 全域 client；第二階段才換連線實例。此項不再待確認。
- 不提前把其他 CRUD 改寫為第二階段原生操作、原子 upsert、`$addToSet`、transaction、額外連線參數或 PostgreSQL；D12 明確保留 daceecf 已有的原生 heartbeat 原子操作，只搬進實作層，不退回非原子流程。不順便修 patch／PUT 的既有行為。
- D7／Subscription 是使用者已核准的行為修正例外：CreateSubscription 遇重複 ID 時不修改既有資料，回 ErrAlreadyExists；processor 維持 500。不可再使用舊 Post 先更新再回錯的行為；PR 與 contract／mock 測試須明列並驗證此修正。
- D5 型別已確認：工作計畫的 33 個具名 []string 欄位與七種 SubscriptionMatch 業務比對，保留 nil／空值／多值、順序、錯誤後繼續及重複結果。
- D8／D12：先建 DB；index 失敗只 log；後續初始化失敗 Close、不 Drop；正常停服務、保留 registry，等 goroutines 結束後 Close；清理使用 context.WithoutCancel，不加 timeout 設定。
- D10 已確認：直接按計畫書做 NRF，不等待 M1；整合驗收要求保留。

## 驗證與交付（§7、§8）

- contract suite 只透過 interface 驗證；每個 method 覆蓋適用的正常、查無、upsert 等語意。
- Mongo 實作跑 contract suite，另涵蓋 discovery／complex query、JSON Patch、URI list 等；`MONGODB_URL` 未設定則明確 skip。
- NF 單元測試用 `go.uber.org/mock` 產生的 mock；檢查 `go generate` 後無 diff。
- 配置 depguard；CI 依計畫提供 MongoDB 7、lint、`go test ./...` 與 mock 同步檢查。
- 完成 NRF repo 內的 import 隔離與新舊 config 驗證。整套 `test.sh` 及 DB 匯出比對屬整合驗收；環境缺少時記錄待驗證，不擴大修改其他 NF 或宣稱全數通過。
- NRF 的 interface、實作、接線、contract、mock 在同一個 NRF PR 交付；開 PR／對外傳訊仍須有使用者指示。

## Git 基準與提交（使用者 2026-11-28 更正）

- 開發基準固定為 `daceecf54640580d18074479608b9058ca3fbc94`；使用獨立 `feat/nrf-db-abstraction` branch 與可審查的 commit，不在 main 直接開發。
- 舊實作以 `backup/nrf-db-abstraction-ddaae41` snapshot commit 保存；移植保留新基準的變更，不丟棄原工作。
- 新版 heartbeat、原子 DB 操作、index 與關機不 Drop 的差異需依使用者新決議處理，不能直接沿用舊基準的假設。
- 舊版 42 個測試不代表新基準驗證通過；完成移植後重新驗證並記錄尚未執行項目。
- D12 已確認：以 daceecf 的既有行為為準，保留 heartbeat 原子操作與四個 index、關機不清空 registry；新增 DB 存取納入業務 interface，既有原生操作只搬入 Mongo 實作，不退回非原子流程。此決議優先於上方舊 D8 的 Drop／單 index 敘述。
