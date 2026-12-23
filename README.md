# MCP-Local Rust

Windows x64 原生桌面、STDIO 與 Streamable HTTP MCP 服務，使用 Rust、官方 Rust MCP SDK 與 Slint Fluent。

## Gemini 網頁版

1. 在「連線設定」確認已儲存的授權資料夾。Gemini 初次配對採唯讀模式，可讀取所有已儲存的共享根目錄，沿用排除清單、讀取限制與回傳防護。
2. 在「Gemini」輸入 ngrok 免費網域（例如 `example.ngrok-free.dev`）及 [Authtoken](https://dashboard.ngrok.com/get-started/your-authtoken) 本身，按視窗右下角的「啟動 Gemini」。程式透過 Rust SDK 直接接收 HTTPS 通道請求，不在本機開放 TCP 連接埠。通道成功建立後，網域與金鑰由 Windows DPAPI 加密，獨立保存於 `%LOCALAPPDATA%\MCP-Local-Rust\gemini.dpapi`。ChatGPT 設定仍使用 `settings.json`。
3. 按「複製網址」，在 Gemini 的連接器新增 MCP 伺服器，貼上 `https://<網域>/mcp`。用戶端 ID 與密鑰留空，由 Gemini 動態註冊。若 ngrok 顯示訪問提示，先核對網域再繼續。
4. 僅在自己從 Gemini 發起的授權流程中，確認網址是自己的 ngrok 網域，回到桌面按「複製配對碼」。在授權頁貼上並同意。配對碼有效 5 分鐘，只能使用一次，重新複製會使前一組失效。請勿將 Authtoken 或 ChatGPT 金鑰填入 Gemini。

### 分別設定 ChatGPT 與 Gemini

在「權限模式」選擇各平台的唯讀（22 個工具）、開發控制（34 個工具）或主機控制（36 個工具）。ChatGPT 使用「儲存設定」。Gemini 完成配對後，使用「套用並重連 Gemini」或離線時的「儲存 Gemini 權限」。如果一般設定有未儲存的變更，請先儲存。兩個平台共用共享資料夾和安全政策，各自維護安全通道及工作階段。

開發控制可透過 Windows Sandbox 讀寫共享資料夾。主機控制直接以目前 Windows 使用者執行命令，可使用其網路、檔案與憑證，沒有 VM 隔離。切換至控制模式須在桌面確認。變更 Gemini 模式會終止該平台的舊工作階段，已連線時會以新模式重連。權限只適用於目前配對，隨權杖更新與程式重啟保留。若要註冊新連接器，請先切回唯讀或解除配對。解除配對會停止 Gemini 連線並清除該配對的權限。

主機控制模式下，可在既有的 Gemini 連接器按「連結」。授權頁開啟後，回到 MCP-Local「連線設定」的「Gemini」按「核准重新授權」，核對視窗和瀏覽器顯示的短碼。核准後，在同一瀏覽器頁按「繼續連線」。每次請求有效 5 分鐘，短碼只供核對。

授權採 OAuth 授權碼與 PKCE S256，限定 Google 的回呼網址。每次只保留一組配對。程式以 Windows DPAPI 加密保存用戶端註冊資料、權杖雜湊及授權範圍識別值，檔案為 `%LOCALAPPDATA%\MCP-Local-Rust\gemini-pairing-v1.dpapi`。存取權杖有效一小時，Gemini 可用更新權杖換發，成功後舊權杖失效。伺服器不設定配對閒置期限。

「停止 Gemini」只關閉通道。重開程式或電腦後，在同一 Windows 帳戶、網域及共享範圍下可沿用配對。變更共享根目錄、排除清單或允許的檔案類型時，舊配對不適用於新範圍。若要撤銷授權，在「Gemini」按「解除配對」，保留 ngrok 金鑰及自動連線設定。首次使用或 Gemini 端已失去授權時需重新配對，必要時移除舊連接器再新增。請求監控以 Gemini 標記來源，傳輸途經 ngrok 和 Google。

視窗右下角可分別啟停 ChatGPT 和 Gemini。首次成功連線後，可在「啟動與背景執行」勾選「程式啟動時自動連線 Gemini」。此選項立即保存於 `%LOCALAPPDATA%\MCP-Local-Rust\gemini-autostart.json`，下次開啟桌面時自動啟動 ngrok 通道並載入已保存的配對。若已啟用 Windows 登入啟動，登入時也會套用。匯入設定快照時不會自動連線。

程式未執行時，可用 `mcp-local-rust.exe --start-gemini` 開啟桌面並使用已保存的網域與金鑰啟動 Gemini 通道。此參數只適用於這次啟動，ChatGPT 仍依原有自動連線設定執行。

## 建置與啟動

使用 Cargo.toml 指定的最低 Rust 版本或更新版本，以及對應的 Windows C/C++ 工具鏈。在一般 Windows 終端機執行測試，格式解析測試需要建立 AppContainer。

```powershell
$env:CARGO_TARGET_DIR = Join-Path ([IO.Path]::GetTempPath()) 'mcp-local-rust-build'
cargo test --locked
```

無參數啟動桌面。指定 `--root` 啟動 STDIO，或使用原版 Base64 格式的 `--workspace-settings` 與 `--reader-settings`。桌面使用 `%LOCALAPPDATA%\MCP-Local-Rust`。`--import-settings <快照副本>` 從原版 v0–v8 的相容一般設定載入草稿。v0–v6 與已退場的 `full_control` 會載入為唯讀。匯入保留 Rust 桌面的既有 DPAPI 密文，儲存時依相同的模式確認流程處理。

桌面儲存時比對設定檔版本。磁碟版本有變更時，可重新載入一般設定，已輸入的 API 金鑰仍留在表單。重連前會再核對磁碟版本與表單。若有新的編輯或磁碟更新，請確認設定後重新啟動連線。

已保存自動連線設定時，手動開啟桌面與登入啟動都會經過相同的連線檢查後自動連線；匯入設定快照不會觸發連線。登入自啟動設定預設關閉。啟用需有可用的 DPAPI 金鑰，並在目前使用者的 Windows 本機設定目錄執行。桌面以最低權限註冊自己的 Windows 工作排程，工作只指定原生執行檔、工作目錄與固定登入參數。程式會保留設定不符的同名工作。登入後可從系統匣或再次啟動桌面開啟同一視窗，使用原有啟停與監控。匯入快照只載入草稿。正式登入及取消排程的實機驗收仍待完成。

手動或自動啟動 ChatGPT、Gemini 後，兩個平台各自處理意外斷線。完成資源與安全通道清理後，可重試的失敗會依 5、15、30、60、300 秒等待，每次浮動 ±10%，之後持續以 300 秒為基準。按對應平台的停止按鈕可取消等待。登入啟動與自動連線選項只控制下次啟動。重試時會重新核對設定，若有未儲存的編輯、設定衝突或安全異常，請先在本機處理。

ChatGPT 每 10 秒檢查本機通道的 `/readyz`，連續 6 次失敗才重建通道。供應商啟動失敗、診斷失敗或執行結束也會重試。未通過本機驗證、未確認啟動就逾時或未確認清理時停止。Gemini 使用 ngrok 心跳，75 秒未收到有效心跳或發生可辨識的網路中斷時重試。TLS 驗證失敗、服務端拒絕授權或網域、解除配對及配對權限變更時不會沿用舊連線重試。睡眠喚醒與網路切換後沿用相同檢查。兩個平台都需要主程式持續執行，重連不會重播已中斷的請求。

通道啟動前會依隨附供應商版本檢查識別碼：`tunnel_` 後須為 32 個小寫英文字母或數字。

## Windows 部署

本機交付使用 PowerShell 7.2 以上執行 `pwsh -File ./Update-Windows.ps1`。腳本以鎖定相依版本建置 Release，沿用打包檢查後更新根目錄的 EXE 和 SHA256SUMS.json。執行中的舊版會繼續運作，待下次啟動套用新版。可用 `pwsh -File ./tests/update-windows.ps1` 在暫存目錄測試交付及失敗回復。

以預設功能建置 x64 Release，再將成品打包到已有的專案外目錄。MSVC x64 目標預設靜態連結 C 執行階段。打包會檢查 x64 PE 標頭，拒絕含 CLR 執行階段標頭的執行檔。部署包包含原生執行檔、專案授權、`THIRD-PARTY-LICENSES.txt` 與 `SHA256SUMS.json`。授權彙整以 Windows x64 GNU／MSVC 的預設相依圖為準，保留上游授權文字與聲明。變更 `Cargo.toml` 或 `Cargo.lock` 後須更新對應聲明及以 LF 正規化後的 SHA-256。打包會拒絕版本不符的授權文件。

加上 `-VendorArchive` 可納入已取得的 [OpenAI 官方 Windows x64 v0.0.14](https://github.com/openai/tunnel-client/releases/tag/v0.0.14) ZIP。打包全程離線，核對官方 ZIP 及其每個檔案的 SHA-256，並在完成前重讀輸出驗證。輸出 ZIP 已存在時會停止。

```powershell
.\Package-Windows.ps1 -Executable "$env:CARGO_TARGET_DIR\release\mcp-local-rust.exe" `
    -OutputZip 'C:\deploy\MCP-Local-Rust.zip'
```

解壓後直接執行 `mcp-local-rust.exe`。含通道的封包會保留 `third_party\tunnel-client` 子目錄及官方授權、NOTICE、SPDX。桌面連線會驗證 `tunnel-client.exe`、`cloudflared.exe` 及其 manifest，並在執行通道前套用 Windows Job Object。可由 PowerShell 執行 `(Start-Process .\mcp-local-rust.exe -ArgumentList '--verify-vendor' -Wait -PassThru).ExitCode` 檢查部署目錄。退出碼 `0` 代表三個通道檔案通過驗證，此命令不執行通道。唯讀 STDIO 可使用一般部署包。

## 功能狀態

唯讀服務註冊原契約的 22 個工具。`workspace_info` 列出可用格式與限制，`server_diagnostics` 回報工具註冊與模式狀態。圖片、文件、封存檔及影音解析程序在無網路能力、禁止子程序的 Windows 低權限 AppContainer 中執行。父程序確認容器權限與 Job Object 後，才經私有管線送入有上限的位元組快照。解析結束時清除當次容器，隔離建立或清理失敗時回報 `FORMAT_ISOLATION`。

桌面請求監控從 STDIO 傳輸擷取工具呼叫及回應，近期紀錄保留於記憶體。主視窗和獨立監控都顯示 STDIO 接入狀態，以及目前保留、成功回應與失敗的紀錄數。兩個視窗共用最近 60 分鐘的擷取請求曲線。收到工具呼叫時計一次，回應與明細淘汰不影響已計入的次數。曲線只在有請求的分鐘顯示資料點，閒置分鐘留白。將游標移到有資料點的分鐘可查看次數。暫停期間停止計數，清除紀錄或重新啟動桌面後重新累計。篩選只影響列表顯示。進階檢視顯示目前的累計計數、已接入服務的模式與版本，以及選取紀錄的擷取註記。可搜尋、暫停、清除，並檢視、複製或匯出選取的紀錄。匯出保留該筆紀錄擷取時的權限模式。獨立監控和監控診斷沿用相同主題。

系統匣提供開啟主視窗、請求監控、啟動／停止連線及三種模式切換。模式切換沿用本機確認、儲存與清理後重連；清理失敗不重連。主視窗最小化或關閉時可縮到系統匣。系統匣未就緒時，視窗保留在工作列，收到 Windows 的工作列建立通知後會重新註冊圖示。

監控診斷顯示桌面與已接入 STDIO 程序各自的啟動識別、時間、PID、編譯器及目標平台。來源 SHA-256 在建置時從 Cargo 設定、build.rs、src、ui、assets、contracts 與本機 vendor 內容計算並嵌入；不以磁碟版本推定正在執行的版本。未接入或無法讀取後端識別時顯示空值。這些識別不代表執行檔簽章或遠端認證。

Windows 高對比優先於手動淺色／深色，並同步套用至主視窗、獨立監控及關於視窗。高對比使用 Windows 系統色和高對比選取色。JSON 保留文字、選取與搜尋，語法字色改用系統文字色。退出高對比時恢復工作階段中的主題選擇。控制項沿用鎖定版本的 Slint Fluent 元件。

SQLite 需要 Windows 內建元件提供受限的記憶體快照 API。虛擬資料表模組全程停用。含 FTS、R-Tree 或 Geopoly 的資料庫仍可讀取一般表，排除虛擬表及其內部表。無法辨識虛擬表的內部表規則時會拒絕快照。

AVIF 支援有界單張解碼，包括直接由 AV1 圖塊組成的格狀影像、整張透明度影像和逐塊透明度。色彩和透明度格各最多 64 塊，圖塊在裁切前的像素總數也受原圖像素上限約束。多幀和不支援的衍生結構會被拒絕。

側邊欄安全中心旁的總開關立即套用回傳防護，關閉時保留原有處理方式與規則。「防護設定」可選擇遮罩文字或阻擋回傳，並編輯敏感資訊規則。這些編輯按「儲存變更」後套用。安全中心顯示 MCP 的連線確認狀態。「安全事件」保留 SHA-256 事件鏈。桌面透過 Ed25519 簽署的共享記憶體傳遞政策，並以 HMAC 驗證執行層回報。

桌面預設唯讀。從「權限模式」切換至開發控制時，儲存前會顯示 VM 可直接讀寫的資料夾並要求確認。已連線時儲存新模式會先停止舊連線及工作階段，再重連。開發控制以簽署的本機安全連線啟動 34 個工具，通道的 Windows Job 外另有 VM 守護程序。服務與守護程序認證後比對同一份共享範圍及讀取設定。通道停止時須確認 Job 和 VM 均已清理。

主機控制服務註冊 36 工具契約、檔案操作、PowerShell 工作階段、stdin、輸出分頁、終止、關閉及檔案匯出。主機程序以目前未提升權限的使用者執行，沒有 VM 隔離。啟動時僅繼承明列的一般 Windows 環境（包含 PATH、PATHEXT、使用者與安裝位置、PSModulePath），不傳入任意 API 金鑰或工具注入變數；固定 COMSPEC，TEMP／TMP 指向工作目錄。以 Windows 內建 PowerShell 的 `-NoProfile -NonInteractive -EncodedCommand` 執行；程序先暫停並納入 Job，複核簽署的安全通道與政策後才恢復。Job 提供 32 個程序及 4 GiB 合計記憶體上限，禁止 breakaway，關閉時終止其所有程序。每個連線同時最多一個主機工作階段，最多保留 16 筆記錄，已停止記錄於 15 分鐘後可回收。單次 stdin 上限 4096 bytes，輸出上限 1 MiB，存活期限 1–3600 秒；stdin 阻塞、取消、逾時及無法確認清理時失敗關閉。

主機命令與 stdin 在實際使用前會複核安全通道與政策，檔案變更在提交前也會複核；失去安全通訊或關閉連線時終止工作階段。回傳防護先檢查完整輸出，再依 Unicode 字元分頁，送出前再次核對政策版本。終止與關閉工具同樣需要可確認的安全連線。

本機安全通訊未能確認時，請求收到 `SECURITY_CHANNEL_UNCONFIRMED`。ChatGPT 與 Gemini 手動連線及自動連線時，都會等待暫時忙碌的安全通道。通道運作期間發生心跳逾時時會暫停放行並取消現有控制工作。桌面重新確認政策與稽核紀錄後更新心跳，執行層收到同一連線的新有效心跳才恢復放行。主機控制可建立新的工作，遭取消的開發 VM 工作階段需要重新連線。簽章、政策或事件完整性發生異常時須在本機復原。桌面只回收已關閉或已確認結束的執行層回報槽。敏感內容阻擋使用 `SECURITY_RESPONSE_BLOCKED`，無法完整掃描使用 `SECURITY_RESPONSE_SCAN_FAILED`。

三種模式均提供桌面、CLI 與通道入口。主機控制仍必須接入簽署的本機安全通道。桌面從其他模式切換為主機控制會要求本機確認。`mode_ready` 反映本機後端前置檢查；它不代表正式遠端或完整實機驗收已通過。開發模式診斷會檢查 Windows Sandbox CLI 的可信安裝位置，後端缺失時回報不可用，沒有主機 fallback。

Windows 工作排程器另有離線測試 `startup::tests::task_scheduler_validates_xml_without_registering_a_task`，只以 `TASK_VALIDATE_ONLY` 驗證 XML 與 Windows 正規化後的所有權比對，並確認隨機測試名稱前後均不存在，不建立或刪除工作。測試需在一般 Windows 使用者環境執行；VM 守護程序的合成測試還要求測試程序不在禁止 breakaway 的外層 Job 中。測試資料目錄須在專案外，且不可位於 `.codex` 等既有路徑封鎖範圍。

開發 VM 從 Windows 安裝位置偵測唯讀工具鏈，驗證映射範圍與檔案別名。`start_process` 在背景啟動 VM 前即可回報已驗證的映射。VM 內的固定轉接程式使用 Windows 內建 PowerShell。主機端由 Rust 驗證路徑，並透過授權映射根交換有上限的封包。本機 HMAC 管線以工作階段 ID 驗證輸入、輸出和停止請求。服務端以 UTF-8 串流解碼輸出，依 Unicode 字元位置分頁。回傳防護啟用時會先檢查完整輸出，再取分頁。確認停止後可讀取已保存的輸出與結束狀態，也可匯出工作目錄內的 UTF-8 檔案。

Slint 採用 Royalty-free Desktop、Mobile and Web Applications License v2.0，桌面程式的「說明 → 關於 MCP-Local」提供官方 `AboutSlint` 標示。 [Slint 授權條款](https://github.com/slint-ui/slint/blob/v1.19.0/LICENSES/LicenseRef-Slint-Royalty-free-2.0.md)

## 本機 CLI 與一般設定回復

`--connect [--access-mode read_only|developer_control|host_control]` 使用 Rust 自己保存的設定啟動前景連線，模式覆寫只影響此次連線。沒有已保存金鑰時，可從本機主控台隱藏輸入，僅用於此次連線。前景模式也會自動重試，輸入 `stop` 或 Ctrl+C 可停止連線或取消等待。CLI 不接受命令列明文金鑰。

`--set-access-mode <模式>` 保存 Rust 本機模式。已有 Rust 桌面時，請求交給該桌面，依相同確認及清理後重連流程處理；未完成的表單編輯不會被覆蓋。CLI 只在確認設定已保存後回報成功，遠端可用性仍需另外確認。

設定變更前，Rust 在自己的 `settings-backups` 目錄保留最多五份一般設定快照，不包含金鑰或 DPAPI 密文。快照可透過 `--import-settings` 載入草稿；保存時仍保留現有 Rust 金鑰。無法辨識或已被修改的備份檔保留，不納入自動輪替。

舊版電源模式不提供啟用入口。若發現既有 `power-runtime.json`，通道啟動會停止，直到本機使用者明確執行 `--recover-legacy-power <日誌路徑>`。此命令只回復已結束程序留下的有效交易：保留使用者後來選取的電源設定，失敗時保留日誌；會修改系統電源及刪除已回復的交易日誌，不能作為一般無副作用診斷。一般設定匯入不執行電源回復、不讀取舊版憑證，也不啟用已廢止的第四模式。

`tests/compare_legacy.py` 是可選的新舊程式差異驗證工具，僅使用暫存合成資料及獨立設定目錄。舊版 Python 僅供測試比較，Rust 正式執行不依賴它。比較仍須區分隨機識別碼、檔案存取時間及解析器／圖片編碼差異。
