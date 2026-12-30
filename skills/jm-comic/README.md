# JM 本子技能 v1.2.0（QQ Agent 强化版）

本技能由 `jm-comic-studio` 核心引擎驱动，针对 `qq-agent-jm-comic` v1.1.0 做了全面缺陷修复、安全审计加固与功能升级（7 轮独立只读审计收口）：

- **实锤缺陷全修复**：代理测速 `raceRoutes` / `probeProxy` 修复（`useProxy=false` 严格强制直连）、段数公式剥离扩展名（JM456993 16/16 精确还原）与跳过 `.gif`、多话本子 `chapterId` 修复、黑白灰度漫画 PDF 花屏修复、`AbortController` 真正取消超时任务、路由缓存代际定序。
- **双阶段加解密链路**：
  - **阶段一（默认开启）**：拉取图片后立即 AES-256-GCM 加密写入临时保险箱（磁盘零明文残留）→ 打包前验签解密精确还原 → 一步直出 sRGB 完整文件；
  - **阶段二（可选）**：默认直接发送正常完整 PDF/CBZ/ZIP（`protection=none`），可选开启 `zip-pass`（标准口令 ZIP，默认纯 ASCII 口令）或 `jmpack`（AES-256-GCM 容器 + 可选脱敏命名/白名单伪装后缀）并支持 `jm_decrypt` 会话隔离解密与 `offline-decryptor.html` 离线解密。
- **四个工具**：
  - `jm_search`：关键词搜索，支持 `page` 翻页与 `sort=mr/mv/mp/tf` 排序；
  - `jm_info`：查询车牌详情（标题、作者、话数、页数、标签），不触发下载；
  - `jm_download`：支持 `chapters`（如 `"2"` / `"1-3"` / `"all"`）、`pageRange`（如 `"1-80"`）、`format`（`pdf`/`cbz`/`zip`/`raw`）、超体积自适应降质与自动分卷发送；
  - `jm_decrypt`：仅按本会话生成的文件 ID 解密（拒绝宿主机任意路径），外发需显式开启 `allowDecryptSend`。
- **安全落盘与防误触**：同目录独占临时文件 + `fstatSync`（兼容 `BigInt`/`number`）长度核验 + 硬链接原子发布（27/27 写盘故障零残件回滚）；强身份重验补偿清理（每次删除前 5 重校验 + 分层退避节流）；疑问/否定句不误触发下载；托管目录清扫拒绝联接与未知目录。

## 安装 / 升级（QQ Agent v0.3.1+）

1. 将 `jm-comic/` 整个目录放入 `<QQ Agent>/skills/jm-comic/`（从 v1.1.0 升级直接覆盖即可）
2. 首次安装请在 QQ Agent 根目录执行：`npm install sharp`
3. 控制台「技能」页签勾选启用「JM 本子（加密中转强化版）」，并在设置里按需填写 `allowedGroups`（群聊白名单，留空仅私聊生效）。
