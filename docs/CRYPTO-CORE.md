# NerdMail Crypto Core v2（框架草案）

状态：框架设计，未定稿。v2 吸收了三份独立审计的结论（密码学构造 / Agent 授权与链时间 / DKIM·WASM·威胁模型），并按以下新前提改写：

- 客户端协议是 **JMAP + NerdMail 扩展**，DKIM 由平台按需签名；
- 客户端代码从 **GitHub 签名发布**校验；
- 设备上**不持有 Root Seed**，只持有定期过期的设备密钥，到期即退出登录。

---

## 0. 范围与信任模型

### 0.1 参与方

| 参与方 | 信任 | 持有 |
|---|---|---|
| Root 持有者（用户本人） | 可信 | Root Seed：冷备份助记词，或由 Passkey 解锁的密封副本 |
| 已登录设备（NerdMail 客户端） | 可信，但**有期限** | 设备密钥，以及到期前所需的 epoch 私钥和 DKIM 周期密钥 |
| GitHub 发布身份 | 可信（代码来源） | 发布签名；Sigstore 身份 + 固定的发布公钥 |
| Serverless 平台（Worker / R2 / D1 / DO） | 不可信 | 公钥、密文、已签名的清单与日志 |
| 发信中继 | 不可信 | 外发明文与信封 |
| DNS 托管方 | 不可信，应与平台分离 | DKIM / MX / SPF 记录 |
| AI Agent 等助手 | 部分可信，限定范围与期限 | 区块锚定的子密钥 |
| 以太坊信标链 | 时间与锚点来源（sync committee 诚实假设） | — |

### 0.2 设计目标

- G1 默认端到端：存储的数据平台不可读。例外见 L1、L2、L6。
- G2 平台上的解密只有两种：搜索（只释放本次查询命中的分片 DEK）和 DKIM 签名（只释放单个周期的签名密钥）。每次由客户端通过棘轮通道按需释放。
- G3 AEAD 套件可替换。所有密文统一使用 NMC 容器，并且带来源签名。
- G4 后量子：KEM 统一为 HPKE `MLKEM768-X25519`。
- G5 设备、Agent、收件密钥、DKIM 全部以 slot 计时，过期判断只需一次整数比较。
- G6 自签 DKIM，确定性轮换，按期吊销。吊销后再延迟一段时间公开私钥，以保留可否认性。
- G7 纯 WASM 核心，不调用也不兼容 WebCrypto。

### 0.3 固有限制

在"平台不可信"的前提下，以下限制任何方案都绕不开：

- **L0 代码交付**。客户端是 Web SPA，由 Service Worker 对照 GitHub Release 的 digest 和 release_key 签名做校验（§3.2）。首次加载是 TOFU，之后平台替换代码只能被检测，无法被阻止（W1–W5）。Worker 运行的代码无法远程证明。
- **L1 入站明文**。SMTP 投递到 Worker 时是明文。入站邮件的机密性和完整性取决于写入那一刻 Worker 是否诚实。
- **L2 外发明文**。外发 MIME 以明文经过 Worker 和中继，包括定时发送期间暂存的已签名 MIME（§11.5）。
- **L3 释放期内存**。能力释放期间，平台运行时可以读取 Worker 内存，包括 WASM 线性内存。WASM 句柄模型只是防误用的卫生措施，不是对平台的安全边界。
- **L4 已交出的无法收回**。Agent 或设备已经拿到的明文、DEK、密钥无法收回。到期失效只对到期之后的新数据在密码学上生效。
- **L5 DNS 与中继**。DNS 控制者可以绕过所有 DKIM 密钥，直接发布伪造的公钥或改写 MX。中继能看到并可能改写外发邮件。要求：DNS 与平台分属不同提供方，启用 DNSSEC 和注册商锁，客户端定期复核记录（§11.6）。
- **L6 元数据**。对象数量、大小（padding 后的档位）、时间、JMAP 的 mailbox 归属与 keyword、SMTP 信封、搜索命中的访问模式，平台都可见。

---

## 1. 已定决策

| # | 决策 | 选定 |
|---|---|---|
| D1 | 解密位置 | 默认在客户端；仅搜索和 DKIM 在平台上解密 |
| D2 | 释放粒度 | 搜索：只释放命中分片的 DEK。DKIM：只释放单个周期 P 的密钥，周期约 27.3 小时 |
| D3 | KEM | HPKE `MLKEM768-X25519`（kem_id `0x647A`），出自 draft-ietf-hpke-pq-05 |
| D4 | AEAD | 默认 XChaCha20-Poly1305，可选 AES-256-GCM（fixslice 常量时间实现），白名单签名 |
| D6 | 链数据 | 常规读取走 REST（至少 3 个端点，2-of-3）；锚点相关走轻客户端 |
| D7 | 计时 | slot |
| C1 | Agent 窗口 | `k = 8`（256 slot ≈ 51.2 分钟） |
| C2 | 索引压实 | 客户端在线时合并 |
| C3 | DKIM 算法 | Ed25519（确定性派生）+ RSA-2048（登录仪式时预生成）双签 |
| C5 | 收件 epoch 密钥 | 随机生成，备份封装给 ARCH |
| C7 | 提前撤销 | 软撤销，通过签名日志实现 |
| E0 | 实现 | 纯 WASM（Rust → `wasm32-unknown-unknown`） |
| J1 | 协议 | JMAP（RFC 8620 / 8621）+ WebSocket（RFC 8887）+ NerdMail 扩展 `urn:nerdmail:params:jmap:crypto` |
| J2 | DKIM 签名位置 | Worker 端，每封邮件按需释放单个周期的密钥 |
| J3 | 代码来源 | Web SPA；Service Worker 通过 `api.github.com` 读取 Immutable Release 的 asset digest，并验证 release_key 签名 |
| J4 | 设备密钥 | 由 IK 签发，带过期时间；到期即退出登录；设备不持有 Root Seed |
| ◇ | DKIM 周期 | `d = 13`（27.3 小时） |
| ◇ | 吊销宽限 | `G_REV = 2^16` slot（9.1 天） |
| ◇ | 设备寿命 | 对齐到 inbox epoch，`not_after = (e + 2) << 16`，即 9.1–18.2 天 |

◇ 表示 v2 新引入、按推荐值预选的参数，可以调整（见文末"需确认"）。

---

## 2. 常量与时间代数

```
GENESIS_TIME = 1606824023      # 主网信标链创世（Unix 秒）
SECONDS_PER_SLOT = 12 ; SLOTS_PER_EPOCH = 32

K_AGENT = 8       # Agent 窗口       2^8  slot ≈ 51.2 分钟
K_INBOX = 16      # 收件/索引 epoch  2^16 slot ≈ 9.10 天
K_DEV   = 16      # 设备寿命单位（与 inbox epoch 对齐）
D_DKIM  = 13      # DKIM 周期        2^13 slot ≈ 27.3 小时
G_REV   = 2^16    # DKIM 周期结束 → 吊销 TXT
G_PUB   = 2^16    # 吊销 → 公开私钥（大于 TTL + serve-stale 余量）
LEAD    = 2^13    # 新 selector 至少提前一个周期发布
```

```ts
const slotAt = (unixSec: number) => Math.floor((unixSec - GENESIS_TIME) / 12);
const win    = (s: number, k: number) => Math.floor(s / 2 ** k);   // s >> k
const expired = (s: number, notAfterSlot: number) => s >= notAfterSlot;
```

**统一规则**：任何带期限的对象都存一个 `not_after_slot`，它必须对齐到所属周期的边界。判断是否过期只做一次比较 `s >= not_after_slot`，适用于设备证书、Agent 授权、DKIM 周期和清单时效。Agent 窗口另外要判断成员关系 `w_first ≤ s>>8 ≤ w_last`，同样是整数运算。

- missed slot 不影响计算。slot 按 Unix 时间定义，与闰秒无关。
- 当前 slot 约 1.56×10^7；`s >> 8` 的计算在 int32 范围内安全约 800 年。

**示例**（2026-11-08 08:18:35 UTC，unix 1794125915）

```
s = 15,608,491   信标 epoch = 487,765
w = s>>8 = 60,970   e = s>>16 = 238   P = s>>13 = 1,905
24 小时 Agent 授权：w_first = 60,970，w_last = 60,998
  not_after = 60,999 × 256 = 15,615,744
  （按窗口取整后实际剩余约 24 小时 10 分；起点向前覆盖约 34 分钟）
设备登录：not_after = (238 + 2) << 16 = 15,728,640（约 16.7 天后）
```

---

## 3. 原语、编码与标签

### 3.0 注册表

**HPKE**（RFC 9180 + draft-ietf-hpke-pq-05）：

- KEM `0x647A` MLKEM768-X25519：Npk 1216 B，Nenc 1120 B，Nsk 32 B（种子格式），没有 Auth 模式。
- KDF `0x0001` HKDF-SHA256；`0x0011` SHAKE256 预留。
- 包装 DEK 用的 AEAD：`0x0003` ChaCha20Poly1305。整套组合与草案测试向量 A.5 一致。
- 实现时固定 draft-05 的码点和向量，不与旧码点的实现互通。

**NMC 负载 AEAD**：

| suite | 算法 | nonce 构成 | 状态 |
|---|---|---|---|
| `0x0002` | XChaCha20-Poly1305 | 19 B prefix ‖ u32 ctr ‖ last | 默认 |
| `0x0001` | AES-256-GCM（fixslice） | 7 B prefix ‖ u32 ctr ‖ last | 可选 |
| `0x0003` | AES-256-GCM-SIV | 同 0x0001 | 预留 |
| `0x0004` | AEGIS-256 | — | 预留 |

**签名**：Ed25519，严格验证（拒绝非规范的 S 和小阶点）。`sig_alg` 字段为 ML-DSA-65 混合签名预留。

**哈希**：SHA-256。**编码**：确定性 CBOR（RFC 8949 §4.2.1）。

### 3.1 记号与域分离（修复审计中的歧义问题）

```
KDF(ikm, label, f1, f2, …; salt = ∅, L = 32)
  := HKDF-SHA256(ikm, salt, info = CBOR(["nm/v1/" ‖ label, f1, f2, …]), L)

SIG(sk, type, obj)  := Ed25519.Sign(sk, CBOR(["nm/v1/sig/" ‖ type, obj]))
H(type, obj)        := SHA-256(CBOR(["nm/v1/h/" ‖ type, obj]))
```

- info 一律使用 CBOR 数组编码，从根本上消除变长字段直接拼接带来的歧义。
- 每类签名都有独立的 type 标签：`manifest`、`log`、`dev`、`grant`、`nmc`、`release`、`ratchet`。
- 符号重命名：`RS` = Root Seed，`anchor_root` = 信标 checkpoint root，`Rt` = Merkle 右子节点。

### 3.2 代码交付（L0，由 GitHub 校验）

**发布流程**

- GitHub Actions 从 tag 出发做可复现构建，产物包括：
  - `nmcore.wasm`（simd 与 nosimd 两个版本）
  - `nmlc.wasm`（BLS/SSZ，只给 DO 和客户端的轻客户端用）
  - 客户端 bundle
  - Worker bundle
- 构建产物上传为 GitHub Release asset，并开启 **Immutable Releases**，发布后 asset 不可替换。
- GitHub 在上传时自动计算每个 asset 的 `digest`（`sha256:…`），可以通过 Releases REST API 读取。
- 同时生成 `release.json = { version, artifacts: [{ path, sha256 }], sw_sha256 }`，并附两份签名：
  - `actions/attest-build-provenance`：Sigstore 证明，写入 Rekor；
  - 固定的 `release_key`（Ed25519，离线保管）：`SIG(release_key, "release", release.json)`。这样即使 GitHub 账号或 token 被盗，攻击者也没法单方面发布。
- 不使用 Actions artifact（`/actions/artifacts`）作为信任来源。它是 zip 包，默认 90 天后过期，`digest` 算的是压缩包的哈希，而且没有不可变保证。

**Web SPA + Service Worker 校验**

客户端是普通的 Web SPA，从平台域名加载。信任根是 Service Worker `sw.js`：

```
sw.js（自包含：内置 release_key 公钥、仓库名、一个纯 JS SHA-256，不依赖任何其他代码）

install:
  rel   = fetch("https://api.github.com/repos/<owner>/<repo>/releases/latest")   # CORS，免鉴权
  man   = fetch(rel.assets["release.json"].browser_download_url)
  check   SHA-256(man) == rel.assets["release.json"].digest
  check   Ed25519.Verify(release_key, man.sig)          # 双签：GitHub 与 release_key 都要对
  check   man.version ≥ 本地记录的最高版本               # 防降级
  for a in man.artifacts:
      body = fetch(a.path)                               # 来源随意：平台、GitHub、CDN
      check SHA-256(body) == a.sha256  → 写入 Cache Storage
  任一失败 → 不激活，保留旧版本

fetch（作用域内全部请求）:
  导航 / 脚本 / wasm / 样式  → 只从已校验的 Cache 响应；未知路径 → 403
  JMAP API（/jmap/*）        → 直通网络，并去掉响应中的 Clear-Site-Data
  响应附加 CSP: default-src 'none'; script-src 'self' 'wasm-unsafe-eval';
               connect-src 'self' https://api.github.com wss://<host>; frame-ancestors 'none'
```

- **频率**：每次 SW 唤醒最多查一次 GitHub API，结果缓存 1 小时。未鉴权的 API 每个 IP 每小时限 60 次，这个用量足够。
- **离线**：GitHub 不可达时继续使用已校验的缓存版本，不会降级为未校验代码。
- **Rekor**：SW 可以额外拉取 `/repos/<owner>/<repo>/attestations/sha256:<d>`，在 WASM 内验证 Sigstore bundle。v2 作为可选项，release_key 签名是必需项。

**SW 模型的固有弱点**（相对浏览器扩展；平台控制整个源）

| # | 弱点 | 后果 | 缓解 |
|---|---|---|---|
| W1 | **首次访问是 TOFU**：第一次加载的 `sw.js` 来自平台 | 平台对新设备下发恶意 SW，之后的所有校验都是假的 | 首次登录前，用户在 GitHub 上核对 `sw.js` 的 sha256；登录页同时显示本地算出的值（这个值本身也由平台提供，只是方便人工比对） |
| W2 | **平台可以随时推送新的 `sw.js`**：浏览器的 SW 更新检查绕过 SW 自身，旧 SW 无法拦截 | 恶意 SW 可以替换已校验的版本 | 被控页面监听 `updatefound`，拉取新脚本并与 `man.sw_sha256` 比对。不一致时立即调用 `nm_wipe_all()`、删除本地封装包并告警。这只能**检测**，不能阻止 |
| W3 | **强制刷新（Shift+Reload）会绕过 SW** | 页面直接由平台提供 | 设备材料在 IndexedDB 中用 Passkey PRF（UV 必须）封装，恶意页面必须先骗用户做一次 Passkey 验证 |
| W4 | **`Clear-Site-Data` 和清除站点数据会删掉 SW** | 回到 W1 | 对已登录设备：本地封装包消失后，客户端会要求重新执行登录仪式，用户应把这当成异常 |
| W5 | **页面是同源的** | 平台注入的任何同源脚本都能读写 IndexedDB 和 Cache | 只能靠 CSP 和 SW 拦截；W2–W4 一旦发生，这道屏障失效 |

结论：SW 方案把信任从"每次加载都信平台"降到"首次加载信平台，之后可检测"。它不等于独立分发。是否把 SPA 托管到平台以外的源，见 §17 Q6。

- 平台域名只用于 JMAP API 和静态资源中转；所有可执行代码必须经过 SW 校验。

**Worker**

- 由用户从同一个 release 部署。Worker bundle 的哈希公开在 `release.json` 里，但平台可以在运行时替换代码，这属于 L3。
- Worker 端点 `/.well-known/nerdmail/build` 报告的哈希只作参考，不构成安全依据。

**兼容性**：第三方 JMAP 客户端无法解密 NerdMail 的数据，必须使用 NerdMail 客户端。

### 3.3 WASM 核心

**构建**

- Rust `no_std` + `alloc`，启用 `simd128`，可复现构建。
- 拆成两个模块：
  - `nmcore.wasm`：KEM、AEAD、签名、哈希、RSA、CBOR；
  - `nmlc.wasm`：BLS12-381、SSZ。
- Workers 平台禁止在运行时从字节编译 wasm，所以模块必须在部署时打包，运行时只能从打包好的 `WebAssembly.Module` 实例化。

**依赖候选**（最终以审计结果为准）

| 原语 | crate |
|---|---|
| ML-KEM-768 | `libcrux-ml-kem`（形式化验证）优先，`ml-kem` 备选 |
| X25519 / Ed25519 | `x25519-dalek` / `ed25519-dalek`（`fiat` 后端） |
| XChaCha20-Poly1305 / AES-GCM | `chacha20poly1305` / `aes` fixslice + `aes-gcm` |
| SHA-2 / HMAC / HKDF / SHA-3 | `sha2`、`hmac`、`hkdf`、`sha3` |
| RSA-2048 | `rsa` ≥ 0.10（基于 crypto-bigint；0.9 受 RUSTSEC-2023-0071 影响，不得使用）；签名时启用盲化 |
| BLS12-381 | `blst` 或 `bls12_381` |
| CBOR / 清零 | `minicbor` / `zeroize` |

**导入**：只有两项，`env.entropy(ptr, len)` 和 `env.abort(code)`，不导入时间。

**DRBG**

```
state_0  = SHAKE256(CBOR(["nm/v1/drbg/init", entropy(64), pers]), 64)
next(n, label):
  t        = SHAKE256(CBOR(["nm/v1/drbg/next", state, entropy(32), u64(ctr), label]), 64 + n)
  state    = t[0..64] ; out = t[64..64+n] ; ctr += 1
```

- `pers` 在客户端取 `KDF(DEV_sk, "drbg-pers")`，在 Worker 端为空。
- 这个 DRBG 只防宿主 RNG 的质量问题，**不防平台**。平台同时控制 Worker 的熵源和代码。

**导出 ABI**（句柄式）

```
nm_init() -> status
nm_buf_alloc / nm_buf_free                      # free 前先清零
nm_key_derive(parent_h, info…, kind, usage) -> h
nm_key_drop(h) ; nm_wipe_all()
nm_cap_open(session_h, in…) -> { cap_type, handles[], out… }
    # 在 WASM 内解开能力消息并直接生成句柄，密钥字节不经过 JS
nm_nmc_seal / nm_nmc_open / nm_nmc_endorse
nm_hpke_wrap / nm_hpke_unwrap
nm_sign(h, msg…)                                # 校验 usage 位：dkim / dev / grant / log
nm_grant_chain / nm_ratchet_* / nm_index_*
```

- 每个句柄都绑定 `kind` 和 `usage`，跨用途调用直接报错。
- **定位**：句柄模型防的是实现错误。它挡不住宿主读取线性内存，也挡不住宿主把句柄当签名或解密 oracle 用（L3）。

**实例模型**

- Worker：每个请求或每个 WebSocket 会话实例化一次，结束时清零线性内存并丢弃实例。
- KAT（已知答案测试）每个 isolate 只跑一次，结果作为布尔值缓存在模块级。缓存的只是结果，不缓存实例或密钥。
- CPU 预算：需要 Workers Paid 计划。Free 计划每次调用只有 10 ms CPU，不够用。RSA 签名、ML-KEM 和 KAT 都需要实测（§16）。

**KAT 覆盖**

| 模块 | 向量 |
|---|---|
| nmcore | draft-05 A.5、RFC 8439、XChaCha（draft-irtf-cfrg-xchacha）、RFC 8032、RFC 5869、FIPS 202 SHAKE、RSA PKCS#1 v1.5 |
| nmlc | BLS 与 SSZ 向量 |

**已知风险**

- WASM 和 JIT 都没有常量时间保证，需要用 dudect 统计测试（§16）。
- AES 走软件实现比 ChaCha 慢 3–5 倍。
- 不调用 `crypto.subtle` 由 lint 规则保证，构建产物再做静态检查。仅靠字符串扫描不足以证明，这只是开发纪律。

---

## 4. 密钥层级与设备生命周期

### 4.1 层级

```
RS  Root Seed (32 B)          —— 永不持久化在任何设备上
│  ├ 冷备份：24 词助记词（直接编码 RS 的熵；不是钱包助记词，UI 必须警告不可导入钱包）
│  └ 在线副本：每个 Passkey 一份
│       NMC(ctx="key/root-pk", key = KDF(PRF_out, "root-kek", cred_id)) 存 R2
│       PRF_out = WebAuthn PRF(salt = H("prf", gen))，userVerification = "required"
│
├─ IK       Ed25519   ← KDF(RS, "ik")           签发设备证书、清单基线、长期授权
├─ ARCH     HPKE KEM  ← DeriveKeyPair(KDF(RS, "archive"))  所有 epoch 私钥的备份收件人与兜底收件人
├─ K_dkim   32 B      ← KDF(RS, "dkim")         DKIM 周期种子根
├─ K_agent  32 B      ← KDF(RS, "agent")        Agent 授权种子根
├─ K_dns    —         DNS API Token，以 NMC(ctx="key/dns") 封装给 ARCH 与有效设备
│
├─ INBOX_e / INDEX_e  HPKE KEM，随机生成，封装给 ARCH（"key/backup"）与有效设备
├─ RSA_P              RSA-2048，登录仪式时批量预生成，封装给 ARCH 与有效设备
└─ DEV_i = { sig: Ed25519, kem: MLKEM768-X25519 }   在设备本地生成
```

`kid = H("kid", [kem_id, pk])[0..16]`。客户端遇到重复的 `kid` 时，必须逐一尝试所有匹配的条目。

### 4.2 登录仪式（唯一需要 RS 的时刻）

1. Service Worker 已激活，并且当前版本通过了发布校验（§3.2）。页面确认 `navigator.serviceWorker.controller` 存在，且其脚本哈希与 `sw_sha256` 一致，否则拒绝开始仪式。
2. 用户通过 Passkey PRF（UV 必须）解开 `key/root-pk`，或者输入助记词。RS 只进入 WASM。
3. 派生 IK、ARCH、K_dkim、K_agent。
4. 设备本地生成 `DEV_i`。IK 签发设备证书：

```
dev_cert = SIG(IK, "dev", {
  gen, dev_sig_pub, dev_kem_pub,
  not_after_slot = (e + 2) << 16,
  perms: { log, grant_short, search, send },
  hist_from_e                           # 历史可读起点（默认 0 = 全部）
})
```

5. **预备期限内的材料**，horizon = 本设备的 `not_after_slot`：
   - 为 `e .. e_exp` 补齐 INBOX_e 和 INDEX_e，新生成的封装给 ARCH。
   - 为 `P_now .. P_exp + 1` 补齐 DKIM 材料：`ed_seed_P` 由派生得到，`RSA_P` 新生成并封装给 ARCH。
   - 通过 `K_dns` 发布这些周期的 DKIM selector（§11.2）。
6. **封装给本设备**（`dev_kem_pub`）：
   - `hist_from_e .. e_exp` 的 INBOX/INDEX 私钥；
   - `P_now .. P_exp` 的 `ed_seed_P` 和 `RSA_P`；
   - `K_dns`；
   - `K_agent_dev = KDF(K_agent, "agent-dev", H("dev", dev_cert))`。
7. IK 签发新的清单基线（§6），然后在 WASM 内清零 RS、IK、ARCH、K_dkim、K_agent。
8. 设备持久化 `DEV_i` 私钥和上述封装包。静态存储用设备本地 Passkey 的 PRF 派生的 KEK 再包一层，每次解锁都要 UV。

**风险**：仪式期间 RS 在设备内存里。仪式设备一旦被入侵，等于 Root 泄露，所以仪式应在可信设备上做。

### 4.3 到期与退出

- `s >= dev_cert.not_after_slot` 时：
  - 客户端执行 `nm_wipe_all()`，删除本地封装包，回到登录界面；
  - Worker 拒绝该证书的握手（§9）；
  - 日志也拒绝该设备签名的新条目。
- 密码学上的保证：`e_exp` 之后的 INBOX、INDEX 私钥和 `P_exp` 之后的 DKIM 密钥从未交给这台设备。因此到期后的新邮件和新签名能力在密码学上与它无关（与 Agent 相同）。
- 不能保证的：设备在到期前已经拿到的材料无法收回（L4）。客户端会主动擦除，但无法强制。
- 提前撤销：其他有效设备或 IK 写入 `dev_revoke` 日志条目，Worker 立即拒绝该设备的握手。已经下发的材料同样适用 L4。

### 4.4 无人登录时的兜底

- 如果当前 epoch 没有已发布的 INBOX 公钥（所有设备都过期，长期无人登录），Worker 把入站邮件只封装给 `ARCH`。下次登录仪式时解包，再重新封装给新设备。
- 如果 DKIM 周期用完，就无法发信。客户端在 `P_exp` 前 2 个周期提醒用户重新登录。

### 4.5 取舍（C5）

- 凭助记词可以恢复全部历史。
- **单台设备泄露只影响它持有的 epoch 和 DKIM 周期**。这在 v2 中成立，因为设备不持有 RS。
- `retire(e)`：删除 epoch e 的 ARCH 备份和所有设备副本。删除后这段历史获得真正的前向安全，但永久无法解密。

---

## 5. NMC 容器

| ctx | 内容 | 来源 origin |
|---|---|---|
| `mail/meta`、`mail/body` | 入站邮件 | `ingest` |
| `mail/meta`、`mail/body` | 已发送 / 草稿 | `dev` |
| `idx/delta` | 入站索引增量 | `ingest` |
| `idx/shard` | 压实后的索引分片 | `dev` |
| `key/*`、`dkim/rsa` | 密钥封装 | `dev`（仪式中由 IK 背书的设备） |
| `cap`、`cap/resp` | 能力消息（对称模式，§9） | 会话 |
| `grant/seed` | Agent 链尖 | `dev` / `agent` |

### 5.1 线格式

```
magic "NMC2" ‖ u16be hdr_len ‖ header ‖ u32be rcp_len ‖ recipients ‖ payload ‖ u16be trl_len ‖ trailer

header (CBOR map, 进入 AAD 与 commit):
  1 v=2   2 suite   3 ctx   4 chunk (默认 65536)   5 obj_id bstr16
  6 salt bstr32     7 commit bstr32
  8 origin { kind: "ingest"|"dev"|"agent"|"session", signer: bstr16 | null }
  9 pad   "padme"
recipients (CBOR array, 不进入 AAD，可追加):
  { kid, kem:0x647A, kdf:0x0001, aead:0x0003, enc: bstr1120, ct: bstr48 }
payload: chunk_0 ‖ … ‖ chunk_last          （每块 = 密文 ‖ 16 B tag）
trailer (CBOR map):
  1 digest  = H("payload", [SHA-256(header), tag_0, …, tag_last])
  2 sig     = SIG(signer_sk, "nmc", digest)       # origin=dev/agent 时必需
  3 endorse = [{ dev_kid, sig }]                  # 设备首次阅读后追加（§8）
```

### 5.2 派生

```
PRK      = HKDF-Extract(salt, DEK)
K_enc    = KDF-Expand(PRK, "nmc/enc",    suite, ctx, obj_id)
K_commit = KDF-Expand(PRK, "nmc/commit", suite, ctx, obj_id)
NP       = KDF-Expand(PRK, "nmc/nonce",  suite, ctx, obj_id; L = 19 | 7)
commit   = HMAC-SHA256(K_commit, CBOR(header \ {7}))
AAD      = SHA-256(CBOR(header))
nonce_i  = NP ‖ u32be(i) ‖ (i == last ? 0x01 : 0x00)

明文在分块前按 Padmé 规则填充到长度档位，以减少大小泄露。

wrap: HPKE.SealBase(pk_R,
        info = CBOR(["nm/v1/wrap", ctx, obj_id, kid]),
        aad  = SHA-256(CBOR(header)),             # 把 wrap 绑定到这个容器
        pt   = DEK)
```

### 5.3 解封顺序

1. `ctx` 和 `obj_id` 必须等于调用方期望的值（与 JMAP id 和存储路径对照），否则拒绝。这防止平台把一个对象挪到另一个对象的位置。
2. `suite` 必须在白名单里（防降级）。
3. 逐一尝试所有匹配 `kid` 的收件人条目，HPKE 解包得到 DEK。
4. 常量时间比较校验 `commit`（key commitment）。
5. 逐块解密，并校验 `last` 标志和连续序号（防截断和重排）。
6. 重新计算 `digest`。处理来源：
   - `origin ∈ {dev, agent}`：验证 `sig`，签名者的证书或授权在 `s_created` 时必须有效。失败则拒绝。
   - `origin = ingest`：没有签名。在 UI 中标为"平台断言的来源"。如果带有 `endorse`，验证后可视为"首次阅读后未被改动"。

### 5.4 性质与边界

| 性质 | 是否成立 |
|---|---|
| 收件人之间一致（防 invisible salamanders） | 成立，由 commit 保证 |
| 内容不可被其他 DEK 持有者改写 | 只对带签名的对象成立。入站邮件在首次阅读背书之前，持有 DEK 的 Agent 理论上可以改写；缓解办法是 Agent 对 R2 没有写权限，且设备首读时背书 |
| 平台伪造对象 | 客户端产生的对象（已发送、分片、密钥备份、DKIM 私钥）全部要求 `dev` 签名，平台无法伪造。入站邮件按 L1 处理 |

---

## 6. 清单基线与签名日志

### 6.1 清单基线（每次登录仪式由 IK 签名）

```
base = {
  v: 2, gen, seq,                       # gen = Root 代际；seq 单调递增
  not_after_slot,                       # 基线时效 = 本次签发的设备证书中最晚的 not_after
  ik_pub,
  release_pin: { sigstore_identity, release_key_pub, min_version },
  suites: [0x0002, 0x0001],
  archive: { kid, pk },
  inbox:  [{ e, kid, pk }] ,  index: [{ e, kid, pk }],     # 覆盖到 horizon
  dkim:   [{ P, sel_ed, ed_pub, sel_rsa, rsa_pub }],       # 覆盖到 horizon + 1
  devices: [dev_cert…],
  lc_trust: { epoch, anchor_root, slot },
  log_head: H("log", 最后一条日志条目)
}
sig = SIG(IK, "manifest", base)
```

### 6.2 追加日志（仪式之间，由设备签名）

```
entry = { prev: H("log", 上一条) , s, type, body }
type ∈ { dev_revoke, grant_add, grant_revoke, endorse_batch, retire }
sig  = SIG(DEV_i.sig, "log", entry)    # 写入时 dev_cert 必须在有效期内，且具备 perms.log
```

- **防回滚**：每个客户端在本地持久化自己见过的最大 `(gen, seq, log 长度, log_head)`。拿到更旧的版本即告警。多台设备会通过日志交叉校验。
- 基线过了 `not_after_slot` 并且没有新的仪式时，客户端只接受只读操作。
- Worker 冷启动时也会校验基线和日志，但这对平台**不构成安全措施**，只用来防止配置错误。
- 可选扩展：把 `log_head` 定期写入链上或公开透明日志，借此检测平台对不同客户端展示不同的日志（分叉视图）。

---

## 7. 入站（Worker `email()` handler）

```
s = verifiedSlot()                                  # §13.1；失败 → agent_ok = false
w = s >> 8 ; e = s >> 16
raw = await message.raw                             # 明文（L1）
id  = random(16)

R_owner = INBOX_e 已发布 ? [INBOX_e] : [ARCH]       # §4.4 兜底
R_meta  = R_owner ∪ (agent_ok ? { pk_agent(g, w) | g 有效 ∧ scope 匹配 } : ∅)
R_body  = R_owner ∪ (agent_ok ? { … ∧ g.scope.body } : ∅)

put mail/{id}/meta = NMC(ctx="mail/meta", origin=ingest, R_meta)
put mail/{id}/body = NMC(ctx="mail/body", origin=ingest, R_body)
put idx/{e}/delta/{id} = NMC(ctx="idx/delta", origin=ingest, [INDEX_e 或 ARCH])
if !agent_ok: 记入 pending_rewrap/{id}               # 客户端上线后为合规 Agent 补包装
```

- meta 和 body 使用独立的 DEK。SPF、DKIM、DMARC 的结果写入 meta，但它们由平台断言，只作提示。
- 授权有效 ⇔ `w_first ≤ w ≤ w_last`，且授权链上从它到根的每一级都未撤销（§12.4）。
- JMAP 映射：Worker 只把 `blobId`、`receivedAt`、padding 后的 `size`、`mailboxIds` 作为服务端可见属性。`subject`、`from` 等字段由客户端解密 meta 后在本地提供（L6）。

---

## 8. 客户端读取与背书

1. 通过 `Email/get` 拿到 meta 和 body 的 blob，在本地 WASM 中解封（§5.3）。
2. 第一次成功解封入站邮件时，设备批量签名：`endorse_batch = [{ obj_id, digest }]`，写入日志（§6.2）。之后再读同一封邮件时，比对 digest，就能发现首读之后的任何改写。
3. 已发送副本和草稿由设备封装给 `INBOX_e`，`origin = dev` 并签名，通过 `Email/import` 上传。

---

## 9. 棘轮能力通道（JMAP 扩展）

承载方式：RFC 8887 JMAP WebSocket。扩展能力 URN 为 `urn:nerdmail:params:jmap:crypto`，方法有 `NmSession/open`、`NmSession/confirm`、`NmCap/release`。二进制字段以 base64url 编码放进 JSON；因为里面只有密文，JS 字符串不可清零这一点无所谓。

### 9.1 握手

```
W → C : NmSession/open   { pk_eph_W, nonce_W }               # 每连接新生成
C → W : NmSession/open   { enc = HPKE.Encap(pk_eph_W), nonce_C, dev_cert, sig }
TH    = H("ratchet", [ "NMR2", suite_set, ik_pub, base.seq, log_head,
                       s, pk_eph_W, nonce_W, enc, nonce_C, H("dev", dev_cert) ])
sig   = SIG(DEV_i.sig, "ratchet", TH)
W     : 验证 dev_cert（IK 签发、s < not_after、未出现在 dev_revoke 中）与 sig
CK_0  = KDF(ss, "ratchet/ck0"; salt = TH)
W → C : NmSession/confirm { HMAC(CK_0, "confirm/W") }        # 密钥确认
C     : 校验确认值，失败则断开
```

**安全定位**：Worker 没有可信的长期密钥，`pk_eph_W` 无法被认证。所以这条通道是"对被动方安全"：TLS 终止点、日志、Tracing、请求体捕获里都只有密文，而且具备后量子安全。它防不住能主动替换 `pk_eph_W` 的一方，而平台本来就是端点（L3）。共享密钥 `ss` 包含客户端封装时的随机性，因此平台以外的人即使能操纵 Worker 的 RNG，也解不开记录下来的流量。

### 9.2 链

```
MK_n = HMAC(CK_n, 0x01) ; RK_n = HMAC(CK_n, 0x03) ; CK_{n+1} = HMAC(CK_n, 0x02)
能力 n : NMC(ctx="cap",      obj_id = 0^8 ‖ u64be(n), key = MK_n, origin=session)
响应 n : NMC(ctx="cap/resp", obj_id = 0^8 ‖ u64be(n), key = RK_n, origin=session)
```

`n` 必须严格按顺序递增，重复或跳号都直接断开连接。

### 9.3 能力类型

```
cap = { t, n, ttl_ms, body }
  "search" : { query_terms, shard_deks: [{ obj_id, dek }], delta_deks: [{ obj_id, dek }] }
  "dkim"   : { P, ed_seed_P, rsa_pkcs8_P, msg_digest }     # 只对 msg_digest 指定的这一封签名
  "send"   : { email_id, envelope, hold_until? }            # 与 EmailSubmission/set 关联
```

`nm_cap_open` 在 WASM 内直接把密钥材料变成句柄。请求处理完毕或 `ttl_ms` 到期时，句柄全部销毁。

---

## 10. 搜索（`cap/search`）

1. **入站**：每封邮件生成一个 `idx/delta`。
2. **压实**：客户端在线时把 delta 合并成 `idx/{e}/shard/{b}`，`b = H("term-bucket", term)[0] mod B`，默认 B = 256。分片由 `dev` 签名后上传，已合并的 delta 删除。
3. **查询**（`Email/query` 带 `text` 过滤条件时）：
   1. 客户端在本地算出查询词所属的桶 `b`，只拉取相关 epoch 中这些桶的分片头和收件人条目（每个约 1.3 KB）。
   2. 在本地 WASM 中 HPKE 解包，得到这些分片的 DEK。未合并 delta 的 DEK 也一样处理。
   3. 通过 `cap/search` 只释放这些 DEK 和查询词。
   4. Worker 在内存中解封、求交集或并集，用 `RK_n` 加密返回 `[email_id]`，然后清零。
4. **暴露面**：本次查询词，命中桶中所有词项的倒排表（约 1/B 的索引），以及所选 epoch 内全部未合并的 delta。INDEX_e 私钥从不离开设备。
5. **为什么不全部在本地查**：分片正文可能有几十 MB，而搜索请求通常来自移动端。客户端可以设置偏好"本地搜索"：直接下载分片在本地求交，平台什么都看不到，代价是流量。

---

## 11. 发信与 DKIM（Worker 端签名）

### 11.1 每个周期的密钥

```
P            = s >> 13                                    # ≈ 27.3 小时
ed_seed_P    = KDF(K_dkim, "dkim/ed25519", gen, P)
RSA_P        = 登录仪式时预生成（§4.2），封装为 NMC(ctx="dkim/rsa", origin=dev, [ARCH, DEV…])
sel_ed(P)    = "nm" ‖ base32(H("sel", [gen, P, ed_pub])[0..5]) ‖ "e"
sel_rsa(P)   = "nm" ‖ base32(H("sel", [gen, P, rsa_pub])[0..5]) ‖ "r"
```

- selector 带上代际和公钥哈希。Root 重置后不会复用旧 selector，也就不会和 DNS 缓存冲突。
- Ed25519 TXT 记录：`v=DKIM1; k=ed25519; p=<base64(原始 32 B 公钥)>`。RSA TXT 记录按 255 B 一段拆分。

### 11.2 时间线（B = P << 13；E_P = B + 2^13 是周期结束）

| slot | 动作 | 执行方 |
|---|---|---|
| 登录仪式时 | 为 `P_now..P_exp+1` 批量发布 TXT，TTL = 300 | 设备（K_dns） |
| B − LEAD 之前 | 确认 TXT 已在 ≥ 2 个公共解析器上可见 | 设备 |
| [B, E_P) | Worker 用周期 P 的密钥签名 | Worker（按需释放） |
| E_P + G_REV | 把 `sel_*(P)` 的 TXT 改为 `v=DKIM1; p=` | 任一在线设备；或由预签名的 DNS 变更队列执行（§11.6） |
| E_P + G_REV + G_PUB | 发布 `ed_seed_P` 和 `rsa_pkcs8_P` 到 `/.well-known/nerdmail/dkim/{gen}/{P}.json`，用于可否认性 | 任一在线设备 |

- 签名有效期：每个周期签出的邮件在 TXT 吊销前至少还有 9.1 天可以验证，覆盖首投加重试（约 5 天）。邮件列表审核积压、事后转发这类场景会失败，这是可否认性的代价。
- 公开私钥要等吊销之后再过 9.1 天，远大于 TTL 300 s 加 serve-stale 的余量（RFC 8767 建议 1–3 天）。
- 公开周期 P 的种子推不出 `K_dkim`，也推不出其他周期的种子。

### 11.3 发送流程

1. 客户端撰写邮件，生成 MIME，计算 `msg_digest = SHA-256(canonical headers ‖ body hash)`。
2. 已发送副本按 §8 由设备封装、签名后上传。
3. 通过 `NmCap/release` 依次发送 `cap/dkim`（P、两把密钥、`msg_digest`）和 `cap/send`（关联到 `EmailSubmission/set`）。
4. Worker 处理：
   - 拿到客户端提供的明文 MIME（L2），重新计算 `msg_digest`，必须与能力里的一致；
   - 先签 Ed25519，后签 RSA，使 RSA 签名头位于最顶部（照顾只看第一个签名的老验证器）；
   - 签名参数：`c=relaxed/relaxed`，`t=`、`x = t + 7d`，不使用 `l=`；
   - 签名的头部（全部 oversign，包括邮件中不存在的头，以防事后添加）：

     `from reply-to sender to cc subject date message-id in-reply-to references mime-version content-type content-transfer-encoding list-unsubscribe list-unsubscribe-post`

   - 通过中继的 raw 接口发送，然后销毁句柄。

**暴露面**：平台在一次释放后就持有周期 P 的签名密钥，可以在 P 剩余的时间里加上 G_REV（最长约 10.2 天）冒名发信。§1 的 J2 就是为了接受这个代价。周期越短（d 越小），暴露窗口越小，代价是 TXT 记录越多（§17）。

### 11.4 部署前必测

- 中继是否改写已签名的头部或正文。
- 中继是否额外添加 `Sender` 或 `Message-ID`。如果会添加，因为 oversign，签名会失败。

### 11.5 定时发送

- `cap/send` 带上 `hold_until`。Worker 在到期之前就完成签名，以 `t=` 记录签名时间，并把已签名的明文 MIME 暂存。暂存期间平台可读，属于 L2。
- 约束：`hold_until < E_P + G_REV − 3 天`，Date 头按计划投递时间写。如果要求的时间超出这个范围，就把邮件交给最后一个合法周期在快到期时签名，签名时需要有设备在线释放该周期的能力；否则拒绝这次定时发送。

### 11.6 DNS 与离线容错

- DNS 托管方必须与平台分离（L5），并启用 DNSSEC 和注册商锁。客户端每次登录时复核 `_domainkey`、MX、SPF、DMARC、CAA。
- 轮换不依赖设备准时在线：登录仪式时已为整个 horizon 发布了 selector。
- 吊销和私钥公开如果没有设备在线，就推迟到下一次登录执行。推迟只会让可否认性来得晚一些，不影响安全。

---

## 12. Agent 授权（区块锚定，到期失效）

### 12.1 授权对象

```
grant = {
  v: 2,
  parent:   H("dev", dev_cert) | H("grant", parent_grant_unsigned),
  agent:    { sig_pub, kem_pub },
  scope:    { mailboxes, from_filter, body: bool, max_msgs, can_delegate: bool },
  anchor:   { epoch: E, anchor_root, slot: h_slot },   # finalized checkpoint，h_slot 为其区块 slot
  k: 8, w_first, w_last,
  pk_root                                               # RFC 6962 MTH(leaf_{w_first..w_last})
}
grant_hash = H("grant", grant)                          # 不含 sig
sig = SIG(parent_signer, "grant", grant)
```

签发方是设备（`perms.grant_short`），或者是具备 `can_delegate` 的父 Agent。

**约束**：

- `grant.w_last` 不晚于签发设备的 `not_after_slot >> 8`，即 Agent 授权不能比签发它的设备活得更久。
- 需要更长期的授权时，必须在登录仪式里由 IK 直接签发（`parent = ik_pub`）。

### 12.2 派生

```
parent_secret =
  K_agent_dev                         # 设备签发
  | deleg^{parent}_{c.w_last}         # 子授权：取父链在 c.w_last 处的委托分支

seed     = KDF(parent_secret, "agent/seed",
               grant_hash_without_pk_root, agent.sig_pub, E, w_first, w_last, k;
               salt = anchor_root)
s_wlast  = KDF(seed, "agent/tip")
s_{w-1}  = KDF(s_w, "agent/step", w)                  # w > w_first
kem_w    = KDF(s_w, "agent/kem",  w)  → (sk_w, pk_w) = HPKE.DeriveKeyPair(kem_w)
deleg_w  = KDF(s_w, "agent/deleg", w)                 # 只用于派生子授权

leaf_w   = SHA-256(0x00 ‖ u64be(w) ‖ pk_w)            # pk_w 固定 1216 B
node     = SHA-256(0x01 ‖ Lt ‖ Rt)
MTH      = RFC 6962 §2.1（按小于 n 的最大 2 的幂切分）
proof    : index = w − w_first，size = w_last − w_first + 1
```

- `grant_hash_without_pk_root` 是对去掉 `pk_root` 字段后的 grant 计算的哈希。原因是 `pk_root` 本身由这条链导出，不能反过来作为链的输入。
- 交给 Agent 的东西：`NMC(ctx="grant/seed", origin=dev|agent, [agent.kem_pub]){ s_wlast }`，以及 grant 本身。
- Agent 从 `s_wlast` 可以推出 `[w_first, w_last]` 范围内的所有密钥，推不出 `w_last` 之后的任何密钥。
- 链也可以往前推到 `w_first` 之前，但那些窗口的公钥从不发布，所以无害。
- 祖先能计算所有后代的密钥。这是设计使然，因为后代的 scope 一定嵌套在祖先之内。
- 存储：一周约 197 个窗口，197 × 1216 B ≈ 239.6 KB，加上 Merkle 节点约 6.3 KB。

**锚点的语义**（修正了审计指出的过度声称）：

- **下界**：签名覆盖了无法预测的 `anchor_root`，所以授权不可能在 `h_slot` 之前签发。注意下界是 `h_slot`，而不是 `E × 32`：如果 epoch 起始那个 slot 是 missed slot，checkpoint 区块会更早。
- **salt 的作用**：`salt = anchor_root` 只做域分离，第三方无法用它来验证什么。
- **上界**：只能由验证方用自己的轻客户端确认 anchor 足够新。

### 12.3 有效性与过期

```
not_after(g) = (g.w_last + 1) << 8
有效(g, s)   ⇔ g.w_first ≤ s>>8 ≤ g.w_last  ∧  ∀ a ∈ ancestors(g) ∪ {g}: a ∉ revoked
过期(g, s)   ⇔ s ≥ not_after(g)
```

- 过期判断只需一次比较，不需要访问链。
- 撤销判断查的是集合：Worker 为每个授权维护一个 `revoked_closure` 位，撤销时沿后代级联置位。所以入站时每封邮件对每个授权仍然只需 O(1) 判断。

### 12.4 登记与父子验证

授权通过 `grant_add` 写入签名日志（§6.2）。子授权 c 相对父授权 p 必须同时满足：

```
c.parent == H("grant", p)        ∧  Ed25519.VerifyStrict(p.agent.sig_pub, c.sig)  ∧ p.scope.can_delegate
c.anchor.epoch ≥ p.anchor.epoch
p.w_first ≤ c.w_first ≤ c.w_last ≤ p.w_last
c.w_first ≥ c.anchor.h_slot >> 8
c.scope ⊆ p.scope                # 逐字段收窄；body 只能由 true 变 false；max_msgs 只能变小
c.anchor 新鲜：verifier 的 LC 能证明 c.anchor 是某个已验证 finalized 头的祖先（§13.2），
            且 now_slot − c.anchor.h_slot ≤ 2^15（约 4.5 天）
```

- 新鲜度只在首次登记时检查。沿父链复验时只验签名、窗口和 scope，不再要求父 anchor 仍然新鲜。这样长期父授权不会让子授权失败。
- 线性论证：如果 sync committee 诚实，finalized 链就是线性的。`c.anchor.epoch ≥ p.anchor.epoch`，并且两者都能被证明是已验证头的祖先，那么 c 的锚点就是 p 锚点的后代。这依赖 sync committee 的诚实假设，不是经济最终性：sync committee 签冲突头不会被罚没。
- Agent 自主子委托不需要用户在线。Agent 自己把 `grant_add` 条目（由父 Agent 签名）提交给 Worker，Worker 验证后追加到日志。客户端上线后沿父链验到设备证书或 IK，复核这些条目。

### 12.5 历史邮件

- **授权签发前已有的邮件**：签发设备按 scope 和 `max_msgs`，给 `pk_{w_first}` 追加收件人条目。
- **子授权**：由父 Agent 从自己能解开的邮件中追加，范围不超过父授权的 scope。
- **补发**：签发后到达、但入站时 `agent_ok = false` 的邮件，由在线设备按 `pending_rewrap` 补上（§7）。
- **约束强度**：`max_msgs` 和 `from_filter` 只靠 Worker 和设备执行，密码学上真正强制的只有 `w_last` 上界。

### 12.6 撤销

- 设备或父 Agent 写入 `grant_revoke(grant_hash)`。Worker 立即对它和所有后代级联置位，并删除 `grant/{h}/` 下的公钥。
- 局限：Agent 已持有到 `w_last` 为止的全部私钥，撤销前已经加密给它的邮件仍然可读（L4）。
- 扩展（v3）：链上撤销合约，由轻客户端读取。

---

## 13. 链数据：REST 与轻客户端

### 13.1 `verifiedSlot()`（入站，高频）

```
s_clock = slotAt(now)
hs      = 并发 GET /eth/v1/beacon/headers/head ×3 个独立提供方（超时 1 s）
ok      = 至少 2 个满足 −1 ≤ s_clock − h ≤ 4
return ok ? s_clock : FAIL     # FAIL → agent_ok = false，记入 pending_rewrap，不影响收信
```

REST 只用来检测平台时钟是否严重偏离，或者提供方是否宕机，**不提供时间完整性**，因为最终返回的仍然是平台时钟。入站本来就要信任 Worker（L1），所以这里不需要轻客户端。

### 13.2 轻客户端

- **位置**：每个客户端都运行自己的轻客户端，这是可信侧。Worker 的 DO `LightClient` 只是便利设施，不能作为安全依据。
- **按 fork 分派**：读取 REST 返回的 `Eth-Consensus-Version`，按 fork 选择 `LightClientHeader` 容器（Capella 起带 execution 分支）和 gindex。Electra 之后：
  - `FINALIZED_ROOT` = 169
  - `CURRENT_SYNC_COMMITTEE` = 86
  - `NEXT_SYNC_COMMITTEE` = 87

  `signature_slot` 按所属 fork 计算签名域。每个 fork 都要有测试向量。
- **接受规则**：sync committee 参与数 `sum × 3 ≥ 512 × 2`（≥ 342），并且 Merkle 分支校验通过。
- **信任起点**：`lc_trust` 写在 IK 签名的基线里。
- **追赶**：用 `/eth/v1/beacon/light_client/updates?start_period&count` 逐个周期追上。离线超过约 2 周（弱主观性），或者 `lc_trust` 太旧时，要求在下一次登录仪式中重新 bootstrap。
- **anchor 祖先证明**：已验证的 finalized 头的 `state_root` 下面挂着 `block_roots`（最近 8192 slot）和 `historical_summaries`。登记方要附上 anchor 区块根相对已验证头的 SSZ 证明。这样不需要环形缓冲，也没有空洞和登记竞态的问题。
- **DO**：按需拉取更新，不依赖 Cron 的推进间隔。它的验证结果只用于快速拒绝明显无效的登记，最终以客户端复核为准。

---

## 14. 内存卫生

1. 密钥只以 WASM 句柄的形式出现在 JS 中。能力消息由 `nm_cap_open` 在 WASM 内解开，密钥字节从不进入 JS 堆。
2. 明文必须流出 WASM 时，只用线性内存的 `Uint8Array` 视图，并尽量避免转换成 string。
3. `try { … } finally { nm_key_drop; nm_buf_free }`。请求结束时清零整块线性内存，然后丢弃实例。
4. 禁止在模块级全局变量中持有实例或句柄。只有 KAT 结果这个布尔值除外。
5. 禁止在 `waitUntil`、`console.*`、错误消息和 Tracing 中出现任何能力或明文的派生值。
6. 以上全部是尽力而为（best-effort）。下面这些副本无法清零，已经由 L1、L2、L3 覆盖：
   - 入站的 `message.raw` 流和 `headers`；
   - 中继 API 用的 JSON 和 base64；
   - TLS 缓冲；
   - V8 GC 移动对象留下的副本；
   - `memory.grow` 重新分配后留下的旧内存。

---

## 15. 安全性质

| 性质 | 对平台 | 对 Agent / 过期设备 | 依赖 |
|---|---|---|---|
| 存储机密性 | ✅ 静态数据不可读（入站需写入时诚实 L1；定时发送暂存除外 L2） | 限于 scope 和窗口 / 限于设备 horizon | HPKE + NMC |
| 后量子（先截获后解密） | ✅ | ✅ | MLKEM768-X25519，含棘轮握手 |
| 收件人之间一致 | ✅ | ✅ | commit |
| 客户端对象的来源与完整性 | ✅ 无法伪造 | ✅ | `dev` 签名 trailer |
| 入站邮件完整性 | 首读背书之后 ✅；之前 ❌（L1） | 同左 | `endorse` |
| 防降级 | ✅ | ✅ | 签名白名单 + SW 记录的版本单调 |
| 防回滚 | 检测（本地最大 seq + 日志链） | — | §6 |
| 公钥替换检测 | 事后检测 | — | 基线 + kid 校验 |
| 到期后新邮件不可读 | 需写入时 Worker 诚实 | ✅ 密码学强制 | 哈希链 / 设备 horizon |
| 防倒签授权 | 下界 ✅；新鲜度由客户端 LC 复核 | ✅ | 签名覆盖 anchor_root + LC 祖先证明 |
| 设备泄露范围 | — | ≤ 该设备 horizon 内的 epoch 与 DKIM 周期 | §4 |
| 搜索暴露 | ❌ 命中桶的倒排表 + 查询词（L3） | — | §10 |
| DKIM 冒名窗口 | ≤ 单周期剩余时间 + G_REV（≈ 10.2 天，L3） | — | §11.3 |
| DNS 劫持 | ❌ 需独立托管 + DNSSEC（L5） | — | §11.6 |
| 历史邮件可否认性 | 部分 ✅：本域 DKIM 可否认；ARC / 中间方签名不可否认 | — | §11.2 |
| 代码完整性（客户端） | 首次加载 TOFU；之后替换可检测、不可阻止（W1–W5） | — | §3.2 SW + GitHub digest |
| 代码完整性（Worker） | ❌ 不可证明（L3） | — | — |

---

## 16. 待补充

- [ ] CDDL：base、log entry、dev_cert、grant、cap、NMC header 与 trailer
- [ ] JMAP 扩展规范：capability 对象、`NmSession/*`、`NmCap/*` 的请求和错误类型，以及 `Email` 的服务端可见属性子集
- [ ] 测试向量：NMC（两种套件，加 trailer）、授权链与 RFC 6962 证明、棘轮 3 步、DKIM 周期与 selector、设备证书
- [ ] SW 规范：`release.json` 格式、缓存策略、`updatefound` 检测流程、CSP 全文、Rekor 可选校验
- [ ] 依赖定稿；`rsa` 0.10 在 wasm32 上的签名耗时实测
- [ ] Workers CPU 预算实测：入站（25 MB 邮件 × N 个 Agent 的封装）、发信、搜索
- [ ] 常量时间测试（dudect，覆盖 Liftoff 和 TurboFan 两种编译层级）
- [ ] 轻客户端：各 fork 的 gindex 表与 anchor 祖先证明格式
- [ ] Padmé 档位与 JMAP `size` 的映射；不透明对象命名
- [ ] 分词规范（NFKC、CJK 二元切分）与桶数 B
- [ ] DoS 与限速：入站大小上限、Agent 数量上限、`NmCap` 速率
- [ ] 跟进 draft-ietf-hpke-pq 的最终 RFC 编号与 kem_id

---

## 17. 需确认的参数（v2 预选，可改）

| # | 参数 | 预选 | 备选 / 影响 |
|---|---|---|---|
| Q1 | DKIM 周期 d | 13（27.3 小时） | 11（6.8 小时）：冒名窗口更小，但 horizon 内要发布的 selector 数量是 d=13 时的 4 倍 |
| Q2 | 吊销宽限 G_REV | 2^16（9.1 天） | 2^17（18.2 天）：转发和列表场景更稳，冒名窗口相应变长 |
| Q3 | 设备寿命 | 2 个 inbox epoch（9.1–18.2 天） | 1 个（≤ 9.1 天，登录更频繁）/ 4 个（≤ 36 天） |
| Q4 | 设备历史可读范围 | 全部（`hist_from_e = 0`） | 仅最近 N 个 epoch：设备泄露时影响更小，但旧邮件需要重新登录才能读 |
| Q5 | 搜索桶数 B | 256 | 越大单次暴露越少，但分片越多、请求越多 |
| Q6 | SPA 托管源 | **GitHub Pages**（由同一个 Actions 部署，自定义域名的 DNS 不在平台手里）+ SW | 平台域名 + SW：只用一个源，但存在 W1–W5 |
