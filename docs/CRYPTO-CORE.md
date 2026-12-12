# NerdMail Crypto Core v3（框架草案）

状态：框架设计，未定稿。v3 是一次不向后兼容的重写，前提如下：

- **不再兼容 JMAP**。协议改为 NerdMail 自有的最小对象 API（§14），服务端只看得见不透明对象。
- **Worker 只封不拆**。Worker 上不再有任何解密、签名释放、密钥轮转或搜索。它只把入站邮件加密给接收方，并给收信时取到的 DKIM 公钥附上带以太坊时间锚的签名证据（§9）。客户端在收信时**自己**验证 DKIM（§10）。
- **原子化按需分配**仍然保留：每封邮件、每个 DEK 都单独封装；证书的权限和截止日期由用户在登录仪式和 Agent 授权时自己选择（§5.5、§6.2、§13）。
- **Agent 证书极短**（≤ 25.6 分钟），到期前由 Agent 自己向客户端申请 refresh（§13）。
- **密码学拆成 ABI + 两套实现**：Worker 用自研 WASM（`nmcore.wasm`），客户端直接用 WebCrypto（`nmweb`）。唯一例外是 KEM：多收件人 KEM 无法用 WebCrypto 实现，客户端的 KEM 走一个只含 KEM 的小 WASM 模块（`nmkem.wasm`）。协议层只写一份，两套原语实现必须通过同一组 KAT 和差分测试（§3）。
- **多收件人 KEM**：入站一封邮件只做一次 mKEM（KKPP20 的 Kyber-768 mKEM 实例，§3.7），所有收件人共享格密文的大头，组头每封邮件只存一次，每多一个收件人只多一个 128 B 的 `c2` 加每对象 48 B 包装和一次小计算，同时保持逐证书原子封装。

---

## 0. 范围与信任模型

### 0.1 参与方

| 参与方 | 信任 | 持有 |
|---|---|---|
| Root 持有者（用户本人） | 可信 | Root Seed：冷备份助记词，或由 Passkey 解锁的密封副本 |
| 已登录设备（NerdMail 客户端） | 可信，但**有用户自选的截止日期** | holder 密钥、窗口链、vault 密钥、本设备 DKIM 私钥（不可导出的 CryptoKey） |
| GitHub 发布身份 | 可信（代码来源） | 发布签名；Sigstore 身份 + 固定的发布公钥 |
| Serverless 平台（Worker / R2 / D1 / DO） | 不可信 | 公钥、密文、已签名的清单与日志、ingest 证书私钥 |
| 发信中继 | 不可信 | 外发明文与信封 |
| DNS 托管方 | 不可信，应与平台分离 | 本域 DKIM / MX / SPF 记录 |
| 外部发件域的 DNS | 不可信；启用 DNSSEC 时可独立验证 | 发件方 DKIM 公钥 |
| AI Agent 等助手 | 部分可信，限定范围，证书极短 | 当前 ≤ 2 个窗口的子证书，以及按请求拿到的 DEK |
| 以太坊信标链 | 时间与锚点来源（sync committee 诚实假设） | — |

### 0.2 设计目标

- G1 端到端：除了 SMTP 入站那一刻（L1）和外发明文（L2），平台在任何时候都不持有可解密任何存储对象的密钥。
- G2 **Worker 零解密**：Worker 的密码学构建是 seal-only 配置，不导出解封、解包、解密接口（§3.4）。平台上不再有搜索、DKIM 签名或任何能力释放。
- G3 原子化：每个对象有独立 DEK，按收件人逐一封装。不存在由 Worker 使用的"epoch 级共享收件私钥"，撤销一张证书不需要轮换任何共享材料就能对新邮件生效。
- G4 后量子：KEM 统一为多收件人混合 KEM `mMLKEM768-X25519`（私有 kem_id `0xFF01`，§3.7）。单收件人是 N = 1 的特例，系统中只有这一种 KEM。
- G5 时间：设备、Agent、ingest 证书、DKIM 证据全部以 slot 计时，以客户端轻客户端验证过的信标链时间为准。
- G6 用户自选：证书截止日期与权限在仪式（设备）和授权（Agent）时由用户选择；协议只规定上限和对齐规则。
- G7 密码学 ABI 化：协议层与原语实现解耦。Worker 用自研 WASM；客户端除 KEM 外全部用 WebCrypto，签名类私钥以不可导出的 `CryptoKey` 存在。
- G8 能耗：入站每封邮件的 KEM 开销与收件人数近似无关（一次共享计算 + 每收件人一次内积与一次 X25519）。

### 0.3 固有限制

- **L0 代码交付**。日常客户端是平台源上的 Web SPA，由 Service Worker 对照 GitHub Release 校验（§4）。首次加载和每次 SW 更新都是 TOFU，对定向替换不可检测。接触 Root 的登录仪式只在独立源（GitHub Pages）执行，平台源的代码最多影响当前设备证书截止日期之前的材料。
- **L1 入站明文**。SMTP 投递到 Worker 时是明文。入站邮件的机密性、Worker 取到的 DNS 记录（未启用 DNSSEC 时）以及 ingest 签名的诚实性，都取决于写入那一刻 Worker 是否诚实。
- **L2 外发明文**。外发 MIME 以明文经过 Worker 和中继，包括定时发送期间暂存的已签名 MIME（§12.4）。
- **L3 运行时内存**。Worker 内存（含 WASM 线性内存）对平台可见。v3 中 Worker 只持有它自己刚生成的入站 DEK 和 ingest 签名私钥，这两样本来就在 L1 范围内。
- **L4 已交出的无法收回**。设备或 Agent 已拿到的明文、DEK 无法收回。截止日期和撤销只对之后的新材料生效。
- **L5 DNS 与中继**。本域 DNS 控制者可以发布伪造的 DKIM 公钥或改写 MX；外部发件域未启用 DNSSEC 时，收信方无法独立确认其 DKIM 公钥（§10.4 的等级会如实标出）。
- **L6 元数据**。对象数量、padding 后的大小档位、时间、SMTP 信封（在 Worker 加密前）、对象访问模式，平台都可见。v3 中 mailbox、标签、已读状态都已加密（§14.3），不再是服务端属性。
- **L7 WebCrypto 的实现边界**。客户端原语由浏览器提供（BoringSSL / NSS / CoreCrypto），我们无法替换或审计其常量时间性，只能通过 KAT 与差分测试确认语义。部分中间秘密（HKDF 输出）会以 `ArrayBuffer` 短暂进入 JS 堆。
- **L8 非标准 KEM**。`mMLKEM768-X25519` 的格运算与 ML-KEM-768 完全相同，但共享矩阵种子、随机数不绑定收件人公钥，因此不符合 FIPS 203，也没有标准化的测试向量和经过审计的实现。对非收件人的安全性依赖 KKPP20 的 mKEM 定理；组内收件人之间的分离只由组合器和 X25519 提供，是经典安全（§3.7.5）。已经过一轮独立评审（`docs/reviews/CRYPTO-CORE-mKyber-review.md`），组合器论证与 Arora-Ge / BKW 余量仍待完成。

### 0.4 相对 v2 的变更

| 项 | v2 | v3 |
|---|---|---|
| 协议 | JMAP + 扩展 | 自有对象 API（§14），不兼容 JMAP 客户端 |
| 入站封装 | 封装给共享的 `INBOX_e` | 每封邮件一次 mKEM，逐证书封装给设备 / Agent 窗口公钥 + ARCH；历史靠客户端维护的 vault（§7.2） |
| KEM | HPKE `MLKEM768-X25519`（`0x647A`） | `mMLKEM768-X25519`（`0xFF01`，§3.7），客户端以 `nmkem.wasm` 实现 |
| 入站 DKIM | Worker 判定，平台断言 | Worker 附带 ingest 签名 + 信标锚 + DNSSEC 链的证据，客户端自己验证（§9、§10） |
| 本域 DKIM 签名 | Worker 按需拿周期密钥签名 | 客户端用 WebCrypto 本地签名，私钥不可导出；selector 按设备证书分配（§12） |
| 搜索 | Worker 在内存中求交 | 只在客户端本地，按桶按需下载分片（§11） |
| 棘轮能力通道 | 有 | 删除 |
| Worker 端密钥轮转 | 有（epoch / DKIM） | 无。ingest 证书由在线设备签发和续期 |
| 设备寿命 | 固定 2 个 inbox epoch | 用户自选，≤ `MAX_DEV`，向下对齐到 `2^11` slot |
| Agent 证书 | 24 小时量级 | ≤ 2 个 `2^6` 窗口（≤ 25.6 分钟），向客户端 refresh；长期授权以 grant 表达 |
| 权限 | 固定 | 仪式和 Agent 授权时可选，如"只读" |
| 密码学实现 | 纯 WASM，禁用 WebCrypto | ABI + 两套实现：Worker 自研 WASM，客户端 WebCrypto（KEM 除外） |
| 默认 AEAD | XChaCha20-Poly1305 | AES-256-GCM（WebCrypto 通用）；ChaCha20-Poly1305 可选 |
| 标签前缀 | `nm/v1/`，`NMC2` | `nm/v3/`，`NMC3` |

---

## 1. 已定决策

| # | 决策 | 选定 |
|---|---|---|
| D1 | 解密位置 | 只在客户端（设备与 Agent）。Worker 无解密能力 |
| D2 | 分配粒度 | 每个对象一个 DEK，逐收件人封装；入站一封邮件按访问档位分组，每组一次 mKEM；Agent 的历史访问按请求逐对象分配 |
| D3 | KEM | `mMLKEM768-X25519`（私有 kem_id `0xFF01`）：KKPP20 的 Kyber-768 mKEM 实例 + 共享临时密钥的 X25519，逐收件人组合（§3.7，已按独立评审修订） |
| D4 | AEAD | NMC 负载：必选 AES-256-GCM（suite `0x0001`），可选 ChaCha20-Poly1305（suite `0x0002`），白名单签名；所有密钥包装固定 AES-256-GCM |
| D5 | 实现 | 协议层 `nmproto`（TypeScript，单一实现）+ 原语 ABI `NMCA`：Worker 绑定 `nmcore.wasm`（seal-only），客户端绑定 `nmweb`（WebCrypto）+ `nmkem.wasm`（仅 KEM） |
| D6 | 链数据 | 常规读取走 REST（至少 3 个端点，2-of-3）；所有可信时间判断走客户端轻客户端 |
| D7 | 计时 | slot |
| D8 | 协议 | 自有对象 API + 请求签名（§14），WebSocket 只推送对象 id |
| D9 | 入站 DKIM | Worker 取证并签名（ingest 证书 + 信标锚 + DNSSEC 链），客户端本地验证签名、时间与 DMARC 对齐 |
| D10 | 本域 DKIM | 设备本地签名；每张具备 send 权限的设备证书一对 selector：Ed25519 为主（签名头在最上），RSA-2048 为备选（签名头在其后） |
| D18 | 公钥原语 | 椭圆曲线为主选（X25519、Ed25519、ECDSA 仅验证），RSA 只作为外部互通的备选，Worker 不含 RSA（§3.1） |
| D11 | 搜索 | 仅本地 |
| D12 | 代码来源 | Web SPA；Service Worker 校验 GitHub Immutable Release 的 digest 与 release_key 签名 |
| D13 | 仪式源 | 只在独立源 `ceremony.<domain>`（GitHub Pages，DNS 不在平台）执行；Root Passkey 的 RP ID 绑定该源 |
| D14 | 设备截止 | 用户自选，`not_after = ⌊target / 2^11⌋ << 11`，且 `not_after − start ≤ MAX_DEV` |
| D15 | Agent | 长期授权 = grant（用户自选截止日期与权限）；密钥 = 极短子证书（`k = 6`，≤ 2 窗口），由设备 refresh |
| D16 | Agent 收信 | 默认 pull：Agent 的所有材料都由设备按请求分配；push 为可选项 |
| D17 | 撤销 | 逐证书封装立即停止；vault 版本递增；DKIM 只需置空被撤销设备自己的 selector |

---

## 2. 常量与时间代数

```
GENESIS_TIME = 1606824023      # 主网信标链创世（Unix 秒）
SECONDS_PER_SLOT = 12 ; SLOTS_PER_EPOCH = 32

K_AGENT    = 6       # Agent 窗口          2^6  slot = 12.8 分钟
AGENT_SPAN = 2       # Agent 证书最多覆盖的窗口数（≤ 25.6 分钟）
K_DEV      = 11      # 设备 / ingest 窗口  2^11 slot ≈ 6.83 小时
K_VAULT    = 16      # vault epoch         2^16 slot ≈ 9.10 天
MAX_DEV    = 2^18    # 设备证书最长寿命     ≈ 36.4 天
MAX_INGEST = 2^13    # ingest 证书最长寿命  ≈ 27.3 小时
G_REV      = 2^16    # 设备证书截止 → 置空其 DKIM TXT
G_PUB      = 2^16    # 置空 → 公开 DKIM 私钥（大于 TTL + serve-stale 余量）
δ          = 32      # 允许的时钟 / 传播偏差
F(k)       = clamp(2^(k+2), 2^8, 2^15)   # 证书锚点的新鲜度上限（R8）
```

```ts
const slotAt  = (unixSec: number) => Math.floor((unixSec - GENESIS_TIME) / 12);
const win     = (s: number, k: number) => Math.floor(s / 2 ** k);    // s >> k
const expired = (s: number, notAfter: number) => s >= notAfter;
// 用户自选截止：向下对齐，保证证书永远不晚于用户选择的时刻
const alignDown = (targetSlot: number, k: number) => Math.floor(targetSlot / 2 ** k) * 2 ** k;
```

**统一规则**：任何带期限的对象都有对齐到 `2^k` 边界的 `not_after`，过期判断只做一次比较 `s >= not_after`。用户选择的截止日期一律**向下**对齐，宁可早到期，也不越过用户的选择。

**示例**（2026-11-08 08:18:35 UTC，unix 1794125915）

```
s = 15,608,491   信标 epoch = 487,765   vault epoch e = s>>16 = 238

设备，用户选择 14 天后截止：
  target    = s + 14 × 7200 = 15,709,291
  not_after = ⌊15,709,291 / 2048⌋ × 2048 = 7,670 × 2048 = 15,708,160   （比所选时刻早约 3.8 小时）
  w_first   = s >> 11 = 7,621，w_last = 7,669，共 49 个窗口，公钥约 58 KB

Agent grant，用户选择 24 小时后截止：
  not_after_grant = ⌊(s + 7200) / 64⌋ × 64 = 243,995 × 64 = 15,615,680
Agent 当前证书：
  w_first = s >> 6 = 243,882，w_last = 243,883
  not_after = 243,884 × 64 = 15,608,576   （剩余 85 slot ≈ 17 分钟，剩余不足 1 个窗口时 refresh）
```

- missed slot 不影响计算。slot 按 Unix 时间定义，与闰秒无关。
- 当前 slot 约 1.56×10^7，`s >> 6` 在 int32 内安全约 800 年以上（slot 本身在 2^31 内约 800 年）。

---

## 3. 密码学 ABI 与双实现

### 3.0 分层

```
┌──────────────────────────────────────────────────────────────────┐
│ nmproto（TypeScript，单一实现，Worker 与客户端共用）               │
│   CBOR · mKEM 组合器与密钥包装 · NMC3 · 子证书 · 日志 · DKIM 证据   │
├──────────────────────────────────────────────────────────────────┤
│ NMCA v3 —— 原语 ABI（§3.3）                                       │
├──────────────────────────────┬───────────────────────────────────┤
│ nmca-wasm → nmcore.wasm       │ nmca-web                           │
│ 自研 WASM，经审计               │  ├ WebCrypto：AEAD/HMAC/签名/哈希   │
│ Worker，seal-only 配置（§3.4） │  └ nmkem.wasm：仅 mKEM（§3.5）      │
└──────────────────────────────┴───────────────────────────────────┘
          另：nmlc.wasm（BLS12-381 / SSZ，只处理公开数据，§15.2）
```

- 协议逻辑（编码、mKEM 之外的密钥调度、NMC 分块、证书规则）只写一份，避免两边各写一遍带来的语义分歧。两套实现之间唯一的差异面是 NMCA 的原语。
- `nmproto` 不得直接调用 `crypto.subtle` 或 WASM 导出，只能通过注入的 `NmCrypto` 对象。由 lint 规则和构建产物静态检查保证。
- 客户端有两个 WASM 例外，都是因为 WebCrypto 做不到：
  - `nmkem.wasm`：多收件人 KEM（§3.7）。它要求共享矩阵种子、共享随机数和逐收件人的重加密校验，WebCrypto 的 KEM 接口既不能注入随机数，也不能跳过 FIPS 203 的绑定校验，无法在其外面封装出来。`nmkem.wasm` 与 Worker 的 `nmcore.wasm` 中的 KEM 部分同源构建，只是多了 keygen / decap。
  - `nmlc.wasm`：BLS12-381，只验证公开的同步委员会签名，不接触任何秘密。

### 3.1 注册表

**KEM**：

| kem_id | 名称 | 状态 |
|---|---|---|
| `0xFF01` | `mMLKEM768-X25519`（§3.7）：Npk 1186 B（`0xFF01` ‖ `t̂` 1152 B ‖ X25519 32 B，不含 ρ），组头含 `c1` 960 B ‖ `epk` 32 B ‖ `rho_id` 8 B，每收件人 `c2` 128 B，Nsk 32 B（种子），N ≤ 64 | 唯一启用的 KEM |
| `0x647A` | HPKE `MLKEM768-X25519`（draft-ietf-hpke-pq-05） | 预留：标准化 mKEM 出现之前的回退选项，当前不启用 |

- 包装：KEM 输出的 32 B 共享秘密经 HKDF 得到包装密钥，用 AES-256-GCM 包装 DEK（§3.7.3）。不再走 HPKE 的密钥调度，因为 mKEM 的多收件人密文没有对应的 HPKE 模式。
- 确定性密钥一律走 `kem_from_seed(seed32)`，`seed` 由我们的 HKDF 派生（§6.2）；矩阵种子 ρ 不从 seed 派生，而是全局公共参数 `RHO`（§3.7.1）。

**NMC 负载 AEAD**：

| suite | 算法 | nonce 构成（12 B） | 状态 |
|---|---|---|---|
| `0x0001` | AES-256-GCM | 7 B prefix ‖ u32 ctr ‖ last | 必选，默认 |
| `0x0002` | ChaCha20-Poly1305（RFC 8439） | 同上 | 可选，客户端以 `SubtleCrypto.supports` 探测 |
| `0x0003` | AES-256-GCM-SIV | 同上 | 预留 |

v2 的 XChaCha20-Poly1305 删除：WebCrypto 不提供，而每个对象的 `K_enc` 都是独立派生的，96 位 nonce 足够。

**签名**：Ed25519，严格验证（§3.3 定义语义）。`sig_alg` 字段为 ML-DSA-65 混合签名预留。

**主选与备选**：所有公钥原语以椭圆曲线为主选；基于大整数分解的 RSA 只作为备选，仅在与外部系统互通时使用。

| 用途 | 主选（椭圆曲线） | 备选（RSA） | 执行方 |
|---|---|---|---|
| 内部签名（证书、日志、对象、ingest、请求） | Ed25519 | 无 | Worker / 客户端 |
| KEM 的经典半边 | X25519 | 无 | Worker / 客户端 |
| 本域 DKIM 签名 | Ed25519（RFC 8463），签名头在最上 | RSA-2048 rsa-sha256，签名头在其后，供不支持 Ed25519 的验证器 | 仅客户端 |
| 外部 DKIM 验证 | ed25519-sha256 | rsa-sha256（发件方的选择，必须支持） | 仅客户端 |
| DNSSEC 验证 | alg 13 / 14 / 15（ECDSA P-256 / P-384、Ed25519） | alg 8（RSA/SHA-256）：根区 KSK 与大量 TLD 仍用它，所以链验证离不开 | 仅客户端 |

- Worker 不执行任何 RSA 运算，也不包含 RSA 代码（§3.4 的 seal-only 导出表静态检查覆盖这一点）。Worker 的全部公钥运算是 X25519、Ed25519 和 ML-KEM-768。
- 客户端的 RSA 运算都走 WebCrypto，放在 NMCA 的 `legacy` 可选组里（§3.3）。

**外部验证（仅客户端）**：RSASSA-PKCS1-v1_5/SHA-256（DKIM rsa-sha256、DNSSEC alg 8，备选）、Ed25519（DKIM ed25519-sha256、DNSSEC alg 15）、ECDSA P-256/SHA-256 与 P-384/SHA-384（DNSSEC alg 13/14）。rsa-sha1 一律拒绝（RFC 8301）。

**哈希**：SHA-256。**编码**：确定性 CBOR（RFC 8949 §4.2.1）。

### 3.2 记号与域分离

```
KDF(ikm, label, f1, f2, …; salt = ∅, L = 32)
  := HKDF-SHA256(ikm, salt, info = CBOR(["nm/v3/" ‖ label, f1, f2, …]), L)

SIG(sk, type, obj)  := Ed25519.Sign(sk, CBOR(["nm/v3/sig/" ‖ type, obj]))
H(type, obj)        := SHA-256(CBOR(["nm/v3/h/" ‖ type, obj]))
```

- info 一律用 CBOR 数组编码，消除变长字段拼接的歧义。
- 签名类型标签：`manifest`、`log`、`cert`、`grant`、`nmc`、`release`、`ingest-cp`、`req`、`relay`。
- 符号：`RS` = Root Seed，`anchor_root` = 信标区块根，`Rt` = Merkle 右子节点。

### 3.3 NMCA v3 原语 ABI

ABI 以 TypeScript 接口定义，所有方法返回 `Promise`（WebCrypto 是异步的；WASM 实现同步计算后包一层 Promise）。字节一律是 `Uint8Array`，整数是大端。

```ts
type KeyH = opaque;               // 客户端：CryptoKey；Worker：u32 句柄
type Kind  = "aead" | "hmac" | "kem_sk" | "ed_sk" | "rsa_sk";
type Usage = "nmc" | "wrap" | "vault" | "cert" | "log" | "ingest" | "req" | "dkim";

interface NmCrypto {
  info(): { impl: "nmcore-wasm" | "webcrypto"; abi: 3; profile: "seal" | "full"; ops: Set<string> };

  random(n): bytes;                                   // CSPRNG
  sha256(data): bytes32;
  hmac_import(key: bytes, usage): KeyH;               // HMAC-SHA256
  hmac(h | bytes, data): bytes32;
  hkdf_extract(salt, ikm): bytes32;                   // = HMAC(salt, ikm)，RFC 5869
  hkdf_expand(prk, info, L): bytes;                   // HMAC 迭代，L ≤ 255×32

  aead_import(suite, key32, usage): KeyH;
  aead_seal(h, nonce12, aad, pt): bytes;              // ct ‖ tag16
  aead_open(h, nonce12, aad, ct): bytes | ERR_AUTH;   // [full]

  // mMLKEM768-X25519（§3.7），客户端由 nmkem.wasm 提供，Worker 由 nmcore.wasm 提供
  kem_generate(rho_id): { sk: KeyH; pk: bytes1186 };        // [full]
  kem_from_seed(seed32, rho_id): { sk: KeyH; pk: bytes1186 };  // [full]，句柄持有展开态
  mkem_encap(pks: bytes1186[], ctx: bytes, rho_id):          // 1 ≤ N ≤ 64，无重复；不可注入 m / esk
      { header: MkemHeader; ss: Map<kid, bytes32> };
  mkem_decap(sk, header: MkemHeader): bytes32[];             // [full]，按 kid 定位，同 kid 逐一尝试，隐式拒绝

  ed_generate(usage): { sk: KeyH; pub: bytes32 };
  ed_from_seed(seed32, usage): { sk: KeyH; pub: bytes32 };   // [full]
  ed_sign(sk, msg): bytes64;
  ed_verify(pub, msg, sig): bool;                     // 严格语义，见下

  ecdsa_verify(curve: "P-256" | "P-384", spki, msg, sig_rs): bool;   // [full]，DNSSEC

  // legacy 组（备选，只为外部互通；Worker 不提供）
  rsa_generate(bits=2048, usage="dkim"): { sk: KeyH; spki: bytes; pkcs8_for_escrow: bytes }; // [full, legacy]
  rsa_sign_pkcs1_sha256(sk, msg): bytes;              // [full, legacy]
  rsa_verify_pkcs1_sha256(spki, msg, sig): bool;      // [full, legacy]

  drop(h): void;
}
```

**语义约束**（两套实现必须一致，由 §3.6 的差分测试强制）：

- 每个 `KeyH` 绑定 `kind` 和 `usage`，跨用途调用返回 `ERR_USAGE`。客户端用独立的 `CryptoKey` 对象和 WebCrypto 的 `usages` 实现，Worker 在 WASM 句柄表中检查。
- `ed_verify`：RFC 8032 无余因子验证，额外要求 `S < L`，并拒绝 `A` 和 `R` 为小阶点或非规范编码。nmweb 在调用 `subtle.verify` 前用 JS 做这三项预检，因为各浏览器后端对这些边界的处理不一致。
- `mkem_encap` 对每个公钥检查长度、`0xFF01` 前缀和 FIPS 203 模数条件（`t̂` 的系数都 < q），任一失败整次失败；`m` 与 `esk` 只从内部 CSPRNG 取得，ABI 不提供注入入口。`mkem_decap` 失败时返回伪随机值（隐式拒绝，§3.7.2），不报错；`rho_id` 不匹配时显式报错。
- 包装密钥一次性：`mkem` 包装密钥由 `(ss_i, grp_id, ctx_obj, obj_id)` 派生，`nmproto` 断言同一组内 `obj_id` 不重复，因此固定 nonce `0^12` 安全（§3.7.3）。
- KEM 的 `sk` 在客户端是 `nmkem.wasm` 句柄表里的句柄，私钥种子以 KEK 封装后落盘，每次解锁导入 WASM（§3.5）。
- `aead_open` 失败只返回 `ERR_AUTH`，不区分原因，不返回部分明文。
- 错误码：`OK / ERR_AUTH / ERR_INPUT / ERR_USAGE / ERR_UNSUPPORTED / ERR_INTERNAL`。错误消息不得包含任何输入字节。
- 秘密的进出：只有 `hkdf_*`、`hmac`（传字节时）、`mkem_encap/decap` 的 `ss` 会以字节返回。协议层用完立即 `fill(0)`，这是尽力而为（L7）。

### 3.4 Worker 实现：`nmcore.wasm`（seal-only）

- 无宿主依赖的 WASM 模块，启用 `simd128`，可复现构建。部署时打包为 `WebAssembly.Module`，运行时不从字节编译。
- **seal-only 配置**：编译期去掉 `aead_open`、`kem_generate/from_seed`、`mkem_decap`、`ed_from_seed`、全部 RSA 与 ECDSA。产物的导出表在 CI 中静态检查，出现任何解密类导出即构建失败。这让"Worker 不能解密"变成构建产物的可检查性质，而不只是代码约定（它仍不防平台替换运行时代码，L3）。
- Worker 实际用到的原语：`random`、`sha256`、`hmac`、`hkdf_*`、`aead_import/seal`、`mkem_encap`、`ed_generate/sign/verify`。
- 实现要求：mKEM 的格运算（NTT、采样、压缩）复用经过形式化验证的 ML-KEM-768 内核，只替换 keygen / encaps / decaps 三个外层函数；X25519 / Ed25519 使用常量时间的域运算；AES 使用无查表的常量时间软件实现；SHA-3 仅供 ML-KEM 与混合组合器内部使用；所有秘密缓冲在释放前清零。具体实现以审计结果为准。

- 导入只有 `env.entropy(ptr, len)` 和 `env.abort(code)`，不导入时间。DRBG 沿用 v2：`SHAKE256` 状态机混合宿主熵，只防宿主 RNG 质量问题，不防平台。
- 实例模型：每个请求实例化一次，结束时清零线性内存并丢弃实例。KAT 每个 isolate 跑一次，只缓存布尔结果。
- Worker 端不含 RSA（§3.1 主选与备选），公钥运算只有 X25519、Ed25519 和 ML-KEM-768。入站的 KEM 开销是一次共享计算（展开 A、算 `u`、一次 X25519 keygen）加每收件人一次 `tᵀr` 内积和一次 X25519 标量乘（§3.7.4），需要实测（§19）。

### 3.5 客户端实现：`nmweb`（WebCrypto）

| ABI | WebCrypto |
|---|---|
| `random` | `crypto.getRandomValues` |
| `sha256` | `subtle.digest("SHA-256")` |
| `hmac*`、`hkdf_*` | `HMAC`/`SHA-256` 的 `importKey` + `sign`；HKDF 按 RFC 5869 用 HMAC 实现，以便单独做 Extract 与 Expand |
| AES-256-GCM | `AES-GCM`，`iv` 12 B，`tagLength` 128 |
| ChaCha20-Poly1305 | WICG Modern Algorithms 的 `ChaCha20-Poly1305`（可选） |
| `kem_*`、`mkem_*` | **不用 WebCrypto**，由 `nmkem.wasm` 实现（§3.7）。WebCrypto 的 ML-KEM 接口无法注入共享随机数，也无法关闭绑定收件人公钥的重加密校验，在其外面封装不出 mKEM |
| `ed_*` | `Ed25519`；`ed_from_seed` 以固定 16 B 前缀把种子包成 PKCS#8 后导入 |
| `rsa_*`（legacy，备选） | `RSASSA-PKCS1-v1_5` + `SHA-256` |
| `ecdsa_verify` | `ECDSA` P-256 / P-384（DNSSEC 签名的 r‖s 格式与 WebCrypto 一致） |

- **能力门槛**：启动时用 `SubtleCrypto.supports` 探测 `Ed25519`、`AES-GCM`。缺任何一项都明确拒绝登录并提示升级浏览器。后量子部分不依赖浏览器是否支持 ML-KEM。
- **不可导出存储**：holder 签名私钥、DKIM 私钥、KEK 都是 `extractable: false` 的 `CryptoKey`，以结构化克隆存入 IndexedDB。同源脚本（含被注入的脚本，W5）可以**使用**这些密钥，但读不出字节，离开该浏览器配置文件后无法再用。
- **KEM 私钥**（holder KEM、窗口 KEM）在 `nmkem.wasm` 的线性内存里。这里丢掉的保护很小：窗口私钥本来就是从 `s_wlast` 以字节形式派生出来的，能读到 `s_wlast` 的代码就能推出全部窗口私钥。`nmkem.wasm` 实例放在专用的 Dedicated Worker 中，主线程只拿到句柄。
- **必须短暂暴露为字节的秘密**：`s_wlast` 链、vault 密钥原文（需要再封装给其他设备）、DKIM 私钥在生成时导出一次用于托管给 ARCH（§12.1）。持久化时它们都以本设备 KEK 封装（`AES-GCM`，KEK 本身是由 Passkey PRF 派生后导入的不可导出 `CryptoKey`）。
- 每次解锁：用 KEK 解开 `s_wlast` 和 holder KEM 种子 → 在 KEM Worker 中派生当前及未来窗口的私钥 → 字节清零。锁定时销毁 KEM Worker。

### 3.6 一致性保证

| 测试 | 内容 |
|---|---|
| KAT | RFC 8439、NIST GCM、RFC 8032（含 Wycheproof 的边界向量）、RFC 5869、FIPS 202、FIPS 203 ML-KEM（格运算内核）、RFC 7748、RSA PKCS#1 v1.5、ECDSA（Wycheproof） |
| 套件向量 | NMC3 两种套件 + trailer；子证书派生与 RFC 6962 证明 |
| 差分 | CI 中用同一组随机输入驱动 `nmcore.wasm`（在 Node / workerd 中）与 `nmweb`（在 Chromium / Firefox / WebKit 的无头浏览器中），比对所有确定性输出与所有验证结果（含 Wycheproof 的无效签名集合） |
| 跨实现往返 | Worker 封装 → 客户端解封；客户端签名 → Worker 验证；每个浏览器引擎各跑一遍 |
| 静态检查 | `nmproto` 不出现 `crypto.subtle`；`nmcore.wasm` 的 seal-only 导出表；`nmweb` 生成签名私钥时 `extractable` 恒为 false（DKIM 托管路径单独白名单） |
| mKEM | 见 §3.7.6：自生成向量 + 与独立参考实现交叉；N = 1 时与 ML-KEM-768 的格运算逐步对拍；隐式拒绝、模数检查、篡改 `c1` / `c2` / `epk` 的负向用例 |

已知风险：WASM 与 JIT 没有常量时间保证，Worker 侧和 `nmkem.wasm` 都做 dudect 统计测试；WebCrypto 侧的常量时间性由浏览器负责，不在我们的可控范围内（L7）。

### 3.7 多收件人 KEM：`mMLKEM768-X25519`

本节已按独立评审 [`docs/reviews/CRYPTO-CORE-mKyber-review.md`](reviews/CRYPTO-CORE-mKyber-review.md) 修订，各条改动以 `[F#]` 标注对应的评审编号。

**来源**（两篇独立论文，不是同一工作的两部分）：

- [KKPP20] S. Katsumata, K. Kwiatkowski, F. Pintore, T. Prest. *Scalable Ciphertext Compression Techniques for Post-Quantum KEMs and their Applications.* ASIACRYPT 2020，LNCS 12491，pp. 289–320；ePrint 2020/1107。给出通用 mKEM 构造与 Kyber-512/768/1024 的 mKEM 实例（论文中无专名）。
- [ACH+24] J. Alwen, M. Campagna, D. Hartmann, S. Katsumata, E. Kiltz, J. Massimo, M. Mularczyk, G. Pascual-Perez, T. Prest, P. Schwabe. *How Multi-Recipient KEMs can help the Deployment of Post-Quantum Cryptography.* NIST 第五届 PQC 标准化会议，2024。命名 mKyber / amKyber，只给出 level I 参数。
- 本节的参数取 **KKPP20 的 Kyber-768 行**（k = 3，η1 = η2 = 2，du = 10，dv = 4，消息 32 B），**不是** ACH+24 的 level I mKyber 参数。ACH+24 的逐收件人压缩已评估但未采用，见 §3.7.4。

与 ML-KEM-768 的区别只有三处，三处都是论文原样：所有公钥共享矩阵 A；所有收件人共享随机数 r 和密文 `c1`；FO 变换的随机数不绑定单个收件人公钥（逐收件人的 `e2_i` 以收件人公钥为键，对应 KKPP20 的 `r_i = G2(pk_i, M)`）。我们在论文之外只做了一处改动：`ctx` 参与共享随机数的派生（域分离，防止同一封邮件的不同分组复用随机数）。

**字节级实例化**（固定写入规范，参考实现与 `nmkem.wasm` 必须逐字节一致）：

```
CBOR           确定性编码（RFC 8949 §4.2.1）
G_m(l, x…)     SHA3-512(CBOR(["nm/v3/mkem/" ‖ l, x…]))
J_m(l, x…)     SHAKE256(CBOR(["nm/v3/mkem/" ‖ l, x…]), 32)
PRF(s, b)      SHAKE256(s ‖ b, 64·η)                     # FIPS 203，b 为 1 B 序号
PRF_e2(s, h)   SHAKE256(s ‖ 0xE2 ‖ h, 64·η2)             # h = SHA3-256(pk_i)
H(x)           SHA3-256(x)                                # FIPS 203
KDF、Hs        §3.2 的 KDF 与 H（HKDF-SHA256 / SHA-256，CBOR info）
```

#### 3.7.1 参数与密钥

```
gen   = Root 代际：只在重新生成 Root Seed 时 +1，登录仪式、换设备、撤销都不改变它   [F5]
RHO   = KDF(RS, "mkem/rho", gen)              # 公开参数
rho_id = Hs("mkem-rho", RHO)[0..8]
Â     = SampleNTT 展开（与 FIPS 203 Algorithm 13 相同的下标顺序）；每个实例按 rho_id 缓存

kem_from_seed(seed32, rho_id):
  (σ, z, x) = KDF(seed, "mkem/kg"; L = 96)    # 噪声种子 ‖ 拒绝种子 ‖ X25519 种子
  ŝ = NTT(CBD_η1(PRF(σ, 0..2))) ; ê = NTT(CBD_η1(PRF(σ, 3..5)))
  t̂ = Â ∘ ŝ + ê
  sk_x = clamp(x) ; pk_x = X25519(sk_x, 9)
  pk   = 0xFF01 ‖ Encode12(t̂) ‖ pk_x          # 2 + 1152 + 32 = 1186 B                          [F6]
  句柄 = { rho_id, ŝ, t̂, z, sk_x, pk, H(pk), kid }   # 展开态只在导入种子时算一次；落盘只存 seed  [F7]
kid  = Hs("kid", [0xFF01, rho_id, pk])[0..16]
```

- **公钥前缀** `0xFF01`：ML-KEM-768 的封装公钥同为 1184 B，没有前缀时两种公钥在字节层面无法区分，误用会静默产出永远解不开的密文（评审 V1c 实测）。现在 `mkem_encap` 要求长度恰为 1186 B 且前缀正确。
- **`RHO` 生命周期**：
  - 基线（§16.1）保存**全部**历史 `RHO`，按 `rho_id` 索引；客户端永不删除旧 `RHO`，否则旧对象无法再解封。
  - 每个 mKEM 组头都带 `rho_id`（§3.7.2），解封方据此选 `Â`；`kid` 也绑定 `rho_id`。
  - `gen` 只在 Root Seed 重新生成时递增。那时 IK、ARCH 和所有证书本来就全部更换，`RHO` 跟着换不增加额外代价。旧 `RHO` 下的对象仍可用旧密钥解封，或在仪式中重新封装。
- `RHO` 按部署和 Root 代际区分，不是全体用户共享一个。这是超出论文的加固：KKPP20 Remark 6.1 的结论是共享 A 对其具体安全分析"没有影响"，没有给出量化论证；区分 `RHO` 只是缩小影响面，不是该结论的前提。

#### 3.7.2 封装与解封

```
mkem_encap(pks[1..N], ctx, rho_id):
  要求 1 ≤ N ≤ N_MAX = 64，pks 两两不同，每个 pk 长 1186 B、前缀 0xFF01、t̂ 系数都 < q   [F6、F13]
  （任一不满足则整次封装失败，不产生任何输出）
  m      = random(32)
  σ_r    = G_m("coins", m, ctx)[0..32]
  r̂      = NTT(CBD_η1(PRF(σ_r, 0..2))) ; e1 = CBD_η2(PRF(σ_r, 3..5))
  c1     = Compress_10(INTT(Âᵀ ∘ r̂) + e1)                # 960 B，共享
  esk    = random(32)                                    # 独立 CSPRNG，绝不由 m / σ_r 派生   [F4]
  epk    = X25519(clamp(esk), 9)                         # 32 B，共享
  K_pq   = J_m("K", m, H(c1), ctx)                       # 组内所有收件人相同（KKPP20 的 K := H(M)，另加 c1 与 ctx）
  for each pk_i:
    e2_i   = CBD_η2(PRF_e2(σ_r, H(pk_i)))                # 以收件人公钥为键（KKPP20 r_i = G2(pk_i, M)）
    c2_i   = Compress_4(INTT(t̂_iᵀ ∘ r̂) + e2_i + Decompress_1(m))   # 128 B
    ss_x_i = X25519(clamp(esk), pk_x_i)                  # 全零输出则整次封装失败
    ss_i   = Comb(K_pq, ss_x_i, c1, c2_i, epk, pk_i, ctx)   # §3.7.3，不含任何序号   [F1]
  清零 m、σ_r、r̂、esk
  return header = { kem: 0xFF01, rho_id, ctx, c1, epk, to: [{ kid_i, c2_i }] },  { kid_i → ss_i }

mkem_decap(handle, header):
  要求 header.kem = 0xFF01 ∧ header.rho_id = handle.rho_id
  for each { kid, c2 } ∈ header.to with kid = handle.kid:      # 按 kid 定位，同 kid 的条目逐一尝试   [F1、F13]
    m'    = Compress_1(Decompress_4(c2) − INTT(ŝᵀ ∘ NTT(Decompress_10(c1))))
    用 m'、ctx、handle.t̂、handle.H(pk) 重算 c1'、c2'          # 只重算自己的 c2'
    ok    = CT-Eq(c1', c1) ∧ CT-Eq(c2', c2)
    K_pq  = ok ? J_m("K", m', H(c1), ctx) : J_m("reject", z, c1, c2, ctx)   # 隐式拒绝，常量时间选择
    yield Comb(K_pq, X25519(sk_x, epk), c1, c2, epk, handle.pk, ctx)
```

- **不含集合绑定**：`K_pq` 只依赖 `(m, c1, ctx)`，不绑定收件人集合。这是 KKPP20 / ACH+24 的原样做法：去掉一个收件人等于发送方本来就可以少封一个人，加一个收件人需要知道 `m`，绑不绑没有可证明的安全差别。评审版里算了却从未使用的 `hp` 已删除。[F2]
- **`esk` 必须独立**：组内任一收件人解封后知道 `m`，从而能重算 `σ_r`、`r̂` 和任何其他收件人的 `c2_j`。挡在它和别人的 `ss_j` 之间的只有 `esk`。如果 `esk` 由 `m` 派生，组内全破。ABI 不提供注入 `esk` 的入口；只有参考实现为生成 KAT 留了测试钩子。[F4]
- **解封成本**：句柄持有展开态后，一次解封是 15 次 NTT 域乘法、6 次 NTT、5 次 INTT、1 次 X25519，与一次 ML-KEM-768 解封的格运算计数相同，并且省掉 9 次矩阵展开（`Â` 已缓存），多出的只是 1 次 X25519（参考实现计数，`algos/mkem/test_rev.py` F7）。每封邮件每组只解封一次，所有对象共用结果。[F7]
- `ctx` 由调用方给定，入站时为 `CBOR(["nm/v3/mkem", mail_id, group_idx, s_created])`，保证同一组随机数不会跨邮件或跨分组复用。

#### 3.7.3 组合器与包装

```
Comb(K_pq, ss_x_i, c1, c2_i, epk, pk_i, ctx)
     = KDF(K_pq ‖ ss_x_i, "mkem/comb", H(c1), c2_i, epk, H(pk_i), ctx; salt = Hs("mkem-rho", RHO))   [F11]

grp_id        = Hs("mkem-grp", CBOR(header))[0..16]
wrap_i(obj)   = AES-256-GCM(key   = KDF(ss_i, "mkem/wrap", grp_id, ctx_obj, obj_id),
                            nonce = 0^12, aad = AAD(obj), pt = DEK)      # 48 B
```

- **两个秘密都是 IKM**：`K_pq` 与 `ss_x_i` 一起作为 HKDF 的输入密钥材料，公开值（密文、`epk`、公钥哈希、`ctx`）放在 `info`。这与 X-Wing 和 concrete-hybrid-kems 的结构一致：任一秘密保密，`ss_i` 就是伪随机的（HKDF-Extract 作为随机性提取器 / ROM）。评审版把 `ss_x_i` 放在 `info`，在 `K_pq` 已知时依赖一个非标准假设。[F11]
- **不含序号**：评审版的 `Comb(…, i)` 依赖收件人在数组里的位置，而该数组未经认证且可追加，任何重排都会让所有收件人永久解不开（评审 V6 实测）。现在同一 KDF 里已有 `H(pk_i)` 区分收件人，序号完全多余。[F1]
- **包装密钥一次性**：每个包装密钥由 `(ss_i, grp_id, ctx_obj, obj_id)` 派生，只加密一个 DEK，所以固定 nonce 安全。前提是 `obj_id` 在同一组内唯一，`nmproto` 在封装时断言这一点（§3.3）。`grp_id` 把包装绑定到具体的组头，组头被替换后包装必然失败。[F12]
- **组规则**：`K_pq` 对组内全体相同，组内任何一个收件人都能算出它（这是 mKEM 定义的直接推论，见 §3.7.5）。因此一次 mKEM 只能覆盖"应当拿到完全相同明文"的收件人集合；不同访问档位必须分成不同的组。`nmproto` 只暴露"按收件人集合分组"的接口，不提供手工混组。

#### 3.7.4 存储布局与开销

**组头只存一次**：评审指出，评审版把 992 B 的共享段按对象重复存放，占了收件人数据总量的 51%。现在改为：

```
mkem/{grp_id}    = header（CBOR，未加密；平台可见的只是公开密文和 kid）
对象收件人条目    = { t: 2, grp: grp_id, w: [{ kid, ct: wrap_i(obj) }] }
```

一封邮件的所有对象引用同一个组头。代价是对象不再自包含：解封一个对象前要先取一次组头（每封邮件一次往返，可缓存）。

以一封入站邮件、4 个对象、N = 5、所有收件人同组为例（参考实现实测字节数，含 CBOR 开销）：

| | v3 初稿：逐收件人逐对象 HPKE | 评审版：组头按对象重复 | 修订版：组头存一次 |
|---|---|---|---|
| 格运算 | 20 次完整 encap | 1 次共享 + 5 次内积 | 同左 |
| X25519 | 20 次 keygen + 20 次标量乘 | 1 次 keygen + 5 次标量乘 | 同左 |
| 收件人数据 | 23 680 B | 7 808 B | 1 788 B（组头）+ 4 × 359 B = **3 224 B** |
| 相对初稿 | — | −67% | **−86%** |

**逐收件人压缩（ACH+24 §3.3）：评估后暂不采用**。用 `algos/mkem/dfr.py` 精确计算各候选参数的单收件人解密失败率 δ（独立性启发式下的精确卷积；自检复现 ML-KEM-768 公布值 2^-164.8，得 2^-165.0）：

| du | dv | 传输系数 κ | `c1` | `c2_i` | 单收件人 δ | N_MAX = 64 时 δ_N |
|---|---|---|---|---|---|---|
| 10 | 4 | 256 | 960 B | 128 B | 2^-165.0 | 2^-159.0 |
| 10 | 4 | 192 | 960 B | 96 B | 2^-165.4 | 2^-159.4 |
| 10 | 3 | 192 | 960 B | 72 B | 2^-124.1 | 2^-118.1 |
| 11 | 3 | 192 | 1 056 B | 72 B | 2^-151.2 | 2^-145.2 |

- 组头存一次之后，ACH+24 的配方（du = 11，dv = 3，κ = 192）在 N = 5 时每封邮件只再省 184 B（约 6%），却让 δ 变差 2^14，并且消息长度偏离 FIPS 203 的 32 B，失去与 ML-KEM 内核逐字节对拍的能力。
- 只丢系数、不改 dv（κ = 192）几乎不改变 δ，可省 32 B/收件人，但同样偏离内核。
- 结论：保留 KKPP20 的 Kyber-768 参数。dv = 3 的另一个好处（加大 `c2_i` 噪声、削弱 Arora-Ge / BKW）列入 §3.7.5 的待评估项和 Q12。[F8]

剩下的线性项主要是每收件人一次 X25519 标量乘，去掉经典半边的取舍见 Q10。

#### 3.7.5 安全论证与已知问题

**IND-CCA 只覆盖非收件人。** [F3]

- KKPP20 的 IND-CCA 游戏（Figure 1）只有逐收件人解封 oracle，没有腐化 oracle；其 Remark 3.5 明确排除内部人腐化。ACH+24 加了腐化 oracle，但腐化挑战集内的收件人直接判负。
- mKEM 的 `K` 按定义对全体收件人相同，所以任何持有任一挑战收件人私钥的人**必然**能算出 `K_pq`。这不是证明不够紧，而是定义的直接推论，任何 IND-CCA mKEM 定理都补不上。
- 因此本设计的安全性分两层：
  1. **对非收件人**：`K_pq` 的伪随机性由 KKPP20 的定理给出（我们唯一的偏离是 `ctx` 进入 coins，属于域分离）。`ss_i` 又经过组合器与 X25519 混合，两者任一安全即可。
  2. **组内收件人之间**：分离**完全由组合器提供**，不依赖任何 mKEM 定理。给定 `K_pq` 与全部公开转录，`ss_i` 的伪随机性归约到 `ss_x_i = X25519(esk, pk_x_i)` 的 CDH 安全（`esk` 独立随机，组合器把 `ss_x_i` 作为 IKM），只有经典安全。由于组规则保证同组明文相同，这不泄露额外内容，但组内分离不是后量子的。
- 待办：为第 2 层写一份独立的形式化论证（§19），它与论文无关。

**共享矩阵**：KKPP20 Remark 6.1 认为所有公钥共享 A 对其具体安全分析没有影响，并指出 ADPS16 的"一次预计算攻破全部"是一个特定的安全模型。这是定性论断，没有针对 768 参数的量化。按部署和 Root 代际区分 `RHO` 是我们超出论文的加固，只缩小影响面。

**MLWER 样本数随 N 线性增长。** [F9] ACH+24 指出，`(c1, c2_1..c2_N)` 中关于同一 `r` 的 MLWER 样本数随收件人数线性增长，需要重新评估 Arora-Ge 和 BKW 一类攻击；论文认为由于 `v_i` 的噪声很大，所需样本数远超可行范围，详细分析见 [HKP+21] Appendix G（K. Hashimoto 等，ACM CCS 2021，ePrint 2021/1407）。本设计的 dv = 4 / 256 系数比 ACH+24 的 dv = 3 / 系数丢弃少了一层噪声缓解，所以把收件人数上限定为 `N_MAX = 64`，并把"按 HKP+21 App. G 的方法评估 N ≤ 64 时 dv = 4 的余量"列为上线前待办。

**解密失败率。** [F10] mKEM 的正确性是并集界 `δ_N ≤ N · δ`（KKPP20 Definition 3.9）。单收件人 δ = 2^-165.0（与 ML-KEM-768 相同，`dfr.py` 精确计算），N = 5 时 δ_N ≈ 2^-162.7，N_MAX = 64 时 δ_N ≈ 2^-159.0。ACH+24 没有给出数值 DFR，本数字是我们自己计算的。

**自适应腐化。** [F14] mKyber 没有 `IND-CCA_a-mu` 证明（ACH+24 p.4），ACH+24 建议长寿命密钥改用 amKyber（[AHK+23]，密文约 2 倍）。窗口密钥寿命 ≤ 6.8 小时，属短寿命；ARCH 是 Root 代际级的长寿命密钥，正落在论文建议升级的范围。暂不升级的理由：ARCH 的私钥只在仪式中出现，平时不在线；入站时 Worker 本来就持有明文（L1）。是否对 ARCH 单独使用 amKyber 列为 Q13。

**非标准**：没有 FIPS 认证、IETF 码点、官方测试向量或审计过的实现（L8）。`0xFF01` 是私有码点，`0x647A` 保留为回退。

**侧信道**：解封里的 `CT-Eq` 与隐式拒绝的选择必须常量时间；`nmkem.wasm` 与 `nmcore.wasm` 一起做 dudect。

#### 3.7.6 测试

- **参考实现**：`algos/mkem/mkem_rev.py`（本节作者编写）复用评审方从 FIPS 203 独立实现的格运算内核 `mlkem768.py`；`test_rev.py` 对评审的每条结论各有一项回归测试，当前全部通过。评审方的独立代码 `mkem_spec.py` / `test_matrix.py` 保留为评审证据，不修改。
- **固定向量**：`algos/mkem/kat_rev.json`，包含 `RHO`、种子、`m`、**`esk`**、`c1` 哈希、`epk`、每个 `c2_i`、`K_pq`、每个 `ss_i` 和组头哈希。`esk` 必须在向量里固定，否则 F4 类错误测不出来。`nmkem.wasm` 与 `nmcore.wasm` 必须逐字节复现。
- **格运算对拍**：`t̂`、`c1`、`c2_i` 与 FIPS 203 `K-PKE` 在相同 ρ、σ、r、e1、e2 下逐字节相同（评审 V2a）。另需补充与官方 FIPS 203 KAT 的逐条比对，以排除参考实现与内核共享同一约定错误。
- **负向**：
  - 篡改 `c1`、`c2_i` 或 `ctx`：走隐式拒绝。
  - 篡改 `epk`：**不**触发隐式拒绝（`K_pq` 不含 `epk`），只改变 `ss_i`，由包装 AEAD 拒绝。不要为了让 `epk` 篡改触发拒绝而往 `K_pq` 里加料；尤其不能加入 `c2_i`，那会让 `K_pq` 逐人不同，mKEM 退化为 N 次独立封装。[F15]
  - 重排、追加 `to` 条目：每个收件人的 `ss_i` 不变；伪造的同 kid 条目不能遮蔽真条目。
  - ML-KEM-768 封装公钥、错误前缀、错误长度、重复公钥、N = 0 或 N > 64、`t̂` 系数 ≥ q、X25519 全零：封装失败。
  - `rho_id` 不匹配：显式报错，不静默使用当前 `RHO`。
- **跨实现**：Worker `nmcore.wasm` 封装 → 客户端 `nmkem.wasm` 解封，覆盖所有浏览器引擎。

复现：`python algos/mkem/test_rev.py`（约 2 s）、`python algos/mkem/dfr.py`（约 1 分钟）。

---

## 4. 代码交付（L0）

v2 §3.2 的发布与 Service Worker 校验模型整体保留，以下只列 v3 的变化：

- 发布产物：`nmcore.wasm`（seal-only，simd 与 nosimd）、`nmkem.wasm`（客户端 KEM）、`nmlc.wasm`、客户端 bundle（含 `nmproto` + `nmweb`）、Worker bundle。`release.json` 额外记录 `nmcore.wasm` 的导出表哈希，SW 和仪式页都会核对。
- GitHub Actions 从 tag 可复现构建，开启 Immutable Releases；`release.json` 同时有 Sigstore 证明和离线 `release_key` 签名，两者都必须通过。
- SW 只对 `/api/*` 和 `/ws` 直通网络，其余路径只从已校验版本的 Cache 响应。CSP：`default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; connect-src 'self' wss://<host> https://<beacon-rest>… https://<doh>…; base-uri 'none'; form-action 'none'; frame-ancestors 'none'`。
- SW 模型的固有弱点 W1–W5（首次 TOFU、SW 更新 TOFU 且定向替换不可检测、强制刷新绕过、`Clear-Site-Data`、同源注入）不变。v3 的缓解是：签名类私钥是不可导出的 `CryptoKey`（§3.5），被注入的脚本可以在当前浏览器里滥用它们，但带不走；KEM 私钥在 KEM Worker 中，同源脚本能向它发解封请求，也可能读到解锁时的种子；损害上限仍是当前设备证书的截止日期。
- 仪式源 `ceremony.<domain>` 由同一 Actions 部署到 GitHub Pages，TOFU 信任 GitHub 而非平台。

---

## 5. 密钥层级与设备生命周期

### 5.1 层级

```
RS  Root Seed (32 B)          —— 永不持久化在任何设备上
│  ├ 冷备份：24 词助记词（直接编码 RS 的熵；不是钱包助记词，UI 必须警告不可导入钱包）
│  └ 在线副本：每个 Passkey 一份，NMC(ctx="key/root-pk", key = KDF(PRF_out, "root-kek", cred_id)) 存 R2
│       PRF_out = WebAuthn PRF(salt = H("prf", gen))，userVerification = "required"，RP ID = 仪式源
│
├─ IK      Ed25519  ← ed_from_seed(KDF(RS, "ik"))         签发设备证书、Root grant、清单基线、撤销
├─ ARCH    KEM      ← kem_from_seed(KDF(RS, "archive"))   所有入站对象的兜底收件人；所有 vault 密钥与 DKIM 私钥的托管收件人
├─ K_cert  32 B     ← KDF(RS, "cert")                     设备证书窗口链的派生根（§6.2）
├─ K_dns   —        长期 DNS API Token，只封装给 ARCH，只在仪式中解开
│
├─ V_{e,vv}  32 B   vault 密钥，每个 vault epoch（2^16 slot）一把，vv 为版本号；随机生成（§7.3）
├─ DKIM_c           每张 send 设备证书一对：Ed25519 + RSA-2048，设备本地生成，托管副本封装给 ARCH（§12.1）
└─ 子证书（§6）       设备 / Agent / ingest：holder 密钥在持有方本地生成，窗口密钥由父秘密派生
```

- v2 的 `INBOX_e`、`INDEX_e`、`K_dkim`、`RSA_P`、`rot` 全部删除。入站改为逐证书封装，不存在需要轮换的共享收件私钥。
- KEM 的 `kid` 见 §3.7.1；vault 的 `kid = H("kid", ["vault", e, vv, H("vault-id", V)])[0..16]`。重复 kid 时逐一尝试。
- `RHO = KDF(RS, "mkem/rho", gen)` 是公开参数，写入基线；所有 KEM 公钥（ARCH、holder、窗口）都基于它生成。
- 仪式中的派生同样走 NMCA：`KDF` 用 WebCrypto 的 HMAC 实现，`kem_from_seed` 走 `nmkem.wasm`，`ed_from_seed` 用 PKCS#8 包装导入。

### 5.2 登录仪式（唯一需要 RS 的时刻）

1. 仪式只在独立源 `ceremony.<domain>` 上执行。仪式页通过 SW 校验后启动自己的轻客户端，拿到 LC 验证过的当前 slot `s` 和最新 finalized 区块根作为 `anchor`。时间以 LC 为准，不信本机时钟。
2. **用户选择**（UI 必须明确展示结果）：

   | 选项 | 取值 | 说明 |
   |---|---|---|
   | 截止日期 | 日期时间选择器，上限 `s + MAX_DEV`（≈ 36.4 天） | `not_after = alignDown(target, 11)`，UI 显示对齐后的实际截止时间 |
   | 权限预设 | 完整 / 只读 / 只读近期 / 自定义 | 见下表 |
   | 历史范围 `hist_from_e` | 全部 / 最近 N 个 vault epoch / 无 | 决定封装哪些 vault 密钥 |
   | Root grant | 可选：为某个 Agent 签发长期 grant（§13.1） | 截止日期同样由用户选择 |

   | 预设 | `read.inbound` | `read.body` | `vault` | `search` | `send` | `state_write` | `delegate` | `ingest` | `dns` | `admin` |
   |---|---|---|---|---|---|---|---|---|---|---|
   | 完整 | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | 1 | ✓ | ✓ | ✓ |
   | 只读 | ✓ | ✓ | ✓ | ✓ | — | — | 0 | — | — | — |
   | 只读近期 | ✓ | ✓ | ✓（`hist_from_e = e − 1`） | ✓ | — | — | 0 | — | — | — |
   | 仅元数据 | ✓ | — | — | — | — | — | 0 | — | — | — |

3. 用户通过 Passkey PRF（UV 必须）解开 `key/root-pk`，或输入助记词。派生 IK、ARCH、K_cert。
4. 设备本地生成 holder 密钥（`ed_generate` 不可导出；`kem_generate` 在 `nmkem.wasm` 中，种子以 KEK 封装），把公钥交给仪式页。仪式页签发设备证书（§6.1）：`role = device, k = 11, w_first = s >> 11, w_last = (not_after >> 11) − 1`，`perms` 为用户所选。从 K_cert 派生窗口链，上传全部 `pk_w` 与 Merkle 节点。
5. **按所选权限备料**：
   - `vault`：用 ARCH 解开 `hist_from_e` 起的所有 `V_{e,vv}`，加上覆盖到 `not_after` 的未来 epoch（不存在则新建），全部封装给设备 holder 的 `kem_pub`。
   - **补齐积压**：对上次有设备在线以来只封装给 ARCH 的入站对象，只下载其组头和 ARCH 的包装条目，用 ARCH 解包 DEK 后追加 vault 收件人条目（§8.1 的 `sym` 条目）。
   - `send`：设备本地生成 DKIM 密钥对（§12.1），仪式页用 `K_dns` 发布其 selector。
   - `dns`：用 `K_dns` 新建本证书专用的受限 token `K_dns_c`（只能改 `_domainkey` TXT，过期时间 = `not_after + G_REV + G_PUB`），封装给 holder。
   - 链尖 `s_wlast` 封装给 holder 的 `kem_pub`。
6. 如有到期设备遗留的待办（置空 selector、公开 DKIM 私钥，§12.3），在此执行。
7. IK 签发新的清单基线（§16.1），在内存中清零 RS、IK、ARCH、K_cert、K_dns。
8. 设备持久化：holder 的 `CryptoKey`、用本地 KEK 封装的 `s_wlast` 与 vault 密钥。KEK 由设备自己的 Passkey PRF 派生并以不可导出 `CryptoKey` 形式存在，每次解锁要 UV。

**风险**：仪式期间 RS 在仪式页的内存里，仪式设备本身被入侵即 Root 泄露。

### 5.3 到期与退出

- `s >= cert.not_after` 时，客户端删除全部本地密钥与封装包，回到登录界面；Worker 从入站收件人集合中去掉它；它签出的 Agent 证书和 ingest 证书已按 R5 先于它到期。
- 到期保证的来源：Worker 只对 `valid(c, s)` 的证书封装（§7），而截止之后的窗口根本不存在。封装方是 Worker，依赖 L1。
- 不能保证：到期前已拿到的材料（L4）。
- 用户可在任意时刻提前退出：客户端擦除本地材料并写 `cert_retire`（自签，效果同撤销，但不需要仪式）。

### 5.4 无设备在线时

- 入站：收件人只剩 ARCH 和 push Agent。下一次仪式时补齐到 vault（§5.2 第 5 步）。
- ingest 证书无法续期：到期后 Worker 仍收信，但证据签名不再有有效证书，客户端会降级显示（§10.3）。
- Agent 无法 refresh，到期即停（§13.3）。
- 客户端在 `not_after` 前 3 天开始提醒用户重新登录。

### 5.5 取舍

- 凭助记词可以恢复全部历史（ARCH 是所有对象和 vault 密钥的收件人）。
- 单台设备泄露的范围 = 所选 `hist_from_e` 之后的 vault 历史 + 截止日期前的入站邮件 + 本设备的 DKIM selector（可冒名发信直到 selector 被置空）+ `K_dns_c`（只有 `_domainkey` TXT）。"只读"预设下后两项为空。
- 可选的窗口擦除：设备把已读邮件 vault 化之后，可以删除早于当前窗口的窗口私钥。这只防设备未来被攻破时泄露"只封装给窗口、尚未 vault 化"的对象，属于纵深防御。
- `retire(e)`：仪式中删除 epoch e 的全部 vault 副本、ARCH 托管与对象，换取真正的前向安全。

---

## 6. 统一子证书

### 6.1 结构

```
cert = {
  v: 3,
  role:    "device" | "agent" | "ingest",
  parent:  ik_pub | H("cert", parent_cert),
  grant:   H("grant", grant) | null,              # role = agent 时必填（§13.1）
  holder:  { sig_pub, kem_pub },
  k, w_first, w_last,                             # 有效窗口 [w_first, w_last]，单位 2^k slot
  anchor:  { slot: h, root },                     # 规范链上 slot h 的区块根（LC 可证）
  perms:   Perms,
  pk_root                                         # RFC 6962 MTH(leaf_{w_first..w_last})；ingest 为 null
}
Perms = {
  read: { inbound, body, mailboxes?, from_filter?, since_s?, max_msgs?, hist_from_e? },
  vault, search, send, state_write, draft, ingest, dns, admin,
  delegate: u8
}
cert_hash = H("cert", cert)
sig       = SIG(signer(parent), "cert", cert)     # signer(Root) = IK，否则 = parent.holder.sig
start     = w_first << k ;  not_after = (w_last + 1) << k
```

| 角色 | 父 | k | 寿命 | 由谁选 |
|---|---|---|---|---|
| 设备 | Root（仪式） | 11 | ≤ `MAX_DEV`，用户自选截止日期 | 用户在仪式中 |
| Agent | 设备（refresh 时） | 6 | ≤ `AGENT_SPAN` 个窗口（≤ 25.6 分钟），且不晚于 grant 截止 | grant 由用户选，证书由设备自动签 |
| ingest | 具备 `ingest` 的设备 | 11 | ≤ `MAX_INGEST`（≈ 27.3 小时） | 自动 |

**Root** 是虚拟证书：`k = ∞`、`start = 0`、`not_after = ∞`、权限全开、`delegate = 255`，签名者 IK，父秘密 K_cert。

### 6.2 窗口派生

与 v2 §12.2 相同，只换标签前缀：

```
secret(p) = K_cert                                 # p = Root
          | deleg^{p}_{pw}, pw = (c.not_after − 1) >> p.k
seed      = KDF(secret(p), "cert/seed", H("cert-sans-root", c \ {pk_root}), c.holder.sig_pub, c.k, c.w_first, c.w_last; salt = anchor.root)
s_wlast   = KDF(seed, "cert/tip")
s_{w−1}   = KDF(s_w, "cert/step", w)
(sk_w, pk_w) = kem_from_seed(KDF(s_w, "cert/kem", w))
deleg_w   = KDF(s_w, "cert/deleg", w)
leaf_w = SHA-256(0x00 ‖ u64be(w) ‖ pk_w) ; node = SHA-256(0x01 ‖ Lt ‖ Rt)
```

- 签发方把 cert 和 `NMC(ctx="cert/seed", origin=cert, [holder.kem_pub]){ s_wlast }` 交给持有者。
- 派生关系对第三方不可验证，"子证书不比父证书活得久"靠 R5 + 封装方只对有效证书封装来保证；派生提供的是祖先可推导（审计与恢复）。
- 公钥量（每个 1186 B）：14 天设备 49 个窗口约 58 KB；Agent 证书 2 个窗口约 2.4 KB。
- `leaf_w` 中的 `pk_w` 固定 1186 B。

### 6.3 验证规则

对证书 c 及其父 p（p = Root 时跳过 R7 第一项）：

```
R1  c.parent == H("cert", p)（p = Root 时 == ik_pub）
R2  VerifyStrict(signer(p), c.sig)
R3  p.perms.delegate ≥ 1 ∧ c.perms.delegate < p.perms.delegate         # ingest 证书改为要求 p.perms.ingest
R4  c.k ≤ p.k ∧ c.w_first ≤ c.w_last
R5  start(c) ≥ start(p) ∧ c.not_after ≤ p.not_after
R6  c.perms ⊆ p.perms（布尔只能变 false；集合只能变小；since_s / hist_from_e 只能变大；from_filter = p.from_filter ∧ extra）
R7  c.anchor.slot ≥ p.anchor.slot ∧ start(c) ≥ (c.anchor.slot >> c.k) << c.k
R8  （首次登记）anchor.root 有 LC 证明是 slot h 的规范区块，且 首见(c) − h ≤ F(c.k)
R9  role = device ⇒ p = Root ∧ k = 11 ∧ not_after − start ≤ MAX_DEV
R10 role = agent  ⇒ k = 6 ∧ w_last − w_first + 1 ≤ AGENT_SPAN ∧ grant 有效（§13.1）
                   ∧ holder == grant.agent ∧ perms ⊆ grant.perms ∧ not_after ≤ grant.not_after
                   ∧ (grant.issuer == p ∨ grant.issuer == Root)
                   ∧ ¬(perms.vault ∨ perms.search ∨ perms.send ∨ perms.ingest ∨ perms.dns ∨ perms.admin ∨ perms.state_write)
R11 role = ingest ⇒ k = 11 ∧ not_after − start ≤ MAX_INGEST ∧ perms == {ingest} ∧ pk_root == null ∧ delegate = 0
```

- `首见(c)` 是客户端自己第一次在日志中看到该 `cert_add` 时的 LC slot，事后可由各设备交叉复核；Worker 的预检只是便利。
- 运行时有效性：`valid(c, s) ⇔ start(c) ≤ s < c.not_after ∧ ¬revoked*(c) ∧ (c.grant = null ∨ valid(grant, s))`。
- 锚点下界：签名覆盖了事先无法预测的 `anchor.root`，证书不可能早于 slot h 签发。依赖 sync committee 诚实。

### 6.4 证书的用途

| 用途 | 要求 |
|---|---|
| 入站时被封装（§7） | device：`read.inbound`；agent：grant 开启 push 且过滤条件匹配 |
| 取得 vault 密钥 | device 且 `vault`；只封装截止日期覆盖范围内与 `hist_from_e` 之后的 epoch |
| 写日志 | 有效，且条目类型允许（§16.2） |
| NMC 来源签名 | 有效；Agent 只能签 `draft/*` 与 `relay/*` 对象 |
| 签 DKIM | device 且 `send`（selector 绑定到这张证书，§12） |
| 签 ingest 证书 / grant / Agent 证书 | `ingest` / `delegate ≥ 1` |

### 6.5 撤销

- `cert_revoke(cert_hash)` 由任一祖先签发（设备之间互为兄弟，跨设备撤销 = 一次仪式）；`cert_retire` 由持有者自签。整棵子树级联失效。
- 撤销后 Worker 立即停止对它封装，Agent 和 ingest 子证书随之失效。**不需要轮换任何共享收件密钥**，因为入站本来就是逐证书封装的。
- vault：在仪式中为当前及未来 epoch 生成新版本 `V_{e,vv+1}`，封装给其余有效设备与 ARCH。此后客户端只往新版本里 vault 化。被撤销设备已有的旧版本密钥无法收回（L4）。
- DKIM：只需置空**被撤销设备自己的** selector（§12.3），其他设备不受影响。
- `K_dns_c`：在 DNS 提供方处吊销该 token。

---

## 7. 入站（Worker `email()` handler）

### 7.1 流程

```
s   = slotAt(now)                                    # Worker 时钟（L1）；客户端会用证据中的锚点复核（§10.2）
anc = 2-of-3 REST /eth/v1/beacon/headers/head → { slot, root }，要求 −1 ≤ s − slot ≤ 4；失败则 anc = null
raw = await message.raw                              # 明文（L1）
id  = random(16) ; e = s >> 16

D   = { c | c.role = device ∧ valid(c, s) ∧ c.perms.read.inbound }
A   = { a | a.role = agent  ∧ valid(a, s) ∧ grant(a).push ∧ grant(a).filter 匹配本邮件 }
pkw(c) = pk_{s >> c.k}(c)                             # 使用前按 Merkle 证明对照 c.pk_root

# 按"能拿到哪些对象"把收件人分组，每组一次 mKEM（§3.7.3 组规则）
access(x) = { meta, ev } ∪ (x 可读正文 ? { body } : ∅) ∪ (x 有 search ? { idx } : ∅)      # ARCH 视为全部
groups    = 按 access(x) 把 {ARCH} ∪ pkw(D) ∪ pkw(A) 分组            # 典型情况只有 1 组；仅元数据的 Agent 等会单独成组
for g in groups:                                       # 每组 ≤ N_MAX = 64，超出则拆组
  (header_g, ss_g) = mkem_encap(pks(g), ctx = CBOR(["nm/v3/mkem", id, g.idx, s]), rho_id_current)
  put mkem/{grp_id(header_g)} = header_g               # 组头每封邮件每组只存一次（§3.7.4）

ev = collectEvidence(raw, envelope, s, anc)           # §9
for obj in { meta, body, ev, idx }:                    # 每个对象独立 DEK
  R_obj = ⋃ { { t: 2, grp: grp_id_g, w: [{ kid, wrap_i(obj) }] } | obj ∈ access(g) }   # 只含 48 B 包装
put mail/{id}/meta  = NMC(ctx="mail/meta", origin=ingest, R_meta){ 解析后的头部、大小、SPF（平台断言） }
put mail/{id}/body  = NMC(ctx="mail/body", origin=ingest, R_body){ raw }      # 完整原文，客户端验 DKIM 需要
put mail/{id}/ev    = NMC(ctx="mail/ev",   origin=ingest, R_ev){ ev }
put idx/{e}/delta/{id} = NMC(ctx="idx/delta", origin=ingest, R_idx){ 分词结果 }
ingest_log.append(leaf(mail/{id}/*), leaf(idx/…))     # §9.3
notify(ws, ids)
```

- 每个对象独立 DEK，每个收件人一个条目，这就是"原子化按需分配"的入站部分：谁能读哪一封、读到哪一部分，在封装时逐个决定。mKEM 只是把同一组收件人的 KEM 计算合并成一次，不改变逐收件人的授权粒度。
- 典型部署（几台全权设备 + ARCH）只有 1 组，整封邮件只做 1 次 mKEM。
- Worker 用到的 NMCA 只有 `random / sha256 / hkdf / aead_seal / mkem_encap / ed_sign`，全部在 seal-only 构建里。封装完成后 DEK 和组密钥在 Worker 内清零，Worker 自己再也读不回这些对象。
- 如果 `D` 为空，对象只封装给 ARCH（和 push Agent），等下一次仪式补齐（§5.2）。

### 7.2 vault 化（客户端，跨设备与历史）

窗口公钥只覆盖证书有效期内的入站邮件。为了让新设备读历史、让所有设备共享已发送与草稿，客户端维护对称的 vault：

1. 设备首次成功解开一个对象后，用当前 epoch 的 `V_{e,vv}` 追加一个 `sym` 收件人条目（§8.1）。追加是幂等的，任何具备 `vault` 的设备都可以做。
2. 已发送、草稿、索引分片、邮箱状态这类客户端产生的对象，创建时就直接带 vault 条目和 ARCH 条目。
3. 新设备在仪式中拿到 `hist_from_e` 之后的 vault 密钥，就能读这段历史。

### 7.3 vault 密钥的创建

- 仪式会为截止日期覆盖的 epoch 预建 vault 密钥。之后需要新 epoch 的密钥时，第一个需要它的、具备 `vault ∧ admin` 的设备随机生成 `V_{e,vv}`，封装给所有有效的 vault 设备的 `holder.kem_pub` 和 ARCH，上传 `vault/{e}/{vv}` 并写日志 `vault_add`。并发时以日志顺序为准，后来者丢弃自己的版本。
- 整个过程不经过 Worker 的任何密码学操作。

---

## 8. NMC3 容器

| ctx | 内容 | origin |
|---|---|---|
| `mail/meta`、`mail/body`、`mail/ev` | 入站邮件、取证记录 | `ingest` |
| `idx/delta` | 入站索引增量 | `ingest` |
| `mail/sent`、`draft`、`idx/shard`、`state/*` | 客户端产生的对象 | `cert` |
| `key/*`、`vault`、`cert/seed`、`dkim/escrow` | 密钥封装 | `cert`（仪式中为 Root） |
| `relay/req`、`relay/resp` | Agent 与设备之间的消息（§13） | `cert` |

### 8.1 线格式

```
magic "NMC3" ‖ u16be hdr_len ‖ header ‖ u32be rcp_len ‖ recipients ‖ payload ‖ u16be trl_len ‖ trailer

header（CBOR map，进入 AAD 与 commit）:
  1 v=3   2 suite   3 ctx   4 chunk（默认 65536）   5 obj_id bstr16
  6 salt bstr32     7 commit bstr32
  8 origin { kind: "ingest" | "cert", signer: cert_hash[0..16] }   # Root 签名时 signer = H("kid", ik_pub)[0..16]
  9 pad "padme"     10 s_created u64
recipients（CBOR array，不进入 AAD，可追加）:
  mkem: { t: 2, grp: bstr16,                              # 引用组头 mkem/{grp_id}（§3.7.4），每封邮件每组一个
          w: [{ kid, ct: bstr48 }, …] }                   # ct = wrap_i(obj)（§3.7.3）；按 kid 匹配，与顺序无关
  sym:  { t: 1, kid, nonce: bstr12, ct: bstr48 }          # AES-256-GCM(K_vw, nonce, aad = SHA-256(CBOR(header)), DEK)
                                                          # K_vw = KDF(V_{e,vv}, "vault/wrap", obj_id)
  # 给单个收件人追加（Agent 分配、补齐）就是 N = 1 的 mkem 条目，没有单独的单收件人格式
payload: chunk_0 ‖ … ‖ chunk_last（每块 = 密文 ‖ 16 B tag）
trailer（CBOR map）:
  1 digest = H("payload", [SHA-256(header), tag_0, …, tag_last])
  2 sig    = SIG(signer_sk, "nmc", digest)               # 必需（ingest 与 cert 两种 origin 都签）
```

### 8.2 派生

```
PRK      = HKDF-Extract(salt, DEK)
K_enc    = KDF-Expand(PRK, "nmc/enc",    suite, ctx, obj_id)
K_commit = KDF-Expand(PRK, "nmc/commit", suite, ctx, obj_id)
NP       = KDF-Expand(PRK, "nmc/nonce",  suite, ctx, obj_id; L = 7)
commit   = HMAC-SHA256(K_commit, CBOR(header \ {7}))
AAD      = SHA-256(CBOR(header))
nonce_i  = NP ‖ u32be(i) ‖ (i == last ? 0x01 : 0x00)
mkem wrap = AES-256-GCM(KDF(ss_i, "mkem/wrap", grp_id, ctx, obj_id), 0^12, AAD, DEK)    # ss_i 来自 §3.7.2，与 §3.7.3 一致
```

明文先按 Padmé 填充到长度档位。

### 8.3 解封顺序

1. `ctx`、`obj_id` 必须等于调用方期望值（与存储路径对照），防止对象被挪位。
2. `suite` 在白名单中。
3. 逐一尝试匹配 `kid` 的**全部**收件人条目得到 DEK，任一成功即采用（平台可以复制或插入同 kid 的无效条目，首个匹配即停会被它卡住）：`mkem` 条目先按 `grp` 取组头（组头的 `ctx` 必须引用本对象所属的邮件 id），调 `mkem_decap`，再用 `wrap` 密钥解包 `ct`。
4. 常量时间比较 `commit`。
5. 逐块解密，校验 `last` 与连续序号。
6. 重算 `digest` 并验 `sig`：
   - `origin = cert`：签名者证书链在 `s_created` 有效（§6.3），且 `s_created` 不晚于客户端首见该对象的 LC slot + δ。Agent 签名的对象只接受 `draft`、`relay/*` 两种 ctx。
   - `origin = ingest`：签名者是 ingest 证书，在 `s_created` 有效；并做 §10.2 的时间检查。通过只说明"平台在该时间区间内这样断言过，且之后未被改动"。

### 8.4 性质

| 性质 | 是否成立 |
|---|---|
| 收件人之间一致（防 invisible salamanders） | 成立，由 commit 保证 |
| 内容不可被其他 DEK 持有者改写 | 成立：所有对象都带来源签名；持有 DEK 的设备或 Agent 改写后签名无法通过 |
| 平台伪造客户端对象 | 不能：需要设备或 Agent 的 holder 私钥 |
| 平台伪造入站对象 | 可以在 L1 范围内伪造，但只能落在没有被设备 countersign 的时间尾部（§9.3） |

---

## 9. 入站取证：带链上时间锚的 DKIM 公钥

目标：Worker 不再判定 DKIM，只把"收信那一刻 DNS 里的 DKIM 公钥是什么"连同时间证据一起签名交给客户端，由客户端自己验证。证据随邮件永久保存，发件方以后轮换或删除密钥也不影响复核。

### 9.1 ingest 证书

- Worker 每个 ingest 周期本地生成 Ed25519 密钥（`ed_generate`），上传 CSR `{ sig_pub, anchor }`。
- 任一在线、具备 `ingest` 权限的设备在同步时签发 ingest 证书（§6.3 R11），写入日志。设备签发前用自己的 LC 核对 `anchor`。
- ingest 私钥在平台上，签名的意义不是"平台诚实"，而是把证据绑定到一张**有截止时间、可被撤销、可审计**的证书上：证书到期后再签出来的证据，客户端一律拒收（但平台可能留存私钥倒签，所以真正的时间上界来自 §9.3 的 countersign）。
- 没有在线设备导致证书过期时，Worker 继续收信并用最后一把密钥签名，客户端把这类证据降级显示（§10.3）。

### 9.2 证据记录

```
ev = {
  v: 3, obj_id, raw_hash: SHA-256(raw),
  env:    { mail_from, rcpt_to[], client_ip, helo },           # 平台断言
  s_recv: s,
  anchor: { slot, root } | null,                               # REST 2-of-3 一致的 head 区块根
  dns: [{                                                      # 每个 DKIM-Signature 的 s._domainkey.d（最多 8 个）
    qname, rrtype: "TXT",                                      # + _dmarc.<From 域>，以及按 PSL 回退的组织域
    rrset: [rdata…], ttl,
    resolvers: [resolver_id…],                                 # ≥ 2 个独立 DoH 解析器的结果必须一致，否则 status = "split"
    dnssec: Chain | null,                                      # RFC 9102 风格：根 DNSKEY → DS/DNSKEY/RRSIG → 目标 RRset；不存在时附 NSEC/NSEC3 否定证明
    status: "collected" | "insecure" | "split" | "fail"        # Worker 不做 DNSSEC 验证，只收集
  }],
  spf:  { result, asserted: true },                            # SPF 依赖客户端 IP，客户端无法独立复核
  arc:  [原始 ARC-* 头]                                         # 客户端可选验证
}
ev 作为 mail/{id}/ev 的明文，NMC trailer 由 ingest 证书签名，签名覆盖 anchor 与全部 DNS 记录。
```

- DNS 查询用 DoH（RFC 8484），`DO = 1`、`CD = 1`，以拿到原始 RRSIG。Worker 按区切分逐级补取 DNSKEY / DS，构成完整链。上限：证据总大小 64 KB，每次查询 2 s 超时；失败只记 `fail`，不影响收信。
- 证据加密存储（收件人同 meta），因为里面有发件域、IP 等元数据。

### 9.3 时间：链上锚点 + ingest 日志 + 设备 countersign

```
leaf = H("ingest-leaf", [obj_id, ctx, digest, s_created])
每 2^6 slot 一个检查点：
  cp_n = { ingest_cert, n, prev: H(cp_{n−1}), s_from, s_to, root: MTH(本区间 leaf), anchor: REST head }
  SIG(ingest_sk, "ingest-cp", cp_n) → 日志条目 ingest_cp
设备每次同步：
  验证新检查点链与自己可解密对象的包含证明
  写 countersign { cp_hash, s_dev, root_dev }，s_dev / root_dev 取自设备自己的 LC，SIG(holder, "log")
```

- **下界**：`ev.anchor.root` 是 slot `anchor.slot` 时才出现的区块根，事先无法预测，证据不可能早于它被签出。
- **上界**：设备 countersign 了 `cp_n` 之后，检查点链是追加式的，`s_to(cp_n)` 之前的区间再也无法插入新对象。设备的 `s_dev` 来自可信的 LC，所以对象一定在 `s_dev` 之前就存在。
- 平台能伪造的只有"还没有被任何设备 countersign 的尾部"，并且伪造出的对象 `s_recv` 必须晚于它所用的锚点。这把 L1 下的入站伪造限制在"设备离线期间"。
- 多设备之间的日志分叉视图通过共享日志头交叉检测（§16.2）。

---

## 10. 客户端收信验证

### 10.1 流程

1. 解封 `meta`、`body`、`ev`（§8.3），确认 `SHA-256(body) == ev.raw_hash`。
2. 时间检查（§10.2）。
3. DNSSEC：对每条 `dns[i].dnssec`，用客户端内置的根信任锚（IANA KSK，随 release 更新，含轮换列表）逐级验证 DS → DNSKEY → RRSIG → RRset，算法 13 / 14 / 15 走 NMCA 的 ECDSA / Ed25519 验证，算法 8 走备选的 RSA 验证（根区 KSK 是 RSA，所以链验证总会用到它）。得到 `secure / insecure / bogus`。
4. DKIM（RFC 6376）：从原文解析每个 `DKIM-Signature`，按 `c=` 规范化，校验 `bh=`，用证据中对应 selector 的 `p=` 验签。`a=rsa-sha1` 拒绝；RSA 小于 1024 位拒绝、小于 2048 位警告；带 `l=` 的签名标为"部分覆盖"。`t=` 不得晚于 `T_hi`，`x=` 不得早于 `s_recv`。
5. DMARC（RFC 7489）：用证据中的 `_dmarc` 记录，计算 RFC5322.From 域与通过的 DKIM `d=` 是否对齐（relaxed / strict）。SPF 对齐只能引用平台断言。
6. 结果与验证记录的哈希写入本地加密状态（§14.3），以后打开同一封邮件直接复用，必要时可全量重验。

### 10.2 时间检查

```
T_lo = ev.anchor.slot，要求 LC 能证明 ev.anchor.root 是该 slot 的规范区块（block_roots / historical_summaries 证明，§15.2）
T_hi = 覆盖该对象的最早设备 countersign 的 s_dev
要求：T_lo ≤ s_recv ≤ T_lo + δ  ∧  s_recv ≤ T_hi  ∧  ingest 证书在 s_recv 有效
DNSSEC：每个 RRSIG 满足 inception − skew ≤ time(s_recv) ≤ expiration + skew，且 expiration ≥ time(T_lo)
```

- `T_hi − s_recv` 过大（超过 `Δ_LATE = 2^9` slot ≈ 1.7 小时）时，UI 标注"取证时间区间较宽"，提示期间没有设备在线。
- DNSSEC 本身没有新鲜度：在 RRSIG 有效期内（通常 1–4 周），平台可以拿一份已被发件方替换、但签名仍未过期的旧记录来冒充。这是 DNSSEC 的固有性质，只能缩小，不能消除。客户端读信时可以再用自己的 DoH 查一次当前记录作参考。

### 10.3 结果分级

| 等级 | 条件 | 含义 |
|---|---|---|
| ✅ 独立验证 | DKIM 通过 ∧ DMARC 对齐 ∧ 公钥 DNSSEC `secure` ∧ 时间检查通过 | 不依赖平台诚实：公钥由发件域 DNSSEC 签名，时间由信标链和设备 LC 界定 |
| ☑ 平台取证 | DKIM 通过 ∧ 对齐 ∧ 公钥 `insecure`（发件域未签名）∧ ingest 证书有效 ∧ 时间检查通过 | 公钥的真实性依赖收信时 Worker 诚实（L1） |
| ◐ 弱取证 | 同上但 ingest 证书已过期、`anchor = null` 或 `split` | 只说明签名与该公钥匹配 |
| ⚠ 未对齐 | DKIM 通过但与 From 不对齐 | 显示签名域 |
| ❌ 失败 | 验签失败、`bogus`、时间不一致、`raw_hash` 不符 | 可能是伪造或篡改 |

---

## 11. 搜索（仅本地）

1. 入站时 Worker 生成 `idx/{e}/delta/{id}`，封装给 `search` 设备和 ARCH。
2. 在线设备把 delta 合并成 `idx/{e}/shard/{b}`，`b = H("term-bucket", term)[0] mod B`（默认 B = 256），带 vault 条目和 cert 签名上传，删除已合并的 delta。
3. 查询：客户端本地算出查询词的桶，只下载相关 epoch 中这些桶的分片和未合并的 delta，在本地解密求交。平台只看到访问了哪些桶（L6）。
4. 分词：NFKC、CJK 二元切分（§19）。移动端可以只下载最近 N 个 epoch 的分片。

---

## 12. 发信与本域 DKIM（客户端签名）

### 12.1 设备 DKIM 密钥

```
仪式中，具备 send 的设备本地：
  (ed_sk, ed_pub)   = Ed25519 生成                     # 主选
  (rsa_sk, rsa_spki) = RSA-2048 生成                    # 备选，只用于兼容不支持 Ed25519 的验证器
  两者先以可导出方式生成，导出 PKCS#8 → NMC(ctx="dkim/escrow", origin=cert, [ARCH]) → 立即以 extractable=false 重新导入，清零字节
sel_ed  = "nm" ‖ base32(H("sel", [gen, cert_hash, "ed", ed_pub])[0..5])    ‖ "e"
sel_rsa = "nm" ‖ base32(H("sel", [gen, cert_hash, "rsa", rsa_spki])[0..5]) ‖ "r"
仪式用 K_dns 发布 TXT（TTL 300）：
  v=DKIM1; k=ed25519; p=<base64(32 B)>      /      v=DKIM1; k=rsa; p=<base64(SPKI)>（按 255 B 分段）
```

- selector 与设备证书一一对应，不再有按周期轮换的 DKIM 密钥，也不需要 Worker 参与。
- 托管副本只封装给 ARCH，用于设备丢失后仍能在仪式中公开私钥以保留可否认性。

### 12.2 发送流程

1. 客户端撰写邮件，生成 MIME，用本设备 DKIM 私钥双签：先签 RSA，后签 Ed25519，使 Ed25519 签名头在最上面、RSA 签名头在其后作为备选。按 RFC 6376，验证器只要有一个签名通过即可；少数只看第一个签名的老验证器会因不认识 Ed25519 而判失败，这是把 RSA 降为备选的代价，部署前要用主要收件方实测送达。参数：`c=relaxed/relaxed`，`t=`、`x = t + 7d`，不使用 `l=`，并 oversign 以下头部：

   `from reply-to sender to cc subject date message-id in-reply-to references mime-version content-type content-transfer-encoding list-unsubscribe list-unsubscribe-post`

2. 已发送副本：`NMC(ctx="mail/sent", origin=cert, [ARCH, vault, 其他设备])`。
3. 上传 `out/{id} = { envelope, signed_mime }`，请求由 holder 签名（§14.2）。Worker 校验发信证书有效且有 `send`、`From` 域属于本域，然后通过中继原样投递，投递后删除。
4. Worker 只能读（L2）、延迟或丢弃，不能改：改动会破坏 DKIM 签名，而它没有任何 DKIM 私钥。平台想冒名发信只能控制 DNS（L5）。

部署前必测：中继是否改写已签名的头部或正文，是否额外添加 `Sender` / `Message-ID`（会因 oversign 导致签名失败）。

### 12.3 selector 生命周期

| 时刻 | 动作 | 执行方 |
|---|---|---|
| 仪式 | 发布 TXT | 仪式（K_dns） |
| 设备证书到期或被撤销后 + `G_REV` | TXT 置为 `v=DKIM1; p=` | 任一在线 `dns` 设备（`K_dns_c`），否则下次仪式 |
| 再 + `G_PUB` | 公开私钥到 `/.well-known/nerdmail/dkim/{gen}/{sel}.json`，用于可否认性 | 下次仪式（用 ARCH 解开托管副本） |

- 设备在截止前最后签出的邮件，至少还有 `G_REV ≈ 9.1` 天可以验证，覆盖首投加重试。
- 撤销一台设备只影响它自己的 selector；撤销立即生效的话把 `G_REV` 缩为 0（代价是它最近发出的邮件立刻无法验证）。

### 12.4 定时发送

- 客户端提前签好，`out/{id}` 带 `hold_until`，Worker 到期投递。暂存期间明文对平台可见（L2）。
- 约束：`hold_until < not_after + G_REV − 3 天`，`Date` 头写计划投递时间，`x=` 覆盖到投递后 7 天。超出范围时要求用户换一台截止日期更晚的设备，或到期前重新签名。

---

## 13. Agent：grant + 极短证书 + 主动 refresh

### 13.1 grant（用户选择的长期授权）

```
grant = {
  v: 3,
  issuer:  H("cert", device_cert) | ik_pub,           # 设备签发，或仪式中由 Root 签发
  agent:   { sig_pub, kem_pub },                       # Agent 自己生成并长期持有的身份密钥
  not_after,                                           # 用户选择，alignDown(target, 6)；设备签发时 ≤ device.not_after
  perms: {
    read: { meta: bool, body: bool, mailboxes?, from_filter?, since_s?, max_msgs?, history: bool },
    search: bool,                                      # 由设备代为在本地搜索，只返回匹配的对象
    draft: bool,                                       # 可写 draft/* 对象
    send: "none" | "approve" | "auto",                 # 由设备用自己的 DKIM 签名；auto 受 rate 与收件人白名单约束
    rate: { refresh_per_hour, objects_per_hour }
  },
  delivery: "pull" | "push",                           # push：Worker 入站时直接封装给它的当前证书
  refresh:  { approve: "auto" | "each", max_idle }     # each：每次 refresh 都要用户在设备上确认
}
sig = SIG(issuer 的签名私钥, "grant", grant)；写日志 grant_add
```

- 权限选择 UI 提供预设：**只读元数据**、**只读**（meta + body + history）、**只读 + 草稿**、**读写 + 发信需确认**；也可自定义。
- grant 本身不含任何密钥，它只是"允许设备给这个 Agent 签短证书、分配材料"的授权书。
- Root 签发的 grant 可以比任何一台设备活得久，由任一满足条件的设备代为 refresh；设备签发的 grant 只能由该设备 refresh，到期不晚于该设备。
- 撤销：`grant_revoke` 由签发者或任一祖先写日志，此后不再 refresh，当前证书最多再活 25.6 分钟。

### 13.2 refresh 协议

```
Agent → relay/{grant_hash}/req/{n} :
  req = { grant_hash, cur_cert: hash | null, s_agent, nonce, want: "cert" }
  NMC(ctx="relay/req", origin=无证书时以 agent.sig 直接签, [所有能 refresh 的设备的 holder.kem_pub]){ req }
设备（在线、valid、delegate ≥ 1；grant.issuer == 本设备 或 == Root；perms ⊇ grant.perms）:
  检查 grant 有效未撤销、s < grant.not_after、速率、max_idle；approve = each 时弹窗
  w_first = s >> 6 ; w_last = min(w_first + 1, (min(grant.not_after, dev.not_after) >> 6) − 1)
  签发 role = agent 的证书（parent = 本设备，grant = grant_hash，holder = grant.agent，anchor = 设备 LC 最新区块根）
  上传 pk_w 与 cert_add；把 s_wlast 封装给 grant.agent.kem_pub
设备 → relay/{grant_hash}/resp/{n} : { cert, seed_nmc }
```

- Agent 在当前证书剩余不足 1 个窗口（12.8 分钟）时发起 refresh。证书永远只覆盖"现在 + 下一个窗口"，Agent 被攻破后最多再拿到 25.6 分钟内分配给它的材料。
- 没有设备在线时 refresh 失败，Agent 自然停摆。需要 7×24 运行的 Agent，用户应保持一台设备常驻（桌面 PWA 或常开标签页）。
- refresh 请求不需要 Worker 做任何判断。Worker 只做存储和推送，以及对 relay 路径的速率限制。

### 13.3 材料分配（原子化）

| 操作 | 实现 |
|---|---|
| 读新邮件（pull） | Agent 发 `relay/req { want: "list", since }`。设备在本地按 grant 过滤已解密的 meta，对每个匹配对象**逐个**追加一个 N = 1 的 `mkem` 收件人条目，目标是 Agent 当前窗口的 `pk_w`；`read.body` 为 false 时只给 meta。同一批请求里同一对象的多个 Agent 可以合成一次 mKEM |
| 读新邮件（push） | Worker 入站时把匹配的对象直接封装给 Agent 当前证书窗口（§7.1 的 A 集合）。过滤在明文上执行（L1） |
| 历史 | `read.history` 为 true 时同 pull，范围受 `since_s`、`max_msgs` 约束 |
| 搜索 | 设备本地搜索，结果按 grant 过滤后只分配命中的对象 |
| 写草稿 | Agent 签名的 `draft` 对象，封装给设备、vault 和它自己 |
| 发信 | Agent 提交草稿 id；设备按 `send` 策略确认后，用本设备 DKIM 签名并走 §12.2 |

- Agent 永远拿不到 vault 密钥、索引、DKIM 私钥或任何 epoch 级密钥（R10）。它能读的只有被逐个封装给它的对象。
- 约束强度：截止时间、"只读"（不能写入被客户端接受的非草稿对象、不能发信）、meta 与 body 的分离，都在密码学或客户端验证层面强制。过滤条件和数量上限由设备执行。

---

## 14. 对象 API（替代 JMAP）

### 14.1 资源

| 路径 | 内容 | 写入方 |
|---|---|---|
| `GET/PUT /api/o/{ns}/{id}` | NMC3 对象 | 见 §6.4 |
| `POST /api/o/{ns}/{id}/rcpt` | 追加收件人条目 | 有读权限的设备 / 授权设备 |
| `GET /api/list/{ns}?after=cursor` | 按创建顺序列出对象 id、大小档位、`s_created` | 任意有效证书 |
| `GET/POST /api/log` | 日志条目（§16.2） | 按条目类型 |
| `GET /api/manifest` | 清单基线 | 仪式 |
| `GET /api/beacon/*` | 信标 REST 与证明的缓存代理（内容由客户端 LC 验证） | — |
| `/ws` | 推送新对象 id 与日志头 | — |

命名空间：`mail/{id}/{meta|body|ev}`、`mail/sent/{id}`、`draft/{id}`、`idx/{e}/{delta|shard}/…`、`state/{cert}/{seq}`、`vault/{e}/{vv}`、`cert/{hash}/pk/{w}`、`relay/{grant}/{req|resp}/{n}`、`out/{id}`、`ingest/csr`。

### 14.2 请求认证

```
auth = { cert: cert_hash, method, path, body_hash, s, nonce }
hdr  = SIG(holder.sig, "req", auth)
```

- Worker 检查证书有效、权限匹配、`|s − Worker slot| ≤ δ`、nonce 不重复。这一层只防误用和越权写入，不是对平台的安全措施；真正的完整性靠对象签名。

### 14.3 加密的邮箱状态

- mailbox 归属、标签、已读、删除标记全部是客户端状态，以操作日志的形式写成 `state/{cert}/{seq}` 对象（vault 条目 + cert 签名），各设备合并（LWW 或 CRDT，§19）。
- 服务端可见的只剩对象 id、大小档位、创建时间和访问模式（L6）。

---

## 15. 链数据：REST 与轻客户端

### 15.1 Worker：只取锚点

```
hs = 并发 GET /eth/v1/beacon/headers/head ×3 个独立提供方（超时 1 s）
ok = 至少 2 个返回同一 { slot, root }，且 −1 ≤ slotAt(now) − slot ≤ 4
```

Worker 只是把锚点抄进证据和证书 CSR，不依赖它做任何判断。锚点的真实性由客户端 LC 验证。

### 15.2 客户端轻客户端

- 每个客户端（含仪式页）运行自己的 LC，这是所有可信时间判断的唯一来源。BLS 验证走 `nmlc.wasm`（只处理公开数据）。
- 按 `Eth-Consensus-Version` 分派 `LightClientHeader` 容器与 gindex。Electra 之后：`FINALIZED_ROOT` = 169，`CURRENT_SYNC_COMMITTEE` = 86，`NEXT_SYNC_COMMITTEE` = 87。每个 fork 都要有测试向量。
- 接受规则：sync committee 参与数 ≥ 342/512，Merkle 分支通过。
- 信任起点：`lc_trust` 写在 IK 签名的基线里；离线超过弱主观性周期（约 2 周）要求在下一次仪式中重新 bootstrap。
- **区块根证明**：证书 anchor、证据 anchor、ingest 检查点 anchor 都要证明"root 是 slot h 的规范区块"。客户端用已验证的 finalized 头，取其 `state_root` 下的 `block_roots`（最近 8192 slot）或 `historical_summaries` 做 SSZ 证明。证明数据可以来自 Worker 代理或任意 REST，内容自证。
- **当前时间**：客户端的"现在"取 LC 已验证的 optimistic head slot，与本机时钟偏差超过 4 slot 时告警并以 LC 为准。

---

## 16. 清单基线与签名日志

### 16.1 清单基线（每次仪式由 IK 签名）

```
base = {
  v: 3, gen, seq,
  not_after_slot,                    # max(certs[*].not_after, root grants[*].not_after)
  ik_pub, archive: { kid, pk },
  mkem: { kem_id: 0xFF01, current: rho_id, rhos: [{ gen, rho_id, rho }, …] },   # 保留全部历史 RHO（§3.7.1）
  release_pin: { sigstore_identity, release_key_pub, min_version, nmcore_exports_hash },
  suites: [0x0001, 0x0002],
  certs: [设备证书…], grants: [Root grant…],
  vault: [{ e, vv, kid }],           # 当前有效版本
  dkim:  [{ cert_hash, sel_ed, sel_rsa, state: active | nulled | published }],
  dns_trust: { root_ksk: [...] },
  lc_trust: { epoch, root, slot },
  log_head
}
sig = SIG(IK, "manifest", base)
```

### 16.2 追加日志

```
entry = { prev: H("log", 上一条), s, type, body } ; sig = SIG(signer, "log", entry)
```

| type | 签名者 |
|---|---|
| `cert_add` | 父证书 holder（设备证书只在仪式中由 IK 写） |
| `cert_revoke` | 目标的任一祖先 |
| `cert_retire` | 持有者本人 |
| `grant_add` / `grant_revoke` | grant 签发者 / 签发者或其祖先 |
| `vault_add` | `vault ∧ admin` 设备 |
| `ingest_cp` | ingest 证书 |
| `countersign` | 任一有效设备 |
| `dkim_state` | `dns` 设备或仪式 |

- 时间要求：`entry.s ≥ prev.s`，且与写入设备自己的 LC slot 相差 ≤ δ。
- 防回滚：每个客户端持久化见过的最大 `(gen, seq, 日志长度, log_head)`，拿到更旧版本即告警；多设备通过 countersign 中的日志头交叉检测分叉。
- 可选：定期把 `log_head` 写入链上或公开透明日志。

---

## 17. 内存卫生

1. 客户端签名类私钥一律是不可导出 `CryptoKey`；KEM 私钥只存在于 KEM Worker 内的 `nmkem.wasm` 线性内存，锁定时连同 Worker 一起销毁；必须以字节存在的秘密（`s_wlast`、窗口种子、vault 密钥原文、HKDF 中间值、mKEM 共享秘密）用完立即 `fill(0)`，并且只存在于局部变量中。
2. Worker 只在单次请求内持有入站 DEK 和 ingest 私钥句柄；请求结束清零 WASM 线性内存并丢弃实例。
3. 禁止在 `waitUntil`、`console.*`、错误消息和 Tracing 中出现明文或任何秘密派生值。
4. 以上都是尽力而为。`message.raw` 流、中继 API 的 JSON、TLS 缓冲、V8 GC 留下的副本、浏览器内部的 WebCrypto 缓冲无法清零，已由 L1、L2、L3、L7 覆盖。

---

## 18. 安全性质

| 性质 | 对平台 | 对 Agent / 过期设备 | 依赖 |
|---|---|---|---|
| 存储机密性 | ✅ 平台无任何解密密钥（入站写入时 L1；定时发送暂存 L2） | Agent：只有逐个分配给它的对象；过期设备：截止前已拿到的 | mKEM + NMC3 + seal-only Worker |
| Worker 内解密 / 搜索 / DKIM 私钥 | ✅ 不存在 | — | §3.4、§11、§12 |
| 后量子（先截获后解密） | ✅ 对非收件人（KKPP20 定理；L8） | 组内收件人之间只有 X25519 的经典分离（mKEM 定义所致），但组内明文相同 | mMLKEM768-X25519 |
| 入站 KEM 开销 | 每组一次共享计算 + 每收件人一次内积与 X25519 | — | §3.7.4 |
| 收件人之间一致 | ✅ | ✅ | commit |
| 客户端对象来源与完整性 | ✅ 无法伪造 | ✅ Agent 只能写 draft / relay | cert 签名 trailer |
| 入站邮件完整性 | 设备 countersign 之后 ✅；之前 L1 | ✅ 无法改写（签名） | ingest 签名 + 检查点链 |
| 入站 DKIM 公钥真实性 | 发件域有 DNSSEC 时 ✅ 独立验证；否则依赖收信时 L1 | — | §9、§10 |
| 入站取证时间 | 下界 ✅ 链上锚点；上界 ✅ 设备 countersign | — | §9.3、LC |
| 本域冒名发信 | ✅ 平台没有 DKIM 私钥；只能通过 DNS（L5） | 被盗设备可发信至 selector 置空 | §12 |
| 到期后新邮件不可读 | 需写入时 Worker 诚实 | ✅ | 逐证书封装 + 截止时间 |
| 撤销 | 逐证书封装立即停止；无需共享密钥轮换；vault 换版本 | Agent ≤ 25.6 分钟内失效 | §6.5、§13 |
| Agent 泄露范围 | — | 当前证书窗口内被分配的对象；无 vault / 索引 / DKIM | §13 |
| 设备泄露范围 | — | 所选 `hist_from_e` 后的 vault 历史 + 截止前入站 + 本设备 selector + `K_dns_c` | §5.5 |
| 防倒签证书 / 对象 / 日志 | 检测：锚点下界 + 首见时刻 + countersign | ✅ | §6.3、§9.3、§16.2 |
| 防降级 | ✅ | ✅ | 签名白名单 + SW 版本单调 + 导出表哈希 |
| 搜索暴露 | 只暴露访问的桶（L6） | — | §11 |
| DNS 劫持 | ❌ 需独立托管 + DNSSEC（L5） | — | §12 |
| 历史邮件可否认性 | 部分 ✅：本域 DKIM 私钥最终公开；ARC / 中间方签名不可否认 | — | §12.3 |
| 代码完整性（日常 SPA） | ❌ TOFU（W1–W5）；损害上限为当前设备证书，私钥不可带走 | — | §4 |
| 代码完整性（仪式源） | ✅ 依赖 GitHub + release_key | — | §4 |
| 原语实现 | Worker：自研 WASM，可审计；客户端：浏览器 WebCrypto（L7） | — | §3 |

---

## 19. 待补充

- [ ] CDDL：base、log entry、cert、grant、ev、ingest_cp、NMC3 header 与 trailer、relay 消息
- [ ] NMCA v3 的完整错误语义与 TypeScript 声明文件；`nmcore.wasm` 导出表规范
- [ ] **组合器的独立论证**（§3.7.5 第 2 层）：给定 `K_pq` 与全部公开转录，`ss_i` 的伪随机性归约到 X25519 CDH；与 mKEM 定理无关，需单独写成并评审
- [ ] mKEM 对 Arora-Ge / BKW 的余量：按 [HKP+21] Appendix G 评估 dv = 4、256 系数、N ≤ 64（§3.7.5）
- [ ] 格运算内核与官方 FIPS 203 KAT 逐条比对（参考实现目前只与同一作者的 K-PKE 对拍）
- [x] ~~mKEM 解密失败率~~：已用 `algos/mkem/dfr.py` 精确计算，单收件人 δ = 2^-165.0，δ_64 ≈ 2^-159.0（§3.7.5）
- [ ] 测试向量：mKEM（§3.7.6）、NMC3 两种套件、子证书派生与证明、grant + Agent 证书、ingest 检查点
- [ ] `nmkem.wasm` 在 Dedicated Worker 中的句柄协议与锁定 / 销毁语义
- [ ] WebCrypto 兼容矩阵：Chromium / Firefox / WebKit 对 `Ed25519`、`ChaCha20-Poly1305` 的支持与版本门槛
- [ ] DNSSEC 链序列化格式（对齐 RFC 9102）、根信任锚更新流程、NSEC3 否定证明的验证
- [ ] DKIM / DMARC 验证器的规范化测试集（含 RFC 6376 勘误、多签名、`l=`）
- [ ] 邮箱状态的合并语义（LWW vs CRDT）
- [ ] DNS 提供方受限 token 能力调研（`_domainkey` TXT 粒度 + 过期时间）
- [ ] Workers CPU 预算实测：入站（25 MB 邮件 × N 个收件人的 encap）+ DoH 取证
- [ ] 常量时间测试（dudect，覆盖 Liftoff 与 TurboFan）
- [ ] 轻客户端各 fork 的 gindex 表与区块根证明格式
- [ ] Padmé 档位与列表接口 `size` 的映射；不透明对象命名
- [ ] 分词规范（NFKC、CJK 二元切分）与桶数 B
- [ ] DoS 与限速：入站大小上限、收件人数上限、relay 速率、证据大小上限
- [ ] 跟进多收件人 KEM 的标准化进展；若出现标准 mKEM，替换私有码点 `0xFF01`

---

## 20. 需确认的参数（v3 预选，可改）

| # | 参数 | 预选 | 备选 / 影响 |
|---|---|---|---|
| Q1 | 设备最长寿命 `MAX_DEV` | 2^18（≈ 36.4 天） | 2^17（≈ 18.2 天）：泄露上限更小，登录更频繁 |
| Q2 | Agent 窗口 `K_AGENT` / `AGENT_SPAN` | 6 / 2（≤ 25.6 分钟） | 5 / 2（≤ 12.8 分钟）：更短，但 refresh 频率翻倍 |
| Q3 | 设备窗口 `K_DEV` | 11（≈ 6.8 小时） | 13（≈ 27.3 小时）：公钥更少，窗口擦除粒度更粗 |
| Q4 | DKIM 吊销宽限 `G_REV` | 2^16（≈ 9.1 天） | 2^17：转发和列表更稳；被撤销设备的 selector 存活更久 |
| Q5 | Agent 默认投递方式 | pull | push：Agent 不依赖设备在线读新邮件，但过滤在 Worker 明文上执行 |
| Q6 | 检查点间隔 | 2^6 slot | 更短：上界更紧，日志条目更多 |
| Q7 | 浏览器不支持所需 WebCrypto 算法（Ed25519 / AES-GCM）时 | 拒绝登录 | 允许显式回退到 WASM：兼容性更好，但签名私钥不能不可导出 |
| Q8 | 搜索桶数 B | 256 | 越大单次下载越少、请求越多 |
| Q9 | 日常 SPA 托管源 | 平台域名 + SW | 也放到 GitHub Pages：消掉 W1–W5，但 API 要跨源访问 |
| Q10 | mKEM 的经典半边 | 保留 X25519（混合） | 去掉：每收件人只剩一次内积，开销更低，但失去"格假设被攻破时仍有经典安全"的保险 |
| Q11 | `RHO` 作用域 | 每部署每 Root 代际一个，历史全部保留 | 每设备证书一个：预计算影响面更小，但不同证书之间无法同组共享 `c1`，失去 mKEM 的意义 |
| Q12 | 逐收件人压缩 | 不采用（du = 10，dv = 4，256 系数） | ACH+24 配方（du = 11，dv = 3，κ = 192）：N = 5 时每封邮件省约 184 B，`c2_i` 噪声更大（利于抗 Arora-Ge / BKW），但 δ 从 2^-165 变为 2^-151，并偏离 FIPS 203 内核 |
| Q13 | ARCH 的 KEM | 与其他密钥相同（mKyber 型，无自适应腐化证明） | ARCH 单独用 amKyber（[AHK+23]）：长寿命密钥有 `IND-CCA_a-mu` 证明，代价是 ARCH 所在组的密文约 2 倍、需要第二种 KEM |
| Q14 | 组内收件人上限 `N_MAX` | 64 | 更小：Arora-Ge / BKW 余量更大、δ_N 更好，大组需要拆成多次 mKEM |
