# NerdMail Crypto Core v3（框架草案）

状态：框架设计，未定稿。v3 是一次不向后兼容的重写，前提如下：

- **不再兼容 JMAP**。协议改为 NerdMail 自有的最小对象 API（§14），服务端只看得见不透明对象。
- **Worker 只封不拆**。Worker 上不再有任何解密、签名释放、密钥轮转或搜索。它只把入站邮件加密给接收方，并给收信时取到的 DKIM 公钥附上带以太坊时间锚的签名证据（§9）。客户端在收信时**自己**验证 DKIM（§10）。
- **原子化按需分配**仍然保留：每封邮件、每个 DEK 都单独封装；证书的权限和截止日期由用户在登录仪式和 Agent 授权时自己选择（§5.5、§6.2、§13）。
- **Agent 证书极短**（≤ 25.6 分钟），到期前由 Agent 自己向客户端申请 refresh（§13）。
- **密码学拆成 ABI + 两套实现**：Worker 用自研 WASM（`nmcore.wasm`），客户端直接用 WebCrypto（`nmweb`）。协议层只写一份，两套原语实现必须通过同一组 KAT 和差分测试（§3）。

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
- G4 后量子：KEM 统一为 HPKE `MLKEM768-X25519`（`0x647A`）。
- G5 时间：设备、Agent、ingest 证书、DKIM 证据全部以 slot 计时，以客户端轻客户端验证过的信标链时间为准。
- G6 用户自选：证书截止日期与权限在仪式（设备）和授权（Agent）时由用户选择；协议只规定上限和对齐规则。
- G7 密码学 ABI 化：协议层与原语实现解耦。Worker 用自研 WASM，客户端用 WebCrypto，私钥在客户端尽量以不可导出的 `CryptoKey` 存在。

### 0.3 固有限制

- **L0 代码交付**。日常客户端是平台源上的 Web SPA，由 Service Worker 对照 GitHub Release 校验（§4）。首次加载和每次 SW 更新都是 TOFU，对定向替换不可检测。接触 Root 的登录仪式只在独立源（GitHub Pages）执行，平台源的代码最多影响当前设备证书截止日期之前的材料。
- **L1 入站明文**。SMTP 投递到 Worker 时是明文。入站邮件的机密性、Worker 取到的 DNS 记录（未启用 DNSSEC 时）以及 ingest 签名的诚实性，都取决于写入那一刻 Worker 是否诚实。
- **L2 外发明文**。外发 MIME 以明文经过 Worker 和中继，包括定时发送期间暂存的已签名 MIME（§12.4）。
- **L3 运行时内存**。Worker 内存（含 WASM 线性内存）对平台可见。v3 中 Worker 只持有它自己刚生成的入站 DEK 和 ingest 签名私钥，这两样本来就在 L1 范围内。
- **L4 已交出的无法收回**。设备或 Agent 已拿到的明文、DEK 无法收回。截止日期和撤销只对之后的新材料生效。
- **L5 DNS 与中继**。本域 DNS 控制者可以发布伪造的 DKIM 公钥或改写 MX；外部发件域未启用 DNSSEC 时，收信方无法独立确认其 DKIM 公钥（§10.4 的等级会如实标出）。
- **L6 元数据**。对象数量、padding 后的大小档位、时间、SMTP 信封（在 Worker 加密前）、对象访问模式，平台都可见。v3 中 mailbox、标签、已读状态都已加密（§14.3），不再是服务端属性。
- **L7 WebCrypto 的实现边界**。客户端原语由浏览器提供（BoringSSL / NSS / CoreCrypto），我们无法替换或审计其常量时间性，只能通过 KAT 与差分测试确认语义。部分中间秘密（HKDF 输出、KEM 共享秘密）会以 `ArrayBuffer` 短暂进入 JS 堆。

### 0.4 相对 v2 的变更

| 项 | v2 | v3 |
|---|---|---|
| 协议 | JMAP + 扩展 | 自有对象 API（§14），不兼容 JMAP 客户端 |
| 入站封装 | 封装给共享的 `INBOX_e` | 逐证书封装给设备 / Agent 窗口公钥 + ARCH；历史靠客户端维护的 vault（§7.2） |
| 入站 DKIM | Worker 判定，平台断言 | Worker 附带 ingest 签名 + 信标锚 + DNSSEC 链的证据，客户端自己验证（§9、§10） |
| 本域 DKIM 签名 | Worker 按需拿周期密钥签名 | 客户端用 WebCrypto 本地签名，私钥不可导出；selector 按设备证书分配（§12） |
| 搜索 | Worker 在内存中求交 | 只在客户端本地，按桶按需下载分片（§11） |
| 棘轮能力通道 | 有 | 删除 |
| Worker 端密钥轮转 | 有（epoch / DKIM） | 无。ingest 证书由在线设备签发和续期 |
| 设备寿命 | 固定 2 个 inbox epoch | 用户自选，≤ `MAX_DEV`，向下对齐到 `2^11` slot |
| Agent 证书 | 24 小时量级 | ≤ 2 个 `2^6` 窗口（≤ 25.6 分钟），向客户端 refresh；长期授权以 grant 表达 |
| 权限 | 固定 | 仪式和 Agent 授权时可选，如"只读" |
| 密码学实现 | 纯 WASM，禁用 WebCrypto | ABI + 两套实现：Worker 自研 WASM，客户端 WebCrypto |
| 默认 AEAD | XChaCha20-Poly1305 | AES-256-GCM（WebCrypto 通用）；ChaCha20-Poly1305 可选 |
| 标签前缀 | `nm/v1/`，`NMC2` | `nm/v3/`，`NMC3` |

---

## 1. 已定决策

| # | 决策 | 选定 |
|---|---|---|
| D1 | 解密位置 | 只在客户端（设备与 Agent）。Worker 无解密能力 |
| D2 | 分配粒度 | 每个对象一个 DEK，逐收件人封装；Agent 的历史访问按请求逐对象分配 |
| D3 | KEM | HPKE `MLKEM768-X25519`（kem_id `0x647A`），出自 draft-ietf-hpke-pq-05 |
| D4 | AEAD | NMC 负载：必选 AES-256-GCM（suite `0x0001`），可选 ChaCha20-Poly1305（suite `0x0002`），白名单签名；HPKE 包装固定 AES-256-GCM（aead_id `0x0002`） |
| D5 | 实现 | 协议层 `nmproto`（TypeScript，单一实现）+ 原语 ABI `NMCA`：Worker 绑定 `nmcore.wasm`，客户端绑定 `nmweb`（WebCrypto） |
| D6 | 链数据 | 常规读取走 REST（至少 3 个端点，2-of-3）；所有可信时间判断走客户端轻客户端 |
| D7 | 计时 | slot |
| D8 | 协议 | 自有对象 API + 请求签名（§14），WebSocket 只推送对象 id |
| D9 | 入站 DKIM | Worker 取证并签名（ingest 证书 + 信标锚 + DNSSEC 链），客户端本地验证签名、时间与 DMARC 对齐 |
| D10 | 本域 DKIM | 设备本地签名；每张具备 send 权限的设备证书一对 selector（Ed25519 + RSA-2048） |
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
  w_first   = s >> 11 = 7,621，w_last = 7,669，共 49 个窗口，公钥约 59.6 KB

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
┌───────────────────────────────────────────────────────────────┐
│ nmproto（TypeScript，单一实现，Worker 与客户端共用）            │
│   CBOR · HPKE(RFC 9180 + pq-05) · NMC3 · 子证书 · 日志 · DKIM 证据 │
├───────────────────────────────────────────────────────────────┤
│ NMCA v3 —— 原语 ABI（§3.3）                                    │
├──────────────────────────────┬────────────────────────────────┤
│ nmca-wasm → nmcore.wasm       │ nmca-web → WebCrypto            │
│ 自研 WASM，经审计               │ crypto.subtle + getRandomValues │
│ Worker，seal-only 配置（§3.4） │ 客户端，full 配置（§3.5）        │
└──────────────────────────────┴────────────────────────────────┘
          另：nmlc.wasm（BLS12-381 / SSZ，只处理公开数据，§15.2）
```

- 协议逻辑（编码、HPKE 密钥调度、NMC 分块、证书规则）只写一份，避免两边各写一遍带来的语义分歧。两套实现之间唯一的差异面是 NMCA 的原语。
- `nmproto` 不得直接调用 `crypto.subtle` 或 WASM 导出，只能通过注入的 `NmCrypto` 对象。由 lint 规则和构建产物静态检查保证。
- 例外：BLS12-381 没有 WebCrypto 实现，所以轻客户端的配对验证在客户端也走 `nmlc.wasm`。它只验证公开的同步委员会签名，不接触任何秘密。

### 3.1 注册表

**HPKE**（RFC 9180 + draft-ietf-hpke-pq-05）：

- KEM `0x647A` MLKEM768-X25519：Npk 1216 B，Nenc 1120 B，Nsk 32 B（种子格式），没有 Auth 模式。
- KDF `0x0001` HKDF-SHA256。
- 包装 DEK 用的 AEAD：`0x0002` AES-256-GCM。草案没有 `0x647A/0x0001/0x0002` 这一组合的官方向量，KAT 做法：KEM 部分对齐 draft-05 A.5 的 `shared_secret`，完整套件向量由两套实现与一个独立的第三方 HPKE 实现三方交叉生成并固定在仓库中。
- 不使用 HPKE 的 `DeriveKeyPair`（pq-05 中它依赖 SHAKE256，WebCrypto 未必提供）。确定性密钥一律走 `kem_from_seed(seed32)`，即 concrete-hybrid-kems 中 KEM 自身的 `DeriveKeyPair(seed)`，`seed` 由我们的 HKDF 派生（§5.3）。

**NMC 负载 AEAD**：

| suite | 算法 | nonce 构成（12 B） | 状态 |
|---|---|---|---|
| `0x0001` | AES-256-GCM | 7 B prefix ‖ u32 ctr ‖ last | 必选，默认 |
| `0x0002` | ChaCha20-Poly1305（RFC 8439） | 同上 | 可选，客户端以 `SubtleCrypto.supports` 探测 |
| `0x0003` | AES-256-GCM-SIV | 同上 | 预留 |

v2 的 XChaCha20-Poly1305 删除：WebCrypto 不提供，而每个对象的 `K_enc` 都是独立派生的，96 位 nonce 足够。

**签名**：Ed25519，严格验证（§3.3 定义语义）。`sig_alg` 字段为 ML-DSA-65 混合签名预留。

**外部验证（仅客户端）**：RSASSA-PKCS1-v1_5/SHA-256（DKIM rsa-sha256、DNSSEC alg 8）、Ed25519（DKIM ed25519-sha256、DNSSEC alg 15）、ECDSA P-256/SHA-256 与 P-384/SHA-384（DNSSEC alg 13/14）。rsa-sha1 一律拒绝（RFC 8301）。

**哈希**：SHA-256。**编码**：确定性 CBOR（RFC 8949 §4.2.1）。

### 3.2 记号与域分离

```
KDF(ikm, label, f1, f2, …; salt = ∅, L = 32)
  := HKDF-SHA256(ikm, salt, info = CBOR(["nm/v3/" ‖ label, f1, f2, …]), L)

SIG(sk, type, obj)  := Ed25519.Sign(sk, CBOR(["nm/v3/sig/" ‖ type, obj]))
H(type, obj)        := SHA-256(CBOR(["nm/v3/h/" ‖ type, obj]))
```

- info 一律用 CBOR 数组编码，消除变长字段拼接的歧义。
- 签名类型标签：`manifest`、`log`、`cert`、`grant`、`nmc`、`release`、`ingest`、`req`、`relay`。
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

  kem_generate(): { sk: KeyH; pk: bytes1216 };        // [full]，sk 不可导出
  kem_from_seed(seed32): { sk: KeyH; pk: bytes1216 }; // [full]
  kem_encap(pk): { ss: bytes32; enc: bytes1120 };     // 公钥先做 FIPS 203 封装密钥检查
  kem_decap(sk, enc): bytes32;                        // [full]

  ed_generate(usage): { sk: KeyH; pub: bytes32 };
  ed_from_seed(seed32, usage): { sk: KeyH; pub: bytes32 };   // [full]
  ed_sign(sk, msg): bytes64;
  ed_verify(pub, msg, sig): bool;                     // 严格语义，见下

  rsa_generate(bits=2048, usage="dkim"): { sk: KeyH; spki: bytes; pkcs8_for_escrow: bytes }; // [full]
  rsa_sign_pkcs1_sha256(sk, msg): bytes;              // [full]
  rsa_verify_pkcs1_sha256(spki, msg, sig): bool;      // [full]
  ecdsa_verify(curve: "P-256" | "P-384", spki, msg, sig_rs): bool;   // [full]，DNSSEC

  drop(h): void;
}
```

**语义约束**（两套实现必须一致，由 §3.6 的差分测试强制）：

- 每个 `KeyH` 绑定 `kind` 和 `usage`，跨用途调用返回 `ERR_USAGE`。客户端用独立的 `CryptoKey` 对象和 WebCrypto 的 `usages` 实现，Worker 在 WASM 句柄表中检查。
- `ed_verify`：RFC 8032 无余因子验证，额外要求 `S < L`，并拒绝 `A` 和 `R` 为小阶点或非规范编码。nmweb 在调用 `subtle.verify` 前用 JS 做这三项预检，因为各浏览器后端对这些边界的处理不一致。
- `kem_encap` 必须做封装密钥检查；`kem_decap` 遵循 FIPS 203 的隐式拒绝。
- `aead_open` 失败只返回 `ERR_AUTH`，不区分原因，不返回部分明文。
- 错误码：`OK / ERR_AUTH / ERR_INPUT / ERR_USAGE / ERR_UNSUPPORTED / ERR_INTERNAL`。错误消息不得包含任何输入字节。
- 秘密的进出：只有 `hkdf_*`、`hmac`（传字节时）、`kem_encap/decap` 的 `ss` 会以字节返回。协议层用完立即 `fill(0)`，这是尽力而为（L7）。

### 3.4 Worker 实现：`nmcore.wasm`（seal-only）

- 无宿主依赖的 WASM 模块，启用 `simd128`，可复现构建。部署时打包为 `WebAssembly.Module`，运行时不从字节编译。
- **seal-only 配置**：编译期去掉 `aead_open`、`kem_generate/from_seed/decap`、`ed_from_seed`、全部 RSA 与 ECDSA。产物的导出表在 CI 中静态检查，出现任何解密类导出即构建失败。这让"Worker 不能解密"变成构建产物的可检查性质，而不只是代码约定（它仍不防平台替换运行时代码，L3）。
- Worker 实际用到的原语：`random`、`sha256`、`hmac`、`hkdf_*`、`aead_import/seal`、`kem_encap`、`ed_generate/sign/verify`。
- 实现要求：ML-KEM-768 优先采用经过形式化验证的实现；X25519 / Ed25519 使用常量时间的域运算；AES 使用无查表的常量时间软件实现；SHA-3 仅供 ML-KEM 与混合组合器内部使用；所有秘密缓冲在释放前清零。具体实现以审计结果为准。

- 导入只有 `env.entropy(ptr, len)` 和 `env.abort(code)`，不导入时间。DRBG 沿用 v2：`SHAKE256` 状态机混合宿主熵，只防宿主 RNG 质量问题，不防平台。
- 实例模型：每个请求实例化一次，结束时清零线性内存并丢弃实例。KAT 每个 isolate 跑一次，只缓存布尔结果。
- Worker 端不再有 RSA，CPU 预算显著下降。入站的主要开销是 `收件人数 × kem_encap` 加一次 AES-GCM，需要实测（§18）。

### 3.5 客户端实现：`nmweb`（WebCrypto）

| ABI | WebCrypto |
|---|---|
| `random` | `crypto.getRandomValues` |
| `sha256` | `subtle.digest("SHA-256")` |
| `hmac*`、`hkdf_*` | `HMAC`/`SHA-256` 的 `importKey` + `sign`；HKDF 按 RFC 5869 用 HMAC 实现，以便单独做 Extract 与 Expand |
| AES-256-GCM | `AES-GCM`，`iv` 12 B，`tagLength` 128 |
| ChaCha20-Poly1305 | WICG Modern Algorithms 的 `ChaCha20-Poly1305`（可选） |
| `kem_*` | WICG Modern Algorithms 的 Hybrid KEM `MLKEM768-X25519`：`generateKey`、`importKey("raw-seed" / "raw-public")`、`encapsulateBits`、`decapsulateBits`。算法名以规范为准并用 `SubtleCrypto.supports` 探测 |
| `ed_*` | `Ed25519`；`ed_from_seed` 以固定 16 B 前缀把种子包成 PKCS#8 后导入 |
| `rsa_*` | `RSASSA-PKCS1-v1_5` + `SHA-256` |
| `ecdsa_verify` | `ECDSA` P-256 / P-384（DNSSEC 签名的 r‖s 格式与 WebCrypto 一致） |

- **能力门槛**：启动时用 `SubtleCrypto.supports` 探测 `MLKEM768-X25519`、`Ed25519`、`AES-GCM`。缺任何一项都明确拒绝登录并提示升级浏览器，**不**静默回退到 WASM 原语（是否允许显式回退见 Q7）。
- **不可导出存储**：holder 签名私钥、holder KEM 私钥、窗口 KEM 私钥、DKIM 私钥全部是 `extractable: false` 的 `CryptoKey`，以结构化克隆存入 IndexedDB。同源脚本（含被注入的脚本，W5）可以**使用**这些密钥，但读不出字节，离开该浏览器配置文件后无法再用。
- **必须短暂暴露为字节的秘密**：`s_wlast` 链（派生窗口种子需要 HKDF 输出字节）、vault 密钥原文（需要再封装给其他设备）、DKIM 私钥在生成时导出一次用于托管给 ARCH（§12.1）。持久化时它们都以本设备 KEK 封装（`AES-GCM`，KEK 本身是由 Passkey PRF 派生后导入的不可导出 `CryptoKey`）。
- 每次解锁：用 KEK 解开 `s_wlast` → 派生当前及未来窗口的种子 → `importKey("raw-seed", extractable=false)` → 字节清零。之后的解包只用 `CryptoKey`。

### 3.6 一致性保证

| 测试 | 内容 |
|---|---|
| KAT | RFC 8439、NIST GCM、RFC 8032（含 Wycheproof 的边界向量）、RFC 5869、FIPS 203 ML-KEM、draft-05 A.5（KEM 部分）、RSA PKCS#1 v1.5、ECDSA（Wycheproof） |
| 套件向量 | §3.1 的三方交叉向量；NMC3 两种套件 + trailer；子证书派生与 RFC 6962 证明 |
| 差分 | CI 中用同一组随机输入驱动 `nmcore.wasm`（在 Node / workerd 中）与 `nmweb`（在 Chromium / Firefox / WebKit 的无头浏览器中），比对所有确定性输出与所有验证结果（含 Wycheproof 的无效签名集合） |
| 跨实现往返 | Worker 封装 → 客户端解封；客户端签名 → Worker 验证；每个浏览器引擎各跑一遍 |
| 静态检查 | `nmproto` 不出现 `crypto.subtle`；`nmcore.wasm` 的 seal-only 导出表；`nmweb` 生成私钥时 `extractable` 恒为 false（DKIM 托管路径单独白名单） |

已知风险：WASM 与 JIT 没有常量时间保证，Worker 侧做 dudect 统计测试；WebCrypto 侧的常量时间性由浏览器负责，不在我们的可控范围内（L7）。

---

## 4. 代码交付（L0）

v2 §3.2 的发布与 Service Worker 校验模型整体保留，以下只列 v3 的变化：

- 发布产物：`nmcore.wasm`（seal-only，simd 与 nosimd）、`nmlc.wasm`、客户端 bundle（含 `nmproto` + `nmweb`）、Worker bundle。`release.json` 额外记录 `nmcore.wasm` 的导出表哈希，SW 和仪式页都会核对。
- GitHub Actions 从 tag 可复现构建，开启 Immutable Releases；`release.json` 同时有 Sigstore 证明和离线 `release_key` 签名，两者都必须通过。
- SW 只对 `/api/*` 和 `/ws` 直通网络，其余路径只从已校验版本的 Cache 响应。CSP：`default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; connect-src 'self' wss://<host> https://<beacon-rest>… https://<doh>…; base-uri 'none'; form-action 'none'; frame-ancestors 'none'`。
- SW 模型的固有弱点 W1–W5（首次 TOFU、SW 更新 TOFU 且定向替换不可检测、强制刷新绕过、`Clear-Site-Data`、同源注入）不变。v3 的缓解是：私钥是不可导出的 `CryptoKey`（§3.5），被注入的脚本可以在当前浏览器里滥用它们，但带不走；损害上限仍是当前设备证书的截止日期。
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
- `kid = H("kid", [kem_id, pk])[0..16]`；vault 的 `kid = H("kid", ["vault", e, vv, H("vault-id", V)])[0..16]`。重复 kid 时逐一尝试。
- 仪式中的派生同样走 NMCA：`KDF` 用 WebCrypto 的 HMAC 实现，`kem_from_seed` 用 `importKey("raw-seed")`，`ed_from_seed` 用 PKCS#8 包装导入。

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
4. 设备本地生成 holder 密钥（`ed_generate`、`kem_generate`，均不可导出），把公钥交给仪式页。仪式页签发设备证书（§6.1）：`role = device, k = 11, w_first = s >> 11, w_last = (not_after >> 11) − 1`，`perms` 为用户所选。从 K_cert 派生窗口链，上传全部 `pk_w` 与 Merkle 节点。
5. **按所选权限备料**：
   - `vault`：用 ARCH 解开 `hist_from_e` 起的所有 `V_{e,vv}`，加上覆盖到 `not_after` 的未来 epoch（不存在则新建），全部封装给设备 holder 的 `kem_pub`。
   - **补齐积压**：对上次有设备在线以来只封装给 ARCH 的入站对象，只下载其收件人段（每个约 1.2 KB），用 ARCH 解包 DEK 后追加 vault 收件人条目（§8.1 的 `sym` 条目）。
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
- 公钥量：14 天设备 49 个窗口约 60 KB；Agent 证书 2 个窗口约 2.4 KB。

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

R_meta = {ARCH} ∪ pkw(D) ∪ pkw(A)
R_body = {ARCH} ∪ pkw({c ∈ D | c.perms.read.body}) ∪ pkw({a ∈ A | a.perms.read.body})
R_idx  = {ARCH} ∪ pkw({c ∈ D | c.perms.search})

ev = collectEvidence(raw, envelope, s, anc)           # §9
put mail/{id}/meta  = NMC(ctx="mail/meta", origin=ingest, R_meta){ 解析后的头部、大小、SPF（平台断言） }
put mail/{id}/body  = NMC(ctx="mail/body", origin=ingest, R_body){ raw }      # 完整原文，客户端验 DKIM 需要
put mail/{id}/ev    = NMC(ctx="mail/ev",   origin=ingest, R_meta){ ev }
put idx/{e}/delta/{id} = NMC(ctx="idx/delta", origin=ingest, R_idx){ 分词结果 }
ingest_log.append(leaf(mail/{id}/*), leaf(idx/…))     # §9.3
notify(ws, ids)
```

- 每个对象独立 DEK，每个收件人一个条目，这就是"原子化按需分配"的入站部分：谁能读哪一封、读到哪一部分，在封装时逐个决定。
- Worker 用到的 NMCA 只有 `random / sha256 / hkdf / aead_seal / kem_encap / ed_sign`，全部在 seal-only 构建里。封装完成后 DEK 在 Worker 内清零，Worker 自己再也读不回这些对象。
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
  kem: { t: 0, kid, kem: 0x647A, kdf: 0x0001, aead: 0x0002, enc: bstr1120, ct: bstr48 }
  sym: { t: 1, kid, nonce: bstr12, ct: bstr48 }          # AES-256-GCM(K_vw, nonce, aad = SHA-256(CBOR(header)), DEK)
                                                         # K_vw = KDF(V_{e,vv}, "vault/wrap", obj_id)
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
kem wrap = HPKE.SealBase(pk_R, info = CBOR(["nm/v3/wrap", ctx, obj_id, kid]), aad = AAD, pt = DEK)
```

明文先按 Padmé 填充到长度档位。

### 8.3 解封顺序

1. `ctx`、`obj_id` 必须等于调用方期望值（与存储路径对照），防止对象被挪位。
2. `suite` 在白名单中。
3. 逐一尝试匹配 `kid` 的收件人条目得到 DEK。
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
  SIG(ingest_sk, "ingest", cp_n) → 日志条目 ingest_cp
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
3. DNSSEC：对每条 `dns[i].dnssec`，用客户端内置的根信任锚（IANA KSK，随 release 更新，含轮换列表）逐级验证 DS → DNSKEY → RRSIG → RRset，算法 8 / 13 / 14 / 15 走 NMCA 的 RSA / ECDSA / Ed25519 验证。得到 `secure / insecure / bogus`。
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
  (ed_sk, ed_pub)   = Ed25519 生成
  (rsa_sk, rsa_spki) = RSA-2048 生成
  两者先以可导出方式生成，导出 PKCS#8 → NMC(ctx="dkim/escrow", origin=cert, [ARCH]) → 立即以 extractable=false 重新导入，清零字节
sel_ed  = "nm" ‖ base32(H("sel", [gen, cert_hash, "ed", ed_pub])[0..5])    ‖ "e"
sel_rsa = "nm" ‖ base32(H("sel", [gen, cert_hash, "rsa", rsa_spki])[0..5]) ‖ "r"
仪式用 K_dns 发布 TXT（TTL 300）：
  v=DKIM1; k=ed25519; p=<base64(32 B)>      /      v=DKIM1; k=rsa; p=<base64(SPKI)>（按 255 B 分段）
```

- selector 与设备证书一一对应，不再有按周期轮换的 DKIM 密钥，也不需要 Worker 参与。
- 托管副本只封装给 ARCH，用于设备丢失后仍能在仪式中公开私钥以保留可否认性。

### 12.2 发送流程

1. 客户端撰写邮件，生成 MIME，用本设备 DKIM 私钥签名：先签 Ed25519，后签 RSA，使 RSA 签名头在最上面。参数：`c=relaxed/relaxed`，`t=`、`x = t + 7d`，不使用 `l=`，并 oversign 以下头部：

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
| 读新邮件（pull） | Agent 发 `relay/req { want: "list", since }`。设备在本地按 grant 过滤已解密的 meta，对每个匹配对象**逐个**追加一个 kem 收件人条目，目标是 Agent 当前窗口的 `pk_w`；`read.body` 为 false 时只给 meta |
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

1. 客户端私钥一律是不可导出 `CryptoKey`；必须以字节存在的秘密（`s_wlast`、窗口种子、vault 密钥原文、HKDF 中间值、KEM 共享秘密）用完立即 `fill(0)`，并且只存在于局部变量中。
2. Worker 只在单次请求内持有入站 DEK 和 ingest 私钥句柄；请求结束清零 WASM 线性内存并丢弃实例。
3. 禁止在 `waitUntil`、`console.*`、错误消息和 Tracing 中出现明文或任何秘密派生值。
4. 以上都是尽力而为。`message.raw` 流、中继 API 的 JSON、TLS 缓冲、V8 GC 留下的副本、浏览器内部的 WebCrypto 缓冲无法清零，已由 L1、L2、L3、L7 覆盖。

---

## 18. 安全性质

| 性质 | 对平台 | 对 Agent / 过期设备 | 依赖 |
|---|---|---|---|
| 存储机密性 | ✅ 平台无任何解密密钥（入站写入时 L1；定时发送暂存 L2） | Agent：只有逐个分配给它的对象；过期设备：截止前已拿到的 | HPKE + NMC3 + seal-only Worker |
| Worker 内解密 / 搜索 / DKIM 私钥 | ✅ 不存在 | — | §3.4、§11、§12 |
| 后量子（先截获后解密） | ✅ | ✅ | MLKEM768-X25519 |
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
- [ ] 测试向量：`0x647A/0x0001/0x0002` 套件（三方交叉）、NMC3 两种套件、子证书派生与证明、grant + Agent 证书、ingest 检查点
- [ ] WebCrypto 兼容矩阵：Chromium / Firefox / WebKit 对 `MLKEM768-X25519`（含 `raw-seed` 导入 32 B 种子）、`Ed25519`、`ChaCha20-Poly1305` 的支持与版本门槛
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
- [ ] 跟进 draft-ietf-hpke-pq 与 WICG Modern Algorithms 的最终版本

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
| Q7 | 浏览器不支持所需 WebCrypto 算法时 | 拒绝登录 | 允许显式回退到 full 配置的 `nmcore.wasm`：兼容性更好，但违背"客户端只用 WebCrypto"，且私钥不能不可导出 |
| Q8 | 搜索桶数 B | 256 | 越大单次下载越少、请求越多 |
| Q9 | 日常 SPA 托管源 | 平台域名 + SW | 也放到 GitHub Pages：消掉 W1–W5，但 API 要跨源访问 |
