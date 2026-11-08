# NerdMail Crypto Core v2（框架草案）

状态：框架设计，未定稿。v2 吸收了三份独立审计的结论（密码学构造 / 子证书与链时间 / DKIM·WASM·威胁模型），并按以下新前提改写：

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

- **L0 代码交付**。日常客户端是平台源上的 Web SPA，由 Service Worker 对照 GitHub Release 的 digest 和 release_key 签名做校验（§3.2）。它在首次加载和每次 SW 更新时都是 TOFU，对**定向替换**既不可检测也不可阻止。所以接触 Root 的登录仪式只在独立源（GitHub Pages）上执行（§3.2、§4.2），平台源的代码最多影响当前设备证书 horizon 内的材料。Worker 运行的代码无法远程证明。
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
| J4 | 设备密钥 | 设备与 Agent 统一为带截止时间的子证书（§12）；到期即退出登录；设备不持有 Root Seed |
| J5 | 仪式源 | 登录仪式只在独立源 `ceremony.<domain>`（GitHub Pages，DNS 不在平台）执行；Root Passkey 的 RP ID 绑定该源 |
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

**统一规则**：任何带期限的对象都有一个对齐到周期边界的 `not_after`，判断是否过期只做一次比较 `s >= not_after`。设备和 Agent 是同一种子证书（§12），有效区间是 `[w_first << k, (w_last+1) << k)`。DKIM 周期和清单时效也用同样的方式判断。

- missed slot 不影响计算。slot 按 Unix 时间定义，与闰秒无关。
- 当前 slot 约 1.56×10^7；`s >> 8` 的计算在 int32 范围内安全约 800 年。

**示例**（2026-11-08 08:18:35 UTC，unix 1794125915）

```
s = 15,608,491   信标 epoch = 487,765
w = s>>8 = 60,970   e = s>>16 = 238   P = s>>13 = 1,905
24 小时 Agent 证书（k=8）：w_first = 60,970，w_last = 60,998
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
- 每类签名都有独立的 type 标签：`manifest`、`log`、`cert`、`nmc`、`release`、`ratchet`。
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

日常客户端是普通的 Web SPA，从平台域名加载。校验由 Service Worker `sw.js` 完成：

```
sw.js（自包含：内置 release_key 公钥、仓库名、纯 JS 的 SHA-256 与 Ed25519 验证，不依赖其他代码）

check()   # 在 activate 和每次 fetch 唤醒时调用；上次检查时间持久化在 IndexedDB，间隔 ≥ 1 小时
  rel   = fetch("https://api.github.com/repos/<owner>/<repo>/releases/latest")   # 带 CORS，免鉴权
  d     = rel.assets["release.json"].digest
  man   = fetch(任意镜像: 平台 /_release/<ver>/release.json | GitHub Pages | CDN)
          # 不用 browser_download_url：它会跳转到 release-assets 域，该域不返回 CORS 头
  check   SHA-256(man) == d
  check   Ed25519.Verify(release_key, man.sig)          # 双签：GitHub digest 和 release_key 都要通过
  check   man.version ≥ 本地记录的最高版本               # 防降级
  for a in man.artifacts:
      body = fetch(a.path)                               # 来源不限
      check SHA-256(body) == a.sha256 → 写入新的 Cache "v<ver>"
  全部通过 → 原子地把当前版本指针切换到 "v<ver>"；任一失败 → 保留旧版本

fetch（作用域内的全部请求）:
  导航 / 脚本 / wasm / 样式  → 只从当前已校验版本的 Cache 响应；未知路径返回 403
  JMAP API（/jmap/*）        → 直通网络
  响应附加 CSP: default-src 'none'; script-src 'self' 'wasm-unsafe-eval';
               connect-src 'self' wss://<host>; base-uri 'none'; form-action 'none';
               frame-ancestors 'none'
```

- sw.js 是自包含的，换版本时它自身的字节不变。所以版本更新靠 `check()` 切换缓存完成，**不依赖** SW 的 install 事件。
- **频率与限额**：未鉴权的 GitHub API 每个 IP 每小时限 60 次。在共享 NAT 下这个额度可能被耗尽：首次安装时如果失败要明确提示，已安装的版本继续使用缓存。
- **离线**：GitHub 不可达时继续使用已校验的缓存版本，绝不降级为未校验的代码。
- **Rekor**：SW 可以额外拉取 `/repos/<owner>/<repo>/attestations/sha256:<d>` 验证 Sigstore bundle。v2 中这是可选项，release_key 签名是必需项。

**SW 模型的固有弱点**（平台控制整个源）

| # | 弱点 | 后果 |
|---|---|---|
| W1 | **首次访问是 TOFU**：第一次加载的 `sw.js` 来自平台 | 平台可以给新设备下发恶意 SW |
| W2 | **SW 更新同样是 TOFU**：浏览器拉取 SW 脚本时带 `Service-Worker: script` 请求头，平台可以只对这类请求下发恶意脚本，对页面自己的 fetch 返回正版；页面也读不到当前 controller 的真实字节 | 定向替换**不可检测**。基于 `updatefound` 的比对只能发现非定向的错误部署 |
| W3 | **强制刷新（Shift+Reload）会绕过 SW** | 页面直接由平台提供 |
| W4 | **`Clear-Site-Data` 在浏览器网络层处理**，SW 去不掉这个头；平台可以在任何绕过 SW 的请求上下发它 | SW 和本地材料被删除，回到 W1。无法阻止，只能事后发现（客户端会要求重新登录） |
| W5 | **页面同源** | 平台注入的同源脚本能读写 IndexedDB 和 Cache |

**结论与边界**：平台源的 SPA 必须被视为"可能被平台控制的代码"。限制损害范围靠的是两条结构性设计，而不是 SW：

1. 平台源**永远接触不到 RS**：登录仪式只在独立源上执行，Root Passkey 的 RP ID 也绑定在那个源上，平台源的页面在密码学上就拿不到 Root 的 PRF 输出（§4.2）。
2. 平台源上的设备证书带截止时间：它被攻破后，损害限于这张证书在 horizon 内持有的材料（§4.5、§15）。

**仪式源**：`ceremony.<domain>` 由同一个 Actions 部署到 GitHub Pages，域名的 DNS 不在平台手里。它同样用上面的 SW 加 GitHub digest 校验，但它的 TOFU 信任的是 GitHub，而不是平台。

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

- `pers` 在客户端取 `KDF(holder.sig 私钥, "drbg-pers")`，在 Worker 端为空。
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
nm_sign(h, msg…)                                # 校验 usage 位：dkim / cert / log / nmc
nm_cert_chain / nm_ratchet_* / nm_index_*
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
├─ IK       Ed25519   ← KDF(RS, "ik")           签发 Root 直签证书（设备 / 长期 Agent）、清单基线、仪式内撤销
├─ ARCH     HPKE KEM  ← DeriveKeyPair(KDF(RS, "archive"))  所有 epoch 私钥的备份收件人与兜底收件人
├─ rot      u32       写在基线里；每次撤销持有共享材料的证书时 +1（§12.5）
├─ K_dkim   32 B      ← KDF(RS, "dkim")         DKIM 周期种子根
├─ K_cert   32 B      ← KDF(RS, "cert")         所有子证书（设备 / Agent）的派生根（§12）
├─ K_dns    —         长期 DNS API Token，只封装给 ARCH，只在仪式中使用（perms.dns 仅 Root 拥有）
│  └ K_dns_c  —         每张设备证书一个受限 token：只能改 `_domainkey` TXT，过期时间 = cert.not_after（§11.6）
│
├─ INBOX_e / INDEX_e  HPKE KEM，随机生成（按 rot 区分），封装给 ARCH（"key/backup"）与覆盖 epoch e 的 R9 证书窗口
├─ RSA_P              RSA-2048，登录仪式时批量预生成，封装给 ARCH 与具备 send 权限的证书
└─ 子证书（§12）      设备与 Agent 统一：holder 密钥在本地生成，窗口密钥由父秘密派生
```

`kid = H("kid", [kem_id, pk])[0..16]`。客户端遇到重复的 `kid` 时，必须逐一尝试所有匹配的条目。

### 4.2 登录仪式（唯一需要 RS 的时刻）

1. 仪式只在独立源 `ceremony.<domain>`（J5，GitHub Pages）上执行，平台源的页面一律不得请求 Root 的 PRF。Root Passkey 的 RP ID 就是这个源，所以平台源即使完全被控，在密码学上也拿不到 `PRF_out`。仪式页通过 §3.2 的 SW 校验后，在本地生成设备 holder 密钥，然后把结果（证书、封装包）通过 JMAP 写回。日常 SPA 只接收这些结果，不参与仪式。
2. 用户通过 Passkey PRF（UV 必须）解开 `key/root-pk`，或者输入助记词。RS 只进入 WASM。
3. 派生 IK、ARCH、K_dkim、K_cert。
4. 设备本地生成 holder 密钥。IK 以 Root 身份签发一张设备证书（§12.1）：`k = 16, w_first = e, w_last = e + 1`，`anchor` 取客户端 LC 的最新 finalized checkpoint，`perms = { delegate: 2, read.all, hist_from_e, search, send, log }`。然后从 `K_cert` 派生出它的窗口链（§12.2）。
   定义 `P_exp = (cert.not_after >> 13) − 1`，即截止前的最后一个 DKIM 周期。
5. **预备期限内的材料**，horizon = 设备证书的 `not_after`：
   - 为 `e .. e+1` 补齐 INBOX_e 和 INDEX_e，新生成的封装给 ARCH。
   - 为 `P_now .. P_exp + 1` 补齐 DKIM 材料：`ed_seed_P` 由派生得到，`RSA_P` 新生成并封装给 ARCH。`P_exp + 1` 只发布 selector、只封装给 ARCH，作为下次仪式的预热。
   - 通过 `K_dns` 发布这些周期的 DKIM selector（§11.2），并新建本证书专用的 `K_dns_c`（§11.6）。
6. **按窗口封装**（§12.4）：
   - 按 §12.4 的映射：epoch e 的 INBOX/INDEX 私钥，以及 `P_now..P_exp` 中落在 epoch e 内的 DKIM 材料，都封装给证书窗口 `pk_e`。
   - 早于 `w_first` 的历史 epoch（从 `hist_from_e` 开始），统一封装给 `pk_{w_first}`。
   - `K_dns_c` 封装给 `pk_{w_first}`。长期 `K_dns` 永不下发。
   - 链尖 `s_wlast` 封装给 holder 的 `kem_pub`。
7. IK 签发新的清单基线（§6），然后在 WASM 内清零 RS、IK、ARCH、K_dkim、K_cert。
8. 设备持久化 holder 私钥、`s_wlast` 和上述封装包。静态存储用设备本地 Passkey 的 PRF 派生的 KEK 再包一层，每次解锁都要 UV。

**风险**：仪式期间 RS 在仪式页的内存里。仪式设备本身一旦被入侵（恶意软件、浏览器漏洞），就等于 Root 泄露，所以仪式应在可信设备上做。仪式源的代码完整性依赖 GitHub 和 release_key，而不依赖平台。

### 4.3 到期与退出

设备就是一张 `k = 16` 的子证书，到期规则和 Agent 完全一样（§12.3）：

- `s >= cert.not_after` 时：
  - 客户端执行 `nm_wipe_all()`，删除本地封装包，回到登录界面；
  - Worker 拒绝该证书的握手和日志写入；
  - 它签出的所有子证书（Agent）也同时到期，因为 R5 保证子证书的截止时间不晚于它。
- 到期保证的来源：设备证书的链在 `w_last` 之后没有窗口，而 epoch e+2 及之后的材料只会封装给未来的证书。所以只要**封装方遵守 R5 和窗口映射**（仪式页、签发者，入站时则是 Worker），到期后的新材料就与它无关。窗口分钥本身不提供前向安全：持有者拿着 `s_wlast` 可以一次推出所有窗口。
- 不能保证的：设备在到期前已经拿到的材料无法收回（L4）。客户端会主动擦除，但无法强制。
- 提前撤销：IK（在登录仪式中）或任意祖先写入 `cert_revoke`，整棵子树级联失效（§12.5）。持有共享材料（INBOX/INDEX/DKIM/DNS）的证书被撤销时，必须同时执行共享材料轮换。

### 4.4 无人登录时的兜底

- 如果当前 epoch 没有已发布的 INBOX 公钥（所有设备都过期，长期无人登录），Worker 把入站邮件只封装给 `ARCH`。下次登录仪式时解包，再重新封装给新设备。
- 如果 DKIM 周期用完，就无法发信。客户端在 `P_exp` 前 2 个周期（约 2.3 天）提醒用户重新登录。

### 4.5 取舍（C5）

- 凭助记词可以恢复全部历史。
- **单台设备泄露的范围** = `hist_from_e` 之后的全部历史 INBOX/INDEX + horizon 内的 epoch 与 DKIM 周期 + 该证书的 `K_dns_c` 作用域（只有 DKIM TXT）。设备不持有 RS、IK 和长期 `K_dns`。想缩小历史暴露面，就把 Q4 的 `hist_from_e` 设成最近 N 个 epoch。
- `retire(e)`：只能在仪式中由 IK 执行。删除 epoch e 的 ARCH 备份和所有证书副本，写入基线。删除后这段历史获得真正的前向安全，但永久无法解密。

---

## 5. NMC 容器

| ctx | 内容 | 来源 origin |
|---|---|---|
| `mail/meta`、`mail/body` | 入站邮件 | `ingest` |
| `mail/meta`、`mail/body` | 已发送 / 草稿 | `cert` |
| `idx/delta` | 入站索引增量 | `ingest` |
| `idx/shard` | 压实后的索引分片 | `cert` |
| `key/*`、`dkim/rsa` | 密钥封装 | `cert`（本次仪式新签设备证书的 holder）；Root 签名时 `signer = H("kid", ik_pub)[0..16]` |
| `cap`、`cap/resp` | 能力消息（对称模式，§9） | 会话 |
| `cert/seed` | 子证书链尖 | `cert`（签发者） |

### 5.1 线格式

```
magic "NMC2" ‖ u16be hdr_len ‖ header ‖ u32be rcp_len ‖ recipients ‖ payload ‖ u16be trl_len ‖ trailer

header (CBOR map, 进入 AAD 与 commit):
  1 v=2   2 suite   3 ctx   4 chunk (默认 65536)   5 obj_id bstr16
  6 salt bstr32     7 commit bstr32
  8 origin { kind: "ingest"|"cert"|"session", signer: bstr16 | null }
  9 pad   "padme"
  10 s_created u64                                # 创建时的 slot；进入 AAD、commit 与 digest
recipients (CBOR array, 不进入 AAD，可追加):
  { kid, kem:0x647A, kdf:0x0001, aead:0x0003, enc: bstr1120, ct: bstr48 }
payload: chunk_0 ‖ … ‖ chunk_last          （每块 = 密文 ‖ 16 B tag）
trailer (CBOR map):
  1 digest  = H("payload", [SHA-256(header), tag_0, …, tag_last])
  2 sig     = SIG(signer_sk, "nmc", digest)       # origin=cert 时必需
  3 endorse = [{ signer: cert_hash[0..16], sig }]  # 设备首次阅读后追加（§8）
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
   - `origin = cert`：验证 `sig`，签名者证书的整条链在 `s_created` 时必须有效（§12.3），并且 `s_created` 不晚于该对象首次出现在日志或 JMAP `receivedAt` 的时刻加 δ（δ = 32 slot）。这样可以防止已过期或被撤销的 holder 倒签对象。失败则拒绝。
   - `origin = ingest`：没有签名。在 UI 中标为"平台断言的来源"。如果带有 `endorse`，验证后可视为"首次阅读后未被改动"。

### 5.4 性质与边界

| 性质 | 是否成立 |
|---|---|
| 收件人之间一致（防 invisible salamanders） | 成立，由 commit 保证 |
| 内容不可被其他 DEK 持有者改写 | 只对带签名的对象成立。入站邮件在首次阅读背书之前，持有 DEK 的 Agent 理论上可以改写；缓解办法是 Agent 对 R2 没有写权限，且设备首读时背书 |
| 平台伪造对象 | 客户端产生的对象（已发送、分片、密钥备份、DKIM 私钥）全部要求 `cert` 签名，平台无法伪造。入站邮件按 L1 处理 |

---

## 6. 清单基线与签名日志

### 6.1 清单基线（每次登录仪式由 IK 签名）

```
base = {
  v: 2, gen, seq,                       # gen = Root 代际；seq 单调递增
  not_after_slot,                       # 基线时效 = max(certs[*].not_after)，含长期 Agent
  rot,                                  # 共享材料轮换计数（§12.5）
  ik_pub,
  release_pin: { sigstore_identity, release_key_pub, min_version },
  suites: [0x0002, 0x0001],
  archive: { kid, pk },
  inbox:  [{ e, kid, pk }] ,  index: [{ e, kid, pk }],     # 覆盖到 horizon
  dkim:   [{ P, sel_ed, ed_pub, sel_rsa, rsa_pub }],       # 覆盖到 horizon + 1
  certs:   [Root 直签的证书…],              # 设备证书、长期 Agent 证书
  lc_trust: { epoch, anchor_root, slot },
  log_head: H("log", 最后一条日志条目)
}
sig = SIG(IK, "manifest", base)
```

### 6.2 追加日志（仪式之间，由设备签名）

```
entry = { prev: H("log", 上一条) , s, type, body }
type ∈ { cert_add, cert_revoke, endorse_batch }       # retire 只在仪式中写入基线，不进日志
sig  = SIG(signer, "log", entry)
签名者要求：
  cert_add     签发者（父证书的 holder），在 entry.s 时有效
  cert_revoke  目标的任一祖先（含 IK），在 entry.s 时有效；不要求 log
  endorse_batch 具备 perms.log 且有效的证书
时间要求：entry.s ≥ prev.s，且 |entry.s − Worker 接收 slot| ≤ δ
```

- **防回滚**：每个客户端在本地持久化自己见过的最大 `(gen, seq, log 长度, log_head)`。拿到更旧的版本即告警。多台设备会通过日志交叉校验。
- 基线过了 `not_after_slot` 并且没有新的仪式时，客户端只接受只读操作。
- 设备不是兄弟设备的祖先：丢失设备后的跨设备撤销 = 一次仪式（IK 签 `cert_revoke`，同时执行 §12.5 的共享材料轮换）。
- Worker 冷启动时也会校验基线和日志，但这对平台**不构成安全措施**，只用来防止配置错误。
- 可选扩展：把 `log_head` 定期写入链上或公开透明日志，借此检测平台对不同客户端展示不同的日志（分叉视图）。

---

## 7. 入站（Worker `email()` handler）

```
s = verifiedSlot()                                  # §13.1；失败 → agent_ok = false
e = s >> 16
raw = await message.raw                             # 明文（L1）
id  = random(16)

R_owner = INBOX_e 已发布 ? [INBOX_e] : [ARCH]       # §4.4 兜底
R_meta  = R_owner ∪ (agent_ok ? { pk_w(c, s) | c 有效 ∧ ¬c.read.all ∧ c.read 匹配 } : ∅)   # pk_w(c,s): w = s >> c.k
R_body  = R_owner ∪ (agent_ok ? { … ∧ c.read.body } : ∅)

put mail/{id}/meta = NMC(ctx="mail/meta", origin=ingest, R_meta)
put mail/{id}/body = NMC(ctx="mail/body", origin=ingest, R_body)
put idx/{e}/delta/{id} = NMC(ctx="idx/delta", origin=ingest, [INDEX_e 或 ARCH])
if !agent_ok: 记入 pending_rewrap/{id}               # 客户端上线后为合规 Agent 补包装
```

- meta 和 body 使用独立的 DEK。SPF、DKIM、DMARC 的结果写入 meta，但它们由平台断言，只作提示。
- 证书有效 ⇔ `start(c) ≤ s < c.not_after` 且 `¬revoked*(c)`（§12.3），只需一次区间比较加一个标志位。
- JMAP 映射：Worker 只把 `blobId`、`receivedAt`、padding 后的 `size`、`mailboxIds` 作为服务端可见属性。`subject`、`from` 等字段由客户端解密 meta 后在本地提供（L6）。

---

## 8. 客户端读取与背书

1. 通过 `Email/get` 拿到 meta 和 body 的 blob，在本地 WASM 中解封（§5.3）。
2. 第一次成功解封入站邮件时，设备批量签名：`endorse_batch = [{ obj_id, digest }]`，写入日志（§6.2）。之后再读同一封邮件时，比对 digest，就能发现首读之后的任何改写。
3. 已发送副本和草稿由设备封装给 `INBOX_e`，`origin = cert` 并签名，通过 `Email/import` 上传。

---

## 9. 棘轮能力通道（JMAP 扩展）

承载方式：RFC 8887 JMAP WebSocket。扩展能力 URN 为 `urn:nerdmail:params:jmap:crypto`，方法有 `NmSession/open`、`NmSession/confirm`、`NmCap/release`。二进制字段以 base64url 编码放进 JSON；因为里面只有密文，JS 字符串不可清零这一点无所谓。

### 9.1 握手

```
W → C : NmSession/open   { pk_eph_W, nonce_W, s_W, seq_W, log_head_W }   # 每连接新生成；后三项由 W 提供
C     : 检查 |s_W − 本地 slot| ≤ 4，且 (seq_W, log_head_W) 不早于本地见过的最大值
C → W : NmSession/open   { enc = HPKE.Encap(pk_eph_W), nonce_C, cert_chain, sig }
TH    = H("ratchet", [ "NMR2", suite_set, ik_pub, seq_W, log_head_W,
                       s_W, pk_eph_W, nonce_W, enc, nonce_C, H("cert", leaf_cert) ])
sig   = SIG(leaf.holder.sig, "ratchet", TH)
W     : 对 cert_chain 应用 §12.3 的 R1–R7，检查叶证书有效且未撤销、具备所请求能力需要的 perms，再验证 sig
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
2. **压实**：客户端在线时把 delta 合并成 `idx/{e}/shard/{b}`，`b = H("term-bucket", term)[0] mod B`，默认 B = 256。分片由 `cert` 签名后上传，已合并的 delta 删除。
3. **查询**（`Email/query` 带 `text` 过滤条件时）：
   1. 客户端在本地算出查询词所属的桶 `b`，只拉取相关 epoch 中这些桶的分片头和收件人条目（每个约 1.3 KB）。
   2. 在本地 WASM 中 HPKE 解包，得到这些分片的 DEK。未合并 delta 的 DEK 也一样处理。
   3. 通过 `cap/search` 只释放这些 DEK 和查询词。
   4. Worker 在内存中解封、求交集或并集，用 `RK_n` 加密返回 `[email_id]`，然后清零。
4. **暴露面**：本次查询词，命中桶中所有词项的倒排表（约 1/B 的索引），以及所选 epoch 内全部未合并的 delta。INDEX_e 私钥只发给满足 R9 的证书（`k = 16` 的设备级证书），从不交给平台，也不交给 Agent。
5. **为什么不全部在本地查**：分片正文可能有几十 MB，而搜索请求通常来自移动端。客户端可以设置偏好"本地搜索"：直接下载分片在本地求交，平台什么都看不到，代价是流量。

---

## 11. 发信与 DKIM（Worker 端签名）

### 11.1 每个周期的密钥

```
P            = s >> 13                                    # ≈ 27.3 小时
ed_seed_P    = KDF(K_dkim, "dkim/ed25519", gen, rot, P)          # rot 撤销时 +1，旧周期种子随之作废
RSA_P        = 登录仪式时预生成（§4.2），封装为 NMC(ctx="dkim/rsa", origin=cert, [ARCH, 覆盖周期 P 的 send 证书窗口])
sel_ed(P)    = "nm" ‖ base32(H("sel", [gen, rot, P, ed_pub])[0..5]) ‖ "e"
sel_rsa(P)   = "nm" ‖ base32(H("sel", [gen, rot, P, rsa_pub])[0..5]) ‖ "r"
```

- selector 带上代际和公钥哈希。Root 重置后不会复用旧 selector，也就不会和 DNS 缓存冲突。
- Ed25519 TXT 记录：`v=DKIM1; k=ed25519; p=<base64(原始 32 B 公钥)>`。RSA TXT 记录按 255 B 一段拆分。

### 11.2 时间线（B = P << 13；E_P = B + 2^13 是周期结束）

| slot | 动作 | 执行方 |
|---|---|---|
| 登录仪式时 | 为 `P_now..P_exp+1` 批量发布 TXT，TTL = 300 | 仪式（K_dns） |
| B − LEAD 之前 | 确认 TXT 已在 ≥ 2 个公共解析器上可见 | 设备 |
| [B, E_P) | Worker 用周期 P 的密钥签名 | Worker（按需释放） |
| E_P + G_REV | 把 `sel_*(P)` 的 TXT 改为 `v=DKIM1; p=` | 任一在线 send 设备（用 `K_dns_c`）；否则推迟到下次仪式 |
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
- 两级 DNS 权限：长期 `K_dns` 只在仪式中解开；设备拿到的 `K_dns_c` 是在仪式中新建的受限 token，作用域只有 `_domainkey` TXT，过期时间等于 `cert.not_after`。设备泄露后，攻击者只能在 horizon 内改 DKIM TXT，改不了 MX、SPF、CAA。如果 DNS 提供方不支持这么细的 token，就不给设备 DNS 权限，吊销操作全部推迟到仪式中执行。
- 轮换不依赖设备准时在线：登录仪式时已为整个 horizon 发布了 selector。
- 吊销和私钥公开如果没有设备在线，就推迟到下一次登录执行。推迟只会让可否认性来得晚一些，不影响安全。

---

## 12. 统一子证书（SubCert：设备、Agent、子 Agent）

设备和 Agent 不再是两种对象。除 Root 外，所有凭证都是**同一种带截止时间的子证书**：派生方式相同，验证规则也只有一条。设备和 Agent 的区别只在 `perms` 和窗口粒度 `k` 这两个字段。

### 12.1 结构

```
cert = {
  v: 2,
  parent:  ik_pub | H("cert", parent_cert),      # 直接挂在 Root 下的证书填 ik_pub
  holder:  { sig_pub, kem_pub },                  # 持有者本地生成；kem_pub 只用于接收链尖
  k,                                              # 窗口粒度：设备 16（= inbox epoch），Agent 8
  w_first, w_last,                                # 有效窗口 [w_first, w_last]，单位 2^k slot
  anchor:  { epoch: E, anchor_root, h_slot },     # finalized checkpoint，h_slot = 其区块 slot
  perms: {
    delegate: u8,                                 # 还能往下签几层；0 = 不能签子证书
    read:   { all: bool, mailboxes, from_filter, body: bool, hist_from_e, max_msgs },
    search: bool, send: bool, log: bool, dns: bool   # dns 只有 Root 拥有，任何证书都为 false
  },
  pk_root                                         # RFC 6962 MTH(leaf_{w_first..w_last})
}
cert_hash = H("cert", cert)                       # 不含 sig
sig       = SIG(signer(parent), "cert", cert)     # signer(Root) = IK，否则 = parent.holder.sig
start     = w_first << k
not_after = (w_last + 1) << k                     # 截止时间
```

**Root** 视为一张虚拟证书：`k = ∞`（R4 恒满足）、`start = 0`、`not_after = ∞`、权限全开、`delegate = 255`、没有 anchor。签名者是 IK，父秘密为 `K_cert = KDF(RS, "cert")`，作为 NMC 来源时 `signer = H("kid", ik_pub)[0..16]`。

| 角色 | 父 | k | 典型窗口 | 典型 perms |
|---|---|---|---|---|
| 设备 | Root（登录仪式） | 16 | `[e, e+1]`，即 2 个 inbox epoch，9.1–18.2 天 | `delegate:2, read.all, search, send, log` |
| Agent | 设备 | 8 | `[w, w+28]`，即 24 小时 | `delegate:0 或 1, read: 过滤条件, body?`；不能有 read.all / search / send（R9、R10） |
| 子 Agent | Agent | 8 | 不超过父证书 | 父证书权限的子集 |
| 长期 Agent | Root（登录仪式） | 8 | 可以超过任何一台设备的寿命 | 同 Agent |

### 12.2 派生（所有层级用同一套）

```
secret(p) = K_cert                          # p = Root
          | deleg^{p}_{pw}                   # 其余情况；pw = (c.not_after − 1) >> p.k
                                             # 即父证书中包含子证书最后一个 slot 的那个窗口

seed     = KDF(secret(p), "cert/seed",
               H("cert-sans-root", c \ {pk_root}), c.holder.sig_pub, E, k, w_first, w_last;
               salt = anchor_root)
s_wlast  = KDF(seed, "cert/tip")
s_{w-1}  = KDF(s_w, "cert/step", w)                      # w > w_first
kem_w    = KDF(s_w, "cert/kem",   w) → (sk_w, pk_w) = HPKE.DeriveKeyPair(kem_w)
deleg_w  = KDF(s_w, "cert/deleg", w)                     # 只用于签子证书

leaf_w = SHA-256(0x00 ‖ u64be(w) ‖ pk_w)       # pk_w 固定 1216 B
node   = SHA-256(0x01 ‖ Lt ‖ Rt)               # MTH 按 RFC 6962 §2.1
proof  : index = w − w_first，size = w_last − w_first + 1
```

- 签发方把 cert 和 `NMC(ctx="cert/seed", origin=cert, [holder.kem_pub]){ s_wlast }` 一起交给持有者。
- 持有者能推出 `[w_first, w_last]` 内全部的 `kem_w` 和 `deleg_w`，推不出 `w_last` 之后的任何值。
- **派生关系对第三方不可验证**：`pk_root` 只是一个被签名的 Merkle 根，没有人能检查子证书的 seed 是否真的来自 `deleg_pw`。父持有者完全可以用随机 seed 签一张证书。因此：
  - "子证书不能比父证书活得久"靠 **R5** 强制。它在实践中成立，是因为封装方不会对截止时间之外的窗口封装材料（§12.4），而不是派生关系本身带来的密码学性质。
  - `deleg` 派生提供的是**祖先可推导**（托管）：祖先能重算后代所有窗口的私钥，用于审计和恢复。
  - 窗口分钥不提供前向安全，因为持有者拿着 `s_wlast` 就能推出所有窗口。它的作用是让封装方能按时间粒度选择收件公钥。
- `pw` 只由子证书的截止时间决定，父持有者自己就能算出来。子证书的 k 可以比父证书小（窗口更细），但不能更大（R4）。
- 祖先能算出所有后代的密钥。这是设计使然，因为后代的权限一定嵌套在祖先之内。
- 存储：设备 2 个窗口，约 2.4 KB；一周的 Agent 约 197 个窗口，约 246 KB。
- 公钥上传：签发者在 `cert_add` 时，把全部 `pk_w` 和 Merkle 节点上传到 `cert/{cert_hash}/pk/{w}`。Worker 和其他封装方使用前，都要用证明对照 `pk_root` 校验。

### 12.3 唯一的验证规则

对证书 c 及其父证书 p。p = Root 时，只跳过 R7 的第一个合取项，R7 的第二个合取项和 R8 仍对 c 生效：

```
R1  c.parent == H("cert", p)                     # p = Root 时：== ik_pub
R2  VerifyStrict(signer(p), c.sig)
R3  p.perms.delegate ≥ 1  ∧  c.perms.delegate < p.perms.delegate
R4  c.k ≤ p.k  ∧  c.w_first ≤ c.w_last
R5  start(c) ≥ start(p)  ∧  c.not_after ≤ p.not_after
R6  c.perms ⊆ p.perms
      # 布尔值只能 true→false；mailboxes 只能变小；max_msgs 只能变小；hist_from_e 只能变大；
      # from_filter 必须写成 p.from_filter ∧ extra，这样包含关系才可判定
R7  c.anchor.epoch ≥ p.anchor.epoch  ∧  start(c) ≥ (c.anchor.h_slot >> c.k) << c.k
R8  （仅首次登记）c.anchor 有 LC 祖先证明（§13.2），且 now − c.anchor.h_slot ≤ 2^15
      # now 由提交方或 Worker 断言，事后无法复核；真正可复核的只有下界 h_slot
R9  (c.perms.read.all ∨ c.perms.search) ⇒ c.k = K_INBOX
      # epoch 级共享私钥只交给 epoch 粒度的证书，否则它会越过子证书的截止时间
R10 c.perms.send ⇒ c.k = K_INBOX
      # DKIM 周期材料（2^13）同理；更细粒度的 Agent 需要发信时，由父证书通过 cap 代签
```

从 Root 到 c 的整条链逐级应用 R1–R7。R8 只在一张证书新登记时检查一次。所以长期有效的父证书不会因为自己的 anchor 变旧而拖累子证书。

**截止时间沿链传递**：由 R5 可得 `c.not_after ≤ p.not_after ≤ …`，也就是说**整条链的有效期就等于叶子证书的有效期**。运行时判断任意一张证书：

```
有效(c, s) ⇔ start(c) ≤ s < c.not_after  ∧  ¬revoked*(c)
```

这只需要一次区间比较加上一个标志位。`revoked*` 是撤销集合沿后代方向的闭包，Worker 在处理撤销时级联置位。运行时既不用回看祖先的时间，也不用访问链。

**锚点语义**：

- 下界：签名覆盖了事先无法预测的 `anchor_root`，所以证书不可能早于 `h_slot` 签发。下界是 `h_slot` 而不是 `E × 32`，因为 epoch 起点可能是 missed slot。
- `salt = anchor_root` 只做域分离，第三方不能用它验证任何东西。
- R7 加上两个锚点都有 LC 祖先证明，可以推出子证书锚点晚于父证书锚点。这依赖 sync committee 诚实，不是经济最终性。

### 12.4 证书的用途

凡是需要判断"谁有权做这件事"的地方，都只认证书：

| 用途 | 要求 |
|---|---|
| 入站时加密给它（§7） | 有效，且 `read` 的过滤条件匹配。`read.all` 的证书不在这里加密，改为通过 INBOX_e 读取 |
| 接收 INBOX/INDEX/DKIM 材料（§4.2） | 分别需要 `read.all` / `search` / `send`（受 R9、R10 约束）。覆盖 slot 区间 `[a, b)` 的材料封装给 `pk_w`，其中 `w = max(c.w_first, a >> c.k)`，并且要求 `w ≤ c.w_last`、`b ≤ c.not_after`，否则不封装 |
| 打开棘轮会话、释放能力（§9） | 有效；`cap/search` 需要 `search`，`cap/dkim` 和 `cap/send` 需要 `send` |
| 写日志（§6.2） | 有效，且有 `log` |
| NMC 来源签名（§5） | 有效。`origin = { kind: "cert", signer: cert_hash[0..16] }` |
| 签子证书 | 满足 R3 |

`b ≤ c.not_after` 这条要求保证任何共享材料都不会越过证书的截止时间。设备到期和 Agent 到期因此遵守同一条规则：之后的新材料不会再封装给它们。这条保证依赖封装方遵守规则；入站时封装方是 Worker，依赖 L1。

### 12.5 登记与撤销

- **登记**：新证书由签发者自己提交日志条目 `cert_add { cert, sig, lc_proof }`，Agent 子委托不需要用户在线。Worker 按 R1–R8 预检，这只是便利，不作为安全依据；客户端会沿链一路复核到 IK。
- **撤销**：`cert_revoke(cert_hash)` 可以由目标的任意一个祖先签发，包括在登录仪式里由 IK 签发，不要求 `log` 权限。撤销后整棵子树级联失效。
- **撤销只阻止之后的逐证书封装和能力释放**。对 epoch 级共享材料，撤销本身在密码学上无效：被撤销的设备仍然持有 INBOX_e、INDEX_e、DKIM 周期种子和 `K_dns_c`。所以撤销持有 `read.all`、`search` 或 `send` 的证书时，必须在仪式中执行**共享材料轮换**：
  1. 对 `e_now` 到被撤销证书 `not_after` 之间的 epoch，生成新的 INBOX 和 INDEX 密钥（新 kid），写入新基线，并重新封装给其余有效证书。Worker 随即改用新公钥。
  2. `rot += 1`：DKIM 种子和 selector 随之全部更换，RSA_P 也重新生成。
  3. 吊销被撤销证书的 `K_dns_c`，并把旧 selector 的 TXT 置空。
- **局限（L4）**：已经交出去的材料收不回来，撤销之前就能读的内容依然可读。
- **扩展（v3）**：链上撤销合约，由 LC 读取。

### 12.6 历史邮件

- **`read.all` 证书**（按 R9 必然是 `k = 16`）：登录仪式时，把 `hist_from_e` 及之后各 epoch 的 INBOX/INDEX 私钥封装给 `pk_{w_first}`。
- **过滤型证书**：签发者从自己能读的邮件里，按 `read` 过滤条件和 `max_msgs` 给 `pk_{w_first}` 追加收件人条目。
- **补发**：入站时因 `agent_ok = false` 漏掉的邮件，由在线的 `read.all` 证书按 `pending_rewrap` 补上。
- **约束强度**：密码学上真正强制的只有截止时间和 `body`（因为 meta 和 body 用独立的 DEK）。过滤条件和 `max_msgs` 只靠 Worker 和签发者执行。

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
| 存储机密性 | ✅ 静态数据不可读（入站需写入时诚实 L1；定时发送暂存除外 L2；平台源 SPA 被控时限于该设备证书，L0） | 限于 scope 和窗口 / 限于设备 horizon | HPKE + NMC |
| 后量子（先截获后解密） | ✅ | ✅ | MLKEM768-X25519，含棘轮握手 |
| 收件人之间一致 | ✅ | ✅ | commit |
| 客户端对象的来源与完整性 | ✅ 无法伪造 | ✅ | `cert` 签名 trailer |
| 入站邮件完整性 | 首读背书之后 ✅；之前 ❌（L1） | 同左 | `endorse` |
| 防降级 | ✅ | ✅ | 签名白名单 + SW 记录的版本单调 |
| 防回滚 | 检测（本地最大 seq + 日志链） | — | §6 |
| 公钥替换检测 | 事后检测 | — | 基线 + kid 校验 |
| 到期后新邮件不可读 | 需写入时 Worker 诚实 | ✅（封装方遵守 R5 / §12.4；无新密钥可用） | 截止时间 + 窗口映射 |
| 防倒签证书 | 下界 ✅；新鲜度由客户端 LC 复核 | ✅ | 签名覆盖 anchor_root + LC 祖先证明 |
| 防倒签对象 / 日志 | 检测（`s_created` 与首次出现时刻比对） | ✅ | §5.3 / §6.2 |
| 设备泄露范围 | — | `hist_from_e` 之后的全部历史 + horizon 内 epoch / DKIM + `K_dns_c`（仅 DKIM TXT） | §4.5 |
| 撤销 | 逐证书封装立即停止；共享材料必须在仪式中轮换 | 同左 | §12.5 |
| 搜索暴露 | ❌ 命中桶的倒排表 + 查询词（L3） | — | §10 |
| DKIM 冒名窗口 | ≤ 单周期剩余时间 + G_REV（≈ 10.2 天，L3） | — | §11.3 |
| DNS 劫持 | ❌ 需独立托管 + DNSSEC（L5） | — | §11.6 |
| 历史邮件可否认性 | 部分 ✅：本域 DKIM 可否认；ARC / 中间方签名不可否认 | — | §11.2 |
| 代码完整性（日常 SPA） | ❌ 首次与每次 SW 更新均为 TOFU，定向替换不可检测（W1–W5）；损害上限为当前设备证书 | — | §3.2 |
| 代码完整性（仪式源） | ✅ 依赖 GitHub + release_key，不依赖平台 | — | §3.2 / J5 |
| 代码完整性（Worker） | ❌ 不可证明（L3） | — | — |

---

## 16. 待补充

- [ ] CDDL：base、log entry、cert、cap、NMC header 与 trailer
- [ ] JMAP 扩展规范：capability 对象、`NmSession/*`、`NmCap/*` 的请求和错误类型，以及 `Email` 的服务端可见属性子集
- [ ] 测试向量：NMC（两种套件，加 trailer）、授权链与 RFC 6962 证明、棘轮 3 步、DKIM 周期与 selector、设备证书
- [ ] SW 规范：`release.json` 格式、版本指针原子切换、仪式源与日常源的通信协议、CSP 全文、Rekor 可选校验
- [ ] DNS 提供方受限 token 能力调研（`_domainkey` TXT 粒度 + 过期时间）
- [ ] 共享材料轮换（§12.5）的完整流程与对正在入站邮件的切换语义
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
| Q6 | 日常 SPA 托管源 | 平台域名 + SW（已定：仪式源必为独立的 GitHub Pages） | 日常 SPA 也放到 GitHub Pages：可以消掉 W1–W5，但 JMAP 要跨源访问 |
