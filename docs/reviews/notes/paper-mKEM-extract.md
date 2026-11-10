# 原始文献核查：mKEM（KKPP20）与 mKyber（NIST-5 2024）

> 目的：为 `docs/CRYPTO-CORE.md` §3.7 的 `mMLKEM768-X25519` 提供"论文到底写了什么"的事实基线。
> 本文件只记录原始文献事实；对 spec 的判定集中在 §7「Delta list」。
> 标注约定：**INFERRED** = 我据原文推断而非原文直述；**UNVERIFIED** = 未能核实，附已尝试手段。
> 所有引文为逐字摘录（1–3 句），后附页码/章节；页码指所引 PDF 的物理页。

---

## 0. 来源与可复现性

| 文献 | 我实际使用的文本 | 备注 |
|---|---|---|
| KKPP20（ePrint 2020/1107） | Wayback 快照 `web.archive.org/web/20211120053524id_/https://eprint.iacr.org/2020/1107.pdf`，42 页，标题页日期 **November 20, 2021**（= 最终修订版） | `eprint.iacr.org/2020/1107.pdf` 直连被 Cloudflare 拦截（403）；`web_fetch`、`Invoke-WebRequest`、`r.jina.ai`、allorigins/codetabs 代理、`iacr.org/archive/...` 均失败，Wayback 成功 |
| 2024 NIST-5 mKyber | `csrc.nist.gov/csrc/media/Events/2024/fifth-pqc-standardization-conference/documents/papers/how-multi-recipient-kems.pdf`（15 页）；同一文件镜像于 `pqshield.com/wp-content/uploads/2024/09/how-multi-recipient-kems.pdf`（字节数相同，694 943 B） | `web_fetch` 对该 PDF 返回 challenge 页，用 `Invoke-WebRequest` 下载后本地解析 |
| 会议条目 | `csrc.nist.gov/presentations/2024/how-multi-recipient-kems-help-deploy-pqc` | 报告人 Thomas Prest (PQShield)，2024-04-12 |

URL 清单：
- KKPP20 摘要页 <https://eprint.iacr.org/2020/1107>
- KKPP20 PDF（Wayback，可解析） <https://web.archive.org/web/20211120053524id_/https://eprint.iacr.org/2020/1107.pdf>
- 2024 论文 PDF <https://csrc.nist.gov/csrc/media/Events/2024/fifth-pqc-standardization-conference/documents/papers/how-multi-recipient-kems.pdf>
- 2024 会议 presentation 页 <https://csrc.nist.gov/presentations/2024/how-multi-recipient-kems-help-deploy-pqc>
- NIST-5 会议主页 <https://csrc.nist.gov/Events/2024/fifth-pqc-standardization-conference>
- PQShield 论文镜像 <https://pqshield.com/wp-content/uploads/2024/09/how-multi-recipient-kems.pdf>

---

## 1. 文献核对

### 1.1 ePrint 2020/1107 的准确条目

| 字段 | 内容 |
|---|---|
| 标题（ePrint 版） | *Scalable Ciphertext Compression Techniques for Post-Quantum KEMs and their Applications* |
| 标题（Springer 版，转引自 2024 论文参考文献 [KKPP20]，p.15） | *Scalable ciphertext compression techniques for post-quantum KEMs and their applications*（"Their" 大写） |
| 作者 | Shuichi Katsumata (AIST), Kris Kwiatkowski (PQShield), Federico Pintore (University of Oxford), Thomas Prest (PQShield) |
| 会议 | ASIACRYPT 2020，**LNCS 12491, pp. 289–320**，Springer，2020 年 12 月（据 2024 论文 p.15 参考文献；DOI/Springer 链接 **UNVERIFIED**，见 §8） |
| ePrint | 2020/1107，2020-09-15 收稿，2021-11-20 最终修订；标注 "A major revision of an IACR publication in ASIACRYPT 2020" |
| 分类 | Public-key cryptography；关键词含 Fujisaki-Okamoto transform、multi-recipient encryption scheme |

**"mKyber" 是否定义在这篇论文里？——没有。**
全文 42 页中字符串 `mKyber` **出现 0 次**（我在抽取文本上做过全文匹配）。论文只写 "their mKEM variants"、"mKEM counterpart of Kyber"、"our mKEM variants"；Kyber 实例以 **Kyber-512/768/1024 的 mKEM 变体** 出现在 Table 1（p.23）与 Table 2（p.23），构造是 §5.1（Figure 5，p.16）的通用 LWE/LWR mPKE + §4（Figure 3，p.11）的通用 FO，**没有独立的方案名**。
→ 因此 spec 说 "其 Kyber 实例 mKyber" 把 **两个不同文献的产物** 连成了一个东西。

### 1.2 2024 NIST-5 条目确实存在，且是一篇独立论文

| 字段 | 内容 |
|---|---|
| 标题 | *How Multi-Recipient KEMs can help the Deployment of Post-Quantum Cryptography* |
| 作者（10 人） | Joël Alwen¹, Matthew Campagna¹, Dominik Hartmann², Shuichi Katsumata³˒⁴, Eike Kiltz², Jake Massimo¹, Marta Mularczyk¹, Guillermo Pascual-Perez⁵, Thomas Prest³, Peter Schwabe⁶ — ¹AWS, ²Ruhr University Bochum, ³PQShield, ⁴AIST, ⁵ISTA, ⁶MPI-SP / Radboud |
| 场合 | 5th PQC Standardization Conference，2024-04-10 ~ 04-12，Hilton Washington DC/Rockville；报告人 Thomas Prest，2024-04-12 |
| 形态 | 会议论文（收录于会议 papers 目录），非 LNCS/期刊；15 页 |
| URL | <https://csrc.nist.gov/csrc/media/Events/2024/fifth-pqc-standardization-conference/documents/papers/how-multi-recipient-kems.pdf> |

该文 §3.1 首次给出 **mKyber** 这个名字与完整算法（Alg. 5/7/9，p.6），§3.2 给出 **amKyber**（自适应腐化安全变体），§3.3 给出参数表。
**判定：spec 的 "2024 NIST" 归因在"存在这样一篇文献"这一点上是对的，但它与 KKPP20 是两篇不同论文、作者集不同、mKyber 这个名字只属于后者。**

### 1.3 直接相关的后续文献（按 2024 论文参考文献，p.13–15）

| 代号 | 完整引用 | 与本议题关系 |
|---|---|---|
| [AHK+23] | J. Alwen, D. Hartmann, E. Kiltz, M. Mularczyk, P. Schwabe. *Post-quantum multi-recipient public key encryption.* ACM CCS 2023, pp. 1108–1122 | amKyber 的来源；提供 **IND-CCAa-mu（允许自适应腐化）** 的 mPKE 与 FO |
| [HKP+21] | K. Hashimoto, S. Katsumata, E. Postlethwaite, T. Prest, B. Westerbaan. *A Concrete Treatment of Efficient Continuous Group Key Agreement via Multi-Recipient PKEs.* ACM CCS 2021, pp. 1441–1462；**ePrint 2021/1407** <https://eprint.iacr.org/2021/1407> | 2024 论文把 **mKEM 专属密码分析**（Arora-Ge / BKW / 格约化对 affine-in-N 个 MLWER 样本的影响）整体外包给它：p.10 "A fully detailed discussion on the security analysis of mKEMs against known attacks can be found in [HKP+21, Appendix G]." |

### 1.4 标准化现状（截至本次检索，2026-11）

| 候选 | 结论 | 依据 |
|---|---|---|
| IETF HPKE (RFC 9180) | **单收件人**；无 mKEM 模式 | RFC 9180 定义 single-recipient KEM+DEM 封装，2024 论文自己引用它作 [BBLW22]，且未提出 HPKE 扩展 |
| CFRG hybrid KEM | `draft-irtf-cfrg-hybrid-kems`（已到 -12，2026-03）定义 **单收件人** PQ/T hybrid generic construction | <https://datatracker.ietf.org/doc/draft-irtf-cfrg-hybrid-kems/12> |
| NIST SP 800-227 | *Recommendations for Key-Encapsulation Mechanisms*（Alagic, Barker, Chen, Moody, Robinson, Silberg, Waller），已 final | <https://csrc.nist.gov/pubs/sp/800/227/final>；本次检索未发现其中含 mKEM/多收件人条款 |
| NIST mKEM draft | **未发现** | 多次检索 "NIST mKEM draft"、"multi-recipient KEM standard" 无结果 |
| IETF mKEM draft | **未发现** | 检索 `draft-irtf-cfrg` + mKEM / multi-recipient 无结果 |

→ **状态：截至 2026-11 没有任何标准化的多收件人 KEM。** mKEM 仍停留在论文层（KKPP20 / HKP+21 / AHK+23 / 2024 mKyber），2024 论文的定位本身就是 "raise awareness"，属提案而非规范。
*（"不存在" 类断言在检索范围内成立，穷尽性 **UNVERIFIED**。）*

---

## 2. KKPP20 的 mKEM 定义（语法 + 安全）

### 2.1 语法（Definition 3.8，p.8）

`mKEM = (mSetup, mGen, mEncaps, mExt, mDecaps)`，五个算法：

| 算法 | 输入 → 输出 | 要点 |
|---|---|---|
| `mSetup(1^κ)` | → `pp` | **公共参数**，含矩阵 A（见 §4.1） |
| `mGen(pp)` | → `(pk, sk)` | 每个收件人一对 |
| `mEncaps(pp, (pk_i)_{i∈[N]})` | → `(K, ct⃗)` | **输出单个 K**，对全部 N 个收件人相同 |
| `mExt(i, ct⃗)` | → `ct_i` 或 `⊥_Ext` | 确定性抽取，**要 index i** |
| `mDecaps(sk, ct_i)` | → `K` 或 `⊥` | **不要 index**，只要自己的 `ct_i` |

**K 是广播语义，不是逐收件人**：`mEncaps` 返回 `(K, ct⃗)` 一个 K；`mDecaps(sk, ct_i) → K`。全文反复出现 "output an identical session key K when the ciphertext is valid"（p.4、p.12）。这是定义层面的硬约束，不是实现细节。

底层 mPKE 必须是**可分解的**（Definition 3.1，p.7）：`mEnc` 拆成
- `mEnc_i(pp; r0) → ct0`：**与公钥无关**的部分；
- `mEnc_d(pp, pk_i, M; r0, r_i) → ĉt_i`：**与公钥相关**的部分；
- `mExt(i, ct⃗) → ct_i = (ct0, ĉt_i)`。

理由（p.7）："if we do not impose decomposable encryption, then the recipient may require all the public keys that were used in constructing ct⃗ to be able to re-encrypt"——即 FO 的重加密会变成 O(N)。

### 2.2 正确性：δ_N 是 N 个收件人的并集界

Definition 3.9（p.9）："A mKEM is **δ_N-correct** if
δ_N ≥ Pr[(K, ct⃗) ← mEnc(pp,(pk_i)); (ct_i ← mExt(i,ct⃗))_{i∈[N]} : **∃i∈[N] s.t. K ≠ mDecaps(sk, ct_i)**]"

即 **`∃i` 的并集界**，不是单收件人 δ。而底层 mPKE 的 δ 是单收件人定义（Def. 3.2，p.8，脚注 5 明说 "we use this single recipient definition since it is more easier to handle during the security proof"）。

### 2.3 IND-CCA 游戏（Figure 1，p.9）——**没有腐化 oracle**

```
GAME IND-CCA
1: pp ← mSetup(1^κ)
2: for i ∈ [N] do (pk_i, sk_i) ← mGen(pp)
3: (K*_0, ct⃗*) ← mEncaps(pp, (pk_i)_{i∈[N]})
4: K*_1 ← K
5: b ← {0,1}
6: b′ ← A^D(pp, (pk_i)_{i∈[N]}, ct⃗*, K*_b)
7: return [b = b′]

Decapsulation Oracle D(i, ct)
1: ct*_i := mExt(i, ct⃗*)
2: if ct = ct*_i then return ⊥
3: K := mDecaps(sk_i, ct)
4: return K
```

**唯一的 oracle 是 D（逐收件人解封装，拒绝挑战分量）。没有任何 Corrupt oracle。**

### 2.4 论文自己把"内部人腐化"排除在外——Remark 3.5（p.8）

> "**Remark 3.5 (Insider corruption).** We point out that insider corruptions from mPKE are not considered [Sma05, BF07]. This is because if an adversary obtains a secret key corresponding to any of the public keys used to encrypt, then it can trivially recover the encrypted message."

这是本次核查最关键的一句话，逐条解读：
1. 论文**显式**声明不考虑内部人腐化（"not considered"）；
2. 理由不是"我们没证"，而是**结构上不可能**：拿到任一收件人 sk 就平凡恢复明文；
3. 因此 IND-CCA 的保证方向只有 **outsider**：不持有任何挑战收件人私钥的对手。

---

## 3. 通用构造与 FO 变体（§4，Figure 3，p.11）

### 3.1 算法逐行（Figure 3 原文）

```
mSetup(1^κ):  pp ← mSetup_p(1^κ); return pp
mGen(pp):     (pk, sk_p) ← mGen_p(pp); seed ← {0,1}^ℓ; sk := (sk_p, seed); return (pk, sk)
mExt(i, ct⃗): ct_i ← mExt_p(i, ct⃗); return ct_i

mEncaps(pp, (pk_i)_{i∈[N]}):
  1: M ← M                                   # 随机明文
  2: ct0 := mEnc_i(pp; G1(M))
  3: for i ∈ [N] do
  4:   ĉt_i := mEnc_d(pp, pk_i, M; G1(M), G2(pk_i, M))
  5: K := H(M)
  6: return (K, ct⃗ := (ct0, (ĉt_i)_{i∈[N]}))

mDecaps(sk, ct):                             # ct = ct_i = (ct0, ĉt_i)
  1: sk := (sk_p, seed)
  2: M := mDec(sk_p, ct)
  3: if M = ⊥ then return K := H′(seed, ct)
  4: ct0 := mEnc_i(pp; G1(M))
  5: ĉt := mEnc_d(pp, pk, M; G1(M), G2(pk, M))
  6: if ct ≠ (ct0, ĉt) then return K := H′(seed, ct)
  7: else return K := H(M)
```

四个结构性事实：

| 项 | 论文做法 | 说明 |
|---|---|---|
| 共享随机数 | `r0 = G1(M)` | 只依赖 M，**不依赖任何 pk** |
| 逐收件人随机数 | `r_i = G2(pk_i, M)` | **以收件人公钥为第一参数**的 RO |
| 密钥 K | `K := H(M)` | **只绑 M**：不绑 pk、不绑密文、不绑收件人集合 |
| 重加密比较 | `ct ≠ (ct0, ĉt)` | 比较**整对**（共享分量 + 本人分量） |
| 隐式拒绝 | `H′(seed_i, ct)` | 每把 sk 自带独立 `seed`；`H′` 视作 PRF |

作者对这套 r0/r_i 的表述（§1.1.1，p.4，逐字）：

> "Now, to perform the FO transform, we derive r0 = G(M) and ri = G(pki, M). It is evident that Ri can re-encrypt and check the validity of its ciphertext. Notably, the decapsulation time is now independent of N."

### 3.2 定理逐字（Theorem 4.1，p.11，经典 ROM）

> "**Theorem 4.1 (Classical: IND-CPA mPKE ⇒ IND-CCA mKEM).** Assume mPKE with message space M is **δ-correct and γ-spread**. Then, for any classical PPT IND-CCA adversary A issuing at most q_D queries to the decapsulation oracle D, a total of at most q_G queries to G1 and G2, and at most q_H and q′_H queries to H and H′, there exists a classical PPT adversary B_IND such that
> Adv^{IND-CCA}_{mKEM,N}(A) ≤ 2·Adv^{IND-CPA}_{mPKE,N}(B_IND) + (2q_G + q_D + 2)·δ + q_D·2^{−γ} + (q_G+q_H)|M| + q′_H·N·2^{−ℓ}."

（Theorem 4.2，p.11，QROM 版同构，但 δ 换成 **δ_N**，且 Adv 项带平方根损失；因该行的符号在文本抽取中已错位，此处不复述精确常数。）

**对 spec §3.7.5 那句转述的裁决：**

> spec："底层 PKE 满足'密文可分解为与收件人无关的部分 + 与收件人相关的部分'且为 IND-CPA 时，经他们的 FO 变体得到的 mKEM 是 IND-CCA。"

- **结构前提：正确**，但严格说前提不是"PKE 密文可分解"，而是**底层 mPKE 本身可分解**（Def. 3.1）+ 是 mPKE（`mEnc` 一次对 N 个 pk 加密同一 M），且必须给出 `mExt`。
- **安全性前提：不完整。** 定理明确要求 **δ-correct** 与 **γ-spread**（密文 min-entropy）两个额外性质；spec 只提 IND-CPA。γ-spread 直接支撑 `q_D·2^{−γ}` 项，δ 支撑 `(2q_G+q_D+2)·δ`。
- 另需注意定理的对称性：安全性是 **ROM 与 QROM 都成立**，QROM 版的 δ 用 δ_N。

### 3.3 隐式拒绝的边界（Remark 4.3，p.11–12）

论文证明对隐式/显式拒绝都成立，但对**"整向量"隐式拒绝**给出否定结论：

> "In fact, we observe that obtaining an mKEM scheme with implicit rejection in the latter sense is impossible."

论证：若整向量级别的拒绝也要"看起来一样"，则把 `ct⃗` 改成 `ct⃗′`（只换第 N 个分量）后，前 N−1 个 oracle 的响应不变，迫使第 N 个也不变，于是无效密文与有效密文不可区分，矛盾。**推论：mKEM 的拒绝语义只能做到"单个 ct_i 级别"**——这正是 spec 里 `ss_i` 逐收件人拒绝、而 `K_pq` 共享这一结构在文献中的对应物。

---

## 4. 逐算法对照：mKyber（2024）与 KKPP20 的 Kyber 实例

### 4.1 两个 Kyber 实例不是同一个东西

| | KKPP20（2020） | mKyber（2024） |
|---|---|---|
| 名字 | **无专名**，"mKEM variant of Kyber-512/768/1024" | **mKyber**（+ amKyber） |
| 参数层级 | 直接沿用 Kyber-512/768/1024 的 du/dv | 重新调参，**只在 NIST level I** 给一套（mKyber512） |
| 通用 mPKE | §5.1 Figure 5（LWE 通用框架） | 直接写 Kyber 特化算法（Alg. 5/7/9） |
| FO | Figure 3（`K := H(M)`） | 同构但 `K := KDF(K′, ct)` |

### 4.2 矩阵 A：全局公共参数，**不在 pk 里**

KKPP20 Figure 5（p.16）Algorithm 1 `mSetup`：`A ← R_q^{n×n}; return pp := A`；Algorithm 2 `mGen`：`pk := B`（**只有 B**）。
2024 论文 §3.1（p.5）逐字：

> "**Making A part of the public parameters.** In MLWE-based KEMs such as Kyber, the matrix A is different for each keypair. For mKyber, the matrix A is the same for all keypairs in order to enable the benefits of mKEMs. See also [KKPP20]."

以及 p.5 的简化说明：

> "We assume that A is part of ek. For compactness, in practice ek instead contains a seed seed_A, which can be extended to A by passing it into a XOF: A := XOF(seed_A)."

**A 怎么来的（seed 在哪）：**
- KKPP20：`A ← R_q^{n×n}` 均匀随机，是 `pp` 的一部分；**论文没有规定用 seed/XOF 展开**（这是实现层选择，**INFERRED** 自 2024 论文的 "in practice" 说法）。
- mKyber：`mKyber.Keygen(pp ∋ A)`，`ek := b`；A 在 `pp` 里。seed 属于 `pp` 的表示细节，**不在 ek 中**。

### 4.3 逐字段对照表（含 spec 对应项）

| 字段 | KKPP20（Figure 5 + Figure 3） | mKyber（2024, Alg. 5/7/9） | spec §3.7 | 判定 |
|---|---|---|---|---|
| A | `pp := A`，全局 | `pp ∋ A`，全局 | `RHO` 全局 → `Â` | 一致 |
| pk 内容 | `pk := B`（不含 A/seed） | `ek := b`（不含 A） | `Encode12(t̂)`（不含 ρ） | 一致 |
| sk 内容 | `sk := S`（mPKE）；FO 后 `(S, seed)` | `dk := (s, ek, seed)` | `seed`（重算 s,z） | 论文存 s，spec 存 seed；等价但不同 |
| 共享 `u`/`c1` | `ct0 := U = R·A + E′` | `u := r·A + e′; Compress(u,du)` | `c1 = Compress_10(Âᵀ∘r̂ + e1)` | 一致 |
| 共享随机 | `r0 = G1(M)`（R, E′ 同一来源） | `coin := G1(msg); r,e′ := PRF1(coin)` | `σ_r = G(coins, m, ctx)` | 一致（spec 多绑 ctx） |
| 逐收件人 `v_i` | `ĉt_i := V_i = R·B_i + E″_i + Encode(M)` | `v_i := r·b_i + e″_i + Encode(msg)` | `c2_i = Compress_4(t̂_iᵀ∘r̂ + e2_i + Decompress_1(m))` | 一致 |
| **e2_i 来源** | mPKE 层：`E″_i` 独立采样；**FO 层：`r_i = G2(pk_i, M)`** | `coin_i := G2(ek_i, msg); e″_i := PRF2(coin_i)` | `e2_i = CBD(PRF(σ_r, "e2"‖H(pk_i)))` | **逐收件人 + 以收件人 pk 为键，一致** |
| e1 / e2 是否共享 | e1（E′）共享；e2 逐人独立 | 同 | 同 | 一致 |
| 是否用 index | **不用** | **不用** | 不用 | 一致 |
| K 的输入 | `K := H(M)` | `K := KDF(K′, ct)`（encap）/ `KDF(K′, ct_i)`（decap，**字面不一致**） | `J(m, H(c1), ctx)` | 见 §4.5 |
| 收件人集合绑定 | 无 | 无（仅间接） | `hp` 计算了但**未使用** | 见 §4.5 |
| 抽取算法 | `mExt(i, ct⃗)` 需要 index | 同 | 无 mExt，直接发 `(c2_i, ss_i)` | spec 用 index 替代 mExt |

**"解封方是否需要知道自己的序号"——论文答案：不需要。**
`mDecaps(sk, ct_i)` 签名里没有 index；重加密用的 `pk`、`seed` 都从自己的 sk 里取。index 只在 `mExt(i, ct⃗)` 里用于**从向量中切片**。所以：**密码学不需要 index，API 需要**。spec 直接按 `(c2_i, ss_i)` 分发，等价于把 mExt 前移到发送端，因此"无需知道序号"成立。

### 4.4 "密文压缩"贡献与逐收件人字节成本

KKPP20 的压缩 = **共享 `ct0` 的结构** + 比特丢弃。成本公式（p.21，(5) 式）：
`k_comm = 1 + |ct0|/|ĉt_i|`，多收件人密文总长 `|ct0| + N·|ĉt_i|`，而 N 个独立 KEM 是 `N(|ct0|+|ĉt_i|)`。

Table 1（p.23，字节）：

| Scheme | \|ct0\| | \|ĉt_i\| | \|ct\| | k_comm |
|---|---|---|---|---|
| Kyber-512 | 640 | 96 | 736 | 7.67 |
| **Kyber-768** | **960** | **128** | **1 088** | **8.5** |
| Kyber-1024 | 1 408 | 160 | 1 568 | 9.8 |

→ **Kyber-768 的 mKEM 逐收件人成本就是 128 B**（`v` 单多项式 × dv=4：256×4/8 = 128）。这正是 spec 里 `c2` 的 128 B 与 `c1` 的 960 B 的来源，**与 du=10/dv=4/k=3 自洽**。

2024 mKyber 进一步压到 **48 B**，靠三条（§3.3，p.9）：
1. `|msg|` 从 256 bit 降到 κ（level I 取 128 bit，`|msg| = 16 B`）；
2. **系数丢弃**：只需编码 κ 个系数而非 n 个，`|v_i|` 再除以 256/κ；
3. `dv: 4→3`，代价是 DFR 上升，用 `du: 10→11` 补回。

> "Since our goal is to minimize |vi|, we reduce dv from 4 to 3. This increases the decryption failure rate (DFR), so we increase du from 10 to 11 in order to keep the DFR low."（p.9）

Table 1（p.9）：`mKyber512`：q=3329, n=256, k=2, η1=3, η2=2, **du=11, dv=3, |msg|=16**, |ek|=768, |u|=704, **|v|=48**；对照 `Kyber512`：du=10, dv=4, |msg|=32, |u|=640, |v|=128。16× = 768/48。

**注意：mKyber 的 du/dv/|msg| 与 Kyber 不同。** 论文把调参当成贡献的一部分，而不是"只改三处"。

### 4.5 K 到底绑了什么

| 版本 | K 的公式 | 绑 M | 绑 pk | 绑密文 | 绑集合 |
|---|---|---|---|---|---|
| KKPP20 Figure 3 | `K := H(M)` | ✅ | ❌ | ❌ | ❌ |
| mKyber Encap（Alg.7 L14） | `K := KDF(K′, ct)` | ✅（经 K′） | ❌ | 字面：整向量 | ❌ |
| mKyber Decaps（Alg.9 L10） | `K := KDF(K′, ct_i)` | ✅ | ❌ | 仅本人分量 | ❌ |
| spec | `K_pq := J(m, H(c1), ctx)` | ✅ | ❌ | 仅共享分量 | ❌ |

**两处必须点明：**
1. **2024 论文的 K 推导在 encap 与 decap 两端字面不一致**：encap 用 `ct`（按 Kyber 同位置写法应为整向量 `ct⃗`），decap 用 `ct_i`。若按字面取，则不同收件人算出的 K 不同，与"single key K"矛盾；若要让所有收件人得到同一个 K，只能绑双方都有的部分（`u` 或 `K′` 本身）。→ **这是论文的表述缺陷/歧义**，我按排版与上下文推断 encap 处为 `ct⃗`（**INFERRED**）。KKPP20 没有这个问题，因为 `K := H(M)` 完全不含密文。
2. **没有任何版本显式绑定"收件人集合"**。IND-Anon 系列（Def. 3.11/3.12，p.10）管的是**隐藏**集合，不是**绑定**集合。唯一的间接绑定是 mKyber 的 `KDF(K′, ct⃗)` 对密文向量取哈希，而该向量由各 `b_i` 经 `coin_i = G2(ek_i,msg)` 参与生成（**INFERRED**：这意味着集合改变会导致 K 改变，但论文从未这样陈述，且 decap 端的 `ct_i` 写法与该性质冲突）。

### 4.6 共享 A 与预计算：论文到底说了什么

**KKPP20 有专门段落，是 Remark 6.1（p.22）"Reusing the public matrix"：**

> "A difference between Figure 5 and the aforementioned NIST schemes is that the latter use PKEs for which the matrix A is made part of the public key pk. That is, each user has its A rather than sharing it. The main argument for this choice is to hinder all-for-the-price-of-one attacks [ADPS16, Section 3]. The associated threat model considers an attacker that has enough cryptanalytic capabilities to break one hard instance of a lattice problem, but not much more. This is an arguably specific security model, one that implicitly considers that the parameter set of the scheme may not be cryptographically secure. In order to enable our mKEM instantiations, we instead make A part of the public parameter pp, as per Figure 5. This can be done with minimal changes to the PKEs used by the original KEMs, and **has no impact on their concrete security analysis**."

**关键：全文没有 "precomputation" 一词**（我做过全文匹配，0 次）。也没有任何针对"768 参数"的量化结论。论文的论断是：
- 共享 A 会削弱 ADPS16 的 "all-for-the-price-of-one" 防护；
- 但那个威胁模型"arguably specific"，它隐含假设参数集本身可能不安全；
- 结论是**对具体安全分析无影响**（"no impact on their concrete security analysis"）。

2024 论文对共享 A 只说 "in order to enable the benefits of mKEMs"（p.5），**没有任何安全论证**。

### 4.7 多收件人下的失败概率 δ

| 位置 | 用的是 δ 还是 δ_N |
|---|---|
| Def. 3.2（mPKE 正确性，p.8） | 单收件人 **δ** |
| Def. 3.9（mKEM 正确性，p.9） | **δ_N**，`∃i∈[N]` 的并集 |
| Theorem 4.1（ROM，p.11） | **δ**（单收件人），系数 `(2q_G+q_D+2)`，**无 N 因子** |
| Theorem 4.2（QROM，p.11） | **δ_N**（系数含 δ_N，具体常数在文本抽取中错位，不复述） |

对 N 的依赖，论文只给统计性说明（Remark 3.7，p.8）：

> "Our proposal does not require such an upper bound since N only shows up in a statistical manner, and so we can handle large N, say N = 2^15, without having any large impact on the concrete parameter choice."

以及 §5.1（p.15）：

> "it is straightforward to see that we can easily set the parameters as to have δ-correctness and γ-spreadness for exponentially small δ and 2^{−γ}. Moreover, practical schemes such as NIST candidates also allow for exponentially small δ and 2^{−γ}."

**没有给出 Kyber 的数值 δ/DFR**（Table 1 无 DFR 列）。所以"多收件人的 δ 是不是和单收件人一样"在论文里的准确答案是：**正确性定义用并集界 δ_N；ROM 定理的界里出现的是单收件人 δ（不含 N 因子），QROM 定理里是 δ_N**。若工程上要一个数，必须自己算 `1 − (1−δ)^N ≈ Nδ`，论文不提供。

---

## 5. 与 spec 设计选择直接相关的论文论述

| spec 的设计选择 | 论文对应论述 | 结论 |
|---|---|---|
| **FO coins 不绑收件人 pk**（不是 `G(m‖H(ek))`） | 这是论文的**核心手法**，不是偏离。`r0 = G1(M)` 只依赖 M（Fig.3, p.11；§1.1.1, p.4）。理由：共享 `ct0` 必须由共享随机数生成 | 有据。但代价是 `ct0` 不再与任何 pk 绑定——论文用 `ct0` 的 γ-spread + 重加密检查补上 |
| **e2_i 依赖 H(pk_i) 而非 index** | 论文正是 `r_i = G2(pk_i, M)` / `coin_i = G2(ek_i, msg)` | 有据，且**正是论文的选择** |
| **解封方不需知道自己的 index** | `mDecaps(sk, ct_i)` 无 index；`pk` 从 sk 里取 | 有据（index 只在 `mExt` 用） |
| **K 是否必须绑收件人集合** | 论文 `K := H(M)` **完全不绑**；也没有要求绑 | 论文层面**不要求**。若 spec 想绑，是**超出**论文的加强，需自证 |
| **隐式拒绝** | 支持（`H′(seed, ct)`），且证明对显式拒绝同样成立（Remark 4.3） | 有据。但注意"整向量级隐式拒绝不可能"这一否定结论 |
| **共享 A** | Remark 6.1：对具体安全分析无影响；削弱 ADPS16 模型 | 有据，但**不是**"768 下可接受"这种量化结论 |
| **逐收件人字节成本 128 B（k=3, dv=4）** | Table 1 Kyber-768 行：`\|ĉt_i\| = 128` | 有据（但放弃了 2024 的 48 B 优化） |
| **mKEM 的 IND-CCA 证明覆盖范围** | Remark 3.5：内部人腐化**不考虑** | **spec 的组合器论证不被覆盖**，见 §6 |

---

## 6. 追加：mKEM 安全游戏是否覆盖内部人

### 6.1 三个问题，三个引文

**Q1：CCA 游戏里有 Corrupt oracle 吗？是 insider 还是 outsider？**

- **KKPP20：没有 Corrupt oracle。** Figure 1（p.9）的 oracle 集只有 `{D}`。且 Remark 3.5（p.8）显式排除：
  > "We point out that insider corruptions from mPKE are not considered [Sma05, BF07]. This is because if an adversary obtains a secret key corresponding to any of the public keys used to encrypt, then it can trivially recover the encrypted message."
- **2024 mKyber：有 Cor oracle，但只对非挑战密钥开放。** §2.2（p.3）：
  > "For the stronger security notion where adaptive corruptions are allowed, A is additionally given access to a corruption oracle, which simply returns the secret key of the queried key-pair. Finally, the adversary wins if it guesses correctly **without having corrupted any of the keys from the challenge set**."

  获胜条件（Figure 1, Alg. 1, p.4）：`return b = b′ ∧ {i*_j | j ∈ [n]} ∩ C = ∅`。
  两个 notion：`IND-CCA_mu`（oracle 集 `{Dec}`）与 `IND-CCA_a-mu`（`{Dec, Cor}`，Fig.1 caption p.4）。

**Q2：定理/证明是否覆盖"对手知道 sk_j（j≠i）"或"知道 m*"？**

- 知道**非挑战**收件人的 sk：`IND-CCA_a-mu` 覆盖（这正是 Cor 的语义）；`IND-CCA_mu` 不覆盖。
- 知道**挑战集内任一**收件人的 sk，或知道 `m*`/`K*`：**两种 notion 都不覆盖**，由获胜条件直接排除。
- 2024 论文进一步说明 mKyber 连 `IND-CCA_a-mu` 都没有证：
  > "For the case of mKyber we do not know of any proof of IND-CCAa-mu where the reduction has a non-exponential security loss in N (resulting from guessing the set of corrupted keys)."（p.4）

  以及动机（p.3）：
  > "Even though no specific attacks exploiting adaptive corruptions are known, the distinction is meaningful: known proof techniques for the weaker security notion fail when corruptions are allowed due to the so-called commitment problem."

  `IND-CCA_a-mu` 由 **amKyber** 达成（[AHK+23]），代价是密文 ×2、pk +256 bit。

**Q3：这是 outsider 吗？——是，而且是结构性的，不只是"没证"。**

**结构性事实（务必按此措辞对外）：**
> mKEM 的 K 对全部收件人是**同一个值**（`mEncaps → (K, ct⃗)`，`mDecaps(sk, ct_i) → K`）。因此任何持有任一挑战收件人 sk 的参与方**必然**能算出 K——这不是安全界不够紧，而是定义的直接推论。所以"mKEM 隐藏 K 不被共同收件人看到"在语法上就不可能成立；KKPP20 用 Remark 3.5 把这类对手排除出模型，2024 用获胜条件 `challenge ∩ corrupted = ∅` 排除。

### 6.2 对 spec 组合器的判定

spec 的 `ss_i = KDF(ikm = K_pq, info = [ss_x_i, H(c1), c2_i, epk, H(pk_i), ctx])`，其中 `K_pq` 组内完全相同。

- **`K_pq` 对同组收件人不是秘密**：收件人 j 解封得到 `m`，从而算出与 i 完全相同的 `K_pq`；而 `H(c1)`、`c2_i`、`epk`、`H(pk_i)`、`ctx`、salt 全是公开或可推导量。**因此 `ss_i` 的保密性对组内成员只剩 `ss_x_i = X25519(esk, pk_x_i)` 一项。**
- 这不是"论文的证明是否覆盖"的问题，而是**没有任何 IND-CCA mKEM 定义能覆盖**：被排除的正是"对手持有挑战收件人密钥"这一情形。
- 因此 spec §3.7.5 里"依据 Katsumata 等人的结论……得到的 mKEM 是 IND-CCA"这句话，只能支持**"`K_pq` 对非收件人是伪随机"**，**不能**支持"`K_pq` 对组内成员仍是伪随机"。把后者归给该定理属于**归因错误**（over-attribution），而不是"证明未完成"。
- spec 自己在 §3.7.3 也承认了这个后果（"组内一个恶意收件人知道 K_pq，于是其他人的包装密钥对它只剩 X25519 的经典安全"），该句本身**正确**；但它与 §3.7.5 第一条把同一件事说成"待核实的证明缺口"是**自相矛盾**的表述——它不是缺口，是设计取舍。
- 若要把组内分离做成真的（而非依赖 X25519），只有两条路：**(a)** 引入 amKyber 式的自适应腐化安全 mPKE（仍不解决"收件人知道 K"）；**(b)** 让 `K_pq` 逐收件人不同（例如 `K_i = KDF(K, pk_i)` 并对每人独立封装）——那就退化成 N 个 KEM，不再是 mKEM。→ **mKEM + 组内分离 在原理上互斥**（INFERRED，但从定义直接推出，非猜测）。

---

## 7. Delta list vs the spec's claims

| # | spec 的陈述 | 判定 | 一行理由 |
|---|---|---|---|
| (a1) | "mKEM 通用构造，ASIACRYPT 2020，ePrint 2020/1107" | **CONFIRMED** | 标题/作者/会议/LNCS 12491 pp.289–320 均对得上 |
| (a2) | "其 Kyber 实例 **mKyber**（NIST 第五届 PQC 会议，2024）" | **WRONG** | mKyber 这个名字在 KKPP20 全文 0 次出现；它是 2024 另一篇 10 作者论文的产物，不是"KKPP20 的 Kyber 实例"的名字 |
| (a3) | 暗示两者是同一谱系可直接互引 | **WRONG（混同）** | 2024 论文自引 [KKPP20] 为"首个安全 PQ mKEM"，但 mKyber 的算法、参数（du=11/dv=3/|msg|=16）与 K 推导均不同于 KKPP20 的 Kyber-768 实例（du=10/dv=4） |
| (b1) | "格运算与 ML-KEM-768 完全相同（k=3, η1=η2=2, du=10, dv=4）" | **CONFIRMED（仅对 KKPP20 的 Kyber-768 行）** | Table 1 Kyber-768：\|ct0\|=960、\|ĉt_i\|=128，与 du=10/dv=4/k=3 自洽；但 mKyber（2024）**不是**这套参数 |
| (b2) | "区别只在三处：共享 A；共享 r 与 c1；FO 随机数不绑单个收件人 pk" | **CONFIRMED（作为"与 ML-KEM 的差异"）** | 三处都能在 Fig.5（pp:=A）、Fig.3（r0=G1(M)、ct0 共享、K:=H(M)）中找到对应；但这不是"与论文的全部差异"清单，见 (e2) |
| (b3) | 隐含"因此就是论文的 mKyber" | **WRONG** | 论文的 mKyber 另有三条 \|v\| 压缩（短 msg / 系数丢弃 / dv 4→3 + du 10→11），spec 一条都没用，因此拿不到 48 B，只拿到 128 B |
| (c) | "论文认为在 768 参数下共享-A 预计算可接受" | **WRONG（论文无此句）** | KKPP20 全文无 "precomputation"；Remark 6.1 的结论是共享 A "has no impact on their concrete security analysis"，并把 ADPS16 的 all-for-the-price-of-one 称为 "arguably specific" 威胁模型——是**定性**论断，无 768、无预计算、无量化 |
| (d) | "密文可分解为收件人无关 + 收件人相关部分，且 IND-CPA ⇒ 其 FO 变体给出 IND-CCA mKEM" | **CONFIRMED（但不完整）** | Theorem 4.1 属实；遗漏两个前提 **δ-correct** 与 **γ-spread**，且底层对象必须是可分解 **mPKE**（含 mExt），不是任意 PKE |
| (e1) | "FO 变体在论文中存在这种形式" | **CONFIRMED** | Figure 3（p.11）逐行可对：`ct0:=mEnc_i(pp;G1(M))`、`ĉt_i:=mEnc_d(pp,pk_i,M;G1(M),G2(pk_i,M))`、`K:=H(M)`、重加密比较整对、隐式拒绝 `H′(seed,ct)` |
| (e2) | "我们的改动（每收件人 e2_i、ctx 进 coins、K_pq 不含公钥哈希）是相对论文的偏离" | **WRONG（2/3 不是偏离）** | ① 逐收件人 e2_i **正是**论文做法（`r_i=G2(pk_i,M)`）；② "K 不含公钥哈希"**也**正是论文做法（`K:=H(M)`）；③ 只有"ctx 进 coins"是真偏离（`G1(M)` → `G("mkem/coins",m,ctx)`），论文证明未覆盖，但属标准域分离扩展 |
| (e3) | "论文的证明能覆盖上述三处改动" | **UNVERIFIED → 实际为 NO（对组合器）** | 三处本身是论文设计，故其定理覆盖它们；但 spec 真正的偏离（ctx 入 coins、`K_pq` 绑 `H(c1)`、X25519 混合组合器）论文**完全不涉及**；更关键的是定理只给 outsider 保证（Remark 3.5），见 (f) |
| (f) | §3.7.5"依据 Katsumata 等人的结论……mKEM 是 IND-CCA"，并据此为 `ss_i` 的逐收件人分离背书 | **WRONG（归因错误）** | KKPP20 无 Corrupt oracle 且 Remark 3.5 显式排除内部人；2024 的 `IND-CCA_a-mu` 也以 `challenge ∩ corrupted = ∅` 排除挑战收件人。**mKEM 在定义上不可能对共同收件人隐藏 K** |
| (g) | §3.7.5"我们的 IND-CCA 论证目前是未完成的论证" | **CONFIRMED（且比 spec 说的更严重）** | 不只是"未完成"：`ss_i` 对组内成员只剩 X25519，这是**无法用任何 IND-CCA mKEM 定理补上**的结构性结论 |

**spec 内部另有两处观察（非论文事实，但影响核对）：**
- §3.7.2 计算了 `hp = H("mkem/pks", [H(pk_1),…,H(pk_N)])` 并注释"只进入 K"，但 `K_pq = J("mkem/K", m, H(c1), ctx)` **没有使用 `hp`** —— 死变量。若意图是绑定收件人集合，该绑定当前**不生效**（这是 spec 自身缺陷，与论文无关）。
- 同一处 `J("mkem/K", m, H(c1), ctx)` 与 `hp` 的注释互相矛盾，说明"集合绑定"在 spec 里处于未定状态。

---

## 8. UNVERIFIED 清单与已尝试手段

| 项 | 状态 | 已尝试 |
|---|---|---|
| KKPP20 的 Springer DOI / 章节 URL | **UNVERIFIED** | `link.springer.com/chapter/10.1007/978-3-030-64837-4_21` 返回 JS challenge；Semantic Scholar 把该 DOI 映射到 Mennink 的另一篇 ASIACRYPT 2020 论文（`conf/asiacrypt/Mennink20`），故该 DOI 不可用。LNCS 卷号/页码取自 2024 论文 p.15 参考文献与第三方引用，可信但非一手 |
| ePrint PDF 直连 | 失败（403 Cloudflare） | `web_fetch`、`Invoke-WebRequest`、`r.jina.ai`、allorigins、codetabs、`iacr.org/archive/asiacrypt2020/124910289/...`、`archive.org/wayback/available`（无快照记录但 CDX 有）；最终 Wayback `20211120053524id_` 成功 |
| KKPP20 是否给 A 规定了 seed/XOF 展开 | **UNVERIFIED（论文未述）** | 全文匹配 "seed"/"XOF" 仅在 sk 的 `seed` 语境；A 写作 `A ← R_q^{n×n}`。2024 论文的 "in practice ek instead contains a seed_A" 是对 Kyber 的一般性说明，**不能**直接套到 KKPP20 的 pp 上 |
| mKyber Encap 的 `KDF(K′, ct)` 是否应为 `ct⃗` | **INFERRED** | 排版抽取显示 encap 为 `ct`（无下标）、decap 为 `ct_i`（有下标）；结合 Kyber 同行写法与"single K"语义，判为 `ct⃗` 更可能，但字面不一致客观存在 |
| 2024 论文的 [AHK+23] 是否有 ePrint 版 | **UNVERIFIED** | 只确认 CCS 2023 pp.1108–1122 的正式条目（2024 论文 p.14 参考文献）；未检索 ePrint 号 |
| "无标准化 mKEM" 的穷尽性 | **UNVERIFIED（检索范围内成立）** | 检索 IETF/CFRG/NIST 相关词；未见 mKEM draft。仅能保证"本次检索未发现" |

---

### 一句话结论（给 spec 作者）

KKPP20 提供的是**共享 A + 共享 `ct0` + `r_i=G2(pk_i,M)` + `K:=H(M)`** 的可分解 mPKE→mKEM 变换，其 IND-CCA 定理是**纯 outsider** 的（Remark 3.5 明文排除内部人腐化）；`mKyber` 这个名字与 48 B/收件人的压缩属于 2024 的另一篇论文，而 spec 采用的是 KKPP20 的 Kyber-768 参数（128 B/收件人）。因此 §3.7 的引用需要拆成两条，§3.7.5 的 IND-CCA 归因需要降级为"仅覆盖非收件人"。

---

### 本文档的 provenance

| 项 | 值 |
|---|---|
| Model | `deepseek-v4.1-flash` |
| Harness | DeepSeek Harness（DSH），checkout `D:\DeepSeek Harness\resources\app.asar\dsh\`，Web GUI `http://127.0.0.1:57865` |
| 执行者 | teammate `paper-researcher`（Team Lead `lead` 分配并复核） |
| 时间 | 2026-11-09（Asia/Shanghai） |
| 原始 prompt | 「评审./CRYPTO-CORE.md中的mKyber部分，对这个非标准算法与原始论文进行对比，并作独立计算验证」 |

本文只做文献事实核对，判定集中在 §7「Delta list」；对 spec 的完整评审见 `docs/reviews/CRYPTO-CORE-mKyber-review.md`。
