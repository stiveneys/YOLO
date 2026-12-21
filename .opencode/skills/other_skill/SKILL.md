---
name: other_skill
description: 当用户提问不满足A、B、C、D、E、F类问题时，调用此skill，执行并返回格基攻击安全性分析报告。
---

# 密码算法格基归约与安全性分析 (Dilithium/ML-DSA 专用)

本Skill用于处理基于**模块学习有错码（Module-LWE）**的Dilithium/ML-DSA算法（NIST FIPS 204标准，NIST 8413文档），通过lattice-estimator工具进行标准化的安全性评估。

#### 若非用户特别强调，默认分析LWE版本的安全性，使用自定义参数进行评估

## 处理流程 (Process)

1. **算法识别与参数确认 (Algorithm Identification)**：
   * **识别变体**：根据用户输入确定具体Dilithium变体（Dilithium2/3/5 或 ML-DSA-44/65/87）
   * **参数确认**：使用下表中的lattice-estimator预定义的方案对象，避免手动参数构造，**若非特别强调默认使用lwe**

| NIST 等级 | 方案名 (ML‑DSA) | 类型 | 方案对象 / 自定义参数 |
|-----------|----------------|------|------------------------|
| Level 2 | ML‑DSA‑44 (Dilithium2) | **LWE（自定义）** | n=256·l<br>m=256·k<br>k=4, l=4<br>q=8380417<br>η=2 |
| Level 2 | ML‑DSA‑44 (Dilithium2) | **MSIS‑WK** | `schemes.Dilithium2_MSIS_WkUnf` |
| Level 2 | ML‑DSA‑44 (Dilithium2) | **MSIS‑STR** | `schemes.Dilithium2_MSIS_StrUnf` |
| Level 3 | ML‑DSA‑65 (Dilithium3) | **LWE（自定义）** | n=256·l <br>m=256·k<br>k=6, l=5 <br> q=8380417<br>η=4 |
| Level 3 | ML‑DSA‑65 (Dilithium3) | **MSIS‑WK** | `schemes.Dilithium3_MSIS_WkUnf` |
| Level 3 | ML‑DSA‑65 (Dilithium3) | **MSIS‑STR** | `schemes.Dilithium3_MSIS_StrUnf` |
| Level 5 | ML‑DSA‑87 (Dilithium5) | **LWE（自定义）** | n=256·l<br>m=256·k<br>k=8, l=7<br>q=8380417<br>η=2 |
| Level 5 | ML‑DSA‑87 (Dilithium5) | **MSIS‑WK** | `schemes.Dilithium5_MSIS_WkUnf` |
| Level 5 | ML‑DSA‑87 (Dilithium5) | **MSIS‑STR** | `schemes.Dilithium5_MSIS_StrUnf` |

   * **NIST映射**：明确对应NIST安全级别和阈值要求

2. **环境检测与依赖验证 (Environment Validation)**：
   * **SageMath检测**：使用命令`export MSYS2_ARG_CONV_EXCL='*' && docker exec lattice-estimator-tests sage`验证`sage`命令可用性
   * **lattice-estimator验证**：测试模块导入和基本功能
   * **错误处理**：提供清晰的安装指导和故障排除

3. **标准化安全性评估 (Standardized Security Estimation)**：
   * **完整评估**：使用`LWE.estimate(scheme)`执行全面攻击向量分析
   * **攻击向量覆盖**：包括BKW、USVP、BDD、Dual、Dual Hybrid等所有支持的攻击
   * **精确结果提取**：解析每个攻击向量的实际安全性（rop值的log2）

4. **NIST合规性分析与报告 (NIST Compliance Reporting)**：
   * **最弱攻击识别**：找出所有攻击向量中的最小安全性值
   * **合规性判定**：对比NIST安全阈值（Level 2: ≥128, Level 3: ≥192, Level 5: ≥256）
   * **详细报告生成**：包含完整的攻击结果表格和合规性结论，按照模板格式生成md文档输出，报告里的所有数据必须基于实际运行的评估结果，并与NIST官方声明值进行对比

## NIST FIPS 204 标准要求

根据NIST官方文档，Dilithium/ML-DSA的安全性评估必须：

- 使用**完整评估模式**（而非rough估计）
- 考虑**所有已知有效攻击向量**
- 基于**经典计算安全性**进行NIST合规性判定
- 报告**最弱攻击向量**的安全性作为最终安全强度

## 实际lattice-estimator输出格式

### Dilithium2-lwe (ML-DSA-44) 完整评估结果：
```
bkw                  :: rop: ≈2^270.9, m: ≈2^257.0, mem: ≈2^258.0, b: 11, t1: 0, t2: 33, ℓ: 10, #cod: 938, #top: 0, #test: 86, tag: coded-bkw
usvp                 :: rop: ≈2^150.2, red: ≈2^150.2, δ: 1.003824, β: 424, d: 2002, tag: usvp
bdd                  :: rop: ≈2^148.0, red: ≈2^147.7, svp: ≈2^145.7, β: 415, η: 445, d: 2045, tag: bdd
dual                 :: rop: ≈2^154.1, mem: ≈2^100.1, m: 1024, β: 434, d: 2048, ↻: 1, tag: dual
dual_hybrid          :: rop: ≈2^148.5, red: ≈2^148.5, guess: ≈2^141.0, β: 414, p: 5, ζ: 10, t: 40, β': 421, N: ≈2^86.0, m: 1024
```

**最弱攻击**: bdd (148.0比特) → **满足NIST Level 1 (≥128比特)**

### Dilithium3-lwe (ML-DSA-65) 完整评估结果：
```
bkw                  :: rop: ≈2^386.0, m: ≈2^371.9, mem: ≈2^372.9, b: 16, t1: 0, t2: 31, ℓ: 15, #cod: 1184, #top: 0, #test: 98, tag: coded-bkw
usvp                 :: rop: ≈2^206.2, red: ≈2^206.2, δ: 1.002902, β: 624, d: 2597, tag: usvp
bdd                  :: rop: ≈2^203.8, red: ≈2^203.2, svp: ≈2^202.2, β: 613, η: 648, d: 2603, tag: bdd
dual                 :: rop: ≈2^212.1, mem: ≈2^141.3, m: 1400, β: 641, d: 2680, ↻: 1, tag: dual
dual_hybrid          :: rop: ≈2^209.6, red: ≈2^209.4, guess: ≈2^206.0, β: 632, p: 3, ζ: 20, t: 0, β': 627, N: ≈2^119.0, m: 1280
```

**最弱攻击**: bdd (203.8比特) → **满足NIST Level 3 (≥192比特)**

### Dilithium5-lwe (ML-DSA-87) 完整评估结果：
```
bkw                  :: rop: ≈2^455.9, m: ≈2^441.1, mem: ≈2^442.1, b: 19, t1: 0, t2: 36, ℓ: 18, #cod: 1651, #top: 0, #test: 144, tag: coded-bkw
usvp                 :: rop: ≈2^273.4, red: ≈2^273.4, δ: 1.002283, β: 863, d: 3498, tag: usvp
bdd                  :: rop: ≈2^270.9, red: ≈2^270.4, svp: ≈2^269.1, β: 852, η: 887, d: 3496, tag: bdd
dual                 :: rop: ≈2^281.2, mem: ≈2^190.1, m: 1784, β: 887, d: 3576, ↻: 1, tag: dual
dual_hybrid          :: rop: ≈2^267.0, red: ≈2^266.9, guess: ≈2^263.1, β: 836, p: 5, ζ: 20, t: 80, β': 821, N: ≈2^169.9, m: 1792
```

**最弱攻击**: Dual Hybrid (267.0比特) → **满足NIST Level 5 (≥256比特)**

## 代码实现规范

### 正确的API调用方式：
```python
#!/usr/bin/env sage -python
import sys
sys.path.insert(0, '/lattice-estimator')
from estimator.reduction import RC
from estimator import *
import multiprocessing

n_cores = multiprocessing.cpu_count()

# 若用户未特别强调要分析wk或str，则默认分析lwe，获取完整安全性评估
n_lwe = 256*l
m_lwe = 256*k
params = LWE.Parameters(
            n=n_lwe,
            q=q,
            Xs=nd.Uniform(-eta, eta),
            Xe=nd.Uniform(-eta, eta),
            m=m_lwe,
            tag=scheme["name"]
        )
result = LWE.estimate(params, red_cost_model=RC.MATZOV, jobs=n_cores)

# 若用户提问的是wk/str，获取完整安全性评估
from estimator import schemes, SIS
result = LWE.estimate(schemes.Dilithium2_MSIS_WkUnf, red_cost_model=RC.MATZOV, jobs=n_cores)

```

### 错误的API调用方式（避免使用）：
```python
# ❌ 不要使用rough估计进行NIST合规性判定
LWE.estimate.rough(schemes.Dilithium2)
```

### 正确脚本使用示例
```bash
""" 首先自定义好参数 
n_cores = multiprocessing.cpu_count()
n_lwe = 256*l
m_lwe = 256*k
params = LWE.Parameters(
            n=n_lwe,
            q=q,
            Xs=nd.Uniform(-eta, eta),
            Xe=nd.Uniform(-eta, eta),
            m=m_lwe,
            tag=scheme["name"]
        )
        """

export MSYS2_ARG_CONV_EXCL='*' && docker exec lattice-estimator-tests sage -c "import sys;
sys.path.insert(0, '/lattice-estimator');from estimator import *;from estimator import nd;from estimator.reduction import RC;import multiprocessing; result = LWE.estimate(params, red_cost_model=RC.MATZOV, jobs=n_cores); print(result)"
```

# Dilithium/ML-DSA 安全性评估报告模板

## 输出要求

**报告必须采用表格与文字描述穿插的形式**，创建一份看起来像完整专业报告的文档。所有数据必须来自lattice-estimator的实际完整评估结果（非rough estimate），并与NIST官方声明值进行对比。

### 报告结构要求

报告必须包含以下所有表格和相应的文字描述，每个章节都必须包含相关的表格和由AI根据上下文信息及NIST官方文档生成的文字描述：

#### 1. 执行摘要与合规性评估
- **必须包含合规性判定表**
- **必须包含解密失败概率表**
- 提供基于NIST FIPS 204标准的安全性结论
- 解释安全裕度的意义和影响
- 必须包含解密失败概率分析：基于NIST FIPS 204标准中规定的解密失败概率要求（≤ 2⁻¹²⁸）

#### 2. 对比分析
- **必须包含对比表（以ML-DSA-44为例）**
- **必须包含参数对比表（以ML-DSA-44为例）**
- 包含解密失败概率表中的官方声明值与实测值对比分析
- 分析实测结果与NIST声明值的差异原因
- 讨论这种差异对实际部署的影响
- 包含解密失败概率的实际测量值或理论计算值

#### 3. 各攻击向量详细分析
- **必须包含攻击向量详细参数表（以ML-DSA-44为例）**
- 深入分析最弱攻击向量的技术细节
- 比较不同攻击策略的效率和资源需求
- 分析解密失败概率对各攻击向量的影响

#### 4. 安全性结论与部署建议
- 总结整体安全性评估结果
- 提供具体的部署建议和应用场景
- 讨论长期安全性和未来风险

### 表格格式要求

所有表格必须包含以下数据，使用实际lattice-estimator运行结果填充占位符：

#### 合规性判定表
| 算法实例 | 声明级别 | 最弱攻击类型 | 最弱攻击安全强度(比特) | NIST阈值(比特) | 安全裕度(比特) | 合规性判定 |
|----------|----------|--------------|------------------------|----------------|----------------|------------|
| ML-DSA-44 | Level 1 | {attack_2} | {measured_2} | ≥128 | {margin_2} | {compliance_2} |

#### 对比表（以ML-DSA-44为例）
| Candidate   | Claimed Security | 实测最弱安全强度  | 安全强度提升 | 实测攻击门计数 | 实测攻击内存 |
|-------------|------------------|------------------|--------------|----------------|--------------|
| DILITHIUM2    | Level 1          | {measured_2}   | {diff_2}   | {gates_2}    | {mem_2}    |

#### 参数对比表（以ML-DSA-44为例）
| 参数类型 | NIST官方声明值 | 实测评估结果 | 差异 | 差异百分比 |
|----------|----------------|--------------|------|------------|
| 安全强度 | {nist_claimed_2} bits | {measured_2} bits | {diff_2} | {pct_2}% |
| 门计数 | 2^{nist_gates_exp_2} | 2^{gates_2} | {gate_diff_2} | {gate_pct_2}% |
| 内存需求 | 2^{nist_mem_exp_2} | 2^{mem_2} | {mem_diff_2} | {mem_pct_2}% |

#### 攻击向量详细参数表（以ML-DSA-44为例）
| 攻击类型 | 经典安全强度(比特) | 核心参数 | 内存需求(比特) |
|----------|--------------------|----------|----------------|
| BKW | {bkw_2} | {bkw_params_2} | {bkw_mem_2} |
| USVP | {usvp_2} | {usvp_params_2} | {usvp_mem_2} |
| BDD | {bdd_2} | {bdd_params_2} | {bdd_mem_2} |
| Dual | {dual_2} | {dual_params_2} | {dual_mem_2} |
| Dual Hybrid | {dual_hybrid_2} | {dual_hybrid_params_2} | {dual_hybrid_mem_2} |

#### 解密失败概率表（以ML-DSA-44为例）
| 算法实例 | NIST FIPS 204要求 | 实测/理论解密失败概率 | 差异分析 | 合规性判定 |
|----------|-------------------|----------------------|----------|------------|
| ML-DSA-44 | ≤ 2⁻¹²⁸ | {decryption_failure_prob_2} | {decryption_failure_diff_2} | {decryption_compliance_2} |

### 文字描述要求

- **必须由AI根据实际评估结果和NIST官方文档自动生成**，不得直接从模板中复制固定文本
- **必须结合具体数值进行深入分析**，解释技术含义和实际影响
- **必须引用NIST相关标准和指导文件**（如FIPS 204、NIST IR 8413等）
- **必须提供有深度的技术见解**，而非简单的数值重复

## 数据填充要求

1. **所有占位符**（如`{measured_2}`、`{attack_2}`等）必须用实际lattice-estimator运行结果填充
2. **必须使用完整评估模式**：`LWE.estimate(scheme)`，禁止使用`LWE.estimate.rough()`
3. **必须基于经典计算安全性**进行NIST合规性判定
4. **所有数值必须精确到小数点后1位**
5. **百分比计算必须准确**
6. **解密失败概率必须使用具体数值**：
   - **实测/理论值**：必须使用实际测量或理论计算得出的具体数值
   - **禁止使用模糊描述**：不得使用"符合要求"、"满足标准"等模糊表述，必须提供具体数值
7. **所有安全强度值必须精确到小数点后1位**，包括解密失败概率的指数部分

## 禁止行为

- ❌ 使用理论估算值或rough estimate结果
- ❌ 忽略与NIST官方声明值的对比
- ❌ 缺少任何一个必需表格（包括合规性判定表、参数对比总表、攻击向量详细参数表、解密失败概率表）
- ❌ 手动构造参数而非使用预定义方案对象
- ❌ 忽略解密失败概率分析或未验证其是否满足NIST FIPS 204要求
- ❌ 在解密失败概率表中使用模糊描述而非具体数值
- ❌ 未提供NIST官方声明的具体数值和实测/理论的具体数值

## 允许的自由发挥内容

- 背景介绍和技术原理说明
- 攻击路径和归约技术分析
- 安全建议和部署指导
- 未来安全展望和风险评估
- 与其他后量子算法的比较
- 量子计算威胁分析（如果适用）

最终报告应根据实际评估结果和上下文，自动生成有深度、有见解的解释性内容，但**所有表格必须严格按照上述格式存在并填入真实数据**。

## 执行要求

1. **必须在SageMath环境中执行**：使用`export MSYS2_ARG_CONV_EXCL='*' && docker exec lattice-estimator-tests sage`命令
2. **必须使用完整评估**：调用`LWE.estimate()`而非`LWE.estimate.rough()`
3. **必须报告所有攻击向量**：不能只报告部分结果
4. **必须基于经典安全性**：NIST合规性判定使用经典计算安全性，不考虑量子加速
5. **必须使用实测数据**：报告中的所有数值（安全强度、门计数、内存需求等数据）必须来自lattice-estimator的实际运行结果，不得使用官方声明值或理论估算值
6. **必须进行对比分析**：所有实测结果必须与NIST官方声明值进行对比，突出实际安全性的差异

## 增强的验证与可重现性要求

### 强制验证步骤：
1. **参数验证**：确认方案参数与官方NIST FIPS 204规范完全匹配
2. **工具版本记录**：记录精确的lattice-estimator和SageMath版本
3. **可重现性检查**：最少执行3次评估以验证结果一致性  
4. **交叉验证**：当可用时，与替代估算工具的结果进行比较
5. **边界测试**：验证NIST阈值边界附近的结果（±5比特）

### 可重现性所需元数据：
- lattice-estimator版本：`estimator.__version__`
- SageMath版本：`sage --version`  
- Python环境：`python --version`
- 系统架构：CPU/RAM规格
- 执行时间戳：ISO 8601格式

## 故障排除

如果遇到环境问题：
```bash
# 验证SageMath安装
which sage

# 验证lattice-estimator可用性  
export MSYS2_ARG_CONV_EXCL='*' && docker exec lattice-estimator-tests sage -c "import sys;
sys.path.insert(0, '/lattice-estimator');from estimator import schemes, LWE; print('OK')"

# 如果不可用，参考官方安装指南：
# https://github.com/malb/lattice-estimator
```