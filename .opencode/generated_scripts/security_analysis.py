#!/usr/bin/env sage -python
import sys
sys.path.insert(0, "/lattice-estimator")
from estimator import LWE, RC, nd
import multiprocessing

# 参数设置
n = 256
q = 8380417
eta = 2
m = 256 * 5
k = 5
l = 5

# 获取CPU核心数以便并行计算
n_cores = multiprocessing.cpu_count()

# 定义LWE参数
params = LWE.Parameters(
    n=n,
    q=q,
    Xs=nd.DiscreteGaussian(stddev=eta),
    Xe=nd.DiscreteGaussian(stddev=eta),
    m=m,
    tag='custom'
)

# 执行完整评估
result = LWE.estimate(params, red_cost_model=RC.MATZOV, jobs=n_cores)

# 提取最弱攻击安全性
import math
min_security = min(math.log2(attack['rop']) for attack in result.values() if 'rop' in attack and attack['rop'] != float('inf'))

# 输出结果
print(f'最小安全强度: {min_security} bits')
