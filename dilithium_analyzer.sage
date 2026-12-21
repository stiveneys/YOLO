"""
Dilithium/ML-DSA 完整安全性评估套件
支持：
- LWE Key Recovery（BKW/USVP/BDD/Dual/DualHybrid/DualBKW）
- MSIS Wk/Str 不可伪造
- 单算法分析 / 多算法对比
- 参数影响分析（η/k/l/q/n/d）
- 单项攻击强度查询
- 输出可运行评估代码
"""
import sys
sys.path.insert(0, "/lattice-estimator")
from estimator import *
import multiprocessing
import json
from datetime import datetime
import re
import nd
from estimator.reduction import RC

class DilithiumAnalyzer:
    def __init__(self):
        self.n_cores = multiprocessing.cpu_count()

        # === 标准参数 ===
        # n_poly 表示多项式度（标准为 256）
        self.standard_params = {
            2: {
                "name": "Dilithium2 (ML-DSA-44)",
                "nist_level": 2,
                "threshold": 128,
                "k": 4,
                "l": 4,
                "eta": 2,
                "q": 8380417,
                "n_poly": 256,
                "msis_wk": schemes.Dilithium2_MSIS_WkUnf,
                "msis_str": schemes.Dilithium2_MSIS_StrUnf
            },
            3: {
                "name": "Dilithium3 (ML-DSA-65)",
                "nist_level": 3,
                "threshold": 192,
                "k": 6,
                "l": 5,
                "eta": 4,
                "q": 8380417,
                "n_poly": 256,
                "msis_wk": schemes.Dilithium3_MSIS_WkUnf,
                "msis_str": schemes.Dilithium3_MSIS_StrUnf
            },
            5: {
                "name": "Dilithium5 (ML-DSA-87)",
                "nist_level": 5,
                "threshold": 256,
                "k": 8,
                "l": 7,
                "eta": 2,
                "q": 8380417,
                "n_poly": 256,
                "msis_wk": schemes.Dilithium5_MSIS_WkUnf,
                "msis_str": schemes.Dilithium5_MSIS_StrUnf
            }
        }

    # =========================
    # 1) LWE Key Recovery 分析
    # =========================
    def analyze_key_recovery(self, scheme_id, output_file=None):
        scheme = self.standard_params[scheme_id]
        k, l = scheme["k"], scheme["l"]
        q = scheme["q"]
        eta = scheme["eta"]
        n_poly = scheme["n_poly"]

        n_lwe = l * n_poly
        m_lwe = k * n_poly

        params = LWE.Parameters(
            n=n_lwe,
            q=q,
            Xs=nd.Uniform(-eta, eta),
            Xe=nd.Uniform(-eta, eta),
            m=m_lwe,
            tag=scheme["name"]
        )

        results = LWE.estimate(params, red_cost_model=RC.MATZOV, jobs=self.n_cores)
        report = self._parse_lwe_results(results, scheme)

        if output_file:
            with open(output_file, 'w') as f:
                json.dump(report, f, indent=2)
        return report

    def _parse_lwe_results(self, results, scheme):
        parsed = {
            "scheme": scheme["name"],
            "nist_level": scheme["nist_level"],
            "timestamp": datetime.now().isoformat(),
            "details": {}
        }

        min_sec = float('inf')
        weakest = ""

        for attack, data in results.items():
            rop = str(data.get("rop", "0"))
            if "≈2^" in rop:
                sec = float(rop.replace("≈2^", ""))
                parsed["details"][attack] = {
                    "security_bits": round(sec, 1),
                    "params": {k: v for k, v in data.items() if k not in ["rop", "tag"]}
                }
                if sec < min_sec:
                    min_sec = sec
                    weakest = attack

        parsed.update({
            "min_security": round(min_sec, 1),
            "weakest_attack": weakest,
            "threshold": scheme["threshold"],
            "compliant": min_sec >= scheme["threshold"],
            "margin": round(min_sec - scheme["threshold"], 1)
        })
        return parsed

    # =========================
    # 2) MSIS 弱/强不可伪造分析
    # =========================
    def analyze_msis_wkunf(self, scheme_id):
        scheme = self.standard_params[scheme_id]
        results = SIS.estimate(scheme["msis_wk"], red_cost_model=RC.MATZOV, jobs=self.n_cores)
        return self._parse_sis_results(results, scheme, "MSIS_WkUnf")

    def analyze_msis_strunf(self, scheme_id):
        scheme = self.standard_params[scheme_id]
        results = SIS.estimate(scheme["msis_str"], red_cost_model=RC.MATZOV, jobs=self.n_cores)
        return self._parse_sis_results(results, scheme, "MSIS_StrUnf")

    def _parse_sis_results(self, results, scheme, sis_type):
        parsed = {"scheme": scheme["name"], "type": sis_type, "details": {}}
        min_sec = float('inf')
        weakest = ""

        for attack, data in results.items():
            rop = str(data.get("rop", "0"))
            if "≈2^" in rop:
                sec = float(rop.replace("≈2^", ""))
                parsed["details"][attack] = {"security_bits": round(sec, 1)}
                if sec < min_sec:
                    min_sec = sec
                    weakest = attack

        parsed.update({
            "min_security": round(min_sec, 1),
            "weakest_attack": weakest,
            "threshold": scheme["threshold"],
            "compliant": min_sec >= scheme["threshold"],
            "margin": round(min_sec - scheme["threshold"], 1)
        })
        return parsed

    # =========================
    # 3) 多算法对比分析
    # =========================
    def compare_schemes(self, scheme_ids):
        reports = {sid: self.analyze_key_recovery(sid) for sid in scheme_ids}
        return reports

    # =========================
    # 4) 参数影响分析（LWE）
    # =========================
    def analyze_param_impact_lwe(self, scheme_id, param_name, new_value):
        scheme = self.standard_params[scheme_id]
        base_report = self.analyze_key_recovery(scheme_id)

        # 修改参数
        modified = dict(scheme)
        if param_name in modified:
            modified[param_name] = new_value
        elif param_name == "d":
            modified["n_poly"] = new_value  # d 解释为多项式度
        elif param_name == "n":
            modified["n_poly"] = new_value
        elif param_name == "eta":
            modified["eta"] = new_value
        else:
            raise ValueError("不支持的参数")

        # 构建修改后的 LWE
        k, l = modified["k"], modified["l"]
        q = modified["q"]
        eta = modified["eta"]
        n_poly = modified["n_poly"]

        params = LWE.Parameters(
            n=l * n_poly,
            q=q,
            Xs=nd.Uniform(-eta, eta),
            Xe=nd.Uniform(-eta, eta),
            m=k * n_poly,
            tag=f"{scheme['name']}-modified"
        )

        results = LWE.estimate(params, red_cost_model=RC.MATZOV, jobs=self.n_cores)
        mod_report = self._parse_lwe_results(results, modified)

        return {"baseline": base_report, "modified": mod_report}

    # =========================
    # 5) 单项攻击安全比特查询
    # =========================
    def get_attack_security(self, scheme_id, attack_name):
        report = self.analyze_key_recovery(scheme_id)
        return report["details"].get(attack_name, "N/A")

    # =========================
    # 6) 攻击向量对比（BKW vs Dual BKW）
    # =========================
    def compare_attacks(self, scheme_id, attack_a, attack_b):
        report = self.analyze_key_recovery(scheme_id)
        a = report["details"].get(attack_a, "N/A")
        b = report["details"].get(attack_b, "N/A")
        return {"attack_a": a, "attack_b": b}

    # =========================
    # 8) MSIS + LWE 综合报告
    # =========================
    def generate_comprehensive_report(self, scheme_id):
        scheme = self.standard_params[scheme_id]
        lwe_report = self.analyze_key_recovery(scheme_id)
        msis_wk = self.analyze_msis_wkunf(scheme_id)
        msis_str = self.analyze_msis_strunf(scheme_id)
        report = {
            "scheme": scheme["name"],
            "nist_level": scheme["nist_level"],
            "timestamp": datetime.now().isoformat(),
            "sections": {
                "LWE_Key_Recovery": lwe_report,
                "MSIS_WkUnf": msis_wk,
                "MSIS_StrUnf": msis_str
            }
        }
        return report
    # =========================
    # 9) 自动判断用户问题类型
    # =========================
    def answer_query(self, query: str):
        q = query.lower().replace("η", "eta")
        # --- 提取算法编号 ---
        scheme_ids = []
        if "dilithium2" in q or "ml-dsa-44" in q: scheme_ids.append(2)
        if "dilithium3" in q or "ml-dsa-65" in q: scheme_ids.append(3)
        if "dilithium5" in q or "ml-dsa-87" in q: scheme_ids.append(5)
        # 如果没有明确算法，默认三者
        if not scheme_ids:
            scheme_ids = [2, 3, 5]
        # --- 1) 请求生成代码 ---
        if "代码" in q or "script" in q or "python" in q:
            return {sid: self.generate_lwe_code(sid) for sid in scheme_ids}
        # --- 2) 参数影响分析 ---
        if "影响" in q or "参数" in q:
            # 识别参数
            param = None
            value = None
            # 参数匹配
            for p in ["eta", "k", "l", "q", "n", "d"]:
                if re.search(rf"{p}\s*=\s*\d+", q):
                    param = p
                    value = int(re.findall(rf"{p}\s*=\s*(\d+)", q)[0])
                    break
            if param and value:
                return {
                    sid: self.analyze_param_impact_lwe(sid, param, value)
                    for sid in scheme_ids
                }
        # --- 3) 攻击向量对比 ---
        if "bkw" in q and "dual" in q:
            return {sid: self.compare_attacks(sid, "bkw", "dual_bkw") for sid in scheme_ids}
        # --- 4) 单项攻击强度 ---
        for attack in ["bkw", "usvp", "bdd", "dual", "dual_hybrid"]:
            if attack in q:
                return {sid: self.get_attack_security(sid, attack) for sid in scheme_ids}
        # --- 5) 多算法对比 ---
        if "对比" in q or "比较" in q:
            return self.compare_schemes(scheme_ids)
        # --- 6) 综合报告 ---
        if "综合" in q or "msis" in q and "lwe" in q:
            return {sid: self.generate_comprehensive_report(sid) for sid in scheme_ids}
        # --- 7) 默认单算法分析 ---
        if len(scheme_ids) == 1:
            return self.analyze_key_recovery(scheme_ids[0])
        # 多算法默认输出对比
        return self.compare_schemes(scheme_ids)

# === 示例 ===
analyzer = DilithiumAnalyzer()
