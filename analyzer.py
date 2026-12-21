"""
Dilithium/ML-DSA MSIS 安全性评估套件
仅保留：
- MSIS WkUnf（弱不可伪造）
- MSIS StrUnf（强不可伪造）
- 单算法分析 / 多算法对比
- 单项攻击查询
"""

import sys
sys.path.insert(0, "/lattice-estimator")
from estimator import *
import multiprocessing
from datetime import datetime

class DilithiumAnalyzer:
    def __init__(self):
        self.n_cores = multiprocessing.cpu_count()

        # === 直接使用 schemes 中标准参数 ===
        self.standard_params = {
            2: {
                "name": "Dilithium2 (ML-DSA-44)",
                "nist_level": 2,
                "threshold": 128,
                "msis_wk": schemes.Dilithium2_MSIS_WkUnf,
                "msis_str": schemes.Dilithium2_MSIS_StrUnf
            },
            3: {
                "name": "Dilithium3 (ML-DSA-65)",
                "nist_level": 3,
                "threshold": 192,
                "msis_wk": schemes.Dilithium3_MSIS_WkUnf,
                "msis_str": schemes.Dilithium3_MSIS_StrUnf
            },
            5: {
                "name": "Dilithium5 (ML-DSA-87)",
                "nist_level": 5,
                "threshold": 256,
                "msis_wk": schemes.Dilithium5_MSIS_WkUnf,
                "msis_str": schemes.Dilithium5_MSIS_StrUnf
            }
        }

    # =========================
    # 1) MSIS 弱不可伪造分析
    # =========================
    def analyze_msis_wkunf(self, scheme_id):
        scheme = self.standard_params[scheme_id]
        results = SIS.estimate(scheme["msis_wk"], red_cost_model=RC.ADPS16, jobs=self.n_cores)
        return self._parse_sis_results(results, scheme, "MSIS_WkUnf")

    # =========================
    # 2) MSIS 强不可伪造分析
    # =========================
    def analyze_msis_strunf(self, scheme_id):
        scheme = self.standard_params[scheme_id]
        results = SIS.estimate(scheme["msis_str"], red_cost_model=RC.ADPS16, jobs=self.n_cores)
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
    # 3) 单算法完整分析（wk + str）
    # =========================
    def analyze_full(self, scheme_id):
        scheme = self.standard_params[scheme_id]
        msis_wk = self.analyze_msis_wkunf(scheme_id)
        msis_str = self.analyze_msis_strunf(scheme_id)

        return {
            "scheme": scheme["name"],
            "nist_level": scheme["nist_level"],
            "timestamp": datetime.now().isoformat(),
            "sections": {
                "MSIS_WkUnf": msis_wk,
                "MSIS_StrUnf": msis_str
            }
        }

    # =========================
    # 4) 多算法对比分析
    # =========================
    def compare_schemes(self, scheme_ids):
        return {sid: self.analyze_full(sid) for sid in scheme_ids}

    # =========================
    # 5) 单项攻击强度查询
    # =========================
    def get_attack_security(self, scheme_id, attack_name):
        report = self.analyze_msis_wkunf(scheme_id)
        return report["details"].get(attack_name, "N/A")

    # =========================
    # 6) 自动判断用户问题类型
    # =========================
    def answer_query(self, query: str):
        q = query.lower()
        scheme_ids = []
        if "dilithium2" in q or "ml-dsa-44" in q: scheme_ids.append(2)
        if "dilithium3" in q or "ml-dsa-65" in q: scheme_ids.append(3)
        if "dilithium5" in q or "ml-dsa-87" in q: scheme_ids.append(5)
        if not scheme_ids:
            scheme_ids = [2, 3, 5]

        if "对比" in q or "比较" in q:
            return self.compare_schemes(scheme_ids)

        if "强" in q or "str" in q:
            return {sid: self.analyze_msis_strunf(sid) for sid in scheme_ids}

        if "弱" in q or "wk" in q:
            return {sid: self.analyze_msis_wkunf(sid) for sid in scheme_ids}

        # 默认：每种算法同时分析 wk + str
        if len(scheme_ids) == 1:
            return self.analyze_full(scheme_ids[0])
        return self.compare_schemes(scheme_ids)


# === 示例 ===
analyzer = DilithiumAnalyzer()