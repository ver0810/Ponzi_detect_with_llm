#!/usr/bin/env python3
"""
大模型级联庞氏骗局检测系统
分为两个阶段：
1. 静态分析阶段：模型A读取代码生成自然语言报告
2. 漏洞分类阶段：模型B读取报告输出分类结果
"""

import json
import os
from typing import Dict, List
from openai import OpenAI
from dataclasses import dataclass
import re

# 建议通过环境变量设置API密钥
# e.g., export OPENAI_API_KEY='your_key_here'
# client = OpenAI(api_key=os.environ.get("OPENAI_API_KEY"))
# 为了方便测试，您也可以直接提供密钥，但请注意安全风险
# 请将 "<Your API Key>" 替换为您的有效密钥
client = OpenAI(api_key="sk-6942e4715d2b4acf82eb4076084f32cd", base_url="https://api.deepseek.com")


def remove_comments(code: str) -> str:
    """
    使用正则表达式去除Solidity代码中的注释。
    - 移除单行注释 (// ...)
    - 移除多行注释 (/* ... */)
    - 移除注释后可能产生的空行
    """
    # 匹配多行注释 /* ... */
    code = re.sub(r'/\*[\s\S]*?\*/', '', code)
    # 匹配单行注释 // ...
    code = re.sub(r'//.*', '', code)
    # 移除多余的空行
    code = "\n".join(line for line in code.splitlines() if line.strip())
    return code
    
  
@dataclass
class ClassificationResult:
    """模型B的分类结果"""
    is_ponzi: bool
    confidence: float
    risk_level: str
    reasoning: str

class ModelA_StaticAnalyzer:
    """静态分析模型 - 代码到自然语言报告"""
    
    def __init__(self):
        self.system_prompt = """你是一个智能合约安全分析专家。请分析给定的Solidity智能合约代码，并生成中立、客观、全面详细的自然语言分析报告。

分析要点：
1. 合约基本功能描述
2. 资金流动模式（是否有新投资者支付给早期投资者的模式）
3. 关键函数行为分析
4. 潜在风险点识别
5. 庞氏骗局特征信号

请用清晰、结构化的中文撰写报告，避免使用“庞氏骗局”等结论性词语，专注于事实陈述。"""

    def analyze_contract(self, contract_code: str) -> str:
        """分析智能合约并生成报告"""
        try:
            response = client.chat.completions.create(
                model="deepseek-chat",
                messages=[
                    {"role": "system", "content": self.system_prompt},
                    {"role": "user", "content": f"请分析以下合约代码：\n```solidity \n{contract_code}\n```"}
                ],
                temperature=0
            )
            content = response.choices[0].message.content
            return content if content else "分析失败：API未返回内容"
        except Exception as e:
            print(f"模型A调用失败: {e}")
            return "分析失败"

class ModelB_Classifier:
    """漏洞分类模型 - 报告到分类结果"""
    
    def __init__(self):
        self.system_prompt = """你是一个智能合约安全分类专家。请根据分析报告判断是否为庞氏骗局。

判断标准：
1. 是否存在新投资者支付给早期投资者的模式
2. 是否承诺异常高的投资回报
3. 是否有金字塔式结构
4. 是否使用诱导性营销语言

输出格式为JSON，包含以下字段：
- is_ponzi: 布尔值 (true/false)
- confidence: 浮点数 (0.0到1.0)
- risk_level: 字符串 ("高", "中", "低")
- reasoning: 字符串 (简要说明判断依据)

请只返回JSON对象。"""

    def classify(self, report: str) -> ClassificationResult:
        """根据分析报告进行分类"""
        try:
            response = client.chat.completions.create(
                model="deepseek-chat",
                messages=[
                    {"role": "system", "content": self.system_prompt},
                    {"role": "user", "content": report}
                ],
                response_format={"type": "json_object"},
                temperature=0
            )
            content = response.choices[0].message.content
            if not content:
                raise ValueError("API响应内容为空")
                
            result_json = json.loads(content)
            return ClassificationResult(
                is_ponzi=bool(result_json.get('is_ponzi', False)),
                confidence=float(result_json.get('confidence', 0.0)),
                risk_level=result_json.get('risk_level', '未知'),
                reasoning=result_json.get('reasoning', '')
            )
        except Exception as e:
            print(f"模型B调用失败或解析JSON失败: {e}")
            return ClassificationResult(
                is_ponzi=False,
                confidence=0.0,
                risk_level='未知',
                reasoning='分类失败'
            )

class PonziDetectionPipeline:
    """庞氏骗局检测管道"""
    
    def __init__(self):
        self.model_a = ModelA_StaticAnalyzer()
        self.model_b = ModelB_Classifier()
    
    def detect(self, contract_code: str, contract_name: str = "Unknown") -> Dict:
        """完整的检测流程""" 

        # 1. 去除合约代码中的注释
        contract_code = remove_comments(contract_code)

        # 2. 静态分析
        report_str = self.model_a.analyze_contract(contract_code)
        result = self.model_b.classify(report_str)
        
        return {
            "contract_name": contract_name,
            "analysis_report": report_str,
            "classification_result": {
                "is_ponzi": result.is_ponzi,
                "confidence": result.confidence,
                "risk_level": result.risk_level,
                "reasoning": result.reasoning
            }
        }

def load_dataset(file_path: str) -> List[Dict]:
    """加载数据集"""
    try:
        with open(file_path, 'r', encoding='utf-8') as f:
            data = [json.loads(line) for line in f]
            # 为了快速测试，可以只加载少量数据
            # data = data[:10] 
        return data
    except FileNotFoundError:
        print(f"错误：找不到数据集文件 {file_path}")
        return []
    except json.JSONDecodeError:
        print(f"错误：无法解析文件 {file_path} 中的JSON。")
        return []

def evaluate_pipeline(pipeline: PonziDetectionPipeline, dataset: List[Dict]) -> Dict:
    """评估管道性能"""
    if not dataset:
        return {'accuracy': 0, 'correct': 0, 'total': 0, 'results': [],
                'precision': 0, 'recall': 0, 'f1_score': 0,
                'confusion_matrix': {'tp': 0, 'tn': 0, 'fp': 0, 'fn': 0}}

    tp, tn, fp, fn = 0, 0, 0, 0
    results = []
    total = len(dataset)
    
    for i, item in enumerate(dataset):
        print(f"正在处理第 {i+1}/{total} 个合约...")
        code = item.get('code')
        actual_label = bool(item.get('label'))
        
        if not code:
            print(f"跳过第 {i+1} 个项目，因为它缺少'code'字段。")
            total -= 1
            continue

        result = pipeline.detect(code)
        predicted_label = result['classification_result']['is_ponzi']
        
        if actual_label and predicted_label:
            tp += 1
        elif not actual_label and not predicted_label:
            tn += 1
        elif not actual_label and predicted_label:
            fp += 1
        elif actual_label and not predicted_label:
            fn += 1
            
        results.append({
            'actual': actual_label,
            'predicted': predicted_label,
            'correct': actual_label == predicted_label,
            'confidence': result['classification_result']['confidence']
        })
    
    correct = tp + tn
    accuracy = correct / total if total > 0 else 0
    precision = tp / (tp + fp) if (tp + fp) > 0 else 0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0
    f1_score = 2 * (precision * recall) / (precision + recall) if (precision + recall) > 0 else 0
    
    return {
        'accuracy': accuracy,
        'correct': correct,
        'total': total,
        'precision': precision,
        'recall': recall,
        'f1_score': f1_score,
        'confusion_matrix': {
            'tp': tp, 'tn': tn, 'fp': fp, 'fn': fn
        },
        'results': results
    }

def main():
    """主执行函数"""
    # 创建检测管道
    pipeline = PonziDetectionPipeline()
    
    # 加载数据集
    dataset = load_dataset("datasets/false_negatives_with_report.json")
    
    # 运行评估
    if dataset:
        evaluation = evaluate_pipeline(pipeline, dataset)
        print("\n--- 评估结果 ---")
        print(f"准确率 (Accuracy): {evaluation['accuracy']:.2%}")
        print(f"精确率 (Precision): {evaluation['precision']:.2%}")
        print(f"召回率 (Recall): {evaluation['recall']:.2%}")
        print(f"F1 分数 (F1 Score): {evaluation['f1_score']:.2f}")
        print(f"正确预测：{evaluation['correct']}/{evaluation['total']}")
        print("混淆矩阵:")
        cm = evaluation['confusion_matrix']
        print(f"  TP: {cm['tp']:<3} | FP: {cm['fp']:<3}")
        print(f"  FN: {cm['fn']:<3} | TN: {cm['tn']:<3}")
    
    # 测试单个合约
    test_contract = """
    pragma solidity ^0.4.19;
    contract TestPonzi {
        struct Person {
            address etherAddress;
            uint amount;
        }
        Person[] public persons;
        uint public payoutIdx = 0;
        
        function() public payable {
            if (msg.value > 0) {
                uint idx = persons.length++;
                persons[idx].etherAddress = msg.sender;
                persons[idx].amount = msg.value;
                
                while (payoutIdx < persons.length - 1 && address(this).balance >= persons[payoutIdx].amount * 2) {
                    persons[payoutIdx].etherAddress.transfer(persons[payoutIdx].amount * 2);
                    payoutIdx++;
                }
            }
        }
    }
    """
    
    print("--- 测试单个合约 ---")
    result = pipeline.detect(test_contract, "TestPonzi")
    print("分析结果：")
    print(json.dumps(result, indent=2, ensure_ascii=False))

if __name__ == "__main__":
    main()