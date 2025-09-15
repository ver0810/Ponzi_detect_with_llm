"""
本文件为单独测试DeepSeek模型检测庞氏骗局的能力
"""



import json
import os
import asyncio
import re
from typing import Dict, List, Optional
from dataclasses import dataclass
from openai import AsyncOpenAI
from tenacity import retry, stop_after_attempt, wait_exponential, retry_if_exception_type
from tqdm.asyncio import tqdm_asyncio
import datetime
import hashlib

# =============================
# 配置区
# =============================

# 建议通过环境变量设置
# DeepSekk
# API_KEY = "sk-6942e4715d2b4acf82eb4076084f32cd"
# BASE_URL = "https://api.deepseek.com"

# Kimi
API_KEY = "sk-8e71e4eb5d1d4471aed912b4e4172cb1"
BASE_URL = "https://dashscope.aliyuncs.com/compatible-mode/v1"

# 并发设置
CONCURRENCY_LIMIT = 10  # 同时并发请求数，避免被限流
RETRY_ATTEMPTS = 3      # 失败重试次数

# 缓存文件
RUN_TS = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
CACHE_FILE = f"cache/analysis_cache_{RUN_TS}.json" # 使用新的缓存文件以避免与旧实验冲突

# =============================
# 初始化异步客户端
# =============================

client = AsyncOpenAI(api_key=API_KEY, base_url=BASE_URL)

# 创建缓存目录
os.makedirs("cache", exist_ok=True)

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
    
    
class Model_Classifier:
    """漏洞分类模型 - 从分析报告进行分类（异步）"""
    
    def __init__(self):
        self.system_prompt = """你是一个智能合约安全分类专家。请根据智能合约代码判断是否为庞氏骗局。

输出格式为JSON，包含以下字段：
- is_ponzi: 布尔值 (true/false)
- confidence: 浮点数 (0.0到1.0)
- risk_level: 字符串 ("高", "中", "低")
- reasoning: 字符串 (简要说明判断依据)

请只返回JSON对象。"""

    @retry(
        retry=retry_if_exception_type((ConnectionError, TimeoutError)),
        stop=stop_after_attempt(RETRY_ATTEMPTS),
        wait=wait_exponential(multiplier=1, max=10),
        reraise=True
    )
    async def classify(self, contract_code: str) -> ClassificationResult:
        """根据分析报告进行分类"""
        contract_code = remove_comments(contract_code)
        try:
            response = await client.chat.completions.create(
                model="qwen-plus",
                messages=[
                    {"role": "system", "content": self.system_prompt},
                    {"role": "user", "content": f"请根据给出的智能合约代码进行分类：\n```solidity\n{contract_code}\n```"}
                ],
                response_format={"type": "json_object"},
                temperature=0,
                timeout=60,
            )
            result_json = json.loads(response.choices[0].message.content)
            return ClassificationResult(
                is_ponzi=bool(result_json.get("is_ponzi", False)),
                confidence=float(result_json.get("confidence", 0.0)),
                risk_level=result_json.get("risk_level", "未知"),
                reasoning=result_json.get("reasoning", "无详细理由。")
            )
        except Exception as e:
            print(f"模型B调用或解析失败: {e}")
            return ClassificationResult(False, 0.0, "未知", "分类异常")


class PonziDetectionPipeline:
    """庞氏骗局检测管道（异步）"""
    
    def __init__(self, cache_file: str = CACHE_FILE):
        self.model = Model_Classifier()
        self.cache_file = cache_file
        self.cache = self.load_cache()

    def load_cache(self) -> Dict[str, Dict]:
        """加载本地缓存"""
        if os.path.exists(self.cache_file):
            try:
                with open(self.cache_file, 'r', encoding='utf-8') as f:
                    # 直接加载整个对象，而不是逐行读取
                    return json.load(f)
            except Exception as e:
                print(f"加载缓存失败: {e}")
        return {}

    def save_cache(self):
        """保存缓存到文件"""
        try:
            with open(self.cache_file, 'w', encoding='utf-8') as f:
                # 直接写入整个字典
                json.dump(self.cache, f, indent=2, ensure_ascii=False)
        except Exception as e:
            print(f"保存缓存失败: {e}")

    def get_code_hash(self, code: str) -> str:
        """生成代码哈希用于缓存键"""
        return hashlib.md5(code.encode('utf-8')).hexdigest()

    async def detect(self, contract_code: str, contract_name: str = "Unknown") -> Dict:
        code_hash = self.get_code_hash(contract_code)
        if code_hash in self.cache:
            cached_item = self.cache[code_hash]
            if "analysis_report" in cached_item and "classification_result" in cached_item:
                print(f"缓存命中: {contract_name}")
                cached_item["dataflow_diagram"] = "图表生成已跳过"
                return cached_item

        try:
            # 步骤2: 模型B根据报告进行分类
            result = await self.model.classify(contract_code)
            diagram_str = "图表生成已跳过" # 明确标注图表步骤被跳过

        except Exception as e:
            print(f"检测失败 {contract_name}: {e}")
            diagram_str = "图表生成已跳过"
            report_str = "分析失败"
            result = ClassificationResult(False, 0.0, "未知", "异常")

        result_dict = {
            "contract_name": contract_name,
            "dataflow_diagram": diagram_str,
            "classification_result": {
                "is_ponzi": result.is_ponzi,
                "confidence": result.confidence,
                "risk_level": result.risk_level,
                "reasoning": result.reasoning
            },
            "code_hash": code_hash
        }

        # 写入缓存
        self.cache[code_hash] = result_dict
        self.save_cache()

        return result_dict


def load_dataset(file_path: str) -> List[Dict]:
    """加载数据集"""
    try:
        with open(file_path, 'r', encoding='utf-8') as f:
            data = [json.loads(line) for line in f]
        return data
    except FileNotFoundError:
        print(f"错误：找不到数据集文件 {file_path}")
        return []
    except json.JSONDecodeError as e:
        print(f"错误：无法解析文件 {file_path} 中的JSON: {e}")
        return []


async def evaluate_pipeline_async(pipeline: PonziDetectionPipeline, dataset: List[Dict], concurrency_limit: int = 10):
    """异步评估管道性能"""
    semaphore = asyncio.Semaphore(concurrency_limit)

    async def limited_detect(item_with_index):
        index, item = item_with_index
        async with semaphore:
            code = item.get('code')
            # 使用数据集索引作为合约的唯一名称
            name = str(index)
            actual_label = bool(item.get('label'))
            if not code:
                return None

            result = await pipeline.detect(code, name)
            pred_label = result['classification_result']['is_ponzi']
            return {
                'actual': actual_label,
                'predicted': pred_label,
                'correct': actual_label == pred_label,
                'confidence': result['classification_result']['confidence']
            }

    tasks = [limited_detect(item_with_index) for item_with_index in enumerate(dataset)]
    results = await tqdm_asyncio.gather(*tasks, desc="📊 处理合约")

    # 过滤无效结果
    results = [r for r in results if r is not None]
    if not results:
        return {'accuracy': 0, 'total': 0, 'results': [], 'confusion_matrix': {'tp': 0, 'tn': 0, 'fp': 0, 'fn': 0}}

    tp = sum(1 for r in results if r['actual'] and r['predicted'])
    tn = sum(1 for r in results if not r['actual'] and not r['predicted'])
    fp = sum(1 for r in results if not r['actual'] and r['predicted'])
    fn = sum(1 for r in results if r['actual'] and not r['predicted'])

    total = len(results)
    correct = tp + tn
    accuracy = correct / total if total > 0 else 0
    precision = tp / (tp + fp) if (tp + fp) > 0 else 0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0
    f1_score = 2 * (precision * recall) / (precision + recall) if (precision + recall) > 0 else 0

    return {
        'accuracy': accuracy,
        'precision': precision,
        'recall': recall,
        'f1_score': f1_score,
        'confusion_matrix': {'tp': tp, 'tn': tn, 'fp': fp, 'fn': fn},
        'total': total,
        'correct': correct,
        'results': results
    }


async def main():
    print("🚀 启动大模型级联庞氏骗局检测系统（异步优化版）")
    
    # 使用固定的缓存文件名，以便在多次运行中复用
    # 注意：如果您更改了模型逻辑，建议手动删除旧的缓存文件或更改文件名
    # fixed_cache_file = "cache/analysis_cache_v3_code_direct.json"
    os.makedirs("results", exist_ok=True)

    # 创建检测管道
    pipeline = PonziDetectionPipeline(cache_file=CACHE_FILE)

    # 加载数据集
    dataset = load_dataset("datasets/ponzi_code_dataset_small_1514.json")
    if not dataset:
        print("❌ 数据集为空或加载失败")
        return

    print(f"✅ 加载 {len(dataset)} 个合约")

    # 运行异步评估
    evaluation = await evaluate_pipeline_async(pipeline, dataset, concurrency_limit=CONCURRENCY_LIMIT)

    # 输出结果
    print("\n" + "="*40)
    print("✅ 评估完成！")
    print("="*40)
    print(f"📊 准确率 (Accuracy):  {evaluation['accuracy']:.2%}")
    print(f"🔍 精确率 (Precision): {evaluation['precision']:.2%}")
    print(f"📈 召回率 (Recall):    {evaluation['recall']:.2%}")
    print(f"⭐ F1 分数:           {evaluation['f1_score']:.2f}")
    print(f"🧮 正确预测：{evaluation['correct']}/{evaluation['total']}")
    print("📈 混淆矩阵:")
    cm = evaluation['confusion_matrix']
    print(f"      TP: {cm['tp']:<3} | FP: {cm['fp']:<3}")
    print(f"      FN: {cm['fn']:<3} | TN: {cm['tn']:<3}")

    # 以时间戳保存评估结果
    timestamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    result_filename = f"results/evaluation_{timestamp}.json"
    with open(result_filename, "w", encoding='utf-8') as f:
        json.dump(evaluation, f, indent=2, ensure_ascii=False)
    print(f"💾 评估结果已保存至 {result_filename}")

    # 测试单个合约（可选）
    test_contract = '''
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
    '''

    print("\n🔍 测试单个合约...")
    result = await pipeline.detect(test_contract, "TestPonzi")
    print(json.dumps(result, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    asyncio.run(main())
