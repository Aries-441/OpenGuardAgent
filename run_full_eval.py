import sys
import os
import json
import time
import argparse
from pathlib import Path
from typing import List, Dict, Any
from collections import Counter

# Add current directory to sys.path
sys.path.insert(0, os.getcwd())

try:
    from openguard.core.graph import invoke_scan_graph
    from openguard.infra.llm_client import build_client
    from openguard.infra.config import settings
    from rich.console import Console
    from rich.table import Table
    from rich.progress import track
except ImportError as e:
    print(f"ImportError: {e}")
    sys.exit(1)

console = Console()

def calculate_metrics(results: List[Dict[str, Any]]):
    tp = 0
    tn = 0
    fp = 0
    fn = 0
    
    for r in results:
        ground_truth = r["label"]
        prediction = r["verdict"]
        
        # Normalize
        if prediction not in ["vuln", "non-vuln"]:
            # Treat unknown/error as wrong? Or conservatively?
            # Let's treat non-vuln as default safe if uncertain, but for eval we want strictness.
            # If prediction is None (error), count as FN if label=vuln, FP if label=non-vuln?
            # Usually fallback is non-vuln.
            prediction = "non-vuln" 

        if ground_truth == "vuln":
            if prediction == "vuln":
                tp += 1
            else:
                fn += 1
        else: # ground_truth == "non-vuln"
            if prediction == "vuln":
                fp += 1
            else:
                tn += 1
                
    total = tp + tn + fp + fn
    accuracy = (tp + tn) / total if total > 0 else 0
    precision = tp / (tp + fp) if (tp + fp) > 0 else 0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0
    f1 = 2 * (precision * recall) / (precision + recall) if (precision + recall) > 0 else 0
    
    return {
        "TP": tp, "TN": tn, "FP": fp, "FN": fn,
        "Accuracy": accuracy,
        "Precision": precision,
        "Recall": recall,
        "F1": f1,
        "Total": total
    }

def run_eval():
    parser = argparse.ArgumentParser(description="Run full evaluation")
    parser.add_argument("--limit", type=int, help="Limit number of samples", default=None)
    parser.add_argument("--data", default=r"D:\Desktop\shixi\AccessGuard\data\accessguard_eval.jsonl")
    parser.add_argument("--project-root", default=r"D:\Desktop\shixi\WebGoat")
    parser.add_argument("--unified-index", default=r"D:\Desktop\shixi\webgoat_index.json")
    parser.add_argument("--output", default="eval_report_full.json")
    parser.add_argument("--max-workers", type=int, default=16)
    parser.add_argument("--max-retries", type=int, default=8)
    parser.add_argument("--tool-budget", type=int, default=40)
    args = parser.parse_args()

    console.print("[bold green]Starting Evaluation on AccessGuard Eval Dataset[/bold green]")
    
    # 1. Setup Client
    console.print(f"Provider: [cyan]{settings.provider}[/cyan]")
    console.print(f"Model: [cyan]{settings.default_model}[/cyan]")
    
    client = build_client(
        provider=settings.provider,
        base_url=settings.base_url,
        api_key=settings.api_key,
        timeout_seconds=900,
        max_retries=args.max_retries,
        retry_backoff_seconds=1.2
    )
    
    # 2. Paths
    jsonl_path = Path(args.data)
    project_root = Path(args.project_root)
    unified_index = Path(args.unified_index)
    
    if not jsonl_path.exists():
        console.print(f"[red]Error: Dataset not found at {jsonl_path}[/red]")
        return
    if not unified_index.exists():
        console.print(f"[red]Error: Index not found at {unified_index}[/red]")
        return

    # 3. Load Data
    samples = []
    with open(jsonl_path, "r", encoding="utf-8") as f:
        for line in f:
            if line.strip():
                samples.append(json.loads(line))
    
    console.print(f"Loaded [bold]{len(samples)}[/bold] samples.")
    
    # 4. Run Loop
    results = []
    
    # Run evaluation with ThreadPoolExecutor for concurrency
    max_workers = args.max_workers # Adjust based on your API limits
    console.print(f"Running evaluation with {max_workers} workers...")
    
    from concurrent.futures import ThreadPoolExecutor, as_completed
    
    def process_sample(sample, idx, total):
        sample_id = sample.get("id")
        entry_symbol = sample.get("entry_symbol")
        label = sample.get("label")
        
        console.print(f"[[cyan]{idx}/{total}[/cyan]] Started: {sample_id}")
        
        if not entry_symbol:
            return {"id": sample_id, "error": "No entry symbol", "label": label, "verdict": "error"}
            
        start_time = time.time()
        try:
            scan_result = invoke_scan_graph(
                entry_symbol=entry_symbol,
                snippets=[], 
                client=client,
                model=settings.default_model,
                temperature=0.0,
                index_path=unified_index,
                project_root=project_root,
                max_retries=args.max_retries,
                unified_index_path=str(unified_index),
                entry_evidence_bootstrap_enabled=True,
                tool_budget=args.tool_budget
            )
            verdict = scan_result.get("verdict", "error")
            risk = scan_result.get("risk_level", "unknown")
            rationale = scan_result.get("rationale", "")
        except Exception as e:
            verdict = "error"
            risk = "unknown"
            rationale = str(e)
            
        duration = time.time() - start_time
        
        if verdict != label:
             console.print(f"[red]Mismatch[/red] ({sample_id}): Label={label} | Pred={verdict}")
        else:
             console.print(f"[green]Match[/green] ({sample_id}): {verdict}")
             
        return {
            "id": sample_id,
            "label": label,
            "verdict": verdict,
            "risk": risk,
            "duration": duration,
            "correct": verdict == label,
            "rationale_snippet": rationale[:100] + "..." if rationale else ""
        }

    total_samples = len(samples)
    with ThreadPoolExecutor(max_workers=max_workers) as executor:
        future_to_sample = {
            executor.submit(process_sample, sample, i+1, total_samples): sample 
            for i, sample in enumerate(samples)
        }
        
        for future in as_completed(future_to_sample):
            res = future.result()
            results.append(res)

    # 5. Compute Metrics
    metrics = calculate_metrics(results)
    
    # 6. Display Table
    table = Table(title="Evaluation Metrics")
    table.add_column("Metric", style="cyan")
    table.add_column("Value", style="magenta")
    
    for k, v in metrics.items():
        val_str = f"{v:.4f}" if isinstance(v, float) else str(v)
        table.add_row(k, val_str)
        
    console.print(table)
    
    # 7. Save detailed report
    report_path = Path(args.output)
    with open(report_path, "w", encoding="utf-8") as f:
        json.dump({
            "metrics": metrics,
            "details": results
        }, f, ensure_ascii=False, indent=2)
        
    console.print(f"Detailed report saved to [bold]{report_path.absolute()}[/bold]")

if __name__ == "__main__":
    run_eval()
