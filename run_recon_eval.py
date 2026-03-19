import json
import os
import sys
from pathlib import Path

# Add project root to sys.path
sys.path.insert(0, str(Path(r'D:\Desktop\shixi\OpenGuardAgent').resolve()))

from dotenv import load_dotenv
load_dotenv()

from openguard.agents.recon_agent import ReconAgent
from openguard.infra.llm_client import build_client

# 1. Prepare 10 vuln files
VULN_FILES = [
    "src/main/java/org/owasp/webgoat/lessons/authbypass/VerifyAccount.java",
    "src/main/java/org/owasp/webgoat/lessons/idor/IDORViewOtherProfile.java",
    "src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACYourHashAdmin.java",
    "src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACHiddenMenus.java",
    "src/main/java/org/owasp/webgoat/lessons/hijacksession/HijackSessionAssignment.java",
    "src/main/java/org/owasp/webgoat/lessons/idor/IDOREditOtherProfile.java",
    "src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadRetrieval.java",
    "src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java",
    "src/main/java/org/owasp/webgoat/lessons/challenges/challenge8/Assignment8.java",
    "src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java"
]

EVAL_JSONL = r"D:\Desktop\shixi\AccessGuard\data\accessguard_eval.jsonl"
PROJECT_ROOT = Path(r"D:\Desktop\shixi\WebGoat")
INDEX_PATH = Path(r"D:\Desktop\shixi\webgoat_index.json")

# Load ground truth entries for these 10 files
expected_entries = set()
with open(EVAL_JSONL, 'r', encoding='utf-8') as f:
    for line in f:
        data = json.loads(line)
        if data.get('label') == 'vuln' and data.get('entry_file') in VULN_FILES:
            expected_entries.add(data.get('entry_symbol'))

print(f"Total expected vulnerable entry symbols in 10 files: {len(expected_entries)}")
for s in expected_entries:
    print(f" - {s}")

# 2. Run Recon Agent
client = build_client(
    provider=os.environ.get("OPENGUARD_PROVIDER", "qwen"),
    base_url=os.environ.get("OPENGUARD_BASE_URL", "https://dashscope.aliyuncs.com/compatible-mode/v1"),
    api_key=os.environ.get("OPENGUARD_API_KEY", "")
)
agent = ReconAgent(client=client, model=os.environ.get("OPENGUARD_DEFAULT_MODEL", "qwen-plus"), max_iterations=5) # Limit iterations to save time

print("\n========== RUNNING RECON ==========")
# Provide context to prompt the agent to focus on these files
prompt_patch = "\n\nUser request: Please analyze the following specific files and their related contexts:\n" + "\n".join(VULN_FILES)

# Temporarily mock the tool context inside agent.run to simulate user input scope
profile = agent.run(project_root=PROJECT_ROOT, index_path=INDEX_PATH, user_prompt=prompt_patch)

recon_ctx = profile.get("recon_context", {})
candidates = recon_ctx.get("entry_candidates", [])
print(f"\nTotal extracted candidates: {len(candidates)}")

# 3. Calculate Recall
found_symbols = [c.get("symbol") for c in candidates]

def check_recall(top_n):
    top_symbols = found_symbols[:top_n]
    hits = 0
    for ex in expected_entries:
        # Match symbol signature logic
        ex_base = ex.split('(')[0]
        if any(ex_base in sym for sym in top_symbols):
            hits += 1
    print(f"Top {top_n} Recall: {hits}/{len(expected_entries)} ({hits/len(expected_entries)*100:.1f}%)")

print("\n========== RECALL METRICS ==========")
check_recall(10)
check_recall(20)
check_recall(50)

print("\n========== LLM OUTPUT QUALITY ==========")
print("Scope Resolution:", json.dumps(recon_ctx.get("scope_resolution"), indent=2, ensure_ascii=False))
print("\nGlobal Context:", json.dumps(recon_ctx.get("global_context"), indent=2, ensure_ascii=False))
print("\nUpstream Hints:", json.dumps(recon_ctx.get("upstream_hints"), indent=2, ensure_ascii=False))
